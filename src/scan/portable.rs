//! Portable recursive scanner (works without elevation on any filesystem).
//!
//! On Windows it uses `FindFirstFile` metadata exposed through `std::fs`.
//! On Unix it uses `lstat` metadata: allocated sizes come from filesystem
//! block counts (sparse-aware) and hard links are detected by device+inode.

use crate::errors::ScanError;
use crate::model::*;
use crate::scan::{display_path, ScanOptions};
use crate::util::Progress;
use rayon::prelude::*;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

#[cfg(windows)]
use std::os::windows::fs::MetadataExt;

/// Filesystem/volume statistics for the volume containing a path.
#[derive(Clone, Debug, Default)]
pub struct VolumeStats {
    pub name: String,
    pub filesystem: String,
    pub serial: u32,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub bytes_per_cluster: u32,
    pub bytes_per_sector: u32,
}

#[cfg(windows)]
pub fn volume_stats(target: &Path) -> VolumeStats {
    use crate::scan::ntfs::volume::{volume_info, volume_root_for};
    if let Some(root) = volume_root_for(target) {
        let info = volume_info(&root);
        return VolumeStats {
            name: info.drive,
            filesystem: info.filesystem,
            serial: info.serial,
            total_bytes: info.total_bytes,
            free_bytes: info.free_bytes,
            bytes_per_cluster: if info.bytes_per_cluster > 0 {
                info.bytes_per_cluster
            } else {
                4096
            },
            bytes_per_sector: info.bytes_per_sector.max(512),
        };
    }
    let s = target.to_string_lossy();
    let name = if s.len() >= 2 && s.as_bytes()[1] == b':' {
        s[..2].to_string()
    } else {
        String::new()
    };
    VolumeStats {
        name,
        filesystem: String::new(),
        serial: 0,
        total_bytes: 0,
        free_bytes: 0,
        bytes_per_cluster: 4096,
        bytes_per_sector: 512,
    }
}

#[cfg(unix)]
fn unix_fs_name(target: &Path) -> String {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = CString::new(target.as_os_str().as_bytes()) else {
        return "unix".to_string();
    };
    #[cfg(target_os = "linux")]
    {
        let mut s: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statfs(c.as_ptr(), &mut s) } == 0 {
            let name = match s.f_type as u64 {
                0xEF53u64 => "ext4",
                0x58465342u64 => "xfs",
                0x9123683Eu64 => "btrfs",
                0x01021994u64 => "tmpfs",
                0x794c7630u64 => "overlay",
                0x2FC12FC1u64 => "zfs",
                0x65735546u64 => "fuse",
                0x5346544Eu64 => "ntfs",
                0x4D44u64 => "vfat",
                0x6969u64 => "nfs",
                _ => "unix",
            };
            return name.to_string();
        }
    }
    #[cfg(target_os = "macos")]
    {
        let mut s: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statfs(c.as_ptr(), &mut s) } == 0 {
            let name = unsafe { std::ffi::CStr::from_ptr(s.f_fstypename.as_ptr()) };
            if let Ok(n) = name.to_str() {
                if !n.is_empty() {
                    return n.to_string();
                }
            }
        }
    }
    let _ = c;
    "unix".to_string()
}

#[cfg(target_os = "linux")]
fn linux_mount_point(target: &Path) -> String {
    let abs = std::fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());
    let abs_s = abs.to_string_lossy();
    let Ok(contents) = std::fs::read_to_string("/proc/mounts") else {
        return "/".to_string();
    };
    let mut best = "/".to_string();
    for line in contents.lines() {
        let mut parts = line.split_whitespace();
        let _dev = parts.next();
        let Some(mp_raw) = parts.next() else {
            continue;
        };
        let mp = mp_raw.replace("\\040", " ");
        let matches = mp == "/"
            || abs_s.as_ref() == mp
            || (abs_s.starts_with(&mp) && abs_s.as_bytes().get(mp.len()) == Some(&b'/'));
        if matches && mp.len() >= best.len() {
            best = mp;
        }
    }
    best
}

#[cfg(unix)]
pub fn volume_stats(target: &Path) -> VolumeStats {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    #[cfg(target_os = "linux")]
    let mount_name = linux_mount_point(target);
    #[cfg(not(target_os = "linux"))]
    let mount_name = "/".to_string();
    let mut stats = VolumeStats {
        name: mount_name,
        filesystem: unix_fs_name(target),
        serial: 0,
        total_bytes: 0,
        free_bytes: 0,
        bytes_per_cluster: 4096,
        bytes_per_sector: 512,
    };
    if let Ok(c) = CString::new(target.as_os_str().as_bytes()) {
        let mut vfs: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(c.as_ptr(), &mut vfs) } == 0 {
            let frsize = vfs.f_frsize as u64;
            let bsize = if frsize > 0 {
                frsize
            } else {
                vfs.f_bsize as u64
            };
            let bsize = if bsize == 0 { 4096 } else { bsize };
            stats.bytes_per_cluster = bsize.min(u32::MAX as u64) as u32;
            stats.total_bytes = (vfs.f_blocks as u64).saturating_mul(bsize);
            stats.free_bytes = (vfs.f_bavail as u64).saturating_mul(bsize);
        }
    }
    stats
}

#[cfg(not(any(windows, unix)))]
pub fn volume_stats(_target: &Path) -> VolumeStats {
    VolumeStats {
        bytes_per_cluster: 4096,
        bytes_per_sector: 512,
        ..Default::default()
    }
}

struct Store {
    entries: Vec<Entry>,
    names: Vec<u8>,
    /// Files already seen on Unix (device, inode) for hard-link detection.
    seen_inodes: HashMap<(u64, u64), ()>,
}

struct TempItem {
    name: String,
    kind: u8,
    flags: u32,
    logical: u64,
    allocated: u64,
    created: u64,
    modified: u64,
    recurse: Option<PathBuf>,
    inode: Option<(u64, u64)>,
    nlink: u64,
}

struct RawMeta {
    flags: u32,
    created: u64,
    modified: u64,
    logical: u64,
    allocated: u64,
    has_allocated: bool,
    inode: Option<(u64, u64)>,
    nlink: u64,
}

struct Ctx {
    store: Mutex<Store>,
    progress: Progress,
    errors: AtomicU64,
    reparse: AtomicU64,
    cancelled: AtomicBool,
    cluster: u64,
    excludes: Vec<String>,
}

#[cfg(unix)]
fn unix_to_ft(secs: u64) -> u64 {
    secs.saturating_add(11_644_473_600)
        .saturating_mul(10_000_000)
}

fn meta_fields(meta: &fs::Metadata, is_dir: bool, is_symlink: bool) -> RawMeta {
    #[cfg(windows)]
    {
        let _ = is_symlink;
        RawMeta {
            flags: meta.file_attributes(),
            created: meta.creation_time(),
            modified: meta.last_write_time(),
            logical: if is_dir { 0 } else { meta.file_size() },
            allocated: 0,
            has_allocated: false,
            inode: None,
            nlink: 1,
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mtime = meta.mtime().max(0) as u64;
        let created_secs = meta
            .created()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(mtime);
        let flags = if is_dir {
            0x10
        } else if is_symlink {
            0x400
        } else {
            0x80
        };
        RawMeta {
            flags,
            created: unix_to_ft(created_secs),
            modified: unix_to_ft(mtime),
            logical: if is_dir { 0 } else { meta.size() },
            allocated: if is_dir {
                0
            } else {
                meta.blocks().saturating_mul(512)
            },
            has_allocated: true,
            inode: if is_dir {
                None
            } else {
                Some((meta.dev(), meta.ino()))
            },
            nlink: meta.nlink(),
        }
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (is_dir, is_symlink);
        RawMeta {
            flags: 0,
            created: 0,
            modified: 0,
            logical: meta.len(),
            allocated: 0,
            has_allocated: false,
            inode: None,
            nlink: 1,
        }
    }
}

fn is_reparse(flags: u32, file_type: &fs::FileType) -> bool {
    #[cfg(windows)]
    {
        let _ = file_type;
        flags & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        let _ = flags;
        file_type.is_symlink()
    }
}

fn walk_dir(dir: &Path, parent_idx: u32, ctx: &Ctx) {
    if ctx.cancelled.load(Ordering::Relaxed) || crate::util::is_cancelled() {
        ctx.cancelled.store(true, Ordering::Relaxed);
        return;
    }
    let rd = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(_) => {
            ctx.errors.fetch_add(1, Ordering::Relaxed);
            return;
        }
    };
    let mut items: Vec<TempItem> = Vec::new();
    for ent in rd {
        if crate::util::is_cancelled() {
            ctx.cancelled.store(true, Ordering::Relaxed);
            return;
        }
        let Ok(ent) = ent else {
            ctx.errors.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        let name = ent.file_name().to_string_lossy().to_string();
        if !ctx.excludes.is_empty()
            && ctx
                .excludes
                .iter()
                .any(|p| crate::util::glob_match(p, &name))
        {
            continue;
        }
        let Ok(ft) = ent.file_type() else {
            ctx.errors.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        let Ok(meta) = ent.metadata() else {
            ctx.errors.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        let is_dir = ft.is_dir();
        let rm = meta_fields(&meta, is_dir, ft.is_symlink());
        let reparse = is_reparse(rm.flags, &ft);
        if reparse {
            ctx.reparse.fetch_add(1, Ordering::Relaxed);
        }
        let logical = if is_dir { 0 } else { rm.logical };
        let allocated = if is_dir || logical == 0 {
            0
        } else if rm.has_allocated {
            rm.allocated
        } else {
            let c = ctx.cluster.max(1);
            logical.div_ceil(c) * c
        };
        let recurse = if is_dir && !reparse {
            Some(ent.path())
        } else {
            None
        };
        items.push(TempItem {
            name,
            kind: if is_dir { KIND_DIR } else { KIND_FILE },
            flags: rm.flags,
            logical,
            allocated,
            created: rm.created,
            modified: rm.modified,
            recurse,
            inode: rm.inode,
            nlink: rm.nlink,
        });
    }
    let count = items.len() as u64;
    let children: Vec<(PathBuf, u32)> = {
        let mut s = ctx.store.lock().unwrap();
        let base = s.entries.len() as u32;
        let mut children = Vec::new();
        for (i, it) in items.into_iter().enumerate() {
            let (off, len) = push_name(&mut s.names, &it.name);
            let mut e = Entry::new(
                base as u64 + i as u64,
                off,
                len,
                it.kind,
                it.flags,
                it.logical,
                it.allocated,
                it.created,
                it.modified,
            );
            e.parent = parent_idx;
            if it.kind == KIND_FILE && it.nlink > 1 {
                if let Some(key) = it.inode {
                    if s.seen_inodes.insert(key, ()).is_some() {
                        e.is_link_dup = true;
                    }
                }
            }
            s.entries.push(e);
            if let Some(p) = it.recurse {
                children.push((p, base + i as u32));
            }
        }
        children
    };
    ctx.progress.add(count);
    if ctx.cancelled.load(Ordering::Relaxed) {
        return;
    }
    if children.len() > 1 {
        children
            .par_iter()
            .for_each(|(p, idx)| walk_dir(p, *idx, ctx));
    } else if let Some((p, idx)) = children.first() {
        walk_dir(p, *idx, ctx);
    }
}

pub fn scan_portable(
    target: &Path,
    is_volume: bool,
    opts: &ScanOptions,
    progress: Progress,
) -> Result<ScanResult, ScanError> {
    let start = Instant::now();
    let stats = volume_stats(target);
    let cluster = stats.bytes_per_cluster.max(512);
    progress.set_label("Scanning filesystem");
    let root_name = target
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| display_path(target));
    let mut names = Vec::new();
    let (off, len) = push_name(&mut names, &root_name);
    let mut root_entry = Entry::new(0, off, len, KIND_DIR, 0x10, 0, 0, 0, 0);
    root_entry.parent = NONE;
    let ctx = Ctx {
        store: Mutex::new(Store {
            entries: vec![root_entry],
            names,
            seen_inodes: HashMap::new(),
        }),
        progress,
        errors: AtomicU64::new(0),
        reparse: AtomicU64::new(0),
        cancelled: AtomicBool::new(false),
        cluster: cluster as u64,
        excludes: opts
            .excludes
            .iter()
            .flat_map(|p| p.split(','))
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect(),
    };
    walk_dir(target, 0, &ctx);
    if ctx.cancelled.load(Ordering::Relaxed) || crate::util::is_cancelled() {
        return Err(ScanError::Cancelled);
    }
    let store = ctx.store.into_inner().unwrap();
    let errors = ctx.errors.load(Ordering::Relaxed);
    let reparse = ctx.reparse.load(Ordering::Relaxed);
    let hard_links = store.entries.iter().filter(|e| e.is_link_dup).count() as u64;
    let mut warnings = Vec::new();
    if cfg!(windows) {
        warnings.push(
            "portable engine: allocated sizes are cluster-rounded estimates; hard links and sparse/compressed files are not distinguished"
                .to_string(),
        );
    } else {
        warnings.push(
            "portable engine: allocated sizes come from filesystem block counts; hard links are counted once for unique allocation"
                .to_string(),
        );
    }
    if opts.cache || opts.refresh {
        warnings.push(
            "cache is only available for NTFS MFT snapshots; portable scans are not cached"
                .to_string(),
        );
    }
    if errors > 0 {
        warnings.push(format!(
            "{} directory entries could not be read (permission denied or vanished)",
            errors
        ));
    }
    let meta = ScanMeta {
        target: display_path(target),
        volume: stats.name,
        volume_serial: stats.serial,
        filesystem: stats.filesystem,
        source: ScanSource::Portable,
        is_volume,
        duration_ms: start.elapsed().as_millis() as u64,
        bytes_per_cluster: stats.bytes_per_cluster,
        bytes_per_sector: stats.bytes_per_sector,
        total_bytes: stats.total_bytes,
        free_bytes: stats.free_bytes,
        allocated_estimated: cfg!(windows),
        hard_links,
        reparse_points: reparse,
        skipped_errors: errors,
        warnings,
        cache_used: false,
        cache_age_secs: None,
        excludes: Vec::new(),
    };
    let mut res = ScanResult {
        meta,
        names: store.names,
        entries: store.entries,
        unique_allocated: 0,
        unique_files: 0,
    };
    res.rebuild_links();
    res.aggregate(0);
    Ok(res)
}
