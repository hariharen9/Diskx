//! Portable recursive scanner (works without elevation on any filesystem).

use crate::errors::ScanError;
use crate::model::*;
use crate::scan::{display_path, ScanOptions};
use crate::util::Progress;
use rayon::prelude::*;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

#[cfg(windows)]
use std::os::windows::fs::MetadataExt;

struct Store {
    entries: Vec<Entry>,
    names: Vec<u8>,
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
}

struct Ctx {
    store: Mutex<Store>,
    progress: Progress,
    errors: AtomicU64,
    reparse: AtomicU64,
    cluster: u64,
}

fn meta_fields(meta: &fs::Metadata, is_dir: bool) -> (u32, u64, u64, u64) {
    #[cfg(windows)]
    {
        let flags = meta.file_attributes();
        let created = meta.creation_time();
        let modified = meta.last_write_time();
        let _ = is_dir;
        (flags, created, modified, meta.file_size())
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = is_dir;
        let mtime = meta.mtime().max(0) as u64;
        // Convert unix seconds to FILETIME-like value (100ns since 1601).
        let ft = mtime
            .saturating_add(11_644_473_600)
            .saturating_mul(10_000_000);
        (0, ft, ft, meta.len())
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
    let rd = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(_) => {
            ctx.errors.fetch_add(1, Ordering::Relaxed);
            return;
        }
    };
    let mut items: Vec<TempItem> = Vec::new();
    for ent in rd {
        let Ok(ent) = ent else {
            ctx.errors.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        let name = ent.file_name().to_string_lossy().to_string();
        let Ok(ft) = ent.file_type() else {
            ctx.errors.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        let Ok(meta) = ent.metadata() else {
            ctx.errors.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        let is_dir = ft.is_dir();
        let (flags, created, modified, file_size) = meta_fields(&meta, is_dir);
        let reparse = is_reparse(flags, &ft);
        if reparse {
            ctx.reparse.fetch_add(1, Ordering::Relaxed);
        }
        let logical = if is_dir { 0 } else { file_size };
        let allocated = if is_dir || logical == 0 {
            0
        } else {
            let c = ctx.cluster.max(1);
            ((logical + c - 1) / c) * c
        };
        let recurse = if is_dir && !reparse {
            Some(ent.path())
        } else {
            None
        };
        items.push(TempItem {
            name,
            kind: if is_dir { KIND_DIR } else { KIND_FILE },
            flags,
            logical,
            allocated,
            created,
            modified,
            recurse,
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
            s.entries.push(e);
            if let Some(p) = it.recurse {
                children.push((p, base + i as u32));
            }
        }
        children
    };
    ctx.progress.add(count);
    if children.len() > 1 {
        children
            .par_iter()
            .for_each(|(p, idx)| walk_dir(p, *idx, ctx));
    } else if let Some((p, idx)) = children.first() {
        walk_dir(p, *idx, ctx);
    }
}

#[cfg(windows)]
fn volume_details(target: &Path) -> (String, String, u32, u32, u32, u64, u64) {
    use crate::scan::ntfs::volume::{volume_info, volume_root_for};
    if let Some(root) = volume_root_for(target) {
        let info = volume_info(&root);
        let cluster = if info.bytes_per_cluster > 0 {
            info.bytes_per_cluster
        } else {
            4096
        };
        return (
            info.drive,
            info.filesystem,
            info.serial,
            cluster,
            info.bytes_per_sector.max(512),
            info.total_bytes,
            info.free_bytes,
        );
    }
    let s = target.to_string_lossy();
    let drive = if s.len() >= 2 && s.as_bytes()[1] == b':' {
        s[..2].to_string()
    } else {
        String::new()
    };
    (drive, String::new(), 0, 4096, 512, 0, 0)
}

#[cfg(not(windows))]
fn volume_details(_target: &Path) -> (String, String, u32, u32, u32, u64, u64) {
    (String::new(), String::new(), 0, 4096, 512, 0, 0)
}

pub fn scan_portable(
    target: &Path,
    is_volume: bool,
    _opts: &ScanOptions,
    progress: Progress,
) -> Result<ScanResult, ScanError> {
    let start = Instant::now();
    let (drive, filesystem, serial, cluster, sector, total_bytes, free_bytes) =
        volume_details(target);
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
        }),
        progress,
        errors: AtomicU64::new(0),
        reparse: AtomicU64::new(0),
        cluster: cluster as u64,
    };
    walk_dir(target, 0, &ctx);
    let store = ctx.store.into_inner().unwrap();
    let errors = ctx.errors.load(Ordering::Relaxed);
    let reparse = ctx.reparse.load(Ordering::Relaxed);
    let mut warnings = vec![
        "portable engine: allocated sizes are cluster-rounded estimates; hard links and sparse/compressed files are not distinguished".to_string(),
    ];
    if errors > 0 {
        warnings.push(format!(
            "{} directory entries could not be read (permission denied or vanished)",
            errors
        ));
    }
    let meta = ScanMeta {
        target: display_path(target),
        volume: drive,
        volume_serial: serial,
        filesystem,
        source: ScanSource::Portable,
        is_volume,
        duration_ms: start.elapsed().as_millis() as u64,
        bytes_per_cluster: cluster,
        bytes_per_sector: sector,
        total_bytes,
        free_bytes,
        allocated_estimated: true,
        hard_links: 0,
        reparse_points: reparse,
        skipped_errors: errors,
        warnings,
        cache_used: false,
        cache_age_secs: None,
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
