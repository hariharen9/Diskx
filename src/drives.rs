//! Cross-platform mounted drives / volumes overview (`diskx drives`).
//!
//! Strictly read-only. Enumerates mounted drives or filesystems, reports
//! capacity, free space, filesystem type, cluster geometry, and whether
//! DiskX's direct NTFS `$MFT` engine is available.

use crate::format::{self, Palette, human_size, now_unix, pct};
#[cfg(unix)]
use crate::scan::portable;
use serde_json::{Value, json};

#[derive(Clone, Debug)]
pub struct DriveInfo {
    pub mount: String,
    pub kind: String,
    pub filesystem: String,
    pub serial: u32,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub used_bytes: u64,
    pub used_percent: f64,
    pub bytes_per_cluster: u32,
    pub bytes_per_sector: u32,
    pub mft_available: bool,
    pub mft_error: Option<String>,
}

#[derive(Clone, Debug)]
pub struct DrivesReport {
    pub drives: Vec<DriveInfo>,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub free_bytes: u64,
    pub timestamp_unix: i64,
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

#[cfg(windows)]
fn drive_type_label(root: &str) -> &'static str {
    use crate::scan::ntfs::volume::to_wide;
    use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
    // Constants from WinBase.h
    const DRIVE_REMOVABLE: u32 = 2;
    const DRIVE_FIXED: u32 = 3;
    const DRIVE_REMOTE: u32 = 4;
    const DRIVE_CDROM: u32 = 5;
    const DRIVE_RAMDISK: u32 = 6;
    let wide = to_wide(root);
    match unsafe { GetDriveTypeW(wide.as_ptr()) } {
        DRIVE_FIXED => "fixed",
        DRIVE_REMOVABLE => "removable",
        DRIVE_REMOTE => "network",
        DRIVE_CDROM => "optical",
        DRIVE_RAMDISK => "ramdisk",
        _ => "unknown",
    }
}

#[cfg(windows)]
pub fn list_drives() -> DrivesReport {
    use crate::scan::ntfs::volume::{VolumeHandle, volume_info};
    use windows_sys::Win32::Storage::FileSystem::GetLogicalDrives;

    let mask = unsafe { GetLogicalDrives() };
    let mut drives = Vec::new();
    for bit in 0..26u32 {
        if (mask & (1 << bit)) == 0 {
            continue;
        }
        let letter = (b'A' + bit as u8) as char;
        let root = format!("{}:\\", letter);
        let kind = drive_type_label(&root).to_string();
        // Skip querying optical/network drives blindly when they have no media.
        let vinfo = volume_info(&root);
        if vinfo.total_bytes == 0 && vinfo.filesystem.is_empty() && kind == "optical" {
            continue;
        }
        let (mft_available, mft_error) =
            if kind == "network" || kind == "optical" || vinfo.filesystem.is_empty() {
                (false, Some(format!("unsupported drive type ({})", kind)))
            } else if !vinfo.filesystem.eq_ignore_ascii_case("NTFS") {
                (
                    false,
                    Some(format!("filesystem is {} (not NTFS)", vinfo.filesystem)),
                )
            } else {
                match VolumeHandle::open(&vinfo.drive, vinfo.bytes_per_sector) {
                    Ok(vol) => match vol.ntfs_data() {
                        Ok(_) => (true, None),
                        Err(e) => (false, Some(e.to_string())),
                    },
                    Err(e) => (false, Some(e.to_string())),
                }
            };
        let used = vinfo.total_bytes.saturating_sub(vinfo.free_bytes);
        drives.push(DriveInfo {
            mount: root,
            kind,
            filesystem: vinfo.filesystem,
            serial: vinfo.serial,
            total_bytes: vinfo.total_bytes,
            free_bytes: vinfo.free_bytes,
            used_bytes: used,
            used_percent: round2(pct(used, vinfo.total_bytes)),
            bytes_per_cluster: vinfo.bytes_per_cluster,
            bytes_per_sector: vinfo.bytes_per_sector,
            mft_available,
            mft_error,
        });
    }

    let total_bytes: u64 = drives.iter().map(|d| d.total_bytes).sum();
    let used_bytes: u64 = drives.iter().map(|d| d.used_bytes).sum();
    let free_bytes: u64 = drives.iter().map(|d| d.free_bytes).sum();
    DrivesReport {
        drives,
        total_bytes,
        used_bytes,
        free_bytes,
        timestamp_unix: now_unix(),
    }
}

#[cfg(target_os = "linux")]
pub fn list_drives() -> DrivesReport {
    use std::collections::HashSet;
    use std::path::Path;

    let skip_fs = [
        "proc",
        "sysfs",
        "devpts",
        "devtmpfs",
        "cgroup",
        "cgroup2",
        "pstore",
        "securityfs",
        "debugfs",
        "tracefs",
        "configfs",
        "fusectl",
        "mqueue",
        "hugetlbfs",
        "bpf",
        "autofs",
        "ramfs",
        "nsfs",
        "overlay",
        "squashfs",
    ];
    let mut candidates: Vec<String> = Vec::new();
    if let Ok(contents) = std::fs::read_to_string("/proc/mounts") {
        let mut seen_mounts = HashSet::new();
        for line in contents.lines() {
            let mut parts = line.split_whitespace();
            let Some(_dev) = parts.next() else { continue };
            let Some(mp_raw) = parts.next() else { continue };
            let Some(fstype) = parts.next() else { continue };
            if skip_fs.contains(&fstype) {
                continue;
            }
            let mp = mp_raw.replace("\\040", " ");
            if fstype == "tmpfs" && mp != "/" {
                continue;
            }
            if seen_mounts.insert(mp.clone()) {
                candidates.push(mp);
            }
        }
    }
    if candidates.is_empty() {
        candidates.push("/".to_string());
    }
    let mut drives = Vec::new();
    for mp in candidates {
        let stats = portable::volume_stats(Path::new(&mp));
        if stats.total_bytes == 0 {
            continue;
        }
        let used = stats.total_bytes.saturating_sub(stats.free_bytes);
        let kind = if mp == "/" {
            "root".to_string()
        } else if stats.filesystem == "nfs" || stats.filesystem == "cifs" {
            "network".to_string()
        } else {
            "mount".to_string()
        };
        drives.push(DriveInfo {
            mount: mp,
            kind,
            filesystem: stats.filesystem,
            serial: stats.serial,
            total_bytes: stats.total_bytes,
            free_bytes: stats.free_bytes,
            used_bytes: used,
            used_percent: round2(pct(used, stats.total_bytes)),
            bytes_per_cluster: stats.bytes_per_cluster,
            bytes_per_sector: stats.bytes_per_sector,
            mft_available: false,
            mft_error: Some("NTFS MFT engine is Windows-only".into()),
        });
    }
    drives.sort_by(|a, b| a.mount.cmp(&b.mount));
    let total_bytes: u64 = drives.iter().map(|d| d.total_bytes).sum();
    let used_bytes: u64 = drives.iter().map(|d| d.used_bytes).sum();
    let free_bytes: u64 = drives.iter().map(|d| d.free_bytes).sum();
    DrivesReport {
        drives,
        total_bytes,
        used_bytes,
        free_bytes,
        timestamp_unix: now_unix(),
    }
}

#[cfg(target_os = "macos")]
pub fn list_drives() -> DrivesReport {
    use std::path::Path;

    let mut candidates = vec!["/".to_string()];
    if let Ok(rd) = std::fs::read_dir("/Volumes") {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() && !entry.file_type().map(|t| t.is_symlink()).unwrap_or(false) {
                candidates.push(p.to_string_lossy().to_string());
            }
        }
    }
    let mut drives = Vec::new();
    for mp in candidates {
        let stats = portable::volume_stats(Path::new(&mp));
        if stats.total_bytes == 0 {
            continue;
        }
        let used = stats.total_bytes.saturating_sub(stats.free_bytes);
        let kind = if mp == "/" {
            "root".to_string()
        } else {
            "volume".to_string()
        };
        drives.push(DriveInfo {
            mount: mp,
            kind,
            filesystem: stats.filesystem,
            serial: stats.serial,
            total_bytes: stats.total_bytes,
            free_bytes: stats.free_bytes,
            used_bytes: used,
            used_percent: round2(pct(used, stats.total_bytes)),
            bytes_per_cluster: stats.bytes_per_cluster,
            bytes_per_sector: stats.bytes_per_sector,
            mft_available: false,
            mft_error: Some("NTFS MFT engine is Windows-only".into()),
        });
    }
    drives.sort_by(|a, b| a.mount.cmp(&b.mount));
    let total_bytes: u64 = drives.iter().map(|d| d.total_bytes).sum();
    let used_bytes: u64 = drives.iter().map(|d| d.used_bytes).sum();
    let free_bytes: u64 = drives.iter().map(|d| d.free_bytes).sum();
    DrivesReport {
        drives,
        total_bytes,
        used_bytes,
        free_bytes,
        timestamp_unix: now_unix(),
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub fn list_drives() -> DrivesReport {
    DrivesReport {
        drives: Vec::new(),
        total_bytes: 0,
        used_bytes: 0,
        free_bytes: 0,
        timestamp_unix: now_unix(),
    }
}

pub fn drives_json(rep: &DrivesReport) -> Value {
    json!({
        "schema": crate::output::SCHEMA,
        "command": "drives",
        "drive_count": rep.drives.len(),
        "totals": {
            "total_bytes": rep.total_bytes,
            "used_bytes": rep.used_bytes,
            "free_bytes": rep.free_bytes,
            "used_percent": round2(pct(rep.used_bytes, rep.total_bytes)),
        },
        "drives": rep.drives.iter().map(|d| {
            json!({
                "mount": d.mount,
                "kind": d.kind,
                "filesystem": d.filesystem,
                "serial": if d.serial != 0 { Some(format!("{:08X}", d.serial)) } else { None },
                "total_bytes": d.total_bytes,
                "used_bytes": d.used_bytes,
                "free_bytes": d.free_bytes,
                "used_percent": d.used_percent,
                "bytes_per_cluster": d.bytes_per_cluster,
                "bytes_per_sector": d.bytes_per_sector,
                "mft_engine_available": d.mft_available,
                "mft_engine_error": d.mft_error,
            })
        }).collect::<Vec<_>>(),
        "timestamp_unix": rep.timestamp_unix,
    })
}

pub fn print_drives(rep: &DrivesReport, pal: &Palette) {
    let w = format::term_width().saturating_sub(4);
    println!();
    println!("  {}", pal.header("DiskX  ·  MOUNTED DRIVES"));
    println!("  {}", pal.gray(&"─".repeat(w)));

    if rep.drives.is_empty() {
        println!("  {}", pal.gray("No mounted drives detected."));
        println!();
        return;
    }

    println!(
        "  {}  {}  {}  {}  {}  {}  {}",
        pal.gray(&format::pad("Mount", 14, false)),
        pal.gray(&format::pad("FS", 8, false)),
        pal.gray(&format::pad("Total", 10, true)),
        pal.gray(&format::pad("Used", 10, true)),
        pal.gray(&format::pad("Free", 10, true)),
        pal.gray(&format::pad("Use%", 7, true)),
        pal.gray("Engine"),
    );
    println!("  {}", pal.gray(&"─".repeat(w.min(90))));

    for d in &rep.drives {
        let engine = if d.mft_available {
            pal.green("NTFS MFT")
        } else {
            pal.gray("portable")
        };
        let use_str = format!("{:.1}%", d.used_percent);
        let use_colored = if d.used_percent >= 90.0 {
            pal.yellow(&format::pad(&use_str, 7, true))
        } else {
            format::pad(&use_str, 7, true)
        };
        let fs_label = if d.filesystem.is_empty() {
            "-"
        } else {
            &d.filesystem
        };
        println!(
            "  {}  {}  {}  {}  {}  {}  {}",
            pal.bold(&format::pad(&format::truncate(&d.mount, 14), 14, false)),
            format::pad(&format::truncate(fs_label, 8), 8, false),
            format::pad(&human_size(d.total_bytes), 10, true),
            format::pad(&human_size(d.used_bytes), 10, true),
            pal.cyan(&format::pad(&human_size(d.free_bytes), 10, true)),
            use_colored,
            engine,
        );
    }

    println!("  {}", pal.gray(&"─".repeat(w.min(90))));
    println!(
        "  {}  {} total  ·  {} used  ·  {} free  ({:.1}%)",
        pal.gray("Totals"),
        human_size(rep.total_bytes),
        human_size(rep.used_bytes),
        human_size(rep.free_bytes),
        pct(rep.used_bytes, rep.total_bytes),
    );
    println!();
}
