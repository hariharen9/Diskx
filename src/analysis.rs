//! Analysis passes over a scanned index: largest files/dirs, extensions,
//! duplicate detection, empty entries, storage insights.

use crate::format::{filetime_to_unix, now_unix};
use crate::model::*;
use crate::util::{FileFilter, Progress, extension_label, extension_of, glob_match};
use rayon::prelude::*;
use std::collections::HashMap;
use std::fs::File;
use std::io::Read;

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum SortKey {
    Logical,
    Allocated,
    Name,
    Modified,
}

#[derive(Clone, Debug)]
pub struct FileRow {
    pub idx: u32,
    pub name: String,
    pub path: String,
    pub logical: u64,
    pub allocated: u64,
    pub modified: u64,
    pub ext: String,
}

#[derive(Clone, Debug)]
pub struct DirRow {
    pub idx: u32,
    pub name: String,
    pub path: String,
    pub depth: usize,
    pub logical: u64,
    pub allocated: u64,
    pub files: u32,
    pub dirs: u32,
}

pub fn file_row(res: &ScanResult, idx: u32) -> FileRow {
    let e = &res.entries[idx as usize];
    let name = res.name(idx).to_string();
    let ext = extension_label(&name);
    FileRow {
        idx,
        name,
        path: res.rel_path(idx),
        logical: e.logical,
        allocated: e.allocated,
        modified: e.modified,
        ext,
    }
}

fn dir_row(res: &ScanResult, idx: u32, depth: usize) -> DirRow {
    let e = &res.entries[idx as usize];
    DirRow {
        idx,
        name: res.name(idx).to_string(),
        path: res.rel_path(idx),
        depth,
        logical: e.sub_logical,
        allocated: e.sub_allocated,
        files: e.sub_files,
        dirs: e.sub_dirs.saturating_sub(1),
    }
}

fn sort_files(rows: &mut [FileRow], sort: SortKey) {
    match sort {
        SortKey::Logical => rows.sort_by(|a, b| {
            b.logical
                .cmp(&a.logical)
                .then_with(|| a.path.to_lowercase().cmp(&b.path.to_lowercase()))
        }),
        SortKey::Allocated => rows.sort_by(|a, b| {
            b.allocated
                .cmp(&a.allocated)
                .then_with(|| a.path.to_lowercase().cmp(&b.path.to_lowercase()))
        }),
        SortKey::Name => rows.sort_by_key(|a| a.name.to_lowercase()),
        SortKey::Modified => rows.sort_by_key(|a| std::cmp::Reverse(a.modified)),
    }
}

fn sort_dirs(rows: &mut [DirRow], sort: SortKey) {
    match sort {
        SortKey::Logical => rows.sort_by(|a, b| {
            b.logical
                .cmp(&a.logical)
                .then_with(|| a.path.to_lowercase().cmp(&b.path.to_lowercase()))
        }),
        SortKey::Allocated => rows.sort_by(|a, b| {
            b.allocated
                .cmp(&a.allocated)
                .then_with(|| a.path.to_lowercase().cmp(&b.path.to_lowercase()))
        }),
        SortKey::Name => rows.sort_by_key(|a| a.name.to_lowercase()),
        SortKey::Modified => rows.sort_by_key(|a| std::cmp::Reverse(a.idx)),
    }
}

/// Largest files in the scan, optionally filtered by filename glob.
pub fn largest_files(
    res: &ScanResult,
    limit: usize,
    sort: SortKey,
    filter: &FileFilter,
) -> Vec<FileRow> {
    let mut idxs: Vec<u32> = res
        .files()
        .filter(|(idx, _)| filter.matches(res, *idx))
        .map(|(idx, _)| idx)
        .collect();
    // Partial selection for large sets, then sort the top candidates.
    let key_of = |idx: u32| -> u64 {
        let e = &res.entries[idx as usize];
        match sort {
            SortKey::Allocated => e.allocated,
            SortKey::Logical => e.logical,
            _ => 0,
        }
    };
    if matches!(sort, SortKey::Logical | SortKey::Allocated) && idxs.len() > limit.max(1) * 4 {
        let k = limit.max(1);
        idxs.select_nth_unstable_by(k - 1, |&a, &b| key_of(b).cmp(&key_of(a)));
        idxs.truncate(k);
    }
    let mut rows: Vec<FileRow> = idxs.into_iter().map(|i| file_row(res, i)).collect();
    sort_files(&mut rows, sort);
    rows.truncate(limit);
    rows
}

/// Directory rows in the scan (excluding the root), optionally limited to a depth.
pub fn largest_dirs(
    res: &ScanResult,
    limit: usize,
    sort: SortKey,
    max_depth: Option<usize>,
) -> Vec<DirRow> {
    let mut rows: Vec<DirRow> = Vec::new();
    let mut stack: Vec<(u32, usize)> = Vec::new();
    // push root children
    let mut c = res.entries[0].first_child;
    while c != NONE {
        stack.push((c, 1));
        c = res.entries[c as usize].next_sibling;
    }
    while let Some((idx, depth)) = stack.pop() {
        let e = &res.entries[idx as usize];
        if e.kind == KIND_DIR {
            if max_depth.map(|m| depth <= m).unwrap_or(true) {
                rows.push(dir_row(res, idx, depth));
            }
            if max_depth.map(|m| depth < m).unwrap_or(true) {
                let mut ch = e.first_child;
                while ch != NONE {
                    stack.push((ch, depth + 1));
                    ch = res.entries[ch as usize].next_sibling;
                }
            }
        }
    }
    sort_dirs(&mut rows, sort);
    rows.truncate(limit);
    rows
}

/// All directories in the scan, with their relative depth (for TUI/search etc).
pub fn all_dirs(res: &ScanResult) -> Vec<DirRow> {
    largest_dirs(res, usize::MAX, SortKey::Logical, None)
}

#[derive(Clone, Debug)]
pub struct ExtRow {
    pub ext: String,
    pub files: u64,
    pub logical: u64,
    pub allocated: u64,
}

pub fn extension_stats(res: &ScanResult, filter: &FileFilter) -> Vec<ExtRow> {
    let mut map: HashMap<String, (u64, u64, u64)> = HashMap::new();
    for (idx, e) in res.files() {
        let name = res.name(idx);
        if !filter.matches(res, idx) {
            continue;
        }
        let ext = extension_label(name);
        let entry = map.entry(ext).or_insert((0, 0, 0));
        entry.0 += 1;
        entry.1 += e.logical;
        entry.2 += e.allocated;
    }
    let mut rows: Vec<ExtRow> = map
        .into_iter()
        .map(|(ext, (files, logical, allocated))| ExtRow {
            ext,
            files,
            logical,
            allocated,
        })
        .collect();
    rows.sort_by(|a, b| b.logical.cmp(&a.logical).then_with(|| a.ext.cmp(&b.ext)));
    rows
}

// ---------------------------------------------------------------------------
// Duplicate detection (staged: size -> partial hash -> full hash)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct DupFile {
    pub idx: u32,
    pub name: String,
    pub path: String,
    pub modified: u64,
}

#[derive(Clone, Debug)]
pub struct DupGroup {
    pub size: u64,
    pub hash: String,
    pub files: Vec<DupFile>,
}

#[derive(Clone, Debug, Default)]
pub struct DupReport {
    pub groups: Vec<DupGroup>,
    pub total_wasted: u64,
    pub total_duplicate_files: u64,
    pub candidate_files: u64,
    pub hashed_files: u64,
    pub errors: u64,
    pub hardlinks_skipped: u64,
}

const PARTIAL_HASH_BYTES: usize = 64 * 1024;
const FULL_HASH_BUF: usize = 1024 * 1024;

fn hash_prefix(path: &std::path::Path, n: usize) -> std::io::Result<[u8; 32]> {
    let f = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; n.min(256 * 1024)];
    let mut remaining = n;
    let mut reader = f.take(n as u64);
    loop {
        let want = remaining.min(buf.len());
        let got = reader.read(&mut buf[..want])?;
        if got == 0 {
            break;
        }
        hasher.update(&buf[..got]);
        remaining -= got;
        if remaining == 0 {
            break;
        }
    }
    Ok(*hasher.finalize().as_bytes())
}

fn hash_full(path: &std::path::Path) -> std::io::Result<[u8; 32]> {
    let mut f = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; FULL_HASH_BUF];
    loop {
        if crate::util::is_cancelled() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "cancelled",
            ));
        }
        let got = f.read(&mut buf)?;
        if got == 0 {
            break;
        }
        hasher.update(&buf[..got]);
    }
    Ok(*hasher.finalize().as_bytes())
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

pub fn find_duplicates(
    res: &ScanResult,
    filter: &FileFilter,
    progress: Option<&Progress>,
) -> DupReport {
    let mut report = DupReport::default();
    let min_size = filter.min_size.unwrap_or(1).max(1);
    let mut by_size: HashMap<u64, Vec<u32>> = HashMap::new();
    for (idx, e) in res.files() {
        if !filter.matches(res, idx) {
            continue;
        }
        if e.logical < min_size {
            continue;
        }
        if e.is_link_dup {
            report.hardlinks_skipped += 1;
            continue;
        }
        if e.is_reparse() {
            continue;
        }
        by_size.entry(e.logical).or_default().push(idx);
    }
    let candidates: Vec<(u64, u32)> = by_size
        .iter()
        .filter(|(_, v)| v.len() >= 2)
        .flat_map(|(size, v)| v.iter().map(move |&idx| (*size, idx)))
        .collect();
    report.candidate_files = candidates.len() as u64;
    if candidates.is_empty() {
        return report;
    }
    if let Some(p) = progress {
        p.set_label("Hashing duplicate candidates (stage 1)");
        p.set_total(candidates.len() as u64);
    }
    // Stage 1: partial hash
    let partial: Vec<(u64, u32, Option<[u8; 32]>)> = candidates
        .par_iter()
        .map(|&(size, idx)| {
            if crate::util::is_cancelled() {
                return (size, idx, None);
            }
            let path = res.abs_path(idx);
            let h = hash_prefix(&path, PARTIAL_HASH_BYTES).ok();
            (size, idx, h)
        })
        .collect();
    if crate::util::is_cancelled() {
        return report;
    }
    if let Some(p) = progress {
        p.set(candidates.len() as u64);
    }
    let mut by_partial: HashMap<(u64, [u8; 32]), Vec<u32>> = HashMap::new();
    for (size, idx, h) in partial {
        match h {
            Some(h) => by_partial.entry((size, h)).or_default().push(idx),
            None => report.errors += 1,
        }
    }
    let full_candidates: Vec<(u64, u32)> = by_partial
        .into_iter()
        .filter(|(_, v)| v.len() >= 2)
        .flat_map(|((size, _), v)| v.into_iter().map(move |idx| (size, idx)))
        .collect();
    if full_candidates.is_empty() {
        return report;
    }
    if let Some(p) = progress {
        p.set_label("Hashing duplicate candidates (stage 2)");
        p.set_total(full_candidates.len() as u64);
    }
    // Stage 2: full hash
    let full: Vec<(u64, u32, Option<[u8; 32]>)> = full_candidates
        .par_iter()
        .map(|&(size, idx)| {
            if crate::util::is_cancelled() {
                return (size, idx, None);
            }
            let path = res.abs_path(idx);
            let h = hash_full(&path).ok();
            (size, idx, h)
        })
        .collect();
    if crate::util::is_cancelled() {
        return report;
    }
    report.hashed_files = full.len() as u64;
    if let Some(p) = progress {
        p.set(full.len() as u64);
    }
    let mut by_full: HashMap<(u64, [u8; 32]), Vec<u32>> = HashMap::new();
    for (size, idx, h) in full {
        match h {
            Some(h) => by_full.entry((size, h)).or_default().push(idx),
            None => report.errors += 1,
        }
    }
    let mut groups: Vec<DupGroup> = Vec::new();
    for ((size, hash), idxs) in by_full {
        if idxs.len() < 2 {
            continue;
        }
        let mut files: Vec<DupFile> = idxs
            .iter()
            .map(|&idx| {
                let row = file_row(res, idx);
                DupFile {
                    idx,
                    name: row.name,
                    path: row.path,
                    modified: row.modified,
                }
            })
            .collect();
        files.sort_by_key(|a| a.path.to_lowercase());
        report.total_wasted += size * (files.len() as u64 - 1);
        report.total_duplicate_files += files.len() as u64;
        groups.push(DupGroup {
            size,
            hash: hex(&hash),
            files,
        });
    }
    groups.sort_by(|a, b| {
        let wa = a.size * (a.files.len() as u64 - 1);
        let wb = b.size * (b.files.len() as u64 - 1);
        wb.cmp(&wa)
            .then_with(|| a.files[0].path.cmp(&b.files[0].path))
    });
    report.groups = groups;
    report
}

// ---------------------------------------------------------------------------
// Empty files / directories
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct EmptyReport {
    pub empty_files: Vec<FileRow>,
    pub empty_dirs: Vec<DirRow>,
    pub leaf_empty_dirs: Vec<DirRow>,
    pub empty_files_total: u64,
    pub empty_dirs_total: u64,
    pub leaf_empty_dirs_total: u64,
}

pub fn find_empty(res: &ScanResult, filter: &FileFilter) -> EmptyReport {
    let mut rep = EmptyReport::default();
    let mut empty_file_idx: Vec<u32> = Vec::new();
    for (idx, e) in res.files() {
        if e.logical == 0 && filter.matches(res, idx) {
            empty_file_idx.push(idx);
        }
    }
    rep.empty_files_total = empty_file_idx.len() as u64;
    let mut rows: Vec<FileRow> = empty_file_idx
        .into_iter()
        .map(|i| file_row(res, i))
        .collect();
    rows.sort_by_key(|a| a.path.to_lowercase());
    rep.empty_files = rows;

    // All dirs (excluding root) with depth.
    let dirs = all_dirs(res);
    let mut empty_dirs: Vec<DirRow> = Vec::new();
    let mut leaf_dirs: Vec<DirRow> = Vec::new();
    for d in dirs {
        let e = &res.entries[d.idx as usize];
        if e.is_reparse() {
            continue;
        }
        if e.sub_files == 0 {
            if e.first_child == NONE {
                leaf_dirs.push(d.clone());
            }
            empty_dirs.push(d);
        }
    }
    empty_dirs.sort_by_key(|a| a.path.to_lowercase());
    leaf_dirs.sort_by_key(|a| a.path.to_lowercase());
    rep.empty_dirs_total = empty_dirs.len() as u64;
    rep.leaf_empty_dirs_total = leaf_dirs.len() as u64;
    rep.empty_dirs = empty_dirs;
    rep.leaf_empty_dirs = leaf_dirs;
    rep
}

// ---------------------------------------------------------------------------
// Storage insights
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct SizeBucket {
    pub label: String,
    pub files: u64,
    pub logical: u64,
}

#[derive(Clone, Debug)]
pub struct AgeBucket {
    pub label: String,
    pub files: u64,
    pub logical: u64,
}

#[derive(Clone, Debug, Default)]
pub struct SizeAnomalySummary {
    pub cloud_count: u64,
    pub cloud_logical_bytes: u64,
    pub cloud_allocated_bytes: u64,
    pub cloud_top: Vec<FileRow>,
    pub sparse_or_compressed_count: u64,
    pub sparse_or_compressed_logical_bytes: u64,
    pub sparse_or_compressed_allocated_bytes: u64,
    pub sparse_or_compressed_top: Vec<FileRow>,
}

#[derive(Clone, Debug, Default)]
pub struct Insights {
    pub large_files: Vec<FileRow>,
    pub large_files_count: u64,
    pub large_files_logical: u64,
    pub old_files_count: u64,
    pub old_files_logical: u64,
    pub old_files_top: Vec<FileRow>,
    pub recent_files_count: u64,
    pub recent_files_logical: u64,
    pub cold_files_count: u64,
    pub cold_files_logical: u64,
    pub cold_files_top: Vec<FileRow>,
    pub size_anomalies: SizeAnomalySummary,
    pub temp_dirs: Vec<DirRow>,
    pub temp_dirs_total: u64,
    pub buckets: Vec<SizeBucket>,
    pub age_buckets: Vec<AgeBucket>,
    pub largest_dir: Option<DirRow>,
    pub extension_count: usize,
}

pub fn insights(res: &ScanResult) -> Insights {
    let now = now_unix();
    let year = 365i64 * 86_400;
    let month = 30i64 * 86_400;

    let size_labels = [
        "< 1 KB",
        "1 KB – 1 MB",
        "1 MB – 100 MB",
        "100 MB – 1 GB",
        ">= 1 GB",
    ];
    let mut sb: Vec<(u64, u64)> = vec![(0, 0); size_labels.len()];
    let age_labels = [
        "< 30 days",
        "30 days – 1 year",
        "1 – 3 years",
        "> 3 years",
        "unknown",
    ];
    let mut ab: Vec<(u64, u64)> = vec![(0, 0); age_labels.len()];

    let mut large_idx: Vec<u32> = Vec::new();
    let mut old_idx: Vec<u32> = Vec::new();
    let mut large_files_count = 0u64;
    let mut large_files_logical = 0u64;
    let mut old_files_count = 0u64;
    let mut old_files_logical = 0u64;
    let mut recent_files_count = 0u64;
    let mut recent_files_logical = 0u64;
    let mut cold_files_count = 0u64;
    let mut cold_files_logical = 0u64;
    let mut cold_idx: Vec<u32> = Vec::new();
    let mut cloud_idx: Vec<u32> = Vec::new();
    let mut cloud_count = 0u64;
    let mut cloud_logical = 0u64;
    let mut cloud_allocated = 0u64;
    let mut sparse_idx: Vec<u32> = Vec::new();
    let mut sparse_count = 0u64;
    let mut sparse_logical = 0u64;
    let mut sparse_allocated = 0u64;

    const ATTR_SPARSE: u32 = 0x200;
    const ATTR_COMPRESSED: u32 = 0x800;
    const ATTR_OFFLINE: u32 = 0x1000;
    const ATTR_RECALL_ON_OPEN: u32 = 0x0004_0000;
    const ATTR_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;

    for (idx, e) in res.files() {
        let s = e.logical;
        if !e.is_link_dup {
            let is_cloud =
                e.flags & (ATTR_OFFLINE | ATTR_RECALL_ON_OPEN | ATTR_RECALL_ON_DATA_ACCESS) != 0;
            let is_sparse_or_compressed = !is_cloud
                && (e.flags & (ATTR_SPARSE | ATTR_COMPRESSED) != 0
                    || (s >= 4096 && e.allocated < s));
            if is_cloud {
                cloud_count += 1;
                cloud_logical += s;
                cloud_allocated += e.allocated;
                cloud_idx.push(idx);
            } else if is_sparse_or_compressed {
                sparse_count += 1;
                sparse_logical += s;
                sparse_allocated += e.allocated;
                sparse_idx.push(idx);
            }
        }
        let si = if s < 1024 {
            0
        } else if s < 1024 * 1024 {
            1
        } else if s < 100 * 1024 * 1024 {
            2
        } else if s < 1024 * 1024 * 1024 {
            3
        } else {
            4
        };
        sb[si].0 += 1;
        sb[si].1 += s;

        let unix = filetime_to_unix(e.modified);
        let ai = if e.modified == 0 || unix <= 0 {
            4
        } else {
            let age = now - unix;
            if age < month {
                0
            } else if age < year {
                1
            } else if age < 3 * year {
                2
            } else {
                3
            }
        };
        ab[ai].0 += 1;
        ab[ai].1 += s;

        if s >= 100 * 1024 * 1024 {
            large_files_count += 1;
            large_files_logical += s;
            large_idx.push(idx);
        }
        if ai == 1 || ai == 2 || ai == 3 {
            old_files_count += 1;
            old_files_logical += s;
            if ai >= 2 {
                old_idx.push(idx);
            }
        }
        if ai == 0 {
            recent_files_count += 1;
            recent_files_logical += s;
        }
        if e.modified != 0 && unix > 0 && now - unix > 2 * year {
            cold_files_count += 1;
            cold_files_logical += s;
            cold_idx.push(idx);
        }
    }

    let mut large_files: Vec<FileRow> = large_idx.into_iter().map(|i| file_row(res, i)).collect();
    sort_files(&mut large_files, SortKey::Logical);
    large_files.truncate(20);

    let mut old_files_top: Vec<FileRow> = old_idx.into_iter().map(|i| file_row(res, i)).collect();
    sort_files(&mut old_files_top, SortKey::Logical);
    old_files_top.truncate(15);

    let mut cold_files_top: Vec<FileRow> = cold_idx.into_iter().map(|i| file_row(res, i)).collect();
    sort_files(&mut cold_files_top, SortKey::Logical);
    cold_files_top.truncate(10);

    let mut cloud_top: Vec<FileRow> = cloud_idx.into_iter().map(|i| file_row(res, i)).collect();
    sort_files(&mut cloud_top, SortKey::Logical);
    cloud_top.truncate(10);

    let mut sparse_or_compressed_top: Vec<FileRow> =
        sparse_idx.into_iter().map(|i| file_row(res, i)).collect();
    sort_files(&mut sparse_or_compressed_top, SortKey::Logical);
    sparse_or_compressed_top.truncate(10);

    let temp_names = [
        "temp",
        "tmp",
        "cache",
        "caches",
        "cache2",
        "logs",
        "log",
        "node_modules",
        "target",
        "dist",
        "build",
        "__pycache__",
        ".git",
        ".cargo",
        ".npm",
        ".nuget",
        "crashdumps",
        "webcache",
        "inetcache",
        "temporary internet files",
        "shadercache",
        "code cache",
        "gpucache",
    ];
    let mut temp_dirs: Vec<DirRow> = Vec::new();
    let mut temp_dirs_total = 0u64;
    for d in all_dirs(res) {
        let e = &res.entries[d.idx as usize];
        if e.is_reparse() {
            continue;
        }
        let lname = d.name.to_lowercase();
        let lpath = d.path.to_lowercase().replace('/', "\\");
        let is_temp = temp_names
            .iter()
            .any(|t| lname == *t || lname.ends_with(&format!(" {}", t)))
            || lpath.contains("\\appdata\\local\\temp")
            || lpath.contains("\\windows\\temp");
        if is_temp {
            temp_dirs_total += 1;
            temp_dirs.push(d);
        }
    }
    temp_dirs.sort_by_key(|a| std::cmp::Reverse(a.logical));
    temp_dirs.truncate(20);

    let largest_dir = largest_dirs(res, 1, SortKey::Logical, None)
        .into_iter()
        .next();

    Insights {
        large_files,
        large_files_count,
        large_files_logical,
        old_files_count,
        old_files_logical,
        old_files_top,
        recent_files_count,
        recent_files_logical,
        cold_files_count,
        cold_files_logical,
        cold_files_top,
        size_anomalies: SizeAnomalySummary {
            cloud_count,
            cloud_logical_bytes: cloud_logical,
            cloud_allocated_bytes: cloud_allocated,
            cloud_top,
            sparse_or_compressed_count: sparse_count,
            sparse_or_compressed_logical_bytes: sparse_logical,
            sparse_or_compressed_allocated_bytes: sparse_allocated,
            sparse_or_compressed_top,
        },
        temp_dirs,
        temp_dirs_total,
        buckets: size_labels
            .iter()
            .enumerate()
            .map(|(i, l)| SizeBucket {
                label: l.to_string(),
                files: sb[i].0,
                logical: sb[i].1,
            })
            .collect(),
        age_buckets: age_labels
            .iter()
            .enumerate()
            .map(|(i, l)| AgeBucket {
                label: l.to_string(),
                files: ab[i].0,
                logical: ab[i].1,
            })
            .collect(),
        largest_dir,
        extension_count: extension_stats(res, &FileFilter::default()).len(),
    }
}

/// Count files & totals matching a file-level filter (used for filtered summary).
pub fn filtered_totals(res: &ScanResult, filter: &FileFilter) -> (u64, u64, u64) {
    let mut files = 0u64;
    let mut logical = 0u64;
    let mut allocated = 0u64;
    for (idx, e) in res.files() {
        if filter.matches(res, idx) {
            files += 1;
            logical += e.logical;
            allocated += e.allocated;
        }
    }
    (files, logical, allocated)
}

// ---------------------------------------------------------------------------
// Search
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SearchType {
    File,
    Dir,
    Any,
}

#[derive(Clone, Debug)]
pub struct SearchRow {
    pub idx: u32,
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub logical: u64,
    pub allocated: u64,
    pub modified: u64,
}

/// Search files and directories by case-insensitive substring or glob (`*`, `?`).
/// File-level filters apply to files; directories match by name/path only.
pub fn search(
    res: &ScanResult,
    pattern: &str,
    search_type: SearchType,
    filter: &FileFilter,
    sort: SortKey,
    limit: usize,
) -> (Vec<SearchRow>, usize) {
    let p = pattern.to_lowercase();
    let is_glob = pattern.contains('*') || pattern.contains('?');
    let mut rows: Vec<SearchRow> = Vec::new();
    for (i, e) in res.entries.iter().enumerate() {
        if i == 0 {
            continue;
        }
        let idx = i as u32;
        let is_dir = e.is_dir();
        match search_type {
            SearchType::File if is_dir => continue,
            SearchType::Dir if !is_dir => continue,
            _ => {}
        }
        let name = res.name(idx);
        let rel = res.rel_path(idx);
        let nl = name.to_lowercase();
        let rl = rel.to_lowercase();
        let matched = if is_glob {
            glob_match(&p, &nl) || glob_match(&p, &rl)
        } else {
            nl.contains(&p) || rl.contains(&p)
        };
        if !matched {
            continue;
        }
        if !is_dir && !filter.matches(res, idx) {
            continue;
        }
        rows.push(SearchRow {
            idx,
            name: name.to_string(),
            path: rel,
            is_dir,
            logical: if is_dir { e.sub_logical } else { e.logical },
            allocated: if is_dir { e.sub_allocated } else { e.allocated },
            modified: e.modified,
        });
    }
    let total = rows.len();
    match sort {
        SortKey::Name => rows.sort_by(|a, b| {
            b.is_dir
                .cmp(&a.is_dir)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        }),
        SortKey::Modified => rows.sort_by_key(|r| std::cmp::Reverse(r.modified)),
        SortKey::Allocated => rows.sort_by(|a, b| {
            b.allocated
                .cmp(&a.allocated)
                .then_with(|| a.path.to_lowercase().cmp(&b.path.to_lowercase()))
        }),
        SortKey::Logical => rows.sort_by(|a, b| {
            b.logical
                .cmp(&a.logical)
                .then_with(|| a.path.to_lowercase().cmp(&b.path.to_lowercase()))
        }),
    }
    rows.truncate(limit);
    (rows, total)
}

// ---------------------------------------------------------------------------
// Cleanup candidates (read-only report)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct CleanupEntry {
    pub idx: u32,
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub logical: u64,
    pub allocated: u64,
    pub modified: u64,
    pub reason: String,
}

#[derive(Clone, Debug)]
pub struct CleanupCategory {
    pub id: &'static str,
    pub title: &'static str,
    pub advice: &'static str,
    pub entries: Vec<CleanupEntry>,
    pub total_logical: u64,
}

#[derive(Clone, Debug, Default)]
pub struct CleanupReport {
    pub categories: Vec<CleanupCategory>,
    pub total_candidates: u64,
    pub total_logical: u64,
}

fn entry_under_any(res: &ScanResult, idx: u32, dirs: &[u32]) -> bool {
    let mut cur = res.entries[idx as usize].parent;
    let mut guard = 0usize;
    while cur != NONE && guard < 4096 {
        guard += 1;
        if dirs.contains(&cur) {
            return true;
        }
        cur = res.entries[cur as usize].parent;
    }
    false
}

pub fn cleanup_candidates(res: &ScanResult, filter: &FileFilter, limit: usize) -> CleanupReport {
    let now = now_unix();
    let day = 86_400i64;
    let mut report = CleanupReport::default();

    // 1) Temporary / cache / build directories (shallowest matches win, no overlap).
    let dir_names = [
        "temp",
        "tmp",
        "cache",
        "caches",
        "cache2",
        "logs",
        "log",
        "node_modules",
        "target",
        "dist",
        "build",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".tox",
        ".cache",
        ".npm",
        ".cargo",
        ".gradle",
        ".m2",
        ".nuget",
        ".venv",
        "venv",
        "coverage",
        ".next",
        ".nuxt",
        "crashdumps",
        "webcache",
        "inetcache",
        "gpucache",
        "code cache",
        "shadercache",
        "service worker",
        "temporary internet files",
        "windows.old",
    ];
    let mut dir_rows: Vec<DirRow> = Vec::new();
    for d in all_dirs(res) {
        let e = &res.entries[d.idx as usize];
        if e.is_reparse() {
            continue;
        }
        let lname = d.name.to_lowercase();
        let lpath = d.path.to_lowercase().replace('/', "\\");
        let is_candidate = dir_names.iter().any(|t| lname == *t)
            || lpath.contains("\\appdata\\local\\temp")
            || lpath.contains("\\windows\\temp")
            || lpath.contains("\\softwaredistribution\\download")
            || lpath == "windows.old"
            || lpath.starts_with("windows.old\\");
        if is_candidate {
            dir_rows.push(d);
        }
    }
    // Keep only shallowest candidates (skip a candidate nested inside another candidate).
    dir_rows.sort_by_key(|d| d.depth);
    let mut chosen_dirs: Vec<u32> = Vec::new();
    let mut chosen_rows: Vec<DirRow> = Vec::new();
    for d in dir_rows {
        if !entry_under_any(res, d.idx, &chosen_dirs) {
            chosen_dirs.push(d.idx);
            chosen_rows.push(d);
        }
    }
    chosen_rows.sort_by_key(|d| std::cmp::Reverse(d.logical));
    chosen_rows.truncate(limit);
    let dir_entries: Vec<CleanupEntry> = chosen_rows
        .iter()
        .map(|d| CleanupEntry {
            idx: d.idx,
            name: d.name.clone(),
            path: d.path.clone(),
            is_dir: true,
            logical: d.logical,
            allocated: d.allocated,
            modified: res.entries[d.idx as usize].modified,
            reason: "temporary, cache, log or build directory".to_string(),
        })
        .collect();
    let dir_total: u64 = dir_entries.iter().map(|e| e.logical).sum();

    // 2) Large or old log files.
    let mut logs: Vec<CleanupEntry> = Vec::new();
    // 3) Old installers.
    let mut installers: Vec<CleanupEntry> = Vec::new();
    // 4) Crash dump files.
    let mut dumps: Vec<CleanupEntry> = Vec::new();
    // 5) Large old files (informational).
    let mut large_old: Vec<CleanupEntry> = Vec::new();
    for (idx, e) in res.files() {
        if e.is_link_dup || entry_under_any(res, idx, &chosen_dirs) {
            continue;
        }
        if !filter.matches(res, idx) {
            continue;
        }
        let name = res.name(idx);
        let lname = name.to_lowercase();
        let unix = filetime_to_unix(e.modified);
        let age_days = if e.modified == 0 || unix <= 0 {
            None
        } else {
            Some(((now - unix) / day).max(0))
        };
        let row = || CleanupEntry {
            idx,
            name: name.to_string(),
            path: res.rel_path(idx),
            is_dir: false,
            logical: e.logical,
            allocated: e.allocated,
            modified: e.modified,
            reason: String::new(),
        };
        let ext = extension_of(name).unwrap_or_default();
        if ext == "dmp" || lname.ends_with(".dmp") {
            let mut r = row();
            r.reason = "crash dump file".to_string();
            dumps.push(r);
        } else if ext == "log" || lname.contains(".log.") {
            let old = age_days.map(|d| d >= 90).unwrap_or(false);
            if e.logical >= 50 * 1024 * 1024 || (old && e.logical >= 10 * 1024 * 1024) {
                let mut r = row();
                r.reason = if old {
                    "log file older than 90 days".to_string()
                } else {
                    "large log file (>= 50 MB)".to_string()
                };
                logs.push(r);
            }
        }
        if matches!(
            ext.as_str(),
            "msi" | "msix" | "msp" | "dmg" | "pkg" | "deb" | "rpm"
        ) && age_days.map(|d| d >= 90).unwrap_or(false)
        {
            let mut r = row();
            r.reason = "installer package older than 90 days".to_string();
            installers.push(r);
        }
        if e.logical >= 500 * 1024 * 1024 && age_days.map(|d| d >= 365).unwrap_or(false) {
            let mut r = row();
            r.reason = "large file (>= 500 MB) not modified for over a year".to_string();
            large_old.push(r);
        }
    }
    let finish = |id: &'static str,
                  title: &'static str,
                  advice: &'static str,
                  mut entries: Vec<CleanupEntry>,
                  report: &mut CleanupReport| {
        if entries.is_empty() {
            return;
        }
        entries.sort_by_key(|e| std::cmp::Reverse(e.logical));
        entries.truncate(limit);
        let total: u64 = entries.iter().map(|e| e.logical).sum();
        report.categories.push(CleanupCategory {
            id,
            title,
            advice,
            entries,
            total_logical: total,
        });
    };
    finish(
        "temp_cache",
        "Temporary / cache / build directories",
        "Usually safe to regenerate, but applications may need to rebuild or re-download data.",
        dir_entries,
        &mut report,
    );
    finish(
        "old_logs",
        "Large or old log files",
        "Review before removing; some logs may be needed for diagnostics.",
        logs,
        &mut report,
    );
    finish(
        "old_installers",
        "Old installer packages",
        "Installer files older than 90 days can usually be re-downloaded if needed.",
        installers,
        &mut report,
    );
    finish(
        "crash_dumps",
        "Crash dump files",
        "Crash dumps are diagnostic artifacts; remove only if you do not need them.",
        dumps,
        &mut report,
    );
    finish(
        "large_old_files",
        "Large old files (informational)",
        "These are not necessarily safe to delete — review each file carefully.",
        large_old,
        &mut report,
    );
    report.total_candidates = report
        .categories
        .iter()
        .map(|c| c.entries.len() as u64)
        .sum();
    report.total_logical = report.categories.iter().map(|c| c.total_logical).sum();
    let _ = dir_total;
    report
}
