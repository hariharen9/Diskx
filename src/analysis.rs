//! Analysis passes over a scanned index: largest files/dirs, extensions,
//! duplicate detection, empty entries, storage insights.

use crate::format::{filetime_to_unix, now_unix};
use crate::model::*;
use crate::util::{extension_label, matches_filter, Progress};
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
    filter: Option<&str>,
) -> Vec<FileRow> {
    let mut idxs: Vec<u32> = res
        .files()
        .filter(|(idx, _)| matches_filter(filter, res.name(*idx)))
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

pub fn extension_stats(res: &ScanResult, filter: Option<&str>) -> Vec<ExtRow> {
    let mut map: HashMap<String, (u64, u64, u64)> = HashMap::new();
    for (idx, e) in res.files() {
        let name = res.name(idx);
        if !matches_filter(filter, name) {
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
    min_size: u64,
    filter: Option<&str>,
    progress: Option<&Progress>,
) -> DupReport {
    let mut report = DupReport::default();
    let min_size = min_size.max(1);
    let mut by_size: HashMap<u64, Vec<u32>> = HashMap::new();
    for (idx, e) in res.files() {
        let name = res.name(idx);
        if !matches_filter(filter, name) {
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

pub fn find_empty(res: &ScanResult, filter: Option<&str>) -> EmptyReport {
    let mut rep = EmptyReport::default();
    let mut empty_file_idx: Vec<u32> = Vec::new();
    for (idx, e) in res.files() {
        if e.logical == 0 && matches_filter(filter, res.name(idx)) {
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
pub struct Insights {
    pub large_files: Vec<FileRow>,
    pub large_files_count: u64,
    pub large_files_logical: u64,
    pub old_files_count: u64,
    pub old_files_logical: u64,
    pub old_files_top: Vec<FileRow>,
    pub recent_files_count: u64,
    pub recent_files_logical: u64,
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

    for (idx, e) in res.files() {
        let s = e.logical;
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
    }

    let mut large_files: Vec<FileRow> = large_idx.into_iter().map(|i| file_row(res, i)).collect();
    sort_files(&mut large_files, SortKey::Logical);
    large_files.truncate(20);

    let mut old_files_top: Vec<FileRow> = old_idx.into_iter().map(|i| file_row(res, i)).collect();
    sort_files(&mut old_files_top, SortKey::Logical);
    old_files_top.truncate(15);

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
        let lpath = d.path.to_lowercase();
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
        extension_count: extension_stats(res, None).len(),
    }
}

/// Count files & dirs matching a filter (used for filtered summary).
pub fn filtered_totals(res: &ScanResult, filter: &str) -> (u64, u64, u64) {
    let mut files = 0u64;
    let mut logical = 0u64;
    let mut allocated = 0u64;
    for (idx, e) in res.files() {
        if matches_filter(Some(filter), res.name(idx)) {
            files += 1;
            logical += e.logical;
            allocated += e.allocated;
        }
    }
    (files, logical, allocated)
}
