//! Time & Change Intelligence: lightweight saved snapshots and disk diffing ("What ate my disk?").
//!
//! Stores compact JSON `.dxsnap` snapshots (folder totals + top significant files) under
//! `<cache_base>/snapshots` (or any explicit file path). Supports comparing:
//! - Snapshot vs. snapshot
//! - Snapshot vs. live scan
//! - Latest matching snapshot vs. live scan
//!
//! Highlight: `culprits` deduplicates ancestor directories so the diff points straight to the
//! specific folder(s) responsible for growth instead of repeating every parent folder.

use crate::errors::ScanError;
use crate::format::{self, human_count, human_size, now_unix, Palette};
use crate::model::*;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub const SNAPSHOT_SCHEMA: &str = "diskx-snapshot/v1";
const SNAPSHOT_EXT: &str = "dxsnap";
const DEFAULT_MAX_FILES: usize = 1000;
const DEFAULT_MAX_DIRS: usize = 50_000;

/// Directory where named snapshots are stored.
pub fn snapshot_dir() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("LOCALAPPDATA") {
        if !p.is_empty() {
            return Some(PathBuf::from(p).join("DiskX").join("snapshots"));
        }
    }
    #[cfg(unix)]
    {
        if let Some(p) = std::env::var_os("XDG_CACHE_HOME") {
            if !p.is_empty() {
                return Some(PathBuf::from(p).join("diskx").join("snapshots"));
            }
        }
        if let Some(p) = std::env::var_os("HOME") {
            if !p.is_empty() {
                return Some(
                    PathBuf::from(p)
                        .join(".cache")
                        .join("diskx")
                        .join("snapshots"),
                );
            }
        }
    }
    None
}

fn sanitize_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.trim().chars() {
        if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
            out.push(c);
        } else {
            out.push('_');
        }
    }
    let out = out.trim_matches('.').to_string();
    if out.is_empty() {
        format!("snap-{}", now_unix())
    } else {
        out
    }
}

#[derive(Clone, Debug)]
pub struct DirSnap {
    pub path: String,
    pub logical: u64,
    pub allocated: u64,
    pub files: u64,
    pub dirs: u64,
}

#[derive(Clone, Debug)]
pub struct FileSnap {
    pub path: String,
    pub logical: u64,
    pub allocated: u64,
    pub modified_unix: i64,
}

#[derive(Clone, Debug)]
pub struct Snapshot {
    pub name: String,
    pub created_unix: i64,
    pub target: String,
    pub volume: String,
    pub filesystem: String,
    pub engine: String,
    pub is_volume: bool,
    pub excludes: Vec<String>,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub unique_allocated_bytes: u64,
    pub files: u64,
    pub directories: u64,
    pub dirs: Vec<DirSnap>,
    pub tracked_files: Vec<FileSnap>,
}

#[derive(Clone, Debug)]
pub struct SnapshotSummary {
    pub name: String,
    pub file_path: String,
    pub target: String,
    pub created_unix: i64,
    pub logical_bytes: u64,
    pub unique_allocated_bytes: u64,
    pub files: u64,
    pub directories: u64,
    pub file_size_bytes: u64,
}

impl Snapshot {
    /// Capture a compact snapshot from an in-memory `ScanResult`.
    pub fn from_scan(res: &ScanResult, name: Option<&str>, max_files: usize) -> Self {
        let now = now_unix();
        let snap_name = name
            .map(sanitize_name)
            .unwrap_or_else(|| format!("snap-{}", now));

        let mut dirs: Vec<DirSnap> = Vec::new();
        let mut stack = vec![0u32];
        while let Some(idx) = stack.pop() {
            let e = &res.entries[idx as usize];
            if e.kind == KIND_DIR {
                if idx != 0 {
                    dirs.push(DirSnap {
                        path: res.rel_path(idx),
                        logical: e.sub_logical,
                        allocated: e.sub_allocated,
                        files: e.sub_files as u64,
                        dirs: e.sub_dirs.saturating_sub(1) as u64,
                    });
                }
                let mut c = e.first_child;
                while c != NONE {
                    if res.entries[c as usize].kind == KIND_DIR {
                        stack.push(c);
                    }
                    c = res.entries[c as usize].next_sibling;
                }
            }
        }
        if dirs.len() > DEFAULT_MAX_DIRS {
            dirs.sort_by_key(|d| std::cmp::Reverse(d.logical));
            dirs.truncate(DEFAULT_MAX_DIRS);
        }
        dirs.sort_by(|a, b| a.path.cmp(&b.path));

        // Keep top N largest files (plus tie-break by path).
        let cap = if max_files == 0 {
            DEFAULT_MAX_FILES
        } else {
            max_files
        };
        let mut file_idxs: Vec<u32> = res.files().map(|(i, _)| i).collect();
        if file_idxs.len() > cap {
            file_idxs.select_nth_unstable_by(cap - 1, |&a, &b| {
                res.entries[b as usize]
                    .logical
                    .cmp(&res.entries[a as usize].logical)
            });
            file_idxs.truncate(cap);
        }
        file_idxs.sort_by(|&a, &b| {
            res.entries[b as usize]
                .logical
                .cmp(&res.entries[a as usize].logical)
        });
        let tracked_files: Vec<FileSnap> = file_idxs
            .into_iter()
            .map(|idx| {
                let e = &res.entries[idx as usize];
                FileSnap {
                    path: res.rel_path(idx),
                    logical: e.logical,
                    allocated: e.allocated,
                    modified_unix: format::filetime_to_unix(e.modified),
                }
            })
            .collect();

        Snapshot {
            name: snap_name,
            created_unix: now,
            target: res.meta.target.clone(),
            volume: res.meta.volume.clone(),
            filesystem: res.meta.filesystem.clone(),
            engine: res.meta.source.json_name().to_string(),
            is_volume: res.meta.is_volume,
            excludes: res.meta.excludes.clone(),
            logical_bytes: res.total_logical(),
            allocated_bytes: res.total_allocated(),
            unique_allocated_bytes: res.unique_allocated,
            files: res.file_count(),
            directories: res.dir_count(),
            dirs,
            tracked_files,
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "schema": SNAPSHOT_SCHEMA,
            "name": self.name,
            "created_unix": self.created_unix,
            "created": format::format_unix_date(self.created_unix),
            "target": self.target,
            "volume": self.volume,
            "filesystem": self.filesystem,
            "engine": self.engine,
            "is_volume": self.is_volume,
            "excludes": self.excludes,
            "totals": {
                "logical_bytes": self.logical_bytes,
                "allocated_bytes": self.allocated_bytes,
                "unique_allocated_bytes": self.unique_allocated_bytes,
                "files": self.files,
                "directories": self.directories,
            },
            "dirs": self.dirs.iter().map(|d| json!([d.path, d.logical, d.allocated, d.files, d.dirs])).collect::<Vec<_>>(),
            "files": self.tracked_files.iter().map(|f| json!([f.path, f.logical, f.allocated, f.modified_unix])).collect::<Vec<_>>(),
        })
    }

    pub fn from_json(v: &Value) -> Result<Self, ScanError> {
        if v.get("schema").and_then(|x| x.as_str()) != Some(SNAPSHOT_SCHEMA) {
            return Err(ScanError::Message(
                "invalid snapshot file: unexpected schema".into(),
            ));
        }
        let s = |k: &str| {
            v.get(k)
                .and_then(|x| x.as_str())
                .unwrap_or_default()
                .to_string()
        };
        let u = |obj: &Value, k: &str| obj.get(k).and_then(|x| x.as_u64()).unwrap_or(0);
        let totals = v.get("totals").unwrap_or(&Value::Null);
        let excludes = v
            .get("excludes")
            .and_then(|x| x.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let dirs = v
            .get("dirs")
            .and_then(|x| x.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|row| {
                        let a = row.as_array()?;
                        Some(DirSnap {
                            path: a.first()?.as_str()?.to_string(),
                            logical: a.get(1)?.as_u64()?,
                            allocated: a.get(2)?.as_u64()?,
                            files: a.get(3)?.as_u64().unwrap_or(0),
                            dirs: a.get(4)?.as_u64().unwrap_or(0),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let tracked_files = v
            .get("files")
            .and_then(|x| x.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|row| {
                        let a = row.as_array()?;
                        Some(FileSnap {
                            path: a.first()?.as_str()?.to_string(),
                            logical: a.get(1)?.as_u64()?,
                            allocated: a.get(2)?.as_u64()?,
                            modified_unix: a.get(3).and_then(|x| x.as_i64()).unwrap_or(0),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();

        Ok(Snapshot {
            name: s("name"),
            created_unix: v.get("created_unix").and_then(|x| x.as_i64()).unwrap_or(0),
            target: s("target"),
            volume: s("volume"),
            filesystem: s("filesystem"),
            engine: s("engine"),
            is_volume: v
                .get("is_volume")
                .and_then(|x| x.as_bool())
                .unwrap_or(false),
            excludes,
            logical_bytes: u(totals, "logical_bytes"),
            allocated_bytes: u(totals, "allocated_bytes"),
            unique_allocated_bytes: u(totals, "unique_allocated_bytes"),
            files: u(totals, "files"),
            directories: u(totals, "directories"),
            dirs,
            tracked_files,
        })
    }

    pub fn save_to_path(&self, path: &Path) -> Result<PathBuf, ScanError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                ScanError::Io(format!(
                    "failed to create snapshot directory '{}': {}",
                    parent.display(),
                    e
                ))
            })?;
        }
        let json = serde_json::to_vec(&self.to_json())
            .map_err(|e| ScanError::Message(format!("failed to serialize snapshot: {}", e)))?;
        let tmp = path.with_extension("tmp");
        {
            let mut f = fs::File::create(&tmp).map_err(|e| {
                ScanError::Io(format!(
                    "failed to write snapshot '{}': {}",
                    tmp.display(),
                    e
                ))
            })?;
            f.write_all(&json).map_err(|e| {
                ScanError::Io(format!(
                    "failed to write snapshot '{}': {}",
                    tmp.display(),
                    e
                ))
            })?;
            let _ = f.sync_all();
        }
        fs::rename(&tmp, path).map_err(|e| {
            ScanError::Io(format!(
                "failed to finalize snapshot '{}': {}",
                path.display(),
                e
            ))
        })?;
        Ok(path.to_path_buf())
    }

    pub fn save_named(&self) -> Result<PathBuf, ScanError> {
        let dir = snapshot_dir()
            .ok_or_else(|| ScanError::Message("cannot determine snapshot directory".into()))?;
        let file = dir.join(format!("{}.{}", sanitize_name(&self.name), SNAPSHOT_EXT));
        self.save_to_path(&file)
    }
}

/// Resolve a snapshot reference: either an explicit file path or a saved snapshot name.
pub fn resolve_snapshot_path(spec: &str) -> Result<PathBuf, ScanError> {
    let p = PathBuf::from(spec);
    if p.is_file() {
        return Ok(p);
    }
    let dir = snapshot_dir()
        .ok_or_else(|| ScanError::Message("cannot determine snapshot directory".into()))?;
    let by_name = dir.join(format!("{}.{}", sanitize_name(spec), SNAPSHOT_EXT));
    if by_name.is_file() {
        return Ok(by_name);
    }
    let with_ext = dir.join(spec);
    if with_ext.is_file() {
        return Ok(with_ext);
    }
    Err(ScanError::Message(format!(
        "snapshot '{}' not found (checked path and {})",
        spec,
        dir.display()
    )))
}

pub fn load_snapshot(spec: &str) -> Result<Snapshot, ScanError> {
    let path = resolve_snapshot_path(spec)?;
    let bytes = fs::read(&path)
        .map_err(|e| ScanError::Io(format!("failed to read '{}': {}", path.display(), e)))?;
    let v: Value = serde_json::from_slice(&bytes)
        .map_err(|e| ScanError::Message(format!("invalid snapshot JSON: {}", e)))?;
    Snapshot::from_json(&v)
}

pub fn list_snapshots() -> Vec<SnapshotSummary> {
    let Some(dir) = snapshot_dir() else {
        return Vec::new();
    };
    let Ok(rd) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for ent in rd.flatten() {
        let p = ent.path();
        if p.extension().and_then(|s| s.to_str()) != Some(SNAPSHOT_EXT) {
            continue;
        }
        let file_size_bytes = ent.metadata().map(|m| m.len()).unwrap_or(0);
        let Ok(bytes) = fs::read(&p) else {
            continue;
        };
        let Ok(v) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        if v.get("schema").and_then(|x| x.as_str()) != Some(SNAPSHOT_SCHEMA) {
            continue;
        }
        let totals = v.get("totals").unwrap_or(&Value::Null);
        out.push(SnapshotSummary {
            name: v
                .get("name")
                .and_then(|x| x.as_str())
                .unwrap_or("?")
                .to_string(),
            file_path: p.to_string_lossy().to_string(),
            target: v
                .get("target")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            created_unix: v.get("created_unix").and_then(|x| x.as_i64()).unwrap_or(0),
            logical_bytes: totals
                .get("logical_bytes")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            unique_allocated_bytes: totals
                .get("unique_allocated_bytes")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            files: totals.get("files").and_then(|x| x.as_u64()).unwrap_or(0),
            directories: totals
                .get("directories")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            file_size_bytes,
        });
    }
    out.sort_by_key(|s| std::cmp::Reverse(s.created_unix));
    out
}

pub fn delete_snapshot(spec: &str) -> Result<PathBuf, ScanError> {
    let path = resolve_snapshot_path(spec)?;
    fs::remove_file(&path)
        .map_err(|e| ScanError::Io(format!("failed to delete '{}': {}", path.display(), e)))?;
    Ok(path)
}

/// Find the most recent saved snapshot matching `target` (case-insensitive on Windows).
pub fn latest_snapshot_for(target: &str) -> Option<Snapshot> {
    let norm = |s: &str| {
        let s = s.trim_end_matches(['\\', '/']);
        if cfg!(windows) {
            s.to_lowercase()
        } else {
            s.to_string()
        }
    };
    let want = norm(target);
    let best = list_snapshots()
        .into_iter()
        .find(|s| norm(&s.target) == want)?;
    load_snapshot(&best.file_path).ok()
}

// ---------------------------------------------------------------------------
// Diff engine
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct DiffEntry {
    pub path: String,
    pub before_bytes: u64,
    pub after_bytes: u64,
    pub delta_bytes: i64,
    pub before_files: u64,
    pub after_files: u64,
    pub status: &'static str,
}

#[derive(Clone, Debug)]
pub struct DiffReport {
    pub before_name: String,
    pub after_name: String,
    pub before_target: String,
    pub after_target: String,
    pub before_unix: i64,
    pub after_unix: i64,
    pub elapsed_seconds: i64,
    pub logical_delta: i64,
    pub allocated_delta: i64,
    pub unique_allocated_delta: i64,
    pub files_delta: i64,
    pub dirs_delta: i64,
    pub before_logical: u64,
    pub after_logical: u64,
    /// Non-overlapping biggest sources of growth ("what ate my disk?").
    pub culprits: Vec<DiffEntry>,
    pub dirs_grew: Vec<DiffEntry>,
    pub dirs_shrank: Vec<DiffEntry>,
    pub dirs_added: Vec<DiffEntry>,
    pub dirs_removed: Vec<DiffEntry>,
    pub files_grew: Vec<DiffEntry>,
    pub files_shrank: Vec<DiffEntry>,
    pub files_added: Vec<DiffEntry>,
    pub files_removed: Vec<DiffEntry>,
}

fn is_ancestor(ancestor: &str, child: &str) -> bool {
    if ancestor == child {
        return false;
    }
    let sep = if ancestor.contains('\\') || child.contains('\\') {
        '\\'
    } else {
        '/'
    };
    child.starts_with(ancestor) && child.as_bytes().get(ancestor.len()) == Some(&(sep as u8))
}

/// Select the most specific directories responsible for growth by skipping parent
/// folders whenever one or more of their descendants already explain >= 60% of the growth.
fn select_culprits(candidates: &[DiffEntry], limit: usize) -> Vec<DiffEntry> {
    let positive: Vec<&DiffEntry> = candidates.iter().filter(|e| e.delta_bytes > 0).collect();
    if positive.is_empty() {
        return Vec::new();
    }
    let mut culprits: Vec<DiffEntry> = Vec::new();
    let mut chosen_paths: HashSet<&str> = HashSet::new();

    // Walk deepest-first so specific folders win over their umbrella parents.
    let mut by_depth = positive.clone();
    by_depth.sort_by(|a, b| {
        let da = a.path.matches(['\\', '/']).count();
        let db = b.path.matches(['\\', '/']).count();
        db.cmp(&da).then_with(|| b.delta_bytes.cmp(&a.delta_bytes))
    });

    for e in by_depth {
        let child_growth: i64 = culprits
            .iter()
            .filter(|c| is_ancestor(&e.path, &c.path))
            .map(|c| c.delta_bytes)
            .sum();
        if child_growth > 0 && child_growth * 10 >= e.delta_bytes * 6 {
            continue;
        }
        if chosen_paths.insert(e.path.as_str()) {
            culprits.push(e.clone());
        }
    }
    culprits.sort_by_key(|e| std::cmp::Reverse(e.delta_bytes));
    culprits.truncate(limit);
    culprits
}

/// Compare two snapshots (either saved or freshly captured from a live scan).
pub fn diff_snapshots(
    before: &Snapshot,
    after: &Snapshot,
    top: usize,
    min_delta: u64,
) -> DiffReport {
    let min_d = min_delta as i64;
    let mut b_dirs: HashMap<&str, &DirSnap> = HashMap::with_capacity(before.dirs.len());
    for d in &before.dirs {
        b_dirs.insert(d.path.as_str(), d);
    }
    let mut a_dirs: HashMap<&str, &DirSnap> = HashMap::with_capacity(after.dirs.len());
    for d in &after.dirs {
        a_dirs.insert(d.path.as_str(), d);
    }

    let mut dirs_grew = Vec::new();
    let mut dirs_shrank = Vec::new();
    let mut dirs_added = Vec::new();
    let mut dirs_removed = Vec::new();
    let mut all_growth = Vec::new();

    for (path, ad) in &a_dirs {
        if let Some(bd) = b_dirs.get(path) {
            let delta = ad.logical as i64 - bd.logical as i64;
            if delta > 0 && delta >= min_d {
                let entry = DiffEntry {
                    path: (*path).to_string(),
                    before_bytes: bd.logical,
                    after_bytes: ad.logical,
                    delta_bytes: delta,
                    before_files: bd.files,
                    after_files: ad.files,
                    status: "grew",
                };
                all_growth.push(entry.clone());
                dirs_grew.push(entry);
            } else if delta < 0 && -delta >= min_d {
                dirs_shrank.push(DiffEntry {
                    path: (*path).to_string(),
                    before_bytes: bd.logical,
                    after_bytes: ad.logical,
                    delta_bytes: delta,
                    before_files: bd.files,
                    after_files: ad.files,
                    status: "shrank",
                });
            }
        } else if ad.logical >= min_delta {
            let entry = DiffEntry {
                path: (*path).to_string(),
                before_bytes: 0,
                after_bytes: ad.logical,
                delta_bytes: ad.logical as i64,
                before_files: 0,
                after_files: ad.files,
                status: "added",
            };
            all_growth.push(entry.clone());
            dirs_added.push(entry);
        }
    }
    for (path, bd) in &b_dirs {
        if !a_dirs.contains_key(path) && bd.logical >= min_delta {
            dirs_removed.push(DiffEntry {
                path: (*path).to_string(),
                before_bytes: bd.logical,
                after_bytes: 0,
                delta_bytes: -(bd.logical as i64),
                before_files: bd.files,
                after_files: 0,
                status: "removed",
            });
        }
    }

    dirs_grew.sort_by_key(|e| std::cmp::Reverse(e.delta_bytes));
    dirs_shrank.sort_by_key(|e| e.delta_bytes);
    dirs_added.sort_by_key(|e| std::cmp::Reverse(e.after_bytes));
    dirs_removed.sort_by_key(|e| std::cmp::Reverse(e.before_bytes));
    let culprits = select_culprits(&all_growth, top);
    dirs_grew.truncate(top);
    dirs_shrank.truncate(top);
    dirs_added.truncate(top);
    dirs_removed.truncate(top);

    // Tracked significant files diff.
    let mut b_files: HashMap<&str, &FileSnap> = HashMap::with_capacity(before.tracked_files.len());
    for f in &before.tracked_files {
        b_files.insert(f.path.as_str(), f);
    }
    let mut a_files: HashMap<&str, &FileSnap> = HashMap::with_capacity(after.tracked_files.len());
    for f in &after.tracked_files {
        a_files.insert(f.path.as_str(), f);
    }

    let mut files_grew = Vec::new();
    let mut files_shrank = Vec::new();
    let mut files_added = Vec::new();
    let mut files_removed = Vec::new();

    for (path, af) in &a_files {
        if let Some(bf) = b_files.get(path) {
            let delta = af.logical as i64 - bf.logical as i64;
            if delta > 0 && delta >= min_d {
                files_grew.push(DiffEntry {
                    path: (*path).to_string(),
                    before_bytes: bf.logical,
                    after_bytes: af.logical,
                    delta_bytes: delta,
                    before_files: 1,
                    after_files: 1,
                    status: "grew",
                });
            } else if delta < 0 && -delta >= min_d {
                files_shrank.push(DiffEntry {
                    path: (*path).to_string(),
                    before_bytes: bf.logical,
                    after_bytes: af.logical,
                    delta_bytes: delta,
                    before_files: 1,
                    after_files: 1,
                    status: "shrank",
                });
            }
        } else if af.logical >= min_delta {
            files_added.push(DiffEntry {
                path: (*path).to_string(),
                before_bytes: 0,
                after_bytes: af.logical,
                delta_bytes: af.logical as i64,
                before_files: 0,
                after_files: 1,
                status: "added",
            });
        }
    }
    for (path, bf) in &b_files {
        if !a_files.contains_key(path) && bf.logical >= min_delta {
            files_removed.push(DiffEntry {
                path: (*path).to_string(),
                before_bytes: bf.logical,
                after_bytes: 0,
                delta_bytes: -(bf.logical as i64),
                before_files: 1,
                after_files: 0,
                status: "removed",
            });
        }
    }
    files_grew.sort_by_key(|e| std::cmp::Reverse(e.delta_bytes));
    files_shrank.sort_by_key(|e| e.delta_bytes);
    files_added.sort_by_key(|e| std::cmp::Reverse(e.after_bytes));
    files_removed.sort_by_key(|e| std::cmp::Reverse(e.before_bytes));
    files_grew.truncate(top);
    files_shrank.truncate(top);
    files_added.truncate(top);
    files_removed.truncate(top);

    DiffReport {
        before_name: before.name.clone(),
        after_name: after.name.clone(),
        before_target: before.target.clone(),
        after_target: after.target.clone(),
        before_unix: before.created_unix,
        after_unix: after.created_unix,
        elapsed_seconds: after.created_unix.saturating_sub(before.created_unix),
        logical_delta: after.logical_bytes as i64 - before.logical_bytes as i64,
        allocated_delta: after.allocated_bytes as i64 - before.allocated_bytes as i64,
        unique_allocated_delta: after.unique_allocated_bytes as i64
            - before.unique_allocated_bytes as i64,
        files_delta: after.files as i64 - before.files as i64,
        dirs_delta: after.directories as i64 - before.directories as i64,
        before_logical: before.logical_bytes,
        after_logical: after.logical_bytes,
        culprits,
        dirs_grew,
        dirs_shrank,
        dirs_added,
        dirs_removed,
        files_grew,
        files_shrank,
        files_added,
        files_removed,
    }
}

fn entry_json(e: &DiffEntry) -> Value {
    json!({
        "path": e.path,
        "status": e.status,
        "before_bytes": e.before_bytes,
        "after_bytes": e.after_bytes,
        "delta_bytes": e.delta_bytes,
        "before_files": e.before_files,
        "after_files": e.after_files,
    })
}

pub fn diff_json(rep: &DiffReport) -> Value {
    json!({
        "schema": crate::output::SCHEMA,
        "command": "diff",
        "before": {
            "name": rep.before_name,
            "target": rep.before_target,
            "created": format::format_unix_date(rep.before_unix),
            "created_unix": rep.before_unix,
            "logical_bytes": rep.before_logical,
        },
        "after": {
            "name": rep.after_name,
            "target": rep.after_target,
            "created": format::format_unix_date(rep.after_unix),
            "created_unix": rep.after_unix,
            "logical_bytes": rep.after_logical,
        },
        "elapsed_seconds": rep.elapsed_seconds,
        "totals": {
            "logical_delta_bytes": rep.logical_delta,
            "allocated_delta_bytes": rep.allocated_delta,
            "unique_allocated_delta_bytes": rep.unique_allocated_delta,
            "files_delta": rep.files_delta,
            "directories_delta": rep.dirs_delta,
        },
        "culprits": rep.culprits.iter().map(entry_json).collect::<Vec<_>>(),
        "directories": {
            "grew": rep.dirs_grew.iter().map(entry_json).collect::<Vec<_>>(),
            "shrank": rep.dirs_shrank.iter().map(entry_json).collect::<Vec<_>>(),
            "added": rep.dirs_added.iter().map(entry_json).collect::<Vec<_>>(),
            "removed": rep.dirs_removed.iter().map(entry_json).collect::<Vec<_>>(),
        },
        "files": {
            "grew": rep.files_grew.iter().map(entry_json).collect::<Vec<_>>(),
            "shrank": rep.files_shrank.iter().map(entry_json).collect::<Vec<_>>(),
            "added": rep.files_added.iter().map(entry_json).collect::<Vec<_>>(),
            "removed": rep.files_removed.iter().map(entry_json).collect::<Vec<_>>(),
        },
    })
}

fn fmt_signed_size(delta: i64) -> String {
    if delta > 0 {
        format!("+{}", human_size(delta as u64))
    } else if delta < 0 {
        format!("-{}", human_size(delta.unsigned_abs()))
    } else {
        "0 B".to_string()
    }
}

fn fmt_signed_count(delta: i64) -> String {
    if delta > 0 {
        format!("+{}", human_count(delta as u64))
    } else if delta < 0 {
        format!("-{}", human_count(delta.unsigned_abs()))
    } else {
        "0".to_string()
    }
}

pub fn print_diff(rep: &DiffReport, pal: &Palette) {
    let w = format::term_width().saturating_sub(4);
    println!();
    println!("  {}", pal.header("DiskX  ·  STORAGE DIFF  (WHAT CHANGED)"));
    println!("  {}", pal.gray(&"─".repeat(w)));
    println!(
        "  {}  {} ({})  →  {} ({})",
        pal.gray("Compare"),
        pal.bold(&rep.before_name),
        format::format_unix_date(rep.before_unix),
        pal.bold(&rep.after_name),
        format::format_unix_date(rep.after_unix)
    );
    let delta_str = if rep.logical_delta > 0 {
        pal.yellow(&fmt_signed_size(rep.logical_delta))
    } else {
        pal.green(&fmt_signed_size(rep.logical_delta))
    };
    println!(
        "  {}  {}  ({} → {})  ·  files {}  ·  dirs {}",
        pal.gray("Net    "),
        delta_str,
        human_size(rep.before_logical),
        human_size(rep.after_logical),
        fmt_signed_count(rep.files_delta),
        fmt_signed_count(rep.dirs_delta)
    );

    let print_section = |title: &str, items: &[DiffEntry], positive: bool| {
        if items.is_empty() {
            return;
        }
        println!();
        println!("  {}", pal.header(title));
        for e in items {
            let ds = fmt_signed_size(e.delta_bytes);
            let painted = if positive {
                pal.yellow(&format::pad(&ds, 12, true))
            } else {
                pal.green(&format::pad(&ds, 12, true))
            };
            println!(
                "    {}  {}  {}",
                painted,
                pal.gray(&format!("[{}]", format::pad(e.status, 7, false))),
                e.path
            );
        }
    };

    print_section("Top culprits (specific growth)", &rep.culprits, true);
    print_section("Directories added", &rep.dirs_added, true);
    print_section("Directories grew", &rep.dirs_grew, true);
    print_section("Directories shrank", &rep.dirs_shrank, false);
    print_section("Directories removed", &rep.dirs_removed, false);
    print_section("Largest new files", &rep.files_added, true);
    print_section("Files grew", &rep.files_grew, true);
    print_section("Files shrank", &rep.files_shrank, false);
    print_section("Files removed", &rep.files_removed, false);

    if rep.culprits.is_empty()
        && rep.dirs_added.is_empty()
        && rep.dirs_grew.is_empty()
        && rep.dirs_shrank.is_empty()
        && rep.dirs_removed.is_empty()
        && rep.files_added.is_empty()
        && rep.files_grew.is_empty()
        && rep.files_shrank.is_empty()
        && rep.files_removed.is_empty()
    {
        println!();
        println!(
            "  {}",
            pal.gray("No changes above the minimum delta threshold.")
        );
    }
    println!();
}

pub fn snapshots_list_json(list: &[SnapshotSummary]) -> Value {
    json!({
        "schema": crate::output::SCHEMA,
        "command": "snapshot_list",
        "snapshot_dir": snapshot_dir().map(|d| d.to_string_lossy().to_string()),
        "count": list.len(),
        "snapshots": list.iter().map(|s| json!({
            "name": s.name,
            "file_path": s.file_path,
            "target": s.target,
            "created": format::format_unix_date(s.created_unix),
            "created_unix": s.created_unix,
            "logical_bytes": s.logical_bytes,
            "unique_allocated_bytes": s.unique_allocated_bytes,
            "files": s.files,
            "directories": s.directories,
            "snapshot_file_bytes": s.file_size_bytes,
        })).collect::<Vec<_>>(),
    })
}

pub fn print_snapshots_list(list: &[SnapshotSummary], pal: &Palette) {
    println!();
    println!("  {}", pal.header("DiskX  ·  SAVED SNAPSHOTS"));
    println!(
        "  {}",
        pal.gray(&"─".repeat(format::term_width().saturating_sub(4)))
    );
    if list.is_empty() {
        println!(
            "  {}",
            pal.gray("No saved snapshots yet. Run `diskx snapshot save [path] --name before`.")
        );
        println!();
        return;
    }
    for s in list {
        println!(
            "  {}  {}  {}  {} files  {}",
            pal.cyan(&format::pad(&s.name, 20, false)),
            pal.green(&format::pad(&human_size(s.logical_bytes), 10, true)),
            pal.gray(&format::format_unix_date(s.created_unix)),
            human_count(s.files),
            s.target
        );
    }
    println!();
}

// ---------------------------------------------------------------------------
// Automatic snapshots & zero-snapshot fallback (recent mtime activity)
// ---------------------------------------------------------------------------

const MAX_AUTO_PER_TARGET: usize = 10;

fn target_hash(target: &str) -> String {
    let norm = target.trim_end_matches(['\\', '/']);
    let key = if cfg!(windows) {
        norm.to_lowercase()
    } else {
        norm.to_string()
    };
    let h = blake3::hash(key.as_bytes());
    let b = h.as_bytes();
    format!("{:02x}{:02x}{:02x}{:02x}", b[0], b[1], b[2], b[3])
}

/// Automatically save a rolling snapshot for `res.meta.target` and keep only the
/// newest `MAX_AUTO_PER_TARGET` auto-snapshots for that target.
pub fn save_auto_snapshot(res: &ScanResult, max_files: usize) -> Result<PathBuf, ScanError> {
    let prefix = format!("auto-{}-", target_hash(&res.meta.target));
    let name = format!("{}{}", prefix, now_unix());
    let snap = Snapshot::from_scan(res, Some(&name), max_files);
    let path = snap.save_named()?;

    // Prune older auto-snapshots for the same target.
    if let Some(dir) = snapshot_dir() {
        if let Ok(rd) = fs::read_dir(&dir) {
            let mut matches: Vec<(String, PathBuf)> = rd
                .flatten()
                .filter_map(|ent| {
                    let p = ent.path();
                    let fname = p.file_name()?.to_string_lossy().to_string();
                    if fname.starts_with(&prefix) && fname.ends_with(".dxsnap") {
                        Some((fname, p))
                    } else {
                        None
                    }
                })
                .collect();
            if matches.len() > MAX_AUTO_PER_TARGET {
                matches.sort_by(|a, b| b.0.cmp(&a.0));
                for (_, old_path) in matches.into_iter().skip(MAX_AUTO_PER_TARGET) {
                    let _ = fs::remove_file(old_path);
                }
            }
        }
    }
    Ok(path)
}

#[derive(Clone, Debug)]
pub struct RecentDir {
    pub path: String,
    pub recent_bytes: u64,
    pub recent_files: u64,
}

#[derive(Clone, Debug)]
pub struct RecentFile {
    pub path: String,
    pub logical_bytes: u64,
    pub modified_unix: i64,
}

#[derive(Clone, Debug)]
pub struct RecentReport {
    pub target: String,
    pub since_days: u64,
    pub total_recent_bytes: u64,
    pub total_recent_files: u64,
    pub dirs: Vec<RecentDir>,
    pub files: Vec<RecentFile>,
    pub baseline_saved: Option<String>,
}

/// First-run fallback for `diskx diff` when no prior snapshot exists yet:
/// report the biggest files and folders modified within the last `since_days`.
pub fn recent_activity(
    res: &ScanResult,
    since_days: u64,
    top: usize,
    baseline_saved: Option<String>,
) -> RecentReport {
    let now = now_unix();
    let cutoff = now - (since_days as i64).saturating_mul(86_400);
    let mut by_dir: HashMap<String, (u64, u64)> = HashMap::new();
    let mut files: Vec<RecentFile> = Vec::new();
    let mut total_bytes = 0u64;
    let mut total_files = 0u64;

    for (idx, e) in res.files() {
        let m = format::filetime_to_unix(e.modified);
        if e.modified == 0 || m < cutoff {
            continue;
        }
        total_bytes = total_bytes.saturating_add(e.logical);
        total_files += 1;
        let parent = e.parent;
        let dir_path = if parent == NONE || parent == 0 {
            ".".to_string()
        } else {
            res.rel_path(parent)
        };
        let slot = by_dir.entry(dir_path).or_insert((0, 0));
        slot.0 = slot.0.saturating_add(e.logical);
        slot.1 += 1;
        files.push(RecentFile {
            path: res.rel_path(idx),
            logical_bytes: e.logical,
            modified_unix: m,
        });
    }

    let mut dirs: Vec<RecentDir> = by_dir
        .into_iter()
        .map(|(path, (recent_bytes, recent_files))| RecentDir {
            path,
            recent_bytes,
            recent_files,
        })
        .collect();
    dirs.sort_by_key(|d| std::cmp::Reverse(d.recent_bytes));
    dirs.truncate(top);

    files.sort_by_key(|f| std::cmp::Reverse(f.logical_bytes));
    files.truncate(top);

    RecentReport {
        target: res.meta.target.clone(),
        since_days,
        total_recent_bytes: total_bytes,
        total_recent_files: total_files,
        dirs,
        files,
        baseline_saved,
    }
}

pub fn recent_json(rep: &RecentReport) -> Value {
    json!({
        "schema": crate::output::SCHEMA,
        "command": "diff",
        "mode": "recent_activity_fallback",
        "reason": "no prior snapshot existed for this target; showing recently modified files instead",
        "baseline_saved": rep.baseline_saved,
        "target": rep.target,
        "since_days": rep.since_days,
        "totals": {
            "recent_bytes": rep.total_recent_bytes,
            "recent_files": rep.total_recent_files,
        },
        "directories": rep.dirs.iter().map(|d| json!({
            "path": d.path,
            "recent_bytes": d.recent_bytes,
            "recent_files": d.recent_files,
        })).collect::<Vec<_>>(),
        "files": rep.files.iter().map(|f| json!({
            "path": f.path,
            "logical_bytes": f.logical_bytes,
            "modified": format::format_unix_date(f.modified_unix),
            "modified_unix": f.modified_unix,
        })).collect::<Vec<_>>(),
    })
}

pub fn print_recent(rep: &RecentReport, pal: &Palette) {
    let w = format::term_width().saturating_sub(4);
    println!();
    println!(
        "  {}",
        pal.header(&format!(
            "DiskX  ·  RECENT ACTIVITY  (LAST {} DAYS)",
            rep.since_days
        ))
    );
    println!("  {}", pal.gray(&"─".repeat(w)));
    println!(
        "  {}  No prior snapshot for {} yet — showing files modified in the last {}d.",
        pal.yellow("i"),
        rep.target,
        rep.since_days
    );
    if let Some(ref p) = rep.baseline_saved {
        println!(
            "  {}  {}",
            pal.green("✓"),
            pal.gray(&format!(
                "Baseline saved automatically ({}); next `diskx diff` will show exact before/after changes.",
                p
            ))
        );
    }
    println!(
        "  {}  {} across {} file(s)",
        pal.gray("Recent "),
        pal.green(&human_size(rep.total_recent_bytes)),
        human_count(rep.total_recent_files)
    );
    if !rep.dirs.is_empty() {
        println!();
        println!("  {}", pal.header("Folders with most recent activity"));
        for d in &rep.dirs {
            println!(
                "    {}  {}  {}",
                pal.green(&format::pad(&human_size(d.recent_bytes), 11, true)),
                pal.gray(&format!("{:>5} files", d.recent_files)),
                d.path
            );
        }
    }
    if !rep.files.is_empty() {
        println!();
        println!("  {}", pal.header("Largest recently modified files"));
        for f in &rep.files {
            println!(
                "    {}  {}  {}",
                pal.green(&format::pad(&human_size(f.logical_bytes), 11, true)),
                pal.gray(&format::format_unix_date(f.modified_unix)),
                f.path
            );
        }
    }
    println!();
}
