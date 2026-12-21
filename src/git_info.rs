//! Git repository storage intelligence (strictly read-only).
//!
//! Auto-detects git repositories inside a scanned directory (or the containing
//! repo when pointed inside one) and breaks down disk usage into:
//! - `tracked`   — files tracked by Git (source code, committed assets)
//! - `ignored`   — files matched by `.gitignore` / excludes (build/cache bloat)
//! - `untracked` — new files not yet tracked or ignored
//! - `git_dir`   — `.git/` object database, packs, and history
//!
//! Uses `git ls-files -z` (read-only) for exact Git classification, then sums
//! sizes straight from DiskX's in-memory `ScanResult` with zero extra `stat()` calls.

use crate::format::{self, human_count, human_size, pct, Palette};
use crate::model::*;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Clone, Debug, Default)]
pub struct BucketTotals {
    pub files: u64,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
}

impl BucketTotals {
    fn add(&mut self, logical: u64, allocated: u64) {
        self.files += 1;
        self.logical_bytes = self.logical_bytes.saturating_add(logical);
        self.allocated_bytes = self.allocated_bytes.saturating_add(allocated);
    }
}

#[derive(Clone, Debug)]
pub struct IgnoredDir {
    pub path: String,
    pub files: u64,
    pub logical_bytes: u64,
}

#[derive(Clone, Debug)]
pub struct RepoReport {
    pub name: String,
    pub path: String,
    pub rel_path: String,
    pub total_logical_bytes: u64,
    pub total_allocated_bytes: u64,
    pub tracked: BucketTotals,
    pub ignored: BucketTotals,
    pub untracked: BucketTotals,
    pub git_dir: BucketTotals,
    pub top_ignored_dirs: Vec<IgnoredDir>,
    pub largest_ignored_files: Vec<(String, u64)>,
}

#[derive(Clone, Debug)]
pub struct GitScanReport {
    pub target: String,
    pub git_available: bool,
    pub repos: Vec<RepoReport>,
    pub totals_tracked: BucketTotals,
    pub totals_ignored: BucketTotals,
    pub totals_untracked: BucketTotals,
    pub totals_git_dir: BucketTotals,
    pub warnings: Vec<String>,
}

fn norm_slash(s: &str) -> String {
    let s = s.replace('\\', "/");
    if cfg!(windows) {
        s.to_lowercase()
    } else {
        s
    }
}

fn git_is_available() -> bool {
    Command::new("git")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

fn git_ls_files_set(repo_dir: &Path, args: &[&str]) -> Option<HashSet<String>> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .args(["-c", "core.quotepath=false"])
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let mut set = HashSet::new();
    for chunk in out.stdout.split(|&b| b == 0) {
        if chunk.is_empty() {
            continue;
        }
        let s = String::from_utf8_lossy(chunk);
        set.insert(norm_slash(&s));
    }
    Some(set)
}

/// Find all directory indices in `res` that have a direct child named `.git`.
fn find_repo_roots(res: &ScanResult) -> Vec<u32> {
    let mut roots = Vec::new();
    for (i, e) in res.entries.iter().enumerate() {
        if !e.is_dir() {
            continue;
        }
        let mut c = e.first_child;
        while c != NONE {
            if res.name(c) == ".git" {
                roots.push(i as u32);
                break;
            }
            c = res.entries[c as usize].next_sibling;
        }
    }
    // Sort by depth (shallowest first) then path.
    roots.sort_by_key(|&idx| {
        let mut d = 0usize;
        let mut cur = idx;
        while cur != 0 && cur != NONE && d < 512 {
            cur = res.entries[cur as usize].parent;
            d += 1;
        }
        d
    });
    roots
}

fn is_under_entry(res: &ScanResult, mut idx: u32, ancestor: u32) -> bool {
    let mut guard = 0usize;
    while idx != NONE && guard < 4096 {
        if idx == ancestor {
            return true;
        }
        idx = res.entries[idx as usize].parent;
        guard += 1;
    }
    false
}

/// Build the relative path of `idx` inside `repo_idx` using `/` separators.
fn rel_to(res: &ScanResult, idx: u32, repo_idx: u32) -> (String, bool) {
    let mut parts: Vec<&str> = Vec::new();
    let mut cur = idx;
    let mut guard = 0usize;
    let mut in_git = false;
    while cur != repo_idx && cur != NONE && guard < 4096 {
        guard += 1;
        let name = res.name(cur);
        if name == ".git" {
            in_git = true;
        }
        parts.push(name);
        cur = res.entries[cur as usize].parent;
    }
    parts.reverse();
    (parts.join("/"), in_git)
}

fn analyze_single_repo(res: &ScanResult, repo_idx: u32, top: usize) -> Option<RepoReport> {
    let repo_abs = res.abs_path(repo_idx);
    let tracked_set = git_ls_files_set(&repo_abs, &["ls-files", "-z"])?;
    let ignored_set = git_ls_files_set(
        &repo_abs,
        &[
            "ls-files",
            "-z",
            "--others",
            "--ignored",
            "--exclude-standard",
        ],
    )
    .unwrap_or_default();
    let untracked_set = git_ls_files_set(
        &repo_abs,
        &["ls-files", "-z", "--others", "--exclude-standard"],
    )
    .unwrap_or_default();

    let mut tracked = BucketTotals::default();
    let mut ignored = BucketTotals::default();
    let mut untracked = BucketTotals::default();
    let mut git_dir = BucketTotals::default();
    let mut ignored_dirs: HashMap<String, (u64, u64)> = HashMap::new();
    let mut ignored_files: Vec<(String, u64)> = Vec::new();

    // Traverse only the repo subtree.
    let mut stack = vec![repo_idx];
    while let Some(idx) = stack.pop() {
        let e = &res.entries[idx as usize];
        if e.is_dir() {
            let mut c = e.first_child;
            while c != NONE {
                stack.push(c);
                c = res.entries[c as usize].next_sibling;
            }
            continue;
        }
        let (rel, in_git) = rel_to(res, idx, repo_idx);
        if in_git {
            git_dir.add(e.logical, e.allocated);
            continue;
        }
        let key = norm_slash(&rel);
        if tracked_set.contains(&key) {
            tracked.add(e.logical, e.allocated);
        } else if ignored_set.contains(&key) {
            ignored.add(e.logical, e.allocated);
            ignored_files.push((rel.clone(), e.logical));
            // Roll up into the first path segment inside the repo (e.g. `target`, `node_modules`).
            let top_dir = match rel.split_once('/') {
                Some((head, _)) => head.to_string(),
                None => ".".to_string(),
            };
            let slot = ignored_dirs.entry(top_dir).or_insert((0, 0));
            slot.0 = slot.0.saturating_add(e.logical);
            slot.1 += 1;
        } else if untracked_set.contains(&key) {
            untracked.add(e.logical, e.allocated);
        } else {
            // Files not returned by any ls-files call (rare, e.g. submodule internals or races)
            untracked.add(e.logical, e.allocated);
        }
    }

    let mut top_ignored_dirs: Vec<IgnoredDir> = ignored_dirs
        .into_iter()
        .map(|(path, (logical_bytes, files))| IgnoredDir {
            path,
            files,
            logical_bytes,
        })
        .collect();
    top_ignored_dirs.sort_by_key(|d| std::cmp::Reverse(d.logical_bytes));
    top_ignored_dirs.truncate(top);

    ignored_files.sort_by_key(|f| std::cmp::Reverse(f.1));
    ignored_files.truncate(top);

    let re = &res.entries[repo_idx as usize];
    let name = res.name(repo_idx).to_string();
    let rel_path = if repo_idx == 0 {
        ".".to_string()
    } else {
        res.rel_path(repo_idx)
    };
    let abs_str = repo_abs.to_string_lossy().to_string();

    Some(RepoReport {
        name,
        path: abs_str,
        rel_path,
        total_logical_bytes: re.sub_logical,
        total_allocated_bytes: re.sub_allocated,
        tracked,
        ignored,
        untracked,
        git_dir,
        top_ignored_dirs,
        largest_ignored_files: ignored_files,
    })
}

/// Auto-detect and analyze all Git repositories inside `res`.
pub fn analyze_git_repos(res: &ScanResult, top: usize) -> GitScanReport {
    let mut rep = GitScanReport {
        target: res.meta.target.clone(),
        git_available: git_is_available(),
        repos: Vec::new(),
        totals_tracked: BucketTotals::default(),
        totals_ignored: BucketTotals::default(),
        totals_untracked: BucketTotals::default(),
        totals_git_dir: BucketTotals::default(),
        warnings: Vec::new(),
    };

    if !rep.git_available {
        rep.warnings.push(
            "`git` command not found on PATH; cannot classify tracked vs gitignored files".into(),
        );
        return rep;
    }

    let raw_roots = find_repo_roots(res);
    // Avoid double-counting nested repos inside another repo's working tree when summing totals,
    // while still analyzing each distinct repo.
    let mut outer_roots: Vec<u32> = Vec::new();
    for r in raw_roots {
        if !outer_roots
            .iter()
            .any(|&outer| is_under_entry(res, r, outer))
        {
            outer_roots.push(r);
        }
    }

    // If no `.git` was found directly under target, check if target is a subdir of an enclosing repo.
    if outer_roots.is_empty() {
        let target_path = PathBuf::from(&res.meta.target);
        if let Ok(out) = Command::new("git")
            .arg("-C")
            .arg(&target_path)
            .args(["rev-parse", "--show-toplevel"])
            .output()
        {
            if out.status.success() {
                let top_dir = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !top_dir.is_empty() {
                    rep.warnings.push(format!(
                        "Target is inside git repository '{}'; run `diskx git \"{}\"` to analyze the whole repo.",
                        top_dir, top_dir
                    ));
                }
            }
        }
    }

    for idx in outer_roots {
        if let Some(rr) = analyze_single_repo(res, idx, top) {
            rep.totals_tracked.files += rr.tracked.files;
            rep.totals_tracked.logical_bytes += rr.tracked.logical_bytes;
            rep.totals_tracked.allocated_bytes += rr.tracked.allocated_bytes;

            rep.totals_ignored.files += rr.ignored.files;
            rep.totals_ignored.logical_bytes += rr.ignored.logical_bytes;
            rep.totals_ignored.allocated_bytes += rr.ignored.allocated_bytes;

            rep.totals_untracked.files += rr.untracked.files;
            rep.totals_untracked.logical_bytes += rr.untracked.logical_bytes;
            rep.totals_untracked.allocated_bytes += rr.untracked.allocated_bytes;

            rep.totals_git_dir.files += rr.git_dir.files;
            rep.totals_git_dir.logical_bytes += rr.git_dir.logical_bytes;
            rep.totals_git_dir.allocated_bytes += rr.git_dir.allocated_bytes;

            rep.repos.push(rr);
        }
    }

    rep.repos
        .sort_by_key(|r| std::cmp::Reverse(r.total_logical_bytes));
    rep
}

fn bucket_json(b: &BucketTotals) -> Value {
    json!({
        "files": b.files,
        "logical_bytes": b.logical_bytes,
        "allocated_bytes": b.allocated_bytes,
    })
}

pub fn git_report_json(rep: &GitScanReport) -> Value {
    json!({
        "schema": crate::output::SCHEMA,
        "command": "git",
        "target": rep.target,
        "git_available": rep.git_available,
        "repo_count": rep.repos.len(),
        "totals": {
            "tracked": bucket_json(&rep.totals_tracked),
            "ignored": bucket_json(&rep.totals_ignored),
            "untracked": bucket_json(&rep.totals_untracked),
            "git_dir": bucket_json(&rep.totals_git_dir),
        },
        "repositories": rep.repos.iter().map(|r| {
            let total = r.total_logical_bytes.max(1);
            json!({
                "name": r.name,
                "path": r.rel_path,
                "absolute_path": r.path,
                "total_logical_bytes": r.total_logical_bytes,
                "total_allocated_bytes": r.total_allocated_bytes,
                "tracked": bucket_json(&r.tracked),
                "ignored": bucket_json(&r.ignored),
                "untracked": bucket_json(&r.untracked),
                "git_dir": bucket_json(&r.git_dir),
                "ignored_percent": (pct(r.ignored.logical_bytes, total) * 100.0).round() / 100.0,
                "top_ignored_dirs": r.top_ignored_dirs.iter().map(|d| json!({
                    "path": d.path,
                    "files": d.files,
                    "logical_bytes": d.logical_bytes,
                })).collect::<Vec<_>>(),
                "largest_ignored_files": r.largest_ignored_files.iter().map(|(p, sz)| json!({
                    "path": p,
                    "logical_bytes": sz,
                })).collect::<Vec<_>>(),
            })
        }).collect::<Vec<_>>(),
        "warnings": rep.warnings,
    })
}

pub fn print_git_report(rep: &GitScanReport, pal: &Palette) {
    let w = format::term_width().saturating_sub(4);
    println!();
    println!("  {}", pal.header("DiskX  ·  GIT REPOSITORY STORAGE"));
    println!("  {}", pal.gray(&"─".repeat(w)));

    for warn in &rep.warnings {
        println!("  {} {}", pal.yellow("!"), pal.yellow(warn));
    }
    if rep.repos.is_empty() {
        println!(
            "  {}",
            pal.gray("No Git repositories found under this path.")
        );
        println!();
        return;
    }

    println!(
        "  {}  {} repo(s)  ·  tracked {}  ·  ignored {}  ·  untracked {}  ·  .git {}",
        pal.gray("Totals "),
        rep.repos.len(),
        pal.cyan(&human_size(rep.totals_tracked.logical_bytes)),
        pal.yellow(&human_size(rep.totals_ignored.logical_bytes)),
        human_size(rep.totals_untracked.logical_bytes),
        pal.gray(&human_size(rep.totals_git_dir.logical_bytes)),
    );

    for r in &rep.repos {
        let total = r.total_logical_bytes.max(1);
        println!();
        println!(
            "  {}  {}  {}",
            pal.bold(&r.name),
            pal.green(&human_size(r.total_logical_bytes)),
            pal.gray(&format!("({})", r.rel_path))
        );
        let row = |label: &str, b: &BucketTotals, color_fn: fn(&Palette, &str) -> String| {
            let p = pct(b.logical_bytes, total);
            let bar = format::make_bar(b.logical_bytes, total, 18);
            println!(
                "    {}  {}  {}  {:>5.1}%  {}",
                pal.gray(&format::pad(label, 10, false)),
                color_fn(pal, &format::pad(&human_size(b.logical_bytes), 10, true)),
                bar,
                p,
                pal.gray(&format!("{} files", human_count(b.files)))
            );
        };
        row("tracked", &r.tracked, |p, s| p.cyan(s));
        row("ignored", &r.ignored, |p, s| p.yellow(s));
        row("untracked", &r.untracked, |p, s| p.bold(s));
        row(".git", &r.git_dir, |p, s| p.gray(s));

        if !r.top_ignored_dirs.is_empty() {
            let summary: Vec<String> = r
                .top_ignored_dirs
                .iter()
                .take(5)
                .map(|d| format!("{} ({})", d.path, human_size(d.logical_bytes)))
                .collect();
            println!("    {}  {}", pal.gray("ignored:  "), summary.join("  ·  "));
        }
    }
    println!();
}
