//! One-shot executive brief (`diskx brief`) designed for both humans and AI agents.
//!
//! Combines volume health, optional growth rate from existing snapshots (read-only),
//! top space drivers with semantic classification, Git repo summary, a
//! **deduplicated** reclaimable space breakdown, and concrete next actions in a
//! single fast pass over `ScanResult`.

use crate::analysis::{self, SortKey};
use crate::folder_inspect;
use crate::format::{self, human_count, human_size, pct, Palette};
use crate::git_info;
use crate::model::*;
use crate::snapshot;
use crate::util::FileFilter;
use serde_json::{json, Value};

#[derive(Clone, Debug)]
pub struct BriefDriver {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub percent: f64,
    pub kind: String,
    pub risk: String,
}

#[derive(Clone, Debug, Default)]
pub struct ReclaimableBreakdown {
    pub regenerable_bytes: u64,
    pub regenerable_items: u64,
    pub stale_artifacts_bytes: u64,
    pub stale_artifacts_items: u64,
    pub duplicates_checked: bool,
    pub duplicates_bytes: u64,
    pub duplicates_groups: u64,
    pub review_only_bytes: u64,
    pub review_only_items: u64,
    /// Non-overlapping total of `regenerable + stale_artifacts + duplicates`.
    /// Never includes `review_only` (large old user files).
    pub truly_reclaimable_bytes: u64,
}

#[derive(Clone, Debug)]
pub struct BriefReport {
    pub target: String,
    pub engine: String,
    pub duration_ms: u64,
    pub volume_name: String,
    pub volume_filesystem: String,
    pub volume_total_bytes: u64,
    pub volume_used_bytes: u64,
    pub volume_free_bytes: u64,
    pub volume_used_percent: f64,
    pub volume_status: &'static str,
    pub growth_per_day_bytes: Option<i64>,
    pub estimated_days_to_full: Option<u64>,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub unique_allocated_bytes: u64,
    pub allocated_estimated: bool,
    pub files: u64,
    pub directories: u64,
    pub hard_links: u64,
    pub cloud_placeholder_count: u64,
    pub cloud_placeholder_logical_bytes: u64,
    pub top_drivers: Vec<BriefDriver>,
    pub git_repo_count: usize,
    pub git_tracked_bytes: u64,
    pub git_ignored_bytes: u64,
    pub git_dir_bytes: u64,
    pub reclaimable: ReclaimableBreakdown,
    pub next_actions: Vec<String>,
    pub warnings: Vec<String>,
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn classify_child(res: &ScanResult, idx: u32) -> (&'static str, &'static str) {
    let e = &res.entries[idx as usize];
    let name = res.name(idx).to_lowercase();
    if !e.is_dir() {
        let cat = folder_inspect::file_category(&name);
        let risk = match cat {
            "logs_dumps" => "review",
            "vm_images" | "models_weights" | "archives" => "review",
            _ => "user_data",
        };
        return (cat, risk);
    }
    if matches!(
        name.as_str(),
        "node_modules"
            | ".cargo"
            | ".npm"
            | ".nuget"
            | ".gradle"
            | ".m2"
            | ".cache"
            | "caches"
            | "cache"
            | "__pycache__"
    ) {
        return ("package_cache", "regenerable");
    }
    if matches!(
        name.as_str(),
        "target" | "dist" | "build" | ".next" | ".nuxt"
    ) {
        return ("build_artifact", "regenerable");
    }
    if matches!(name.as_str(), "temp" | "tmp" | "crashdumps") {
        return ("temp_cache", "regenerable");
    }
    if matches!(name.as_str(), ".venv" | "venv") {
        return ("python_venv", "regenerable");
    }
    if name == ".git" {
        return ("git_metadata", "review");
    }
    if matches!(name.as_str(), "windows" | "system" | "system32") {
        return ("system", "system_critical");
    }
    // Check direct child marker files for projects
    let mut c = e.first_child;
    while c != NONE {
        let cn = res.name(c).to_lowercase();
        if cn == ".git" {
            return ("git_repo", "user_data");
        }
        if cn == "cargo.toml" {
            return ("rust_project", "user_data");
        }
        if cn == "package.json" {
            return ("node_project", "user_data");
        }
        if cn == "pyproject.toml" || cn == "requirements.txt" {
            return ("python_project", "user_data");
        }
        c = res.entries[c as usize].next_sibling;
    }
    ("directory", "review")
}

fn estimate_growth_from_snapshots(target: &str, free_bytes: u64) -> (Option<i64>, Option<u64>) {
    let mut matching: Vec<_> = snapshot::list_snapshots()
        .into_iter()
        .filter(|s| {
            if cfg!(windows) {
                s.target.eq_ignore_ascii_case(target)
            } else {
                s.target == target
            }
        })
        .collect();
    if matching.len() < 2 {
        return (None, None);
    }
    matching.sort_by_key(|s| s.created_unix);
    let oldest = matching.first().unwrap();
    let newest = matching.last().unwrap();
    let dt_secs = newest.created_unix.saturating_sub(oldest.created_unix);
    if dt_secs < 3600 {
        return (None, None);
    }
    let delta = newest.logical_bytes as i128 - oldest.logical_bytes as i128;
    let per_day = ((delta * 86_400) / dt_secs as i128) as i64;
    let runway = if per_day > 0 && free_bytes > 0 {
        Some(free_bytes / per_day as u64)
    } else {
        None
    };
    (Some(per_day), runway)
}

/// Produce a single executive digest from `res`. Read-only: never writes snapshots.
pub fn build_brief(res: &ScanResult, top: usize, with_duplicates: bool) -> BriefReport {
    let m = &res.meta;
    let total_logical = res.total_logical().max(1);
    let used_bytes = m.total_bytes.saturating_sub(m.free_bytes);
    let used_percent = round2(pct(used_bytes, m.total_bytes));
    let volume_status = if m.total_bytes == 0 {
        "unknown"
    } else if used_percent >= 90.0 {
        "critical"
    } else if used_percent >= 80.0 {
        "watch"
    } else {
        "healthy"
    };

    let (growth_per_day_bytes, estimated_days_to_full) =
        estimate_growth_from_snapshots(&m.target, m.free_bytes);

    // Top direct drivers with lightweight semantic classification
    let mut children = res.children(0);
    children.sort_by(|&a, &b| {
        let ea = &res.entries[a as usize];
        let eb = &res.entries[b as usize];
        let sa = if ea.is_dir() {
            ea.sub_logical
        } else {
            ea.logical
        };
        let sb = if eb.is_dir() {
            eb.sub_logical
        } else {
            eb.logical
        };
        sb.cmp(&sa)
    });
    let top_drivers: Vec<BriefDriver> = children
        .into_iter()
        .take(top.clamp(1, 20))
        .map(|idx| {
            let e = &res.entries[idx as usize];
            let logical_bytes = if e.is_dir() { e.sub_logical } else { e.logical };
            let allocated_bytes = if e.is_dir() {
                e.sub_allocated
            } else {
                e.allocated
            };
            let (kind, risk) = classify_child(res, idx);
            BriefDriver {
                name: res.name(idx).to_string(),
                path: res.rel_path(idx),
                is_dir: e.is_dir(),
                logical_bytes,
                allocated_bytes,
                percent: round2(pct(logical_bytes, total_logical)),
                kind: kind.to_string(),
                risk: risk.to_string(),
            }
        })
        .collect();

    // Reuse insights & cleanup candidates (already non-overlapping against temp/cache dirs)
    let ins = analysis::insights(res);
    let empty_filter = FileFilter::default();
    let cleanup = analysis::cleanup_candidates(res, &empty_filter, 50);

    let mut reclaimable = ReclaimableBreakdown::default();
    for cat in &cleanup.categories {
        match cat.id {
            "temp_cache" => {
                reclaimable.regenerable_bytes = reclaimable
                    .regenerable_bytes
                    .saturating_add(cat.total_logical);
                reclaimable.regenerable_items += cat.entries.len() as u64;
            }
            "old_logs" | "old_installers" | "crash_dumps" => {
                reclaimable.stale_artifacts_bytes = reclaimable
                    .stale_artifacts_bytes
                    .saturating_add(cat.total_logical);
                reclaimable.stale_artifacts_items += cat.entries.len() as u64;
            }
            "large_old_files" => {
                reclaimable.review_only_bytes = reclaimable
                    .review_only_bytes
                    .saturating_add(cat.total_logical);
                reclaimable.review_only_items += cat.entries.len() as u64;
            }
            _ => {}
        }
    }

    if with_duplicates {
        let dup_filter = FileFilter {
            min_size: Some(1024 * 1024),
            ..Default::default()
        };
        let dups = analysis::find_duplicates(res, &dup_filter, None);
        reclaimable.duplicates_checked = true;
        reclaimable.duplicates_bytes = dups.total_wasted;
        reclaimable.duplicates_groups = dups.groups.len() as u64;
    }

    reclaimable.truly_reclaimable_bytes = reclaimable
        .regenerable_bytes
        .saturating_add(reclaimable.stale_artifacts_bytes)
        .saturating_add(reclaimable.duplicates_bytes);

    // Git summary (read-only)
    let git = git_info::analyze_git_repos(res, 5);

    // Concrete, safe, read-only next actions
    let mut next_actions: Vec<String> = Vec::new();
    if reclaimable.regenerable_bytes > 0 {
        next_actions.push(format!(
            "Review {} in temp/cache/build directories via `diskx cleanup`",
            human_size(reclaimable.regenerable_bytes)
        ));
    }
    if git.totals_ignored.logical_bytes > 10 * 1024 * 1024 {
        next_actions.push(format!(
            "Inspect {} of gitignored build bloat across {} repo(s) via `diskx git`",
            human_size(git.totals_ignored.logical_bytes),
            git.repos.len()
        ));
    }
    if !with_duplicates {
        next_actions.push(
            "Run `diskx duplicates --min-size 1MB` to include redundant file copies in reclaim math"
                .to_string(),
        );
    } else if reclaimable.duplicates_bytes > 0 {
        next_actions.push(format!(
            "Review {} of duplicate files across {} group(s) via `diskx duplicates`",
            human_size(reclaimable.duplicates_bytes),
            reclaimable.duplicates_groups
        ));
    }
    if volume_status == "critical" {
        next_actions.push(
            "Drive free space is below 10%; prioritize `diskx diff` and `diskx cleanup`"
                .to_string(),
        );
    }
    if ins.size_anomalies.cloud_count > 0 {
        next_actions.push(format!(
            "Note: {} cloud placeholder file(s) report {} logical but only {} on disk",
            human_count(ins.size_anomalies.cloud_count),
            human_size(ins.size_anomalies.cloud_logical_bytes),
            human_size(ins.size_anomalies.cloud_allocated_bytes)
        ));
    }
    if next_actions.len() < 5 && !top_drivers.is_empty() {
        let top_dir = &top_drivers[0];
        if top_dir.is_dir {
            next_actions.push(format!(
                "Drill into largest entry ({}) with `diskx folder \"{}\"`",
                human_size(top_dir.logical_bytes),
                top_dir.path
            ));
        }
    }
    next_actions.truncate(5);

    BriefReport {
        target: m.target.clone(),
        engine: m.source.json_name().to_string(),
        duration_ms: m.duration_ms,
        volume_name: m.volume.clone(),
        volume_filesystem: m.filesystem.clone(),
        volume_total_bytes: m.total_bytes,
        volume_used_bytes: used_bytes,
        volume_free_bytes: m.free_bytes,
        volume_used_percent: used_percent,
        volume_status,
        growth_per_day_bytes,
        estimated_days_to_full,
        logical_bytes: res.total_logical(),
        allocated_bytes: res.total_allocated(),
        unique_allocated_bytes: res.unique_allocated,
        allocated_estimated: m.allocated_estimated,
        files: res.file_count(),
        directories: res.dir_count(),
        hard_links: m.hard_links,
        cloud_placeholder_count: ins.size_anomalies.cloud_count,
        cloud_placeholder_logical_bytes: ins.size_anomalies.cloud_logical_bytes,
        top_drivers,
        git_repo_count: git.repos.len(),
        git_tracked_bytes: git.totals_tracked.logical_bytes,
        git_ignored_bytes: git.totals_ignored.logical_bytes,
        git_dir_bytes: git.totals_git_dir.logical_bytes,
        reclaimable,
        next_actions,
        warnings: m.warnings.clone(),
    }
}

pub fn brief_json(b: &BriefReport) -> Value {
    json!({
        "schema": crate::output::SCHEMA,
        "command": "brief",
        "target": b.target,
        "engine": b.engine,
        "duration_ms": b.duration_ms,
        "volume": {
            "name": b.volume_name,
            "filesystem": b.volume_filesystem,
            "total_bytes": b.volume_total_bytes,
            "used_bytes": b.volume_used_bytes,
            "free_bytes": b.volume_free_bytes,
            "used_percent": b.volume_used_percent,
            "status": b.volume_status,
            "growth_per_day_bytes": b.growth_per_day_bytes,
            "estimated_days_to_full": b.estimated_days_to_full,
        },
        "sizes": {
            "logical_bytes": b.logical_bytes,
            "allocated_bytes": b.allocated_bytes,
            "unique_allocated_bytes": b.unique_allocated_bytes,
            "allocated_estimated": b.allocated_estimated,
        },
        "counts": {
            "files": b.files,
            "directories": b.directories,
            "hard_links": b.hard_links,
            "cloud_placeholders": b.cloud_placeholder_count,
            "cloud_placeholder_logical_bytes": b.cloud_placeholder_logical_bytes,
        },
        "top_drivers": b.top_drivers.iter().map(|d| json!({
            "name": d.name,
            "path": d.path,
            "type": if d.is_dir { "dir" } else { "file" },
            "kind": d.kind,
            "risk": d.risk,
            "logical_bytes": d.logical_bytes,
            "allocated_bytes": d.allocated_bytes,
            "percent": d.percent,
        })).collect::<Vec<_>>(),
        "git": {
            "repo_count": b.git_repo_count,
            "tracked_bytes": b.git_tracked_bytes,
            "ignored_bytes": b.git_ignored_bytes,
            "git_dir_bytes": b.git_dir_bytes,
        },
        "reclaimable": {
            "truly_reclaimable_bytes": b.reclaimable.truly_reclaimable_bytes,
            "regenerable_bytes": b.reclaimable.regenerable_bytes,
            "regenerable_items": b.reclaimable.regenerable_items,
            "stale_artifacts_bytes": b.reclaimable.stale_artifacts_bytes,
            "stale_artifacts_items": b.reclaimable.stale_artifacts_items,
            "duplicates_checked": b.reclaimable.duplicates_checked,
            "duplicates_bytes": b.reclaimable.duplicates_bytes,
            "duplicates_groups": b.reclaimable.duplicates_groups,
            "review_only_bytes": b.reclaimable.review_only_bytes,
            "review_only_items": b.reclaimable.review_only_items,
        },
        "next_actions": b.next_actions,
        "warnings": b.warnings,
    })
}

pub fn print_brief(b: &BriefReport, pal: &Palette) {
    let w = format::term_width().saturating_sub(4);
    println!();
    println!("  {}", pal.header("DiskX  ·  EXECUTIVE BRIEF"));
    println!("  {}", pal.gray(&"─".repeat(w)));

    let kv = |k: &str, v: String| println!("  {}  {}", pal.gray(&format::pad(k, 16, false)), v);
    kv("Target", pal.bold(&b.target));
    kv(
        "Engine",
        format!(
            "{}  ({})",
            pal.cyan(&b.engine),
            format::format_duration_ms(b.duration_ms)
        ),
    );
    if b.volume_total_bytes > 0 {
        let status_c = match b.volume_status {
            "critical" => pal.yellow("CRITICAL"),
            "watch" => pal.yellow("WATCH"),
            _ => pal.green("HEALTHY"),
        };
        let mut vol_str = format!(
            "{} {}  ·  {} free / {} total ({:.1}% used)  [{}]",
            b.volume_name,
            b.volume_filesystem,
            human_size(b.volume_free_bytes),
            human_size(b.volume_total_bytes),
            b.volume_used_percent,
            status_c
        );
        if let Some(rate) = b.growth_per_day_bytes {
            let sign = if rate >= 0 { "+" } else { "-" };
            vol_str.push_str(&format!(
                "  ·  {}{}/day",
                sign,
                human_size(rate.unsigned_abs())
            ));
            if let Some(days) = b.estimated_days_to_full {
                vol_str.push_str(&format!(" (~{}d runway)", days));
            }
        }
        kv("Volume", vol_str);
    }
    let est = if b.allocated_estimated { " (est.)" } else { "" };
    kv(
        "Footprint",
        format!(
            "{} logical  ·  {} unique alloc{}  ·  {} files, {} dirs",
            pal.bold(&human_size(b.logical_bytes)),
            human_size(b.unique_allocated_bytes),
            est,
            human_count(b.files),
            human_count(b.directories)
        ),
    );

    if !b.top_drivers.is_empty() {
        println!();
        println!("  {}", pal.header("Top space drivers"));
        for d in &b.top_drivers {
            let suffix = if d.is_dir { "/" } else { "" };
            let name = format!("{}{}", d.name, suffix);
            println!(
                "    {}  {}  {:>5.1}%  {}  {}",
                format::pad(&human_size(d.logical_bytes), 10, true),
                pal.cyan(&format::pad(&format::truncate(&name, 30), 30, false)),
                d.percent,
                pal.gray(&format::pad(&d.kind, 15, false)),
                match d.risk.as_str() {
                    "regenerable" => pal.green(&d.risk),
                    "system_critical" => pal.yellow(&d.risk),
                    _ => pal.gray(&d.risk),
                }
            );
        }
    }

    if b.git_repo_count > 0 {
        println!();
        println!(
            "  {}  {} repo(s)  ·  tracked {}  ·  ignored {}  ·  .git {}",
            pal.header("Git"),
            b.git_repo_count,
            pal.cyan(&human_size(b.git_tracked_bytes)),
            pal.yellow(&human_size(b.git_ignored_bytes)),
            pal.gray(&human_size(b.git_dir_bytes)),
        );
    }

    println!();
    println!("  {}", pal.header("Reclaimable (deduplicated)"));
    let r = &b.reclaimable;
    println!(
        "    {}  {}  ({} item(s))",
        pal.gray(&format::pad("regenerable", 18, false)),
        pal.green(&format::pad(&human_size(r.regenerable_bytes), 10, true)),
        human_count(r.regenerable_items)
    );
    println!(
        "    {}  {}  ({} item(s))",
        pal.gray(&format::pad("stale artifacts", 18, false)),
        format::pad(&human_size(r.stale_artifacts_bytes), 10, true),
        human_count(r.stale_artifacts_items)
    );
    if r.duplicates_checked {
        println!(
            "    {}  {}  ({} group(s))",
            pal.gray(&format::pad("duplicates", 18, false)),
            format::pad(&human_size(r.duplicates_bytes), 10, true),
            human_count(r.duplicates_groups)
        );
    } else {
        println!(
            "    {}  {}",
            pal.gray(&format::pad("duplicates", 18, false)),
            pal.gray("skipped (pass --with-duplicates to include)")
        );
    }
    println!(
        "    {}  {}  {}",
        pal.bold(&format::pad("truly reclaimable", 18, false)),
        pal.bold(&format::pad(
            &human_size(r.truly_reclaimable_bytes),
            10,
            true
        )),
        pal.gray(&format!(
            "· review-only: {} ({} large old files)",
            human_size(r.review_only_bytes),
            human_count(r.review_only_items)
        ))
    );

    if !b.next_actions.is_empty() {
        println!();
        println!("  {}", pal.header("Next actions"));
        for a in &b.next_actions {
            println!("    {}  {}", pal.cyan("→"), a);
        }
    }

    if !b.warnings.is_empty() {
        println!();
        for warn in &b.warnings {
            println!("  {} {}", pal.yellow("!"), pal.yellow(warn));
        }
    }
    println!();
}

// Keep SortKey imported cleanly in case callers use it
#[allow(dead_code)]
const _: SortKey = SortKey::Logical;
