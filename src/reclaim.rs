//! Unified, strictly **non-overlapping** reclaimable space engine.
//!
//! Prevents the #1 AI-agent failure mode: adding bytes from `cleanup`, `apps`,
//! `git`, and `duplicates` together and hallucinating inflated space savings.
//!
//! Every file/directory is claimed at most once in strict priority order:
//!   1. `regenerable`     — ecosystem caches/builds + generic temp/cache/build dirs
//!   2. `stale_artifacts` — crash dumps, large/old logs, old installers *outside* `regenerable`
//!   3. `duplicates`      — (optional) redundant BLAKE3 copies *outside* `regenerable`
//!   4. `review_only`     — large old files & `review`-risk app items (NEVER in truly reclaimable)

use crate::analysis;
use crate::apps;
use crate::model::*;
use crate::util::FileFilter;
use serde_json::{json, Value};
use std::collections::HashSet;

#[derive(Clone, Debug, Default)]
pub struct ReclaimItem {
    pub path: String,
    pub is_dir: bool,
    pub logical_bytes: u64,
    pub kind: &'static str,
    pub risk: &'static str,
    pub reason: String,
    pub suggested_command: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct ReclaimSummary {
    pub regenerable_bytes: u64,
    pub regenerable_items: u64,
    pub stale_artifacts_bytes: u64,
    pub stale_artifacts_items: u64,
    pub duplicates_checked: bool,
    pub duplicates_bytes: u64,
    pub duplicates_groups: u64,
    pub review_only_bytes: u64,
    pub review_only_items: u64,
    /// Non-overlapping sum: `regenerable + stale_artifacts + duplicates`.
    pub truly_reclaimable_bytes: u64,
    /// Estimated overcount that naive summing across `apps` + `cleanup` + `duplicates` would cause.
    pub double_count_avoided_bytes: u64,
    pub top_items: Vec<ReclaimItem>,
}

fn under_any_dir(res: &ScanResult, idx: u32, claimed_dirs: &HashSet<u32>) -> bool {
    let mut cur = res.entries[idx as usize].parent;
    let mut guard = 0usize;
    while cur != NONE && guard < 4096 {
        guard += 1;
        if claimed_dirs.contains(&cur) {
            return true;
        }
        cur = res.entries[cur as usize].parent;
    }
    false
}

/// Compute strictly deduplicated reclaimable space across `apps`, `cleanup`, and (optionally) `duplicates`.
pub fn compute_reclaim(res: &ScanResult, with_duplicates: bool) -> ReclaimSummary {
    let apps_rep = apps::analyze_apps(res, 0);
    let empty_filter = FileFilter::default();
    let cleanup = analysis::cleanup_candidates(res, &empty_filter, 200);

    let mut summary = ReclaimSummary::default();
    let mut claimed_dirs: HashSet<u32> = HashSet::new();
    let mut claimed_files: HashSet<u32> = HashSet::new();
    let mut naive_sum: u64 = 0;
    let mut items: Vec<ReclaimItem> = Vec::new();

    // 1a) Regenerable ecosystem findings (highest signal, include suggested_command)
    for f in &apps_rep.findings {
        if f.risk != "regenerable" {
            continue;
        }
        naive_sum = naive_sum.saturating_add(f.logical_bytes);
        if f.is_dir {
            if claimed_dirs.contains(&f.idx) || under_any_dir(res, f.idx, &claimed_dirs) {
                continue;
            }
            claimed_dirs.insert(f.idx);
        } else {
            if claimed_files.contains(&f.idx) || under_any_dir(res, f.idx, &claimed_dirs) {
                continue;
            }
            claimed_files.insert(f.idx);
        }
        summary.regenerable_bytes = summary.regenerable_bytes.saturating_add(f.logical_bytes);
        summary.regenerable_items += 1;
        items.push(ReclaimItem {
            path: f.path.clone(),
            is_dir: f.is_dir,
            logical_bytes: f.logical_bytes,
            kind: f.ecosystem,
            risk: "regenerable",
            reason: f.reason.to_string(),
            suggested_command: Some(f.suggested_command.to_string()),
        });
    }

    // 1b) Remaining generic temp/cache/build dirs from cleanup (not already claimed by apps)
    for cat in &cleanup.categories {
        if cat.id != "temp_cache" {
            continue;
        }
        for e in &cat.entries {
            naive_sum = naive_sum.saturating_add(e.logical);
            if claimed_dirs.contains(&e.idx) || under_any_dir(res, e.idx, &claimed_dirs) {
                continue;
            }
            claimed_dirs.insert(e.idx);
            summary.regenerable_bytes = summary.regenerable_bytes.saturating_add(e.logical);
            summary.regenerable_items += 1;
            items.push(ReclaimItem {
                path: e.path.clone(),
                is_dir: e.is_dir,
                logical_bytes: e.logical,
                kind: "temp_cache",
                risk: "regenerable",
                reason: e.reason.clone(),
                suggested_command: None,
            });
        }
    }

    // 2) Stale artifacts (logs, installers, crash dumps) strictly outside claimed regenerable dirs
    for cat in &cleanup.categories {
        if !matches!(cat.id, "old_logs" | "old_installers" | "crash_dumps") {
            continue;
        }
        for e in &cat.entries {
            naive_sum = naive_sum.saturating_add(e.logical);
            if claimed_files.contains(&e.idx) || under_any_dir(res, e.idx, &claimed_dirs) {
                continue;
            }
            claimed_files.insert(e.idx);
            summary.stale_artifacts_bytes = summary.stale_artifacts_bytes.saturating_add(e.logical);
            summary.stale_artifacts_items += 1;
            items.push(ReclaimItem {
                path: e.path.clone(),
                is_dir: false,
                logical_bytes: e.logical,
                kind: cat.id,
                risk: "review",
                reason: e.reason.clone(),
                suggested_command: None,
            });
        }
    }

    // 3) Optional BLAKE3 duplicates strictly outside claimed regenerable dirs
    if with_duplicates {
        let dup_filter = FileFilter {
            min_size: Some(1024 * 1024),
            ..Default::default()
        };
        let dups = analysis::find_duplicates(res, &dup_filter, None);
        summary.duplicates_checked = true;
        naive_sum = naive_sum.saturating_add(dups.total_wasted);
        for g in &dups.groups {
            let unclaimed: usize = g
                .files
                .iter()
                .filter(|f| {
                    !claimed_files.contains(&f.idx) && !under_any_dir(res, f.idx, &claimed_dirs)
                })
                .count();
            if unclaimed >= 2 {
                let wasted = g.size.saturating_mul((unclaimed - 1) as u64);
                summary.duplicates_bytes = summary.duplicates_bytes.saturating_add(wasted);
                summary.duplicates_groups += 1;
            }
        }
    }

    // 4) Review-only items (never counted in truly_reclaimable_bytes)
    for cat in &cleanup.categories {
        if cat.id != "large_old_files" {
            continue;
        }
        for e in &cat.entries {
            if claimed_files.contains(&e.idx) || under_any_dir(res, e.idx, &claimed_dirs) {
                continue;
            }
            summary.review_only_bytes = summary.review_only_bytes.saturating_add(e.logical);
            summary.review_only_items += 1;
        }
    }

    summary.truly_reclaimable_bytes = summary
        .regenerable_bytes
        .saturating_add(summary.stale_artifacts_bytes)
        .saturating_add(summary.duplicates_bytes);
    summary.double_count_avoided_bytes = naive_sum.saturating_sub(summary.truly_reclaimable_bytes);

    items.sort_by_key(|i| std::cmp::Reverse(i.logical_bytes));
    items.truncate(10);
    summary.top_items = items;
    summary
}

pub fn reclaim_json(r: &ReclaimSummary) -> Value {
    json!({
        "truly_reclaimable_bytes": r.truly_reclaimable_bytes,
        "double_count_avoided_bytes": r.double_count_avoided_bytes,
        "regenerable_bytes": r.regenerable_bytes,
        "regenerable_items": r.regenerable_items,
        "stale_artifacts_bytes": r.stale_artifacts_bytes,
        "stale_artifacts_items": r.stale_artifacts_items,
        "duplicates_checked": r.duplicates_checked,
        "duplicates_bytes": r.duplicates_bytes,
        "duplicates_groups": r.duplicates_groups,
        "review_only_bytes": r.review_only_bytes,
        "review_only_items": r.review_only_items,
        "top_items": r.top_items.iter().map(|i| json!({
            "path": i.path,
            "type": if i.is_dir { "dir" } else { "file" },
            "kind": i.kind,
            "risk": i.risk,
            "logical_bytes": i.logical_bytes,
            "reason": i.reason,
            "suggested_command": i.suggested_command,
        })).collect::<Vec<_>>(),
    })
}
