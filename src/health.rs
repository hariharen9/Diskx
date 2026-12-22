//! Structural filesystem diagnostics (`diskx health`).
//!
//! Strictly read-only, pure pass over `ScanResult` (zero extra `stat()` calls):
//! - **Tiny-file hotspots**: directories packed with many tiny files (slows backups/Git/MFT)
//! - **Hard-link map**: physical files referenced by multiple directory paths
//! - **Case-collision traps**: sibling entries whose lowercased names collide
//! - **MAX_PATH landmines**: paths approaching/exceeding the legacy 260-char Windows limit

use crate::format::{self, human_count, human_size, Palette};
use crate::model::*;
use serde_json::{json, Value};
use std::collections::HashMap;

#[derive(Clone, Debug)]
pub struct TinyHotspot {
    pub path: String,
    pub direct_files: u64,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub avg_file_bytes: u64,
    pub slack_bytes: u64,
}

#[derive(Clone, Debug)]
pub struct HardLinkGroup {
    pub record: u64,
    pub link_count: usize,
    pub physical_bytes: u64,
    pub apparent_bytes: u64,
    pub paths: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct CaseCollision {
    pub dir: String,
    pub names: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct LongPathEntry {
    pub path: String,
    pub length: usize,
    pub is_dir: bool,
    pub exceeds_max_path: bool,
}

#[derive(Clone, Debug)]
pub struct HealthReport {
    pub target: String,
    pub engine: String,
    pub tiny_hotspots: Vec<TinyHotspot>,
    pub hard_link_groups: Vec<HardLinkGroup>,
    pub hard_link_saved_bytes: u64,
    pub case_collisions: Vec<CaseCollision>,
    pub long_paths: Vec<LongPathEntry>,
    pub long_paths_over_260: u64,
    pub total_slack_bytes: u64,
}

pub fn analyze_health(res: &ScanResult, top: usize) -> HealthReport {
    let limit = top.max(1);
    let mut total_slack_bytes = 0u64;

    // 1) Tiny-file hotspots + case-collision traps (single pass over all dirs)
    let mut tiny_hotspots: Vec<TinyHotspot> = Vec::new();
    let mut case_collisions: Vec<CaseCollision> = Vec::new();

    for (i, e) in res.entries.iter().enumerate() {
        if !e.is_dir() {
            continue;
        }
        let dir_idx = i as u32;
        let mut direct_files = 0u64;
        let mut logical = 0u64;
        let mut allocated = 0u64;
        let mut lower_names: HashMap<String, Vec<String>> = HashMap::new();

        let mut c = e.first_child;
        while c != NONE {
            let ce = &res.entries[c as usize];
            let name = res.name(c);
            lower_names
                .entry(name.to_lowercase())
                .or_default()
                .push(name.to_string());
            if !ce.is_dir() {
                direct_files += 1;
                logical = logical.saturating_add(ce.logical);
                allocated = allocated.saturating_add(ce.allocated);
                if ce.allocated > ce.logical {
                    total_slack_bytes = total_slack_bytes.saturating_add(ce.allocated - ce.logical);
                }
            }
            c = ce.next_sibling;
        }

        if direct_files >= 100 {
            let avg = logical / direct_files;
            if avg <= 16 * 1024 {
                let slack = allocated.saturating_sub(logical);
                tiny_hotspots.push(TinyHotspot {
                    path: if dir_idx == 0 {
                        ".".to_string()
                    } else {
                        res.rel_path(dir_idx)
                    },
                    direct_files,
                    logical_bytes: logical,
                    allocated_bytes: allocated,
                    avg_file_bytes: avg,
                    slack_bytes: slack,
                });
            }
        }

        for (_k, mut names) in lower_names {
            if names.len() >= 2 {
                names.sort();
                names.dedup();
                if names.len() >= 2 {
                    case_collisions.push(CaseCollision {
                        dir: if dir_idx == 0 {
                            ".".to_string()
                        } else {
                            res.rel_path(dir_idx)
                        },
                        names,
                    });
                }
            }
        }
    }

    tiny_hotspots.sort_by_key(|h| std::cmp::Reverse(h.direct_files));
    tiny_hotspots.truncate(limit);
    case_collisions.truncate(limit);

    // 2) Hard-link map (only meaningful when record IDs come from NTFS MFT or duplicates flagged)
    let mut by_record: HashMap<u64, Vec<u32>> = HashMap::new();
    for (idx, e) in res.files() {
        if e.is_link_dup || res.meta.hard_links > 0 {
            by_record.entry(e.record).or_default().push(idx);
        }
    }
    let mut hard_link_groups: Vec<HardLinkGroup> = Vec::new();
    let mut hard_link_saved_bytes = 0u64;
    for (record, idxs) in by_record {
        if idxs.len() < 2 {
            continue;
        }
        let first = &res.entries[idxs[0] as usize];
        let physical = first.allocated.max(first.logical);
        let apparent = physical.saturating_mul(idxs.len() as u64);
        hard_link_saved_bytes =
            hard_link_saved_bytes.saturating_add(apparent.saturating_sub(physical));
        let mut paths: Vec<String> = idxs.iter().map(|&i| res.rel_path(i)).collect();
        paths.sort();
        hard_link_groups.push(HardLinkGroup {
            record,
            link_count: idxs.len(),
            physical_bytes: physical,
            apparent_bytes: apparent,
            paths,
        });
    }
    hard_link_groups.sort_by_key(|g| std::cmp::Reverse(g.apparent_bytes - g.physical_bytes));
    hard_link_groups.truncate(limit);

    // 3) MAX_PATH landmines (>= 240 chars full path)
    let mut long_paths: Vec<LongPathEntry> = Vec::new();
    let mut long_paths_over_260 = 0u64;
    for (i, e) in res.entries.iter().enumerate() {
        if i == 0 {
            continue;
        }
        let abs = res.abs_path(i as u32);
        let s = abs.to_string_lossy();
        let len = s.chars().count();
        if len >= 240 {
            let over = len >= 260;
            if over {
                long_paths_over_260 += 1;
            }
            long_paths.push(LongPathEntry {
                path: res.rel_path(i as u32),
                length: len,
                is_dir: e.is_dir(),
                exceeds_max_path: over,
            });
        }
    }
    long_paths.sort_by_key(|p| std::cmp::Reverse(p.length));
    long_paths.truncate(limit);

    HealthReport {
        target: res.meta.target.clone(),
        engine: res.meta.source.json_name().to_string(),
        tiny_hotspots,
        hard_link_groups,
        hard_link_saved_bytes,
        case_collisions,
        long_paths,
        long_paths_over_260,
        total_slack_bytes,
    }
}

pub fn health_json(rep: &HealthReport) -> Value {
    json!({
        "schema": crate::output::SCHEMA,
        "command": "health",
        "target": rep.target,
        "engine": rep.engine,
        "totals": {
            "tiny_hotspots": rep.tiny_hotspots.len(),
            "hard_link_groups": rep.hard_link_groups.len(),
            "hard_link_saved_bytes": rep.hard_link_saved_bytes,
            "case_collisions": rep.case_collisions.len(),
            "long_paths": rep.long_paths.len(),
            "long_paths_over_260": rep.long_paths_over_260,
            "total_slack_bytes": rep.total_slack_bytes,
        },
        "tiny_hotspots": rep.tiny_hotspots.iter().map(|h| json!({
            "path": h.path,
            "direct_files": h.direct_files,
            "logical_bytes": h.logical_bytes,
            "allocated_bytes": h.allocated_bytes,
            "avg_file_bytes": h.avg_file_bytes,
            "slack_bytes": h.slack_bytes,
        })).collect::<Vec<_>>(),
        "hard_link_groups": rep.hard_link_groups.iter().map(|g| json!({
            "record": g.record,
            "link_count": g.link_count,
            "physical_bytes": g.physical_bytes,
            "apparent_bytes": g.apparent_bytes,
            "paths": g.paths,
        })).collect::<Vec<_>>(),
        "case_collisions": rep.case_collisions.iter().map(|c| json!({
            "dir": c.dir,
            "names": c.names,
        })).collect::<Vec<_>>(),
        "long_paths": rep.long_paths.iter().map(|p| json!({
            "path": p.path,
            "length": p.length,
            "type": if p.is_dir { "dir" } else { "file" },
            "exceeds_max_path": p.exceeds_max_path,
        })).collect::<Vec<_>>(),
    })
}

pub fn print_health(rep: &HealthReport, pal: &Palette) {
    let w = format::term_width().saturating_sub(4);
    println!();
    println!("  {}", pal.header("DiskX  ·  STRUCTURAL HEALTH"));
    println!("  {}", pal.gray(&"─".repeat(w)));

    println!(
        "  {}  slack {}  ·  tiny hotspots {}  ·  hard-link groups {} ({} saved)  ·  case collisions {}  ·  long paths {} ({} >= 260)",
        pal.gray("Summary"),
        human_size(rep.total_slack_bytes),
        rep.tiny_hotspots.len(),
        rep.hard_link_groups.len(),
        human_size(rep.hard_link_saved_bytes),
        rep.case_collisions.len(),
        rep.long_paths.len(),
        rep.long_paths_over_260
    );

    if !rep.tiny_hotspots.is_empty() {
        println!();
        println!(
            "  {}",
            pal.header("Tiny-file hotspots (>= 100 direct files, avg <= 16 KB)")
        );
        for h in &rep.tiny_hotspots {
            println!(
                "    {}  avg {}  slack {}  {}",
                pal.yellow(&format::pad(
                    &format!("{} files", human_count(h.direct_files)),
                    14,
                    true
                )),
                format::pad(&human_size(h.avg_file_bytes), 9, true),
                format::pad(&human_size(h.slack_bytes), 9, true),
                format::truncate(&h.path, w.saturating_sub(46))
            );
        }
    }

    if !rep.hard_link_groups.is_empty() {
        println!();
        println!("  {}", pal.header("Hard-link groups"));
        for g in &rep.hard_link_groups {
            println!(
                "    {}  {} links  (apparent {})",
                pal.cyan(&format::pad(&human_size(g.physical_bytes), 10, true)),
                g.link_count,
                human_size(g.apparent_bytes)
            );
            for p in g.paths.iter().take(4) {
                println!("      {}", pal.gray(p));
            }
        }
    }

    if !rep.case_collisions.is_empty() {
        println!();
        println!("  {}", pal.header("Case-collision traps"));
        for c in &rep.case_collisions {
            println!("    {}  {}", pal.yellow(&c.dir), c.names.join("  vs  "));
        }
    }

    if !rep.long_paths.is_empty() {
        println!();
        println!("  {}", pal.header("Long paths (>= 240 chars)"));
        for p in &rep.long_paths {
            let len_s = format!("{} ch", p.length);
            println!(
                "    {}  {}",
                if p.exceeds_max_path {
                    pal.yellow(&format::pad(&len_s, 8, true))
                } else {
                    format::pad(&len_s, 8, true)
                },
                format::truncate(&p.path, w.saturating_sub(14))
            );
        }
    }

    if rep.tiny_hotspots.is_empty()
        && rep.hard_link_groups.is_empty()
        && rep.case_collisions.is_empty()
        && rep.long_paths.is_empty()
    {
        println!();
        println!("  {}", pal.green("No structural anomalies detected."));
    }
    println!();
}
