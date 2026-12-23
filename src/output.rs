//! Human-readable reports, JSON and CSV output.

use crate::analysis::*;
use crate::format::*;
use crate::model::*;
use crate::util::FileFilter;
use serde_json::{Value, json};
use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::Path;

pub const SCHEMA: &str = "diskx/v1";

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn paint(pal: &Palette, code: &str, s: &str) -> String {
    if pal.enabled && !code.is_empty() {
        format!("\x1b[{}m{}\x1b[0m", code, s)
    } else {
        s.to_string()
    }
}

pub struct TableCol {
    pub title: &'static str,
    pub right: bool,
    pub color: &'static str,
}

fn print_table(pal: &Palette, cols: &[TableCol], rows: &[Vec<String>]) {
    let mut widths: Vec<usize> = cols.iter().map(|c| display_width(c.title)).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if i < widths.len() {
                widths[i] = widths[i].max(display_width(cell));
            }
        }
    }
    let indent = "  ";
    let mut header = String::from(indent);
    for (i, c) in cols.iter().enumerate() {
        header.push_str(&pad(c.title, widths[i], c.right));
        if i + 1 < cols.len() {
            header.push_str("  ");
        }
    }
    println!("{}", paint(pal, "1;36", &header));
    let total_w: usize = widths.iter().sum::<usize>() + 2 * cols.len().saturating_sub(1);
    println!(
        "{}{}",
        indent,
        paint(
            pal,
            "2",
            &"─".repeat(total_w.min(term_width().saturating_sub(4)))
        )
    );
    for row in rows {
        let mut line = String::from(indent);
        for (i, c) in cols.iter().enumerate() {
            let cell = row.get(i).map(|s| s.as_str()).unwrap_or("");
            line.push_str(&paint(pal, c.color, &pad(cell, widths[i], c.right)));
            if i + 1 < cols.len() {
                line.push_str("  ");
            }
        }
        println!("{}", line);
    }
}

fn section(pal: &Palette, title: &str) {
    println!();
    println!("  {}", pal.header(title));
}

// ---------------------------------------------------------------------------
// JSON helpers
// ---------------------------------------------------------------------------

pub fn meta_json(res: &ScanResult) -> Value {
    let m = &res.meta;
    json!({
        "target": m.target,
        "is_volume": m.is_volume,
        "engine": m.source.json_name(),
        "engine_label": m.source.label(),
        "duration_ms": m.duration_ms,
        "volume": {
            "name": m.volume,
            "serial": m.volume_serial,
            "filesystem": m.filesystem,
            "total_bytes": m.total_bytes,
            "free_bytes": m.free_bytes,
            "bytes_per_cluster": m.bytes_per_cluster,
            "bytes_per_sector": m.bytes_per_sector,
        },
        "cache": {
            "used": m.cache_used,
            "age_seconds": m.cache_age_secs,
        },
        "excludes": m.excludes,
        "warnings": m.warnings,
    })
}

/// JSON representation of the active file-level filters.
pub fn filter_json(f: &FileFilter) -> Value {
    json!({
        "name_glob": f.name_glob,
        "extensions": f.extensions,
        "min_size_bytes": f.min_size,
        "max_size_bytes": f.max_size,
        "older_than_days": f.older_than_days,
        "newer_than_days": f.newer_than_days,
    })
}

fn file_json(res: &ScanResult, row: &FileRow) -> Value {
    let abs = res.abs_path(row.idx);
    json!({
        "name": row.name,
        "path": row.path,
        "absolute_path": abs.to_string_lossy(),
        "logical_bytes": row.logical,
        "allocated_bytes": row.allocated,
        "modified": format_filetime(row.modified),
        "modified_unix": filetime_to_unix(row.modified),
        "extension": row.ext,
    })
}

fn dir_json(res: &ScanResult, row: &DirRow) -> Value {
    let total = res.total_logical().max(1);
    json!({
        "name": row.name,
        "path": row.path,
        "depth": row.depth,
        "logical_bytes": row.logical,
        "allocated_bytes": row.allocated,
        "files": row.files,
        "directories": row.dirs,
        "percent_of_total": round2(pct(row.logical, total)),
    })
}

fn ext_json(res: &ScanResult, row: &ExtRow) -> Value {
    let total = res.total_logical().max(1);
    json!({
        "extension": row.ext,
        "files": row.files,
        "logical_bytes": row.logical,
        "allocated_bytes": row.allocated,
        "percent_of_total": round2(pct(row.logical, total)),
    })
}

// ---------------------------------------------------------------------------
// Summary
// ---------------------------------------------------------------------------

pub fn summary_json(res: &ScanResult, top: usize, filter: &FileFilter, sort: SortKey) -> Value {
    let dirs = largest_dirs(res, top, sort, Some(1));
    let files = largest_files(res, top, sort, filter);
    let exts = extension_stats(res, filter);
    let mut j = json!({
        "schema": SCHEMA,
        "command": "scan",
        "meta": meta_json(res),
        "filter": filter.name_glob,
        "filters": filter_json(filter),
        "sort": format!("{:?}", sort).to_lowercase(),
        "sizes": {
            "logical_bytes": res.total_logical(),
            "allocated_bytes": res.total_allocated(),
            "unique_allocated_bytes": res.unique_allocated,
            "allocated_estimated": res.meta.allocated_estimated,
        },
        "counts": {
            "files": res.file_count(),
            "unique_files": res.unique_files,
            "directories": res.dir_count(),
            "hard_links": res.meta.hard_links,
            "reparse_points": res.meta.reparse_points,
            "errors": res.meta.skipped_errors,
        },
        "largest_directories": dirs.iter().map(|d| dir_json(res, d)).collect::<Vec<_>>(),
        "largest_files": files.iter().map(|f| file_json(res, f)).collect::<Vec<_>>(),
        "extensions": exts.iter().take(top).map(|e| ext_json(res, e)).collect::<Vec<_>>(),
    });
    if filter.active() {
        let (fc, fl, fa) = filtered_totals(res, filter);
        j["filtered"] = json!({
            "pattern": filter.name_glob,
            "filters": filter_json(filter),
            "files": fc,
            "logical_bytes": fl,
            "allocated_bytes": fa,
        });
    }
    j
}

pub fn print_summary(
    res: &ScanResult,
    pal: &Palette,
    top: usize,
    filter: &FileFilter,
    sort: SortKey,
    show_treemap: bool,
) {
    let m = &res.meta;
    let w = term_width();
    println!();
    println!("  {}", pal.header("DiskX  ·  FILESYSTEM ANALYSIS"));
    println!("  {}", pal.gray(&"─".repeat(w.saturating_sub(4))));

    let kv = |label: &str, value: String| {
        println!("  {}  {}", pal.gray(&pad(label, 15, false)), value);
    };
    kv("Path", pal.bold(&m.target));
    let engine_detail = match m.source {
        ScanSource::NtfsMft => "direct $MFT parse · logical + allocated sizes".to_string(),
        ScanSource::Portable => {
            if m.allocated_estimated {
                "recursive scan · allocated sizes estimated".to_string()
            } else {
                "recursive scan".to_string()
            }
        }
        ScanSource::Cache => format!(
            "validated cache hit · age {}",
            m.cache_age_secs
                .map(|s| format!("{}s", s))
                .unwrap_or_else(|| "?".into())
        ),
    };
    kv(
        "Engine",
        format!(
            "{}  {}",
            pal.cyan(m.source.label()),
            pal.gray(&engine_detail)
        ),
    );
    if m.total_bytes > 0 {
        let used = m.total_bytes.saturating_sub(m.free_bytes);
        kv(
            "Volume",
            format!(
                "{}  {}  ·  {} used / {} total  ·  {} free",
                pal.bold(&m.volume),
                m.filesystem,
                human_size(used),
                human_size(m.total_bytes),
                human_size(m.free_bytes)
            ),
        );
    }
    kv(
        "Total size",
        format!(
            "{}  {}",
            pal.green(&human_size(res.total_logical())),
            pal.gray("logical")
        ),
    );
    let alloc_note = if m.allocated_estimated {
        pal.yellow("  (estimated)")
    } else {
        String::new()
    };
    let alloc_str = if res.unique_allocated != res.total_allocated() {
        format!(
            "{} unique  ·  {} apparent (hard links){}",
            human_size(res.unique_allocated),
            human_size(res.total_allocated()),
            alloc_note
        )
    } else {
        format!("{}{}", human_size(res.total_allocated()), alloc_note)
    };
    kv("Allocated", pal.green(&alloc_str));
    let files_str = if res.unique_files != res.file_count() {
        format!(
            "{}  ({} unique, {} hard link entries)",
            human_count(res.file_count()),
            human_count(res.unique_files),
            human_count(res.meta.hard_links)
        )
    } else {
        human_count(res.file_count())
    };
    kv(
        "Files",
        format!(
            "{}    {}  {}",
            files_str,
            pal.gray("Directories"),
            human_count(res.dir_count())
        ),
    );
    let secs = m.duration_ms as f64 / 1000.0;
    let rate = if secs > 0.0 {
        format!(
            "  ·  {} files/s",
            human_count((res.file_count() as f64 / secs) as u64)
        )
    } else {
        String::new()
    };
    kv(
        "Scan time",
        format!("{}{}", format_duration_ms(m.duration_ms), pal.gray(&rate)),
    );
    let mut notes: Vec<String> = Vec::new();
    if m.hard_links > 0 {
        notes.push(format!("{} hard links", human_count(m.hard_links)));
    }
    if m.reparse_points > 0 {
        notes.push(format!("{} reparse points", human_count(m.reparse_points)));
    }
    if m.skipped_errors > 0 {
        notes.push(format!(
            "{} unreadable entries",
            human_count(m.skipped_errors)
        ));
    }
    if !notes.is_empty() {
        kv("Notes", notes.join("  ·  "));
    }
    for wmsg in &m.warnings {
        println!("  {} {}", pal.yellow("!"), pal.yellow(wmsg));
    }
    if filter.active() {
        let (fc, fl, fa) = filtered_totals(res, filter);
        println!(
            "  {} {} matches {} files, {} logical, {} allocated (file listings filtered; totals above are full scan)",
            pal.yellow("Filters:"),
            filter.describe().join(" · "),
            human_count(fc),
            human_size(fl),
            human_size(fa)
        );
    }
    if !res.meta.excludes.is_empty() {
        println!(
            "  {} excluded entries matching: {}",
            pal.yellow("Excludes:"),
            res.meta.excludes.join(", ")
        );
    }
    println!("  {}", pal.gray(&"─".repeat(w.saturating_sub(4))));

    if show_treemap {
        crate::treemap::print_treemap(res, pal, w);
    }

    // Largest directories (depth 1)
    let dirs = largest_dirs(res, top, sort, Some(1));
    section(pal, "LARGEST DIRECTORIES");
    if dirs.is_empty() {
        println!("  {}", pal.gray("(no subdirectories)"));
    } else {
        let total = res.total_logical().max(1);
        let bar_w = 18usize.min(w / 5);
        let rows: Vec<Vec<String>> = dirs
            .iter()
            .map(|d| {
                let p = pct(d.logical, total);
                vec![
                    truncate(&d.name, 34),
                    human_size(d.logical),
                    format!("{:>5.1}%", p),
                    make_bar(d.logical, total, bar_w),
                    human_count(d.files as u64),
                ]
            })
            .collect();
        print_table(
            pal,
            &[
                TableCol {
                    title: "DIRECTORY",
                    right: false,
                    color: "36",
                },
                TableCol {
                    title: "SIZE",
                    right: true,
                    color: "32",
                },
                TableCol {
                    title: "SHARE",
                    right: true,
                    color: "0",
                },
                TableCol {
                    title: "",
                    right: false,
                    color: "33",
                },
                TableCol {
                    title: "FILES",
                    right: true,
                    color: "0",
                },
            ],
            &rows,
        );
    }

    // Largest files
    let files = largest_files(res, top, sort, filter);
    section(pal, "LARGEST FILES");
    if files.is_empty() {
        println!("  {}", pal.gray("(no files)"));
    } else {
        let name_w = w.saturating_sub(58).clamp(20, 70);
        let rows: Vec<Vec<String>> = files
            .iter()
            .map(|f| {
                let path = if f.path.is_empty() {
                    f.name.clone()
                } else {
                    f.path.clone()
                };
                vec![
                    human_size(f.logical),
                    human_size(f.allocated),
                    format_filetime(f.modified),
                    truncate(&path, name_w),
                ]
            })
            .collect();
        print_table(
            pal,
            &[
                TableCol {
                    title: "SIZE",
                    right: true,
                    color: "32",
                },
                TableCol {
                    title: "ALLOCATED",
                    right: true,
                    color: "0",
                },
                TableCol {
                    title: "MODIFIED (UTC)",
                    right: false,
                    color: "2",
                },
                TableCol {
                    title: "PATH",
                    right: false,
                    color: "36",
                },
            ],
            &rows,
        );
    }

    // Extensions
    let exts = extension_stats(res, filter);
    section(pal, "EXTENSIONS");
    if exts.is_empty() {
        println!("  {}", pal.gray("(no files)"));
    } else {
        let total = res.total_logical().max(1);
        let bar_w = 18usize.min(w / 5);
        let rows: Vec<Vec<String>> = exts
            .iter()
            .take(top.min(12))
            .map(|e| {
                let p = pct(e.logical, total);
                vec![
                    e.ext.clone(),
                    human_count(e.files),
                    human_size(e.logical),
                    format!("{:>5.1}%", p),
                    make_bar(e.logical, total, bar_w),
                ]
            })
            .collect();
        print_table(
            pal,
            &[
                TableCol {
                    title: "EXTENSION",
                    right: false,
                    color: "36",
                },
                TableCol {
                    title: "FILES",
                    right: true,
                    color: "0",
                },
                TableCol {
                    title: "SIZE",
                    right: true,
                    color: "32",
                },
                TableCol {
                    title: "SHARE",
                    right: true,
                    color: "0",
                },
                TableCol {
                    title: "",
                    right: false,
                    color: "33",
                },
            ],
            &rows,
        );
        if exts.len() > 12 {
            println!(
                "  {}",
                pal.gray(&format!("… and {} more extensions", exts.len() - 12))
            );
        }
    }
    println!();
    println!(
        "  {}",
        pal.gray("Explore interactively: diskx explore  ·  More commands: diskx --help")
    );
    println!();
}

// ---------------------------------------------------------------------------
// largest
// ---------------------------------------------------------------------------

pub fn largest_json(
    res: &ScanResult,
    rows: &[FileRow],
    sort: SortKey,
    filter: &FileFilter,
) -> Value {
    json!({
        "schema": SCHEMA,
        "command": "largest",
        "meta": meta_json(res),
        "sort": format!("{:?}", sort).to_lowercase(),
        "filter": filter.name_glob,
        "filters": filter_json(filter),
        "files": rows.iter().map(|f| file_json(res, f)).collect::<Vec<_>>(),
    })
}

pub fn print_largest(res: &ScanResult, pal: &Palette, rows: &[FileRow], sort: SortKey) {
    let w = term_width();
    println!();
    println!(
        "  {}  {}",
        pal.header("LARGEST FILES"),
        pal.gray(&format!(
            "· {} · {}",
            res.meta.target,
            format!("{:?}", sort).to_lowercase()
        ))
    );
    println!("  {}", pal.gray(&"─".repeat(w.saturating_sub(4))));
    if rows.is_empty() {
        println!("  {}", pal.gray("(no matching files)"));
        return;
    }
    let name_w = w.saturating_sub(62).clamp(20, 70);
    let table: Vec<Vec<String>> = rows
        .iter()
        .enumerate()
        .map(|(i, f)| {
            let path = if f.path.is_empty() {
                f.name.clone()
            } else {
                f.path.clone()
            };
            vec![
                format!("{}", i + 1),
                human_size(f.logical),
                human_size(f.allocated),
                format_filetime(f.modified),
                truncate(&path, name_w),
            ]
        })
        .collect();
    print_table(
        pal,
        &[
            TableCol {
                title: "#",
                right: true,
                color: "2",
            },
            TableCol {
                title: "SIZE",
                right: true,
                color: "32",
            },
            TableCol {
                title: "ALLOCATED",
                right: true,
                color: "0",
            },
            TableCol {
                title: "MODIFIED (UTC)",
                right: false,
                color: "2",
            },
            TableCol {
                title: "PATH",
                right: false,
                color: "36",
            },
        ],
        &table,
    );
    let sum: u64 = rows.iter().map(|r| r.logical).sum();
    println!();
    println!(
        "  {}",
        pal.gray(&format!(
            "{} files shown · {} logical total ({} of scan)",
            rows.len(),
            human_size(sum),
            format_args!("{:.1}%", pct(sum, res.total_logical().max(1)))
        ))
    );
    println!();
}

// ---------------------------------------------------------------------------
// folders
// ---------------------------------------------------------------------------

pub fn folders_json(
    res: &ScanResult,
    rows: &[DirRow],
    depth: Option<usize>,
    sort: SortKey,
) -> Value {
    json!({
        "schema": SCHEMA,
        "command": "folders",
        "meta": meta_json(res),
        "depth": depth,
        "sort": format!("{:?}", sort).to_lowercase(),
        "directories": rows.iter().map(|d| dir_json(res, d)).collect::<Vec<_>>(),
    })
}

pub fn print_folders(
    res: &ScanResult,
    pal: &Palette,
    rows: &[DirRow],
    depth: Option<usize>,
    sort: SortKey,
) {
    let w = term_width();
    println!();
    let subtitle = match depth {
        Some(d) => format!("· depth ≤ {} · {}", d, format!("{:?}", sort).to_lowercase()),
        None => format!("· all depths · {}", format!("{:?}", sort).to_lowercase()),
    };
    println!(
        "  {}  {}",
        pal.header("LARGEST DIRECTORIES"),
        pal.gray(&format!("· {} {}", res.meta.target, subtitle))
    );
    println!("  {}", pal.gray(&"─".repeat(w.saturating_sub(4))));
    if rows.is_empty() {
        println!("  {}", pal.gray("(no directories)"));
        return;
    }
    let total = res.total_logical().max(1);
    let bar_w = 16usize.min(w / 6);
    let name_w = w.saturating_sub(66).clamp(24, 80);
    let table: Vec<Vec<String>> = rows
        .iter()
        .enumerate()
        .map(|(i, d)| {
            let p = pct(d.logical, total);
            vec![
                format!("{}", i + 1),
                human_size(d.logical),
                human_size(d.allocated),
                format!("{:>5.1}%", p),
                make_bar(d.logical, total, bar_w),
                human_count(d.files as u64),
                truncate(&d.path, name_w),
            ]
        })
        .collect();
    print_table(
        pal,
        &[
            TableCol {
                title: "#",
                right: true,
                color: "2",
            },
            TableCol {
                title: "SIZE",
                right: true,
                color: "32",
            },
            TableCol {
                title: "ALLOCATED",
                right: true,
                color: "0",
            },
            TableCol {
                title: "SHARE",
                right: true,
                color: "0",
            },
            TableCol {
                title: "",
                right: false,
                color: "33",
            },
            TableCol {
                title: "FILES",
                right: true,
                color: "0",
            },
            TableCol {
                title: "PATH",
                right: false,
                color: "36",
            },
        ],
        &table,
    );
    println!();
}

// ---------------------------------------------------------------------------
// extensions
// ---------------------------------------------------------------------------

pub fn extensions_json(res: &ScanResult, rows: &[ExtRow], filter: &FileFilter) -> Value {
    json!({
        "schema": SCHEMA,
        "command": "extensions",
        "meta": meta_json(res),
        "filter": filter.name_glob,
        "filters": filter_json(filter),
        "extensions": rows.iter().map(|e| ext_json(res, e)).collect::<Vec<_>>(),
    })
}

pub fn print_extensions(res: &ScanResult, pal: &Palette, rows: &[ExtRow], filter: &FileFilter) {
    let w = term_width();
    println!();
    println!(
        "  {}  {}",
        pal.header("EXTENSION BREAKDOWN"),
        pal.gray(&format!("· {}", res.meta.target))
    );
    if filter.active() {
        println!(
            "  {} {}",
            pal.yellow("Filters:"),
            filter.describe().join(" · ")
        );
    }
    println!("  {}", pal.gray(&"─".repeat(w.saturating_sub(4))));
    if rows.is_empty() {
        println!("  {}", pal.gray("(no matching files)"));
        return;
    }
    let total = res.total_logical().max(1);
    let bar_w = 20usize.min(w / 5);
    let table: Vec<Vec<String>> = rows
        .iter()
        .map(|e| {
            let p = pct(e.logical, total);
            vec![
                e.ext.clone(),
                human_count(e.files),
                human_size(e.logical),
                human_size(e.allocated),
                format!("{:>5.1}%", p),
                make_bar(e.logical, total, bar_w),
            ]
        })
        .collect();
    print_table(
        pal,
        &[
            TableCol {
                title: "EXTENSION",
                right: false,
                color: "36",
            },
            TableCol {
                title: "FILES",
                right: true,
                color: "0",
            },
            TableCol {
                title: "SIZE",
                right: true,
                color: "32",
            },
            TableCol {
                title: "ALLOCATED",
                right: true,
                color: "0",
            },
            TableCol {
                title: "SHARE",
                right: true,
                color: "0",
            },
            TableCol {
                title: "",
                right: false,
                color: "33",
            },
        ],
        &table,
    );
    println!();
}

// ---------------------------------------------------------------------------
// duplicates
// ---------------------------------------------------------------------------

pub fn duplicates_json(res: &ScanResult, rep: &DupReport, filter: &FileFilter) -> Value {
    json!({
        "schema": SCHEMA,
        "command": "duplicates",
        "meta": meta_json(res),
        "min_size": filter.min_size.unwrap_or(1),
        "filter": filter.name_glob,
        "filters": filter_json(filter),
        "totals": {
            "groups": rep.groups.len(),
            "duplicate_files": rep.total_duplicate_files,
            "wasted_bytes": rep.total_wasted,
            "candidate_files": rep.candidate_files,
            "hashed_files": rep.hashed_files,
            "read_errors": rep.errors,
            "hardlinks_skipped": rep.hardlinks_skipped,
        },
        "groups": rep.groups.iter().map(|g| json!({
            "size": g.size,
            "hash": g.hash,
            "wasted_bytes": g.size * (g.files.len() as u64 - 1),
            "files": g.files.iter().map(|f| json!({
                "name": f.name,
                "path": f.path,
                "absolute_path": res.abs_path(f.idx).to_string_lossy(),
                "modified": format_filetime(f.modified),
                "modified_unix": filetime_to_unix(f.modified),
            })).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
    })
}

pub fn print_duplicates(res: &ScanResult, pal: &Palette, rep: &DupReport, show_groups: usize) {
    let w = term_width();
    println!();
    println!(
        "  {}  {}",
        pal.header("DUPLICATE FILES"),
        pal.gray(&format!("· {}", res.meta.target))
    );
    println!("  {}", pal.gray(&"─".repeat(w.saturating_sub(4))));
    if rep.groups.is_empty() {
        println!("  {}", pal.gray("No duplicate files found."));
        println!(
            "  {}",
            pal.gray(&format!(
                "candidates compared: {} · fully hashed: {} · read errors: {}",
                human_count(rep.candidate_files),
                human_count(rep.hashed_files),
                human_count(rep.errors)
            ))
        );
        println!();
        return;
    }
    println!(
        "  {} duplicate groups  ·  {} redundant files  ·  {} reclaimable",
        pal.bold(&human_count(rep.groups.len() as u64)),
        pal.bold(&human_count(rep.total_duplicate_files)),
        pal.green(&human_size(rep.total_wasted))
    );
    println!(
        "  {}",
        pal.gray(&format!(
            "candidates compared: {} · fully hashed: {} · read errors: {} · hard-link entries skipped: {}",
            human_count(rep.candidate_files),
            human_count(rep.hashed_files),
            human_count(rep.errors),
            human_count(rep.hardlinks_skipped)
        ))
    );
    let name_w = w.saturating_sub(12).clamp(30, 120);
    for (gi, g) in rep.groups.iter().take(show_groups).enumerate() {
        println!();
        println!(
            "  {} {}  {}  {}  {}",
            pal.header(&format!("Group {}", gi + 1)),
            pal.gray("·"),
            pal.bold(&human_size(g.size)),
            pal.gray("each ·"),
            pal.yellow(&format!(
                "{} reclaimable",
                human_size(g.size * (g.files.len() as u64 - 1))
            ))
        );
        println!(
            "  {}",
            pal.gray(&format!(
                "blake3 {}  ·  {} copies",
                &g.hash[..16.min(g.hash.len())],
                g.files.len()
            ))
        );
        for f in &g.files {
            let path = if f.path.is_empty() { &f.name } else { &f.path };
            println!(
                "    {}  {}  {}",
                pal.gray(&format_filetime(f.modified)),
                pal.green(&human_size(g.size)),
                pal.cyan(&truncate(path, name_w))
            );
        }
    }
    if rep.groups.len() > show_groups {
        println!();
        println!(
            "  {}",
            pal.gray(&format!(
                "… and {} more groups (use --top N to show more, --json for all)",
                rep.groups.len() - show_groups
            ))
        );
    }
    println!();
}

// ---------------------------------------------------------------------------
// empty
// ---------------------------------------------------------------------------

pub fn empty_json(res: &ScanResult, rep: &EmptyReport, filter: &FileFilter) -> Value {
    json!({
        "schema": SCHEMA,
        "command": "empty",
        "meta": meta_json(res),
        "filters": filter_json(filter),
        "totals": {
            "empty_files": rep.empty_files_total,
            "empty_directories": rep.empty_dirs_total,
            "leaf_empty_directories": rep.leaf_empty_dirs_total,
        },
        "empty_files": rep.empty_files.iter().map(|f| file_json(res, f)).collect::<Vec<_>>(),
        "empty_directories": rep.empty_dirs.iter().map(|d| dir_json(res, d)).collect::<Vec<_>>(),
        "leaf_empty_directories": rep.leaf_empty_dirs.iter().map(|d| dir_json(res, d)).collect::<Vec<_>>(),
    })
}

pub fn print_empty(res: &ScanResult, pal: &Palette, rep: &EmptyReport, limit: usize) {
    let w = term_width();
    println!();
    println!(
        "  {}  {}",
        pal.header("EMPTY FILES & DIRECTORIES"),
        pal.gray(&format!("· {}", res.meta.target))
    );
    println!("  {}", pal.gray(&"─".repeat(w.saturating_sub(4))));
    println!(
        "  {} empty files  ·  {} empty directories ({} with no children at all)",
        pal.bold(&human_count(rep.empty_files_total)),
        pal.bold(&human_count(rep.empty_dirs_total)),
        pal.bold(&human_count(rep.leaf_empty_dirs_total))
    );
    section(pal, "EMPTY FILES");
    if rep.empty_files.is_empty() {
        println!("  {}", pal.gray("(none)"));
    } else {
        let path_w = w.saturating_sub(30).clamp(30, 120);
        let table: Vec<Vec<String>> = rep
            .empty_files
            .iter()
            .take(limit)
            .map(|f| {
                let path = if f.path.is_empty() {
                    f.name.clone()
                } else {
                    f.path.clone()
                };
                vec![format_filetime(f.modified), truncate(&path, path_w)]
            })
            .collect();
        print_table(
            pal,
            &[
                TableCol {
                    title: "MODIFIED (UTC)",
                    right: false,
                    color: "2",
                },
                TableCol {
                    title: "PATH",
                    right: false,
                    color: "36",
                },
            ],
            &table,
        );
        if rep.empty_files.len() > limit {
            println!(
                "  {}",
                pal.gray(&format!("… and {} more", rep.empty_files.len() - limit))
            );
        }
    }
    section(pal, "EMPTY DIRECTORIES (subtree contains no files)");
    if rep.empty_dirs.is_empty() {
        println!("  {}", pal.gray("(none)"));
    } else {
        let path_w = w.saturating_sub(40).clamp(30, 120);
        let table: Vec<Vec<String>> = rep
            .empty_dirs
            .iter()
            .take(limit)
            .map(|d| {
                let leaf = res.entries[d.idx as usize].first_child == NONE;
                vec![
                    if leaf {
                        "leaf".to_string()
                    } else {
                        "nested".to_string()
                    },
                    format!("{}", d.depth),
                    truncate(&d.path, path_w),
                ]
            })
            .collect();
        print_table(
            pal,
            &[
                TableCol {
                    title: "KIND",
                    right: false,
                    color: "33",
                },
                TableCol {
                    title: "DEPTH",
                    right: true,
                    color: "2",
                },
                TableCol {
                    title: "PATH",
                    right: false,
                    color: "36",
                },
            ],
            &table,
        );
        if rep.empty_dirs.len() > limit {
            println!(
                "  {}",
                pal.gray(&format!("… and {} more", rep.empty_dirs.len() - limit))
            );
        }
    }
    println!();
}

// ---------------------------------------------------------------------------
// insights
// ---------------------------------------------------------------------------

pub fn insights_json(res: &ScanResult, ins: &Insights) -> Value {
    json!({
        "schema": SCHEMA,
        "command": "insights",
        "meta": meta_json(res),
        "largest_directory": ins.largest_dir.as_ref().map(|d| dir_json(res, d)),
        "large_files": {
            "threshold_bytes": 100 * 1024 * 1024,
            "count": ins.large_files_count,
            "logical_bytes": ins.large_files_logical,
            "top": ins.large_files.iter().map(|f| file_json(res, f)).collect::<Vec<_>>(),
        },
        "old_files": {
            "older_than_days": 365,
            "count": ins.old_files_count,
            "logical_bytes": ins.old_files_logical,
            "top": ins.old_files_top.iter().map(|f| file_json(res, f)).collect::<Vec<_>>(),
        },
        "recent_files": {
            "newer_than_days": 30,
            "count": ins.recent_files_count,
            "logical_bytes": ins.recent_files_logical,
        },
        "cold_files": {
            "older_than_days": 730,
            "count": ins.cold_files_count,
            "logical_bytes": ins.cold_files_logical,
            "top": ins.cold_files_top.iter().map(|f| file_json(res, f)).collect::<Vec<_>>(),
        },
        "size_anomalies": {
            "cloud_placeholders": {
                "count": ins.size_anomalies.cloud_count,
                "logical_bytes": ins.size_anomalies.cloud_logical_bytes,
                "allocated_bytes": ins.size_anomalies.cloud_allocated_bytes,
                "top": ins.size_anomalies.cloud_top.iter().map(|f| file_json(res, f)).collect::<Vec<_>>(),
            },
            "sparse_or_compressed": {
                "count": ins.size_anomalies.sparse_or_compressed_count,
                "logical_bytes": ins.size_anomalies.sparse_or_compressed_logical_bytes,
                "allocated_bytes": ins.size_anomalies.sparse_or_compressed_allocated_bytes,
                "saved_bytes": ins.size_anomalies.sparse_or_compressed_logical_bytes.saturating_sub(ins.size_anomalies.sparse_or_compressed_allocated_bytes),
                "top": ins.size_anomalies.sparse_or_compressed_top.iter().map(|f| file_json(res, f)).collect::<Vec<_>>(),
            },
        },
        "temp_and_cache_directories": {
            "count": ins.temp_dirs_total,
            "top": ins.temp_dirs.iter().map(|d| dir_json(res, d)).collect::<Vec<_>>(),
        },
        "size_distribution": ins.buckets.iter().map(|b| json!({
            "bucket": b.label, "files": b.files, "logical_bytes": b.logical
        })).collect::<Vec<_>>(),
        "age_distribution": ins.age_buckets.iter().map(|b| json!({
            "bucket": b.label, "files": b.files, "logical_bytes": b.logical
        })).collect::<Vec<_>>(),
        "extension_count": ins.extension_count,
    })
}

pub fn print_insights(res: &ScanResult, pal: &Palette, ins: &Insights) {
    let w = term_width();
    println!();
    println!(
        "  {}  {}",
        pal.header("STORAGE INSIGHTS"),
        pal.gray(&format!("· {}", res.meta.target))
    );
    println!("  {}", pal.gray(&"─".repeat(w.saturating_sub(4))));
    if let Some(d) = &ins.largest_dir {
        println!(
            "  {}  {}  {}",
            pal.gray("Largest directory:"),
            pal.green(&human_size(d.logical)),
            pal.cyan(&truncate(&d.path, w.saturating_sub(40)))
        );
    }
    println!(
        "  {}  {} across {} files  ·  {}",
        pal.gray("Large files (≥ 100 MB):"),
        pal.green(&human_size(ins.large_files_logical)),
        human_count(ins.large_files_count),
        pal.gray(&format!("{} distinct extensions", ins.extension_count))
    );
    println!(
        "  {}  {} across {} files  ·  recent (<30d): {} across {} files",
        pal.gray("Old files (> 1 year):"),
        pal.green(&human_size(ins.old_files_logical)),
        human_count(ins.old_files_count),
        human_size(ins.recent_files_logical),
        human_count(ins.recent_files_count)
    );
    println!(
        "  {}  {} across {} files",
        pal.gray("Cold files (> 2 years):"),
        pal.green(&human_size(ins.cold_files_logical)),
        human_count(ins.cold_files_count)
    );
    let sa = &ins.size_anomalies;
    if sa.cloud_count > 0 {
        println!(
            "  {}  {} files · {} logical vs {} on disk",
            pal.yellow("Cloud placeholders:"),
            human_count(sa.cloud_count),
            human_size(sa.cloud_logical_bytes),
            human_size(sa.cloud_allocated_bytes)
        );
    }
    if sa.sparse_or_compressed_count > 0 {
        println!(
            "  {}  {} files · {} logical vs {} on disk (saves {})",
            pal.cyan("Sparse / compressed:"),
            human_count(sa.sparse_or_compressed_count),
            human_size(sa.sparse_or_compressed_logical_bytes),
            human_size(sa.sparse_or_compressed_allocated_bytes),
            human_size(
                sa.sparse_or_compressed_logical_bytes
                    .saturating_sub(sa.sparse_or_compressed_allocated_bytes)
            )
        );
    }

    section(pal, "SIZE DISTRIBUTION");
    let total = res.total_logical().max(1);
    let bar_w = 22usize.min(w / 5);
    let rows: Vec<Vec<String>> = ins
        .buckets
        .iter()
        .map(|b| {
            vec![
                b.label.clone(),
                human_count(b.files),
                human_size(b.logical),
                format!("{:>5.1}%", pct(b.logical, total)),
                make_bar(b.logical, total, bar_w),
            ]
        })
        .collect();
    print_table(
        pal,
        &[
            TableCol {
                title: "BUCKET",
                right: false,
                color: "36",
            },
            TableCol {
                title: "FILES",
                right: true,
                color: "0",
            },
            TableCol {
                title: "SIZE",
                right: true,
                color: "32",
            },
            TableCol {
                title: "SHARE",
                right: true,
                color: "0",
            },
            TableCol {
                title: "",
                right: false,
                color: "33",
            },
        ],
        &rows,
    );

    section(pal, "AGE DISTRIBUTION");
    let rows: Vec<Vec<String>> = ins
        .age_buckets
        .iter()
        .map(|b| {
            vec![
                b.label.clone(),
                human_count(b.files),
                human_size(b.logical),
                format!("{:>5.1}%", pct(b.logical, total)),
                make_bar(b.logical, total, bar_w),
            ]
        })
        .collect();
    print_table(
        pal,
        &[
            TableCol {
                title: "BUCKET",
                right: false,
                color: "36",
            },
            TableCol {
                title: "FILES",
                right: true,
                color: "0",
            },
            TableCol {
                title: "SIZE",
                right: true,
                color: "32",
            },
            TableCol {
                title: "SHARE",
                right: true,
                color: "0",
            },
            TableCol {
                title: "",
                right: false,
                color: "33",
            },
        ],
        &rows,
    );

    let path_w = w.saturating_sub(54).clamp(24, 90);
    section(pal, "LARGE FILES (≥ 100 MB)");
    if ins.large_files.is_empty() {
        println!("  {}", pal.gray("(none)"));
    } else {
        let rows: Vec<Vec<String>> = ins
            .large_files
            .iter()
            .map(|f| {
                let p = if f.path.is_empty() {
                    f.name.clone()
                } else {
                    f.path.clone()
                };
                vec![
                    human_size(f.logical),
                    format_filetime(f.modified),
                    truncate(&p, path_w),
                ]
            })
            .collect();
        print_table(
            pal,
            &[
                TableCol {
                    title: "SIZE",
                    right: true,
                    color: "32",
                },
                TableCol {
                    title: "MODIFIED (UTC)",
                    right: false,
                    color: "2",
                },
                TableCol {
                    title: "PATH",
                    right: false,
                    color: "36",
                },
            ],
            &rows,
        );
    }

    section(pal, "OLD FILES (> 1 YEAR, LARGEST FIRST)");
    if ins.old_files_top.is_empty() {
        println!("  {}", pal.gray("(none)"));
    } else {
        let rows: Vec<Vec<String>> = ins
            .old_files_top
            .iter()
            .map(|f| {
                let p = if f.path.is_empty() {
                    f.name.clone()
                } else {
                    f.path.clone()
                };
                vec![
                    human_size(f.logical),
                    format_filetime(f.modified),
                    truncate(&p, path_w),
                ]
            })
            .collect();
        print_table(
            pal,
            &[
                TableCol {
                    title: "SIZE",
                    right: true,
                    color: "32",
                },
                TableCol {
                    title: "MODIFIED (UTC)",
                    right: false,
                    color: "2",
                },
                TableCol {
                    title: "PATH",
                    right: false,
                    color: "36",
                },
            ],
            &rows,
        );
    }

    section(pal, "TEMP / CACHE / BUILD DIRECTORIES");
    if ins.temp_dirs.is_empty() {
        println!("  {}", pal.gray("(none detected)"));
    } else {
        let rows: Vec<Vec<String>> = ins
            .temp_dirs
            .iter()
            .map(|d| {
                vec![
                    human_size(d.logical),
                    human_count(d.files as u64),
                    truncate(&d.path, path_w),
                ]
            })
            .collect();
        print_table(
            pal,
            &[
                TableCol {
                    title: "SIZE",
                    right: true,
                    color: "32",
                },
                TableCol {
                    title: "FILES",
                    right: true,
                    color: "0",
                },
                TableCol {
                    title: "PATH",
                    right: false,
                    color: "36",
                },
            ],
            &rows,
        );
    }
    println!();
    println!(
        "  {}",
        pal.gray("Findings are informational only — nothing is ever deleted or modified.")
    );
    println!();
}

// ---------------------------------------------------------------------------
// tree
// ---------------------------------------------------------------------------

pub fn print_tree(res: &ScanResult, pal: &Palette, max_depth: usize, max_children: usize) {
    let w = term_width();
    println!();
    println!(
        "  {}  {}",
        pal.header("DIRECTORY TREE"),
        pal.gray(&format!("· {} · depth ≤ {}", res.meta.target, max_depth))
    );
    println!("  {}", pal.gray(&"─".repeat(w.saturating_sub(4))));
    println!(
        "  {}  {}",
        pal.bold(&truncate(&res.meta.target, w.saturating_sub(30))),
        pal.green(&human_size(res.total_logical()))
    );
    fn rec(
        res: &ScanResult,
        pal: &Palette,
        idx: u32,
        prefix: &str,
        depth: usize,
        max_depth: usize,
        max_children: usize,
    ) {
        if depth > max_depth {
            return;
        }
        let mut kids: Vec<u32> = res.children(idx);
        kids.sort_by(|&a, &b| {
            let ea = &res.entries[a as usize];
            let eb = &res.entries[b as usize];
            eb.sub_logical
                .cmp(&ea.sub_logical)
                .then_with(|| res.name(a).to_lowercase().cmp(&res.name(b).to_lowercase()))
        });
        let total = kids.len();
        let shown = kids.len().min(max_children);
        for (i, &k) in kids.iter().take(shown).enumerate() {
            let last = i + 1 == shown && total <= max_children;
            let e = &res.entries[k as usize];
            let branch = if last { "└─ " } else { "├─ " };
            let size = if e.kind == KIND_DIR {
                e.sub_logical
            } else {
                e.logical
            };
            let label = if e.kind == KIND_DIR {
                format!("{}\\", res.name(k))
            } else {
                res.name(k).to_string()
            };
            let width = term_width().saturating_sub(prefix.chars().count() + 4 + 12 + 2);
            println!(
                "  {}{}{}  {}  {}",
                pal.gray(prefix),
                pal.gray(branch),
                pal.cyan(&truncate(&label, width.clamp(16, 90))),
                pal.green(&pad(&human_size(size), 11, true)),
                if e.kind == KIND_DIR {
                    pal.gray(&format!("{} files", human_count(e.sub_files as u64)))
                } else {
                    String::new()
                }
            );
            if e.kind == KIND_DIR && depth < max_depth {
                let ext = if last { "   " } else { "│  " };
                let child_prefix = format!("{}{}", prefix, ext);
                rec(
                    res,
                    pal,
                    k,
                    &child_prefix,
                    depth + 1,
                    max_depth,
                    max_children,
                );
            }
        }
        if total > shown {
            println!(
                "  {}{}",
                pal.gray(prefix),
                pal.gray(&format!("… {} more entries", total - shown))
            );
        }
    }
    rec(res, pal, 0, "", 1, max_depth, max_children);
    println!();
}

// ---------------------------------------------------------------------------
// CSV export
// ---------------------------------------------------------------------------

fn csv_escape(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        let mut out = String::with_capacity(s.len() + 2);
        out.push('"');
        for ch in s.chars() {
            if ch == '"' {
                out.push('"');
            }
            out.push(ch);
        }
        out.push('"');
        out
    } else {
        s.to_string()
    }
}

pub fn write_csv(res: &ScanResult, path: &str) -> io::Result<()> {
    let writer: Box<dyn Write> = if path == "-" {
        Box::new(BufWriter::new(io::stdout()))
    } else {
        Box::new(BufWriter::new(File::create(Path::new(path))?))
    };
    let mut w = writer;
    writeln!(
        w,
        "path,name,type,logical_bytes,allocated_bytes,modified_utc,created_utc,attributes,record,hardlink_duplicate"
    )?;
    for (i, e) in res.entries.iter().enumerate() {
        let idx = i as u32;
        let abs = res.abs_path(idx);
        let name = res.name(idx);
        let typ = if e.kind == KIND_DIR {
            "directory"
        } else {
            "file"
        };
        writeln!(
            w,
            "{},{},{},{},{},{},{},{},{},{}",
            csv_escape(&abs.to_string_lossy()),
            csv_escape(name),
            typ,
            e.logical,
            e.allocated,
            format_filetime(e.modified),
            format_filetime(e.created),
            csv_escape(&attribute_string(e.flags)),
            e.record,
            if e.is_link_dup { "true" } else { "false" }
        )?;
    }
    w.flush()
}

// ---------------------------------------------------------------------------
// YAML output
// ---------------------------------------------------------------------------

fn yaml_needs_quotes(s: &str) -> bool {
    if s.is_empty() || s.starts_with(' ') || s.ends_with(' ') {
        return true;
    }
    let lower = s.to_lowercase();
    if matches!(
        lower.as_str(),
        "null" | "~" | "true" | "false" | "yes" | "no" | "on" | "off"
    ) {
        return true;
    }
    if s.parse::<f64>().is_ok() {
        return true;
    }
    let first = s.chars().next().unwrap();
    if "-?:,[]{}#&*!|>'\"%@`".contains(first) {
        return true;
    }
    s.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                ':' | '#'
                    | '\n'
                    | '\r'
                    | '\t'
                    | '"'
                    | '\''
                    | '\\'
                    | '['
                    | ']'
                    | '{'
                    | '}'
                    | ','
                    | '&'
                    | '*'
                    | '!'
                    | '|'
                    | '>'
                    | '%'
                    | '@'
                    | '`'
            )
    })
}

fn yaml_string(s: &str) -> String {
    if yaml_needs_quotes(s) {
        let mut out = String::from("\"");
        for c in s.chars() {
            match c {
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
                c => out.push(c),
            }
        }
        out.push('"');
        out
    } else {
        s.to_string()
    }
}

fn yaml_emit(value: &Value, indent: usize, out: &mut String) {
    let pad = "  ".repeat(indent);
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => out.push_str(&yaml_string(s)),
        Value::Array(arr) => {
            if arr.is_empty() {
                out.push_str("[]");
                return;
            }
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push('\n');
                    out.push_str(&pad);
                }
                out.push_str("- ");
                let nested = matches!(item, Value::Object(m) if !m.is_empty())
                    || matches!(item, Value::Array(a) if !a.is_empty());
                if nested {
                    let mut tmp = String::new();
                    yaml_emit(item, indent + 1, &mut tmp);
                    out.push_str(&tmp);
                } else {
                    yaml_emit(item, indent + 1, out);
                }
            }
        }
        Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return;
            }
            for (i, (k, v)) in map.iter().enumerate() {
                if i > 0 {
                    out.push('\n');
                    out.push_str(&pad);
                }
                out.push_str(&yaml_string(k));
                out.push(':');
                let nested = matches!(v, Value::Object(m) if !m.is_empty())
                    || matches!(v, Value::Array(a) if !a.is_empty());
                if nested {
                    out.push('\n');
                    out.push_str(&"  ".repeat(indent + 1));
                    yaml_emit(v, indent + 1, out);
                } else {
                    out.push(' ');
                    yaml_emit(v, indent + 1, out);
                }
            }
        }
    }
}

/// Serialize a JSON value as YAML.
pub fn to_yaml(value: &Value) -> String {
    let mut out = String::new();
    yaml_emit(value, 0, &mut out);
    out.push('\n');
    out
}

pub fn print_yaml(value: &Value) -> Result<(), String> {
    print!("{}", to_yaml(value));
    Ok(())
}

// ---------------------------------------------------------------------------
// search
// ---------------------------------------------------------------------------

fn search_row_json(res: &ScanResult, row: &SearchRow) -> Value {
    json!({
        "name": row.name,
        "path": row.path,
        "absolute_path": res.abs_path(row.idx).to_string_lossy(),
        "type": if row.is_dir { "directory" } else { "file" },
        "logical_bytes": row.logical,
        "allocated_bytes": row.allocated,
        "modified": format_filetime(row.modified),
        "modified_unix": filetime_to_unix(row.modified),
    })
}

pub fn search_json(
    res: &ScanResult,
    rows: &[SearchRow],
    total_matches: usize,
    pattern: &str,
    search_type: SearchType,
    filter: &FileFilter,
    sort: SortKey,
) -> Value {
    let type_name = match search_type {
        SearchType::File => "file",
        SearchType::Dir => "dir",
        SearchType::Any => "any",
    };
    json!({
        "schema": SCHEMA,
        "command": "search",
        "meta": meta_json(res),
        "pattern": pattern,
        "type": type_name,
        "filters": filter_json(filter),
        "sort": format!("{:?}", sort).to_lowercase(),
        "total_matches": total_matches,
        "matches": rows.iter().map(|r| search_row_json(res, r)).collect::<Vec<_>>(),
    })
}

pub fn print_search(
    res: &ScanResult,
    pal: &Palette,
    rows: &[SearchRow],
    total_matches: usize,
    pattern: &str,
    filter: &FileFilter,
) {
    let w = term_width();
    println!();
    println!(
        "  {}  {}",
        pal.header("SEARCH RESULTS"),
        pal.gray(&format!("· {} · \"{}\"", res.meta.target, pattern))
    );
    if filter.active() {
        println!(
            "  {} {}",
            pal.yellow("Filters:"),
            filter.describe().join(" · ")
        );
    }
    println!("  {}", pal.gray(&"─".repeat(w.saturating_sub(4))));
    if rows.is_empty() {
        println!("  {}", pal.gray("(no matches)"));
        println!();
        return;
    }
    let path_w = w.saturating_sub(56).clamp(24, 100);
    let table: Vec<Vec<String>> = rows
        .iter()
        .map(|r| {
            vec![
                if r.is_dir {
                    "DIR".to_string()
                } else {
                    "FILE".to_string()
                },
                human_size(r.logical),
                human_size(r.allocated),
                format_filetime(r.modified),
                truncate(&r.path, path_w),
            ]
        })
        .collect();
    print_table(
        pal,
        &[
            TableCol {
                title: "TYPE",
                right: false,
                color: "36",
            },
            TableCol {
                title: "SIZE",
                right: true,
                color: "32",
            },
            TableCol {
                title: "ALLOCATED",
                right: true,
                color: "0",
            },
            TableCol {
                title: "MODIFIED (UTC)",
                right: false,
                color: "2",
            },
            TableCol {
                title: "PATH",
                right: false,
                color: "36",
            },
        ],
        &table,
    );
    println!();
    println!(
        "  {}",
        pal.gray(&format!(
            "showing {} of {} matches",
            rows.len(),
            total_matches
        ))
    );
    println!();
}

// ---------------------------------------------------------------------------
// cleanup
// ---------------------------------------------------------------------------

fn cleanup_risk(category_id: &str) -> &'static str {
    if category_id == "temp_cache" {
        "regenerable"
    } else {
        "review"
    }
}

fn cleanup_entry_json(res: &ScanResult, e: &CleanupEntry, risk: &'static str) -> Value {
    json!({
        "name": e.name,
        "path": e.path,
        "absolute_path": res.abs_path(e.idx).to_string_lossy(),
        "type": if e.is_dir { "directory" } else { "file" },
        "risk": risk,
        "logical_bytes": e.logical,
        "allocated_bytes": e.allocated,
        "modified": format_filetime(e.modified),
        "modified_unix": filetime_to_unix(e.modified),
        "reason": e.reason,
    })
}

pub fn cleanup_json(res: &ScanResult, rep: &CleanupReport, filter: &FileFilter) -> Value {
    json!({
        "schema": SCHEMA,
        "command": "cleanup",
        "meta": meta_json(res),
        "filters": filter_json(filter),
        "totals": {
            "candidates": rep.total_candidates,
            "logical_bytes": rep.total_logical,
        },
        "categories": rep.categories.iter().map(|c| {
            let risk = cleanup_risk(c.id);
            json!({
                "id": c.id,
                "title": c.title,
                "risk": risk,
                "advice": c.advice,
                "entries": c.entries.len(),
                "logical_bytes": c.total_logical,
                "items": c.entries.iter().map(|e| cleanup_entry_json(res, e, risk)).collect::<Vec<_>>(),
            })
        }).collect::<Vec<_>>(),
    })
}

pub fn print_cleanup(res: &ScanResult, pal: &Palette, rep: &CleanupReport) {
    let w = term_width();
    println!();
    println!(
        "  {}  {}",
        pal.header("CLEANUP CANDIDATES"),
        pal.gray(&format!("· {} · read-only report", res.meta.target))
    );
    println!("  {}", pal.gray(&"─".repeat(w.saturating_sub(4))));
    if rep.categories.is_empty() {
        println!("  {}", pal.gray("No cleanup candidates found."));
        println!();
        return;
    }
    println!(
        "  {} candidates  ·  {} potential space (top entries per category)",
        pal.bold(&human_count(rep.total_candidates)),
        pal.green(&human_size(rep.total_logical))
    );
    let path_w = w.saturating_sub(56).clamp(24, 100);
    for c in &rep.categories {
        println!();
        println!(
            "  {}  {}",
            pal.header(c.title),
            pal.gray(&format!(
                "· {} across {} entries",
                human_size(c.total_logical),
                c.entries.len()
            ))
        );
        println!("  {}", pal.gray(c.advice));
        let table: Vec<Vec<String>> = c
            .entries
            .iter()
            .map(|e| {
                vec![
                    if e.is_dir {
                        "DIR".to_string()
                    } else {
                        "FILE".to_string()
                    },
                    human_size(e.logical),
                    format_filetime(e.modified),
                    truncate(&e.reason, 34),
                    truncate(&e.path, path_w.saturating_sub(30).max(16)),
                ]
            })
            .collect();
        print_table(
            pal,
            &[
                TableCol {
                    title: "TYPE",
                    right: false,
                    color: "36",
                },
                TableCol {
                    title: "SIZE",
                    right: true,
                    color: "32",
                },
                TableCol {
                    title: "MODIFIED (UTC)",
                    right: false,
                    color: "2",
                },
                TableCol {
                    title: "REASON",
                    right: false,
                    color: "33",
                },
                TableCol {
                    title: "PATH",
                    right: false,
                    color: "36",
                },
            ],
            &table,
        );
    }
    println!();
    println!(
        "  {}",
        pal.gray("Informational only — DiskX never deletes files. Review candidates before removing anything.")
    );
    println!(
        "  {}",
        pal.gray("Opt-in: `diskx cleanup --export-script cleanup.ps1` (or .sh) writes a reviewable script that moves these to the Recycle Bin / trash.")
    );
    println!();
}

// ---------------------------------------------------------------------------
// Tree JSON
// ---------------------------------------------------------------------------

fn build_tree_node(
    res: &ScanResult,
    idx: u32,
    depth: usize,
    max_depth: usize,
    top: usize,
) -> Value {
    let e = &res.entries[idx as usize];
    let total = res.total_logical().max(1);
    if !e.is_dir() {
        return json!({
            "name": res.name(idx),
            "path": res.rel_path(idx),
            "type": "file",
            "logical_bytes": e.logical,
            "allocated_bytes": e.allocated,
            "percent_of_total": round2(pct(e.logical, total)),
        });
    }
    let mut node = json!({
        "name": res.name(idx),
        "path": res.rel_path(idx),
        "type": "dir",
        "logical_bytes": e.sub_logical,
        "allocated_bytes": e.sub_allocated,
        "files": e.sub_files,
        "directories": e.sub_dirs.saturating_sub(1),
        "percent_of_total": round2(pct(e.sub_logical, total)),
    });
    if depth < max_depth {
        let mut kids = res.children(idx);
        kids.sort_by(|&a, &b| {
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
                .then_with(|| res.name(a).to_lowercase().cmp(&res.name(b).to_lowercase()))
        });
        let total_children = kids.len();
        let shown: Vec<Value> = kids
            .into_iter()
            .take(top)
            .map(|c| build_tree_node(res, c, depth + 1, max_depth, top))
            .collect();
        node["children"] = Value::Array(shown);
        if total_children > top {
            node["omitted_children"] = json!(total_children - top);
        }
    }
    node
}

/// Machine-readable representation of `diskx tree`.
pub fn tree_json(res: &ScanResult, max_depth: usize, top: usize) -> Value {
    json!({
        "schema": SCHEMA,
        "command": "tree",
        "meta": meta_json(res),
        "depth": max_depth,
        "top_per_dir": top,
        "root": build_tree_node(res, 0, 0, max_depth, top),
    })
}

// ---------------------------------------------------------------------------
// Token-efficient compact mode (shared by CLI --compact and MCP)
// ---------------------------------------------------------------------------

/// Strip verbose/redundant fields from a JSON payload to reduce LLM token usage
/// while preserving all essential paths, sizes, counts, and warnings.
pub fn compact_json(v: &mut Value) {
    match v {
        Value::Object(map) => {
            map.remove("absolute_path");
            map.remove("magic_hex");
            map.remove("filter");
            if let Some(Value::Object(m)) = map.get_mut("meta") {
                m.remove("engine_label");
                if m.get("cache")
                    .and_then(|c| c.get("used"))
                    .and_then(|x| x.as_bool())
                    == Some(false)
                {
                    m.remove("cache");
                }
                if m.get("excludes")
                    .and_then(|x| x.as_array())
                    .is_some_and(|a| a.is_empty())
                {
                    m.remove("excludes");
                }
                if m.get("warnings")
                    .and_then(|x| x.as_array())
                    .is_some_and(|a| a.is_empty())
                {
                    m.remove("warnings");
                }
            }
            // Drop empty/null `filters` block completely.
            let drop_filters = match map.get("filters") {
                Some(Value::Object(fm)) => fm.values().all(|val| match val {
                    Value::Null => true,
                    Value::Array(a) => a.is_empty(),
                    _ => false,
                }),
                _ => false,
            };
            if drop_filters {
                map.remove("filters");
            } else if let Some(Value::Object(fm)) = map.get_mut("filters") {
                fm.retain(|_, val| match val {
                    Value::Null => false,
                    Value::Array(a) => !a.is_empty(),
                    _ => true,
                });
            }
            for val in map.values_mut() {
                compact_json(val);
            }
        }
        Value::Array(arr) => {
            for val in arr.iter_mut() {
                compact_json(val);
            }
        }
        _ => {}
    }
}
