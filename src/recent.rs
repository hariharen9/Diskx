//! Instant recent-activity triage (`diskx recent [WINDOW] [PATH]`).
//!
//! Strictly read-only, pure pass over `ScanResult` (zero extra `stat()` calls).
//! Answers "my drive just dropped 8 GB — what just wrote here?" in one second.

use crate::analysis::SortKey;
use crate::format::{self, Palette, filetime_to_unix, human_count, human_size, now_unix};
use crate::model::*;
use serde_json::{Value, json};

#[derive(Clone, Debug)]
pub struct RecentFile {
    pub path: String,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub modified_unix: i64,
    pub created_unix: i64,
    pub event_unix: i64,
    pub age_seconds: i64,
}

#[derive(Clone, Debug)]
pub struct RecentReport {
    pub target: String,
    pub engine: String,
    pub window_label: String,
    pub window_seconds: i64,
    pub matched_files: u64,
    pub total_logical_bytes: u64,
    pub total_allocated_bytes: u64,
    pub files: Vec<RecentFile>,
}

/// Parse windows such as `30m`, `1h`, `24h`, `3d`, `2w` (plain numbers = hours).
pub fn parse_window_seconds(s: &str) -> Result<i64, String> {
    let t = s.trim().to_lowercase();
    let (num, mult): (&str, i64) = if let Some(x) = t.strip_suffix('s') {
        (x, 1)
    } else if let Some(x) = t.strip_suffix('m') {
        (x, 60)
    } else if let Some(x) = t.strip_suffix('h') {
        (x, 3600)
    } else if let Some(x) = t.strip_suffix('d') {
        (x, 86_400)
    } else if let Some(x) = t.strip_suffix('w') {
        (x, 7 * 86_400)
    } else {
        (t.as_str(), 3600)
    };
    let v: f64 = num
        .trim()
        .parse()
        .map_err(|_| format!("invalid window '{}' (use e.g. 30m, 1h, 24h, 7d)", s))?;
    if !v.is_finite() || v <= 0.0 {
        return Err(format!("invalid window '{}': must be > 0", s));
    }
    Ok((v * mult as f64).round().max(1.0) as i64)
}

pub fn human_age(secs: i64) -> String {
    let s = secs.max(0);
    if s < 60 {
        format!("{}s ago", s)
    } else if s < 3600 {
        format!("{}m ago", s / 60)
    } else if s < 86_400 {
        format!("{}h {}m ago", s / 3600, (s % 3600) / 60)
    } else {
        format!("{}d ago", s / 86_400)
    }
}

pub fn analyze_recent(
    res: &ScanResult,
    window_label: &str,
    window_seconds: i64,
    sort: SortKey,
    top: usize,
) -> RecentReport {
    let now = now_unix();
    let cutoff = now.saturating_sub(window_seconds.max(1));
    let mut files: Vec<RecentFile> = Vec::new();
    let mut total_logical = 0u64;
    let mut total_allocated = 0u64;

    for (idx, e) in res.files() {
        let m = filetime_to_unix(e.modified);
        let c = filetime_to_unix(e.created);
        let event = m.max(c);
        if event <= 0 || event < cutoff {
            continue;
        }
        total_logical = total_logical.saturating_add(e.logical);
        total_allocated = total_allocated.saturating_add(e.allocated);
        files.push(RecentFile {
            path: res.rel_path(idx),
            logical_bytes: e.logical,
            allocated_bytes: e.allocated,
            modified_unix: m,
            created_unix: c,
            event_unix: event,
            age_seconds: (now - event).max(0),
        });
    }

    let matched_files = files.len() as u64;
    match sort {
        SortKey::Modified => files.sort_by_key(|f| std::cmp::Reverse(f.event_unix)),
        SortKey::Allocated => files.sort_by_key(|f| std::cmp::Reverse(f.allocated_bytes)),
        SortKey::Name => files.sort_by_key(|f| f.path.to_lowercase()),
        SortKey::Logical => files.sort_by_key(|f| std::cmp::Reverse(f.logical_bytes)),
    }
    files.truncate(top.max(1));

    RecentReport {
        target: res.meta.target.clone(),
        engine: res.meta.source.json_name().to_string(),
        window_label: window_label.to_string(),
        window_seconds,
        matched_files,
        total_logical_bytes: total_logical,
        total_allocated_bytes: total_allocated,
        files,
    }
}

pub fn recent_json(rep: &RecentReport) -> Value {
    json!({
        "schema": crate::output::SCHEMA,
        "command": "recent",
        "target": rep.target,
        "engine": rep.engine,
        "window": rep.window_label,
        "window_seconds": rep.window_seconds,
        "totals": {
            "files": rep.matched_files,
            "logical_bytes": rep.total_logical_bytes,
            "allocated_bytes": rep.total_allocated_bytes,
        },
        "files": rep.files.iter().map(|f| json!({
            "path": f.path,
            "logical_bytes": f.logical_bytes,
            "allocated_bytes": f.allocated_bytes,
            "modified_unix": f.modified_unix,
            "created_unix": f.created_unix,
            "modified": format::format_unix_date(f.modified_unix),
            "age_seconds": f.age_seconds,
        })).collect::<Vec<_>>(),
    })
}

pub fn print_recent(rep: &RecentReport, pal: &Palette) {
    let w = format::term_width().saturating_sub(4);
    println!();
    println!(
        "  {}",
        pal.header(&format!(
            "DiskX  ·  RECENT ACTIVITY  (last {})",
            rep.window_label
        ))
    );
    println!("  {}", pal.gray(&"─".repeat(w)));

    if rep.matched_files == 0 {
        println!(
            "  {}",
            pal.gray(&format!(
                "No files created or modified in the last {}.",
                rep.window_label
            ))
        );
        println!();
        return;
    }

    println!(
        "  {}  {} file(s)  ·  {} logical  ·  {} allocated",
        pal.gray("Totals "),
        human_count(rep.matched_files),
        pal.bold(&human_size(rep.total_logical_bytes)),
        human_size(rep.total_allocated_bytes)
    );
    println!();
    for f in &rep.files {
        println!(
            "    {}  {}  {}",
            format::pad(&human_size(f.logical_bytes), 10, true),
            pal.cyan(&format::pad(&human_age(f.age_seconds), 12, true)),
            format::truncate(&f.path, w.saturating_sub(30))
        );
    }
    println!();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_time_windows() {
        assert_eq!(parse_window_seconds("30m").unwrap(), 1800);
        assert_eq!(parse_window_seconds("1h").unwrap(), 3600);
        assert_eq!(parse_window_seconds("24h").unwrap(), 86_400);
        assert_eq!(parse_window_seconds("7d").unwrap(), 7 * 86_400);
        assert_eq!(parse_window_seconds("2w").unwrap(), 14 * 86_400);
        assert!(parse_window_seconds("0h").is_err());
        assert!(parse_window_seconds("abc").is_err());
    }
}
