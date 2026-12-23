//! Self-contained HTML report generation (no external assets or network calls).
//!
//! Includes summary cards, executive brief (volume health, classified drivers,
//! Git summary, next actions), deduplicated reclaim breakdown, detected
//! AI/dev/system ecosystems panel, an interactive proportional treemap,
//! largest directories/files, extensions, insights, and cleanup candidates.

use crate::analysis::*;
use crate::apps;
use crate::brief;
use crate::format::*;
use crate::model::ScanResult;
use crate::util::FileFilter;

fn risk_pill(risk: &str) -> String {
    let cls = match risk {
        "regenerable" => "pill green",
        "system_critical" => "pill warn",
        "review" => "pill blue",
        _ => "pill",
    };
    format!("<span class=\"{}\">{}</span>", cls, esc(risk))
}

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn bar_cell(part: u64, total: u64) -> String {
    let p = pct(part, total.max(1));
    format!(
        "<div class=\"bar\"><span style=\"width:{:.2}%\"></span></div><span class=\"pct\">{:.1}%</span>",
        p.clamp(0.0, 100.0),
        p
    )
}

#[derive(Clone)]
struct TmItem {
    name: String,
    path: String,
    size: u64,
    allocated: u64,
    files: u32,
    dirs: u32,
    modified: String,
    is_dir: bool,
    color: &'static str,
}

const TM_COLORS: [&str; 12] = [
    "#1f6feb", "#238636", "#8957e5", "#d29922", "#388bfd", "#2ea043", "#a371f7", "#db6d28",
    "#0969da", "#1b7c83", "#bf4b8a", "#6e7681",
];

fn render_treemap_tiles(
    items: &[TmItem],
    x: f64,
    y: f64,
    w: f64,
    h: f64,
    total_logical: u64,
    out: &mut String,
) {
    if items.is_empty() || w < 1.0 || h < 1.0 {
        return;
    }
    let sum: f64 = items.iter().map(|i| i.size as f64).sum();
    if sum <= 0.0 {
        return;
    }
    if items.len() == 1 {
        let it = &items[0];
        let p = pct(it.size, total_logical.max(1));
        let kind = if it.is_dir { "folder" } else { "file" };
        let items_str = if it.is_dir {
            format!(
                "{} files · {} dirs",
                human_count(it.files as u64),
                human_count(it.dirs as u64)
            )
        } else {
            "1 file".to_string()
        };
        let label = if w > 10.0 && h > 12.0 {
            format!(
                "<span class=\"tm-name\">{}</span><span class=\"tm-size\">{}</span>",
                esc(&it.name),
                human_size(it.size)
            )
        } else {
            String::new()
        };
        out.push_str(&format!(
            "<button type=\"button\" class=\"tm-tile\" style=\"left:{:.2}%;top:{:.2}%;width:{:.2}%;height:{:.2}%;background:{}\" data-filter=\"{}\" data-name=\"{}\" data-path=\"{}\" data-kind=\"{}\" data-color=\"{}\" data-logical=\"{}\" data-alloc=\"{}\" data-pct=\"{:.1}%\" data-items=\"{}\" data-mod=\"{}\" aria-label=\"{}\">{}</button>",
            x,
            y,
            w,
            h,
            it.color,
            esc(&it.name),
            esc(&it.name),
            esc(&it.path),
            kind,
            it.color,
            esc(&human_size(it.size)),
            esc(&human_size(it.allocated)),
            p,
            esc(&items_str),
            esc(&it.modified),
            esc(&format!("{} ({}) — {} ({:.1}%)", it.path, kind, human_size(it.size), p)),
            label
        ));
        return;
    }

    // Binary split at the median by cumulative size (balanced aspect ratios).
    let mut acc = 0.0;
    let mut split = 1usize;
    let half = sum * 0.5;
    for (idx, it) in items.iter().enumerate() {
        acc += it.size as f64;
        if acc >= half {
            split = (idx + 1).clamp(1, items.len() - 1);
            break;
        }
    }
    let left_sum: f64 = items[..split].iter().map(|i| i.size as f64).sum();
    let frac = (left_sum / sum).clamp(0.05, 0.95);
    if w >= h * 1.15 {
        let lw = w * frac;
        render_treemap_tiles(&items[..split], x, y, lw, h, total_logical, out);
        render_treemap_tiles(&items[split..], x + lw, y, w - lw, h, total_logical, out);
    } else {
        let lh = h * frac;
        render_treemap_tiles(&items[..split], x, y, w, lh, total_logical, out);
        render_treemap_tiles(&items[split..], x, y + lh, w, h - lh, total_logical, out);
    }
}

pub fn generate_html(res: &ScanResult, filter: &FileFilter, top: usize) -> String {
    let m = &res.meta;
    let total_logical = res.total_logical().max(1);
    let dirs = largest_dirs(res, top.max(25), SortKey::Logical, Some(1));
    let files = largest_files(res, top.max(30), SortKey::Logical, filter);
    let exts = extension_stats(res, filter);
    let ins = insights(res);
    let cleanup = cleanup_candidates(res, filter, 10);
    let brief_rep = brief::build_brief(res, 8, false);
    let apps_rep = apps::analyze_apps(res, 30);

    // Build interactive treemap from direct children of the scan root.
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
    let tm_items: Vec<TmItem> = children
        .into_iter()
        .filter_map(|idx| {
            let e = &res.entries[idx as usize];
            let size = if e.is_dir() { e.sub_logical } else { e.logical };
            if size == 0 {
                return None;
            }
            let allocated = if e.is_dir() {
                e.sub_allocated
            } else {
                e.allocated
            };
            Some((idx, e.is_dir(), size, allocated))
        })
        .take(36)
        .enumerate()
        .map(|(i, (idx, is_dir, size, allocated))| {
            let e = &res.entries[idx as usize];
            TmItem {
                name: res.name(idx).to_string(),
                path: res.rel_path(idx),
                size,
                allocated,
                files: if is_dir { e.sub_files } else { 1 },
                dirs: if is_dir {
                    e.sub_dirs.saturating_sub(1)
                } else {
                    0
                },
                modified: format_filetime(e.modified),
                is_dir,
                color: TM_COLORS[i % TM_COLORS.len()],
            }
        })
        .collect();
    let mut tm_html = String::new();
    render_treemap_tiles(
        &tm_items,
        0.0,
        0.0,
        100.0,
        100.0,
        total_logical,
        &mut tm_html,
    );

    let mut h = String::with_capacity(64 * 1024);
    h.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    h.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    h.push_str(&format!(
        "<title>DiskX Report — {}</title>\n",
        esc(&m.target)
    ));
    h.push_str(
        "<style>\n\
:root{color-scheme:dark}\
*{box-sizing:border-box}\
body{margin:0;font:14px/1.5 ui-sans-serif,system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;background:#0d1117;color:#e6edf3}\
header{padding:28px 32px;background:linear-gradient(135deg,#0b2545 0%,#123b6d 55%,#0f6b5c 100%);border-bottom:1px solid #30363d}\
header h1{margin:0 0 4px;font-size:24px;letter-spacing:.2px}\
header .path{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;color:#a5d6ff;word-break:break-all}\
header .meta{margin-top:8px;color:#b8c7d9;font-size:12.5px}\
main{max-width:1180px;margin:0 auto;padding:24px 24px 48px}\
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(168px,1fr));gap:12px;margin-bottom:22px}\
.card{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:14px 16px}\
.card .label{color:#8b949e;font-size:11.5px;text-transform:uppercase;letter-spacing:.6px}\
.card .value{font-size:21px;font-weight:650;margin-top:4px;color:#58a6ff}\
.card.green .value{color:#3fb950}\
.card.amber .value{color:#e3b341}\
.badges{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:18px}\
.badge{font-size:12px;padding:4px 10px;border-radius:999px;background:#161b22;border:1px solid #30363d;color:#c9d1d9}\
.badge.warn{border-color:#9e6a03;background:#1f1a0f;color:#e3b341}\
.pill{display:inline-block;font-size:11px;font-weight:600;padding:1px 8px;border-radius:999px;background:#21262d;border:1px solid #30363d;color:#c9d1d9;white-space:nowrap}\
.pill.green{border-color:#238636;background:#0f2419;color:#3fb950}\
.pill.warn{border-color:#9e6a03;background:#1f1a0f;color:#e3b341}\
.pill.blue{border-color:#1f6feb;background:#0d1f3a;color:#58a6ff}\
.reclaim-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;margin:10px 0 12px}\
.reclaim-stat{background:#0d1117;border:1px solid #30363d;border-radius:8px;padding:10px 12px}\
.reclaim-stat .k{font-size:11px;text-transform:uppercase;letter-spacing:.5px;color:#8b949e}\
.reclaim-stat .v{font-size:18px;font-weight:650;margin-top:2px;color:#e6edf3}\
.reclaim-stat.accent .v{color:#3fb950}\
.reclaim-stat.amber .v{color:#e3b341}\
.actions{margin:10px 0 0;padding-left:18px;color:#c9d1d9;font-size:13px}\
.actions li{margin:4px 0}\
code.cmd{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:11.5px;background:#0d1117;border:1px solid #30363d;border-radius:4px;padding:1px 6px;color:#79c0ff}\
section{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:16px 18px;margin-bottom:18px}\
section h2{margin:0 0 10px;font-size:16px;color:#79c0ff}\
section .sub{color:#8b949e;font-size:12.5px;margin:-4px 0 10px}\
.tm{position:relative;width:100%;height:320px;background:#0d1117;border:1px solid #30363d;border-radius:8px;overflow:hidden}\
.tm-tile{position:absolute;border:1px solid #0d1117;color:#fff;padding:6px 8px;margin:0;text-align:left;cursor:pointer;overflow:hidden;display:flex;flex-direction:column;justify-content:flex-start;gap:2px;font-family:inherit;transition:filter .12s ease,transform .12s ease}\
.tm-tile:hover,.tm-tile:focus-visible{filter:brightness(1.18);z-index:2;outline:2px solid #fff}\
.tm-name{font-size:12px;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;text-shadow:0 1px 2px rgba(0,0,0,.55)}\
.tm-size{font-size:11px;opacity:.9;text-shadow:0 1px 2px rgba(0,0,0,.55)}\
#tm-tip{position:fixed;z-index:999;pointer-events:none;min-width:240px;max-width:340px;padding:11px 13px;border-radius:10px;background:rgba(13,17,23,.96);border:1px solid #30363d;box-shadow:0 12px 32px rgba(0,0,0,.55);color:#e6edf3;font-size:12.5px;line-height:1.45;opacity:0;transform:translateY(4px);transition:opacity .08s ease,transform .08s ease;backdrop-filter:blur(6px)}\
#tm-tip.show{opacity:1;transform:translateY(0)}\
#tm-tip .tt-head{display:flex;align-items:center;gap:7px;margin-bottom:3px}\
#tm-tip .tt-dot{width:10px;height:10px;border-radius:3px;flex:none}\
#tm-tip .tt-name{font-weight:650;color:#fff;word-break:break-word;flex:1}\
#tm-tip .tt-kind{font-size:10.5px;text-transform:uppercase;letter-spacing:.5px;padding:1px 6px;border-radius:999px;background:#21262d;color:#8b949e}\
#tm-tip .tt-path{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:11px;color:#79c0ff;word-break:break-all;margin-bottom:8px}\
#tm-tip .tt-grid{display:grid;grid-template-columns:auto 1fr;gap:2px 12px;font-variant-numeric:tabular-nums}\
#tm-tip .tt-k{color:#8b949e}\
#tm-tip .tt-v{text-align:right;color:#e6edf3;font-weight:500}\
#tm-tip .tt-hint{margin-top:8px;padding-top:6px;border-top:1px solid #21262d;font-size:11px;color:#8b949e}\
.searchbar{display:flex;gap:8px;margin-bottom:14px}\
input#q{flex:1;padding:9px 12px;border-radius:8px;border:1px solid #30363d;background:#0d1117;color:#e6edf3;font-size:13.5px}\
button#clearq{padding:0 14px;border-radius:8px;border:1px solid #30363d;background:#21262d;color:#c9d1d9;cursor:pointer}\
button#clearq:hover{background:#30363d}\
table{width:100%;border-collapse:collapse;font-size:13px}\
th{text-align:left;color:#8b949e;font-weight:600;font-size:11.5px;text-transform:uppercase;letter-spacing:.5px;padding:6px 8px;border-bottom:1px solid #30363d}\
td{padding:6px 8px;border-bottom:1px solid #21262d;vertical-align:top}\
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}\
td.path{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;color:#a5d6ff;word-break:break-all}\
tr:last-child td{border-bottom:none}\
.bar{display:inline-block;width:110px;height:8px;background:#21262d;border-radius:4px;overflow:hidden;vertical-align:middle;margin-right:6px}\
.bar span{display:block;height:100%;background:linear-gradient(90deg,#2f81f7,#3fb950)}\
.pct{color:#8b949e;font-size:12px}\
.note{color:#8b949e;font-size:12.5px}\
.warnbox{border-left:3px solid #d29922;padding:8px 12px;background:#1f1a0f;border-radius:4px;color:#e3b341;margin-top:10px;font-size:12.5px}\
footer{color:#6e7681;text-align:center;font-size:12px;margin-top:24px}\
@media (max-width:640px){header{padding:20px 18px}.tm{height:240px}.bar{width:64px}}\
</style>\n</head>\n<body>\n",
    );

    // Header
    h.push_str("<header>\n<h1>DiskX Report</h1>\n");
    h.push_str(&format!("<div class=\"path\">{}</div>\n", esc(&m.target)));
    h.push_str(&format!(
        "<div class=\"meta\">Engine: {} · Scan time: {} · Generated: {} UTC{}</div>\n",
        esc(m.source.label()),
        format_duration_ms(m.duration_ms),
        format_unix_date(now_unix()),
        if m.is_volume { " · whole volume" } else { "" }
    ));
    h.push_str("</header>\n<main>\n");

    // Cards
    h.push_str("<div class=\"cards\">\n");
    let card = |label: &str, value: String, class: &str| -> String {
        format!(
            "<div class=\"card {}\"><div class=\"label\">{}</div><div class=\"value\">{}</div></div>\n",
            class,
            esc(label),
            esc(&value)
        )
    };
    h.push_str(&card(
        "Total size (logical)",
        human_size(res.total_logical()),
        "",
    ));
    h.push_str(&card(
        "Allocated (unique)",
        human_size(res.unique_allocated),
        "green",
    ));
    h.push_str(&card("Files", human_count(res.file_count()), ""));
    h.push_str(&card("Directories", human_count(res.dir_count()), ""));
    h.push_str(&card("Extensions", human_count(exts.len() as u64), ""));
    if m.total_bytes > 0 {
        h.push_str(&card(
            "Volume",
            format!(
                "{} / {}",
                human_size(m.total_bytes - m.free_bytes),
                human_size(m.total_bytes)
            ),
            "",
        ));
    }
    h.push_str("</div>\n");

    // Badges (hard links, reparse points, estimated allocation, warnings)
    let mut badges: Vec<String> = Vec::new();
    if m.allocated_estimated {
        badges.push(
            "<span class=\"badge warn\">Allocated sizes estimated (cluster-rounded)</span>"
                .to_string(),
        );
    }
    if m.hard_links > 0 {
        badges.push(format!(
            "<span class=\"badge\">{} hard-link entries (counted once in unique allocated)</span>",
            human_count(m.hard_links)
        ));
    }
    if m.reparse_points > 0 {
        badges.push(format!(
            "<span class=\"badge\">{} reparse points / symlinks (not followed)</span>",
            human_count(m.reparse_points)
        ));
    }
    if m.skipped_errors > 0 {
        badges.push(format!(
            "<span class=\"badge warn\">{} unreadable entries skipped</span>",
            human_count(m.skipped_errors)
        ));
    }
    if !badges.is_empty() {
        h.push_str("<div class=\"badges\">");
        for b in badges {
            h.push_str(&b);
        }
        h.push_str("</div>\n");
    }

    if filter.active() {
        h.push_str(&format!(
            "<section><h2>Active file filters</h2><p class=\"note\">{}</p></section>\n",
            esc(&filter.describe().join(" · "))
        ));
    }
    if !m.excludes.is_empty() {
        h.push_str(&format!(
            "<section><h2>Excluded patterns</h2><p class=\"note\">{}</p></section>\n",
            esc(&m.excludes.join(", "))
        ));
    }

    // Executive Brief
    h.push_str("<section>\n<h2>Executive brief</h2>\n");
    let health_badge = if brief_rep.volume_total_bytes > 0 {
        let cls = match brief_rep.volume_status {
            "critical" | "watch" => "pill warn",
            _ => "pill green",
        };
        let mut status_txt = format!(
            "{} · {:.1}% used · {} free",
            brief_rep.volume_status.to_uppercase(),
            brief_rep.volume_used_percent,
            human_size(brief_rep.volume_free_bytes)
        );
        if let Some(rate) = brief_rep.growth_per_day_bytes {
            let sign = if rate >= 0 { "+" } else { "-" };
            status_txt.push_str(&format!(
                " · {}{}/day",
                sign,
                human_size(rate.unsigned_abs())
            ));
            if let Some(days) = brief_rep.estimated_days_to_full {
                status_txt.push_str(&format!(" (~{}d runway)", days));
            }
        }
        format!("<span class=\"{}\">{}</span> ", cls, esc(&status_txt))
    } else {
        String::new()
    };
    let git_note = if brief_rep.git_repo_count > 0 {
        format!(
            " · Git: {} repo(s) ({} tracked, {} ignored, {} .git)",
            brief_rep.git_repo_count,
            human_size(brief_rep.git_tracked_bytes),
            human_size(brief_rep.git_ignored_bytes),
            human_size(brief_rep.git_dir_bytes)
        )
    } else {
        String::new()
    };
    h.push_str(&format!(
        "<p class=\"note\">{}{} detected ecosystem item(s){}</p>\n",
        health_badge,
        brief_rep.apps_count,
        esc(&git_note)
    ));
    if !brief_rep.top_drivers.is_empty() {
        h.push_str("<table class=\"filterable\"><thead><tr><th>Driver</th><th>Kind</th><th>Risk</th><th class=\"num\">Size</th><th>Share</th></tr></thead><tbody>\n");
        for d in &brief_rep.top_drivers {
            let label = if d.is_dir {
                format!("{}/", d.name)
            } else {
                d.name.clone()
            };
            h.push_str(&format!(
                "<tr><td class=\"path\">{}</td><td>{}</td><td>{}</td><td class=\"num\">{}</td><td>{}</td></tr>\n",
                esc(&label),
                esc(&d.kind),
                risk_pill(&d.risk),
                human_size(d.logical_bytes),
                bar_cell(d.logical_bytes, total_logical)
            ));
        }
        h.push_str("</tbody></table>\n");
    }
    if !brief_rep.next_actions.is_empty() {
        h.push_str("<ul class=\"actions\">");
        for a in &brief_rep.next_actions {
            h.push_str(&format!("<li>{}</li>", esc(a)));
        }
        h.push_str("</ul>\n");
    }
    h.push_str("</section>\n");

    // Deduplicated reclaim breakdown
    let rec = &brief_rep.reclaimable;
    h.push_str("<section>\n<h2>Deduplicated reclaim breakdown</h2>\n");
    h.push_str("<p class=\"sub\">Every byte is counted at most once across ecosystem caches, generic temp/build dirs, and stale artifacts. Review-only files are excluded from truly reclaimable space.</p>\n");
    h.push_str("<div class=\"reclaim-grid\">");
    h.push_str(&format!(
        "<div class=\"reclaim-stat accent\"><div class=\"k\">Truly reclaimable</div><div class=\"v\">{}</div></div>",
        human_size(rec.truly_reclaimable_bytes)
    ));
    h.push_str(&format!(
        "<div class=\"reclaim-stat\"><div class=\"k\">Regenerable ({} items)</div><div class=\"v\">{}</div></div>",
        human_count(rec.regenerable_items),
        human_size(rec.regenerable_bytes)
    ));
    h.push_str(&format!(
        "<div class=\"reclaim-stat\"><div class=\"k\">Stale artifacts ({} items)</div><div class=\"v\">{}</div></div>",
        human_count(rec.stale_artifacts_items),
        human_size(rec.stale_artifacts_bytes)
    ));
    h.push_str(&format!(
        "<div class=\"reclaim-stat amber\"><div class=\"k\">Review-only ({} items)</div><div class=\"v\">{}</div></div>",
        human_count(rec.review_only_items),
        human_size(rec.review_only_bytes)
    ));
    h.push_str("</div>\n");
    if rec.double_count_avoided_bytes > 0 {
        h.push_str(&format!(
            "<p class=\"note\">Double-counting avoided: <strong>{}</strong> excluded from overlapping totals.</p>\n",
            human_size(rec.double_count_avoided_bytes)
        ));
    }
    if !rec.top_items.is_empty() {
        h.push_str("<table class=\"filterable\"><thead><tr><th>Path</th><th>Kind</th><th>Risk</th><th class=\"num\">Size</th><th>Suggested command</th></tr></thead><tbody>\n");
        for it in &rec.top_items {
            let cmd = match &it.suggested_command {
                Some(c) => format!("<code class=\"cmd\">{}</code>", esc(c)),
                None => "<span class=\"note\">—</span>".to_string(),
            };
            h.push_str(&format!(
                "<tr><td class=\"path\">{}</td><td>{}</td><td>{}</td><td class=\"num\">{}</td><td>{}</td></tr>\n",
                esc(&it.path),
                esc(it.kind),
                risk_pill(it.risk),
                human_size(it.logical_bytes),
                cmd
            ));
        }
        h.push_str("</tbody></table>\n");
    }
    h.push_str("</section>\n");

    // Apps & Ecosystems panel
    h.push_str("<section>\n<h2>Apps &amp; ecosystems</h2>\n");
    if apps_rep.findings.is_empty() {
        h.push_str("<p class=\"note\">No known AI/ML model caches, dev toolchains, virtual disks, browser caches, or system footprints detected.</p>\n");
    } else {
        if !apps_rep.categories.is_empty() {
            h.push_str("<div class=\"badges\">");
            for c in &apps_rep.categories {
                h.push_str(&format!(
                    "<span class=\"badge\">{} · {} ({} item{})</span>",
                    esc(c.category),
                    human_size(c.logical_bytes),
                    human_count(c.count),
                    if c.count == 1 { "" } else { "s" }
                ));
            }
            h.push_str("</div>\n");
        }
        h.push_str("<table class=\"filterable\"><thead><tr><th>Ecosystem</th><th>Category</th><th>Risk</th><th class=\"num\">Size</th><th>Path</th><th>Safe native command</th></tr></thead><tbody>\n");
        for f in &apps_rep.findings {
            h.push_str(&format!(
                "<tr><td><strong>{}</strong></td><td>{}</td><td>{}</td><td class=\"num\">{}</td><td class=\"path\">{}</td><td><code class=\"cmd\">{}</code></td></tr>\n",
                esc(f.label),
                esc(f.category),
                risk_pill(f.risk),
                human_size(f.logical_bytes),
                esc(&f.path),
                esc(f.suggested_command)
            ));
        }
        h.push_str("</tbody></table>\n");
    }
    h.push_str("</section>\n");

    // Interactive Treemap
    if !tm_items.is_empty() {
        h.push_str("<section>\n<h2>Interactive treemap</h2>\n");
        h.push_str("<p class=\"sub\">Top-level items sized proportionally. Hover for details; click any tile to filter the tables below.</p>\n");
        h.push_str(
            "<div class=\"tm\" role=\"region\" aria-label=\"Proportional storage treemap\">",
        );
        h.push_str(&tm_html);
        h.push_str("</div>\n</section>\n");
    }

    // Search box
    h.push_str("<div class=\"searchbar\"><input id=\"q\" type=\"search\" placeholder=\"Filter tables by name or path…\" autocomplete=\"off\"><button id=\"clearq\" type=\"button\">Clear</button></div>\n");

    // Largest directories
    h.push_str("<section>\n<h2>Largest directories</h2>\n");
    h.push_str("<table class=\"filterable\"><thead><tr><th>Directory</th><th class=\"num\">Size</th><th>Share</th><th class=\"num\">Files</th></tr></thead><tbody>\n");
    for d in &dirs {
        h.push_str(&format!(
            "<tr><td class=\"path\">{}</td><td class=\"num\">{}</td><td>{}</td><td class=\"num\">{}</td></tr>\n",
            esc(&d.path),
            human_size(d.logical),
            bar_cell(d.logical, total_logical),
            human_count(d.files as u64)
        ));
    }
    h.push_str("</tbody></table>\n</section>\n");

    // Largest files
    h.push_str("<section>\n<h2>Largest files</h2>\n");
    h.push_str("<table class=\"filterable\"><thead><tr><th>Path</th><th class=\"num\">Size</th><th class=\"num\">Allocated</th><th>Modified (UTC)</th></tr></thead><tbody>\n");
    for f in &files {
        let path = if f.path.is_empty() { &f.name } else { &f.path };
        h.push_str(&format!(
            "<tr><td class=\"path\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td>{}</td></tr>\n",
            esc(path),
            human_size(f.logical),
            human_size(f.allocated),
            format_filetime(f.modified)
        ));
    }
    h.push_str("</tbody></table>\n</section>\n");

    // Extensions
    h.push_str("<section>\n<h2>Extensions</h2>\n");
    h.push_str("<table class=\"filterable\"><thead><tr><th>Extension</th><th class=\"num\">Files</th><th class=\"num\">Size</th><th>Share</th></tr></thead><tbody>\n");
    for e in exts.iter().take(25) {
        h.push_str(&format!(
            "<tr><td>{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td>{}</td></tr>\n",
            esc(&e.ext),
            human_count(e.files),
            human_size(e.logical),
            bar_cell(e.logical, total_logical)
        ));
    }
    h.push_str("</tbody></table>\n</section>\n");

    // Insights
    h.push_str("<section>\n<h2>Storage insights</h2>\n");
    h.push_str(&format!(
        "<p class=\"note\">Large files (≥ 100 MB): {} across {} files · Old files (&gt; 1 year): {} across {} files · Cold files (&gt; 2 years): {} across {} files</p>\n",
        human_size(ins.large_files_logical),
        human_count(ins.large_files_count),
        human_size(ins.old_files_logical),
        human_count(ins.old_files_count),
        human_size(ins.cold_files_logical),
        human_count(ins.cold_files_count)
    ));
    h.push_str("<table><thead><tr><th>Size bucket</th><th class=\"num\">Files</th><th class=\"num\">Size</th><th>Share</th></tr></thead><tbody>\n");
    for b in &ins.buckets {
        h.push_str(&format!(
            "<tr><td>{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td>{}</td></tr>\n",
            esc(&b.label),
            human_count(b.files),
            human_size(b.logical),
            bar_cell(b.logical, total_logical)
        ));
    }
    h.push_str("</tbody></table>\n</section>\n");

    // Cleanup candidates
    h.push_str("<section>\n<h2>Cleanup candidates</h2>\n");
    if cleanup.categories.is_empty() {
        h.push_str("<p class=\"note\">No cleanup candidates found.</p>\n");
    } else {
        h.push_str(&format!(
            "<p class=\"note\">{} candidates · {} potential space (top entries per category)</p>\n",
            human_count(cleanup.total_candidates),
            human_size(cleanup.total_logical)
        ));
        h.push_str("<table class=\"filterable\"><thead><tr><th>Category</th><th>Path</th><th class=\"num\">Size</th><th>Reason</th></tr></thead><tbody>\n");
        for c in &cleanup.categories {
            for e in &c.entries {
                h.push_str(&format!(
                    "<tr><td>{}</td><td class=\"path\">{}</td><td class=\"num\">{}</td><td>{}</td></tr>\n",
                    esc(c.title),
                    esc(&e.path),
                    human_size(e.logical),
                    esc(&e.reason)
                ));
            }
        }
        h.push_str("</tbody></table>\n");
    }
    h.push_str("<div class=\"warnbox\">Informational only — DiskX never deletes files. Review candidates before removing anything.</div>\n</section>\n");

    h.push_str(&format!(
        "<footer>Generated by DiskX {} · read-only analysis</footer>\n",
        env!("CARGO_PKG_VERSION")
    ));
    h.push_str(
        "<div id=\"tm-tip\" role=\"tooltip\" aria-hidden=\"true\"></div>\n\
<script>\n\
(function(){\
var q=document.getElementById('q'),clr=document.getElementById('clearq'),tip=document.getElementById('tm-tip');\
function applyFilter(){var v=(q?q.value:'').toLowerCase();document.querySelectorAll('table.filterable tbody tr').forEach(function(tr){tr.style.display=tr.textContent.toLowerCase().indexOf(v)>=0?'':'none';});}\
if(q)q.addEventListener('input',applyFilter);\
if(clr)clr.addEventListener('click',function(){if(q){q.value='';applyFilter();q.focus();}});\
function escT(s){return String(s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/\"/g,'&quot;');}\
function showTip(btn,cx,cy){\
if(!tip)return;\
var g=function(k){return btn.getAttribute('data-'+k)||'';};\
tip.innerHTML='<div class=\"tt-head\"><span class=\"tt-dot\" style=\"background:'+escT(g('color'))+'\"></span><span class=\"tt-name\">'+escT(g('name'))+'</span><span class=\"tt-kind\">'+escT(g('kind'))+'</span></div>'+\
'<div class=\"tt-path\">'+escT(g('path'))+'</div>'+\
'<div class=\"tt-grid\">'+\
'<span class=\"tt-k\">Logical</span><span class=\"tt-v\">'+escT(g('logical'))+'</span>'+\
'<span class=\"tt-k\">Allocated</span><span class=\"tt-v\">'+escT(g('alloc'))+'</span>'+\
'<span class=\"tt-k\">Share</span><span class=\"tt-v\">'+escT(g('pct'))+'</span>'+\
'<span class=\"tt-k\">Items</span><span class=\"tt-v\">'+escT(g('items'))+'</span>'+\
'<span class=\"tt-k\">Modified</span><span class=\"tt-v\">'+escT(g('mod'))+'</span>'+\
'</div><div class=\"tt-hint\">Click tile to filter tables below</div>';\
tip.classList.add('show');tip.setAttribute('aria-hidden','false');\
posTip(cx,cy);\
}\
function posTip(cx,cy){\
if(!tip)return;\
var pad=14,r=tip.getBoundingClientRect();\
var x=cx+pad,y=cy+pad;\
if(x+r.width+8>window.innerWidth)x=Math.max(8,cx-r.width-pad);\
if(y+r.height+8>window.innerHeight)y=Math.max(8,cy-r.height-pad);\
tip.style.left=x+'px';tip.style.top=y+'px';\
}\
function hideTip(){if(tip){tip.classList.remove('show');tip.setAttribute('aria-hidden','true');}}\
document.querySelectorAll('.tm-tile').forEach(function(btn){\
btn.addEventListener('click',function(){if(q){q.value=btn.getAttribute('data-filter')||'';applyFilter();q.scrollIntoView({behavior:'smooth',block:'center'});}});\
btn.addEventListener('pointerenter',function(e){showTip(btn,e.clientX,e.clientY);});\
btn.addEventListener('pointermove',function(e){posTip(e.clientX,e.clientY);});\
btn.addEventListener('pointerleave',hideTip);\
btn.addEventListener('focus',function(){var b=btn.getBoundingClientRect();showTip(btn,b.left+b.width/2,b.top+b.height/2);});\
btn.addEventListener('blur',hideTip);\
});\
})();\n\
</script>\n</main>\n</body>\n</html>\n",
    );
    h
}
