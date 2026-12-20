//! Self-contained HTML report generation (no external assets or network calls).

use crate::analysis::*;
use crate::format::*;
use crate::model::ScanResult;
use crate::util::FileFilter;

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

pub fn generate_html(res: &ScanResult, filter: &FileFilter, top: usize) -> String {
    let m = &res.meta;
    let total_logical = res.total_logical().max(1);
    let dirs = largest_dirs(res, top.max(25), SortKey::Logical, Some(1));
    let files = largest_files(res, top.max(30), SortKey::Logical, filter);
    let exts = extension_stats(res, filter);
    let ins = insights(res);
    let cleanup = cleanup_candidates(res, filter, 10);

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
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-bottom:22px}\
.card{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:14px 16px}\
.card .label{color:#8b949e;font-size:11.5px;text-transform:uppercase;letter-spacing:.6px}\
.card .value{font-size:21px;font-weight:650;margin-top:4px;color:#58a6ff}\
.card.green .value{color:#3fb950}\
section{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:16px 18px;margin-bottom:18px}\
section h2{margin:0 0 10px;font-size:16px;color:#79c0ff}\
section .sub{color:#8b949e;font-size:12.5px;margin:-4px 0 10px}\
table{width:100%;border-collapse:collapse;font-size:13px}\
th{text-align:left;color:#8b949e;font-weight:600;font-size:11.5px;text-transform:uppercase;letter-spacing:.5px;padding:6px 8px;border-bottom:1px solid #30363d}\
td{padding:6px 8px;border-bottom:1px solid #21262d;vertical-align:top}\
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}\
td.path{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;color:#a5d6ff;word-break:break-all}\
tr:last-child td{border-bottom:none}\
.bar{display:inline-block;width:110px;height:8px;background:#21262d;border-radius:4px;overflow:hidden;vertical-align:middle;margin-right:6px}\
.bar span{display:block;height:100%;background:linear-gradient(90deg,#2f81f7,#3fb950)}\
.pct{color:#8b949e;font-size:12px}\
input#q{width:100%;padding:9px 12px;margin-bottom:14px;border-radius:8px;border:1px solid #30363d;background:#0d1117;color:#e6edf3;font-size:13.5px}\
.note{color:#8b949e;font-size:12.5px}\
.warn{border-left:3px solid #d29922;padding:8px 12px;background:#1f1a0f;border-radius:4px;color:#e3b341;margin-top:10px;font-size:12.5px}\
footer{color:#6e7681;text-align:center;font-size:12px;margin-top:24px}\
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

    // Search box
    h.push_str("<input id=\"q\" type=\"search\" placeholder=\"Filter tables by name or path…\" autocomplete=\"off\">\n");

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
    h.push_str("<div class=\"warn\">Informational only — DiskX never deletes files. Review candidates before removing anything.</div>\n</section>\n");

    h.push_str(&format!(
        "<footer>Generated by DiskX {} · read-only analysis</footer>\n",
        env!("CARGO_PKG_VERSION")
    ));
    h.push_str(
        "<script>\n\
(function(){var q=document.getElementById('q');if(!q)return;q.addEventListener('input',function(){var v=q.value.toLowerCase();document.querySelectorAll('table.filterable tbody tr').forEach(function(tr){tr.style.display=tr.textContent.toLowerCase().indexOf(v)>=0?'':'none';});});})();\n\
</script>\n</main>\n</body>\n</html>\n",
    );
    h
}
