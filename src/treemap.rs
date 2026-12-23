//! Compact, WizTree-style proportional treemap rendered directly in the terminal.
//!
//! Used by the base `diskx` / `diskx scan` report (unless `--no-treemap` is passed).
//! Renders rich truecolor ANSI tiles when colour is enabled, and clean Unicode
//! box-drawing blocks when colour is disabled.

use crate::format::{Palette, display_width, human_size, pct, truncate};
use crate::model::*;

#[derive(Clone, Debug)]
struct Item {
    label: String,
    size: u64,
    color_idx: usize,
}

#[derive(Clone, Copy, Debug)]
struct Rect {
    x: usize,
    y: usize,
    w: usize,
    h: usize,
}

#[derive(Clone, Debug)]
struct Placed {
    item: Item,
    rect: Rect,
}

/// Curated palette (rich mid-dark tones with high contrast for white labels).
const PALETTE_RGB: [(u8, u8, u8); 12] = [
    (31, 111, 235), // blue
    (35, 134, 54),  // emerald
    (137, 87, 229), // purple
    (191, 115, 16), // amber
    (27, 124, 131), // teal
    (191, 75, 138), // magenta
    (46, 134, 171), // steel cyan
    (82, 130, 56),  // olive green
    (116, 77, 169), // indigo
    (176, 86, 56),  // terracotta
    (56, 120, 120), // slate teal
    (96, 110, 128), // muted slate (also used for "Other")
];

fn collect_items(res: &ScanResult, max_tiles: usize) -> (Vec<Item>, u64) {
    let mut raw: Vec<(String, u64)> = res
        .children(0)
        .into_iter()
        .filter_map(|idx| {
            let e = &res.entries[idx as usize];
            let size = if e.is_dir() { e.sub_logical } else { e.logical };
            if size == 0 {
                return None;
            }
            let name = res.name(idx);
            let label = if e.is_dir() {
                format!("{name}/")
            } else {
                name.to_string()
            };
            Some((label, size))
        })
        .collect();

    raw.sort_by_key(|r| std::cmp::Reverse(r.1));
    let total: u64 = raw.iter().map(|r| r.1).sum();
    if total == 0 {
        return (Vec::new(), 0);
    }

    let cap = max_tiles.max(2);
    let mut items = Vec::new();
    if raw.len() <= cap {
        for (i, (label, size)) in raw.into_iter().enumerate() {
            items.push(Item {
                label,
                size,
                color_idx: i % (PALETTE_RGB.len() - 1),
            });
        }
    } else {
        let keep = cap - 1;
        let mut other_sum = 0u64;
        let mut other_count = 0usize;
        for (i, (label, size)) in raw.into_iter().enumerate() {
            if i < keep {
                items.push(Item {
                    label,
                    size,
                    color_idx: i % (PALETTE_RGB.len() - 1),
                });
            } else {
                other_sum = other_sum.saturating_add(size);
                other_count += 1;
            }
        }
        if other_sum > 0 {
            items.push(Item {
                label: format!("Other ({other_count})"),
                size: other_sum,
                color_idx: PALETTE_RGB.len() - 1,
            });
        }
    }
    (items, total)
}

/// Binary-split proportional treemap layout (accounts for ~2:1 terminal cell aspect ratio).
fn layout(items: &[Item], rect: Rect, out: &mut Vec<Placed>) {
    if items.is_empty() || rect.w == 0 || rect.h == 0 {
        return;
    }
    if items.len() == 1 || (rect.w < 2 && rect.h < 2) {
        out.push(Placed {
            item: items[0].clone(),
            rect,
        });
        return;
    }
    let total: u128 = items.iter().map(|i| i.size as u128).sum();
    if total == 0 {
        return;
    }

    // Split near the cumulative median for balanced tile aspect ratios.
    let half = total / 2;
    let mut acc: u128 = 0;
    let mut split = 1usize;
    for (idx, it) in items.iter().enumerate() {
        acc += it.size as u128;
        if acc >= half {
            split = (idx + 1).clamp(1, items.len() - 1);
            break;
        }
    }
    let left_sum: u128 = items[..split].iter().map(|i| i.size as u128).sum();

    // Terminal chars are ~2x taller than they are wide, so compare w against h * 2.
    let split_horiz = rect.w >= rect.h.saturating_mul(2);
    if split_horiz && rect.w >= 2 {
        let lw = ((rect.w as u128 * left_sum) / total).clamp(1, rect.w as u128 - 1) as usize;
        layout(
            &items[..split],
            Rect {
                x: rect.x,
                y: rect.y,
                w: lw,
                h: rect.h,
            },
            out,
        );
        layout(
            &items[split..],
            Rect {
                x: rect.x + lw,
                y: rect.y,
                w: rect.w - lw,
                h: rect.h,
            },
            out,
        );
    } else if rect.h >= 2 {
        let lh = ((rect.h as u128 * left_sum) / total).clamp(1, rect.h as u128 - 1) as usize;
        layout(
            &items[..split],
            Rect {
                x: rect.x,
                y: rect.y,
                w: rect.w,
                h: lh,
            },
            out,
        );
        layout(
            &items[split..],
            Rect {
                x: rect.x,
                y: rect.y + lh,
                w: rect.w,
                h: rect.h - lh,
            },
            out,
        );
    } else {
        out.push(Placed {
            item: items[0].clone(),
            rect,
        });
    }
}

fn pad_to(s: &str, width: usize) -> String {
    let w = display_width(s);
    if w >= width {
        truncate(s, width)
    } else {
        format!("{s}{}", " ".repeat(width - w))
    }
}

/// Render the treemap as lines ready to print to stdout.
pub fn render_treemap(res: &ScanResult, width: usize, height: usize, color: bool) -> Vec<String> {
    let w = width.clamp(24, 152);
    let h = height.clamp(4, 16);
    let max_tiles = if w >= 90 { 14 } else { 10 };
    let (items, total) = collect_items(res, max_tiles);
    if items.is_empty() || total == 0 {
        return Vec::new();
    }

    let mut placed = Vec::new();
    layout(&items, Rect { x: 0, y: 0, w, h }, &mut placed);

    if color {
        let mut lines = render_color(&placed, w, h, total);
        lines.extend(render_legend(&placed, w, total, true));
        lines
    } else {
        let mut lines = render_plain(&placed, w, h, total);
        lines.extend(render_legend(&placed, w, total, false));
        lines
    }
}

/// Compact multi-column detail strip below the treemap (serves as an always-visible
/// tooltip for every tile, including tiny slivers too narrow for inline labels).
fn render_legend(placed: &[Placed], width: usize, total: u64, color: bool) -> Vec<String> {
    if placed.is_empty() {
        return Vec::new();
    }
    let mut lines = Vec::new();
    let mut cur = String::new();
    let mut cur_w = 0usize;
    for p in placed {
        let pct_v = pct(p.item.size, total);
        let sz = human_size(p.item.size);
        let label = truncate(&p.item.label, 22);
        let plain_chunk = format!("■ {label} {sz} ({pct_v:.1}%)");
        let chunk_w = display_width(&plain_chunk);
        let sep_w = if cur_w > 0 { 3 } else { 0 };
        if cur_w > 0 && cur_w + sep_w + chunk_w > width {
            lines.push(cur);
            cur = String::new();
            cur_w = 0;
        }
        if cur_w > 0 {
            cur.push_str("   ");
            cur_w += 3;
        }
        if color {
            let (r, g, b) = PALETTE_RGB[p.item.color_idx];
            cur.push_str(&format!(
                "\x1b[38;2;{r};{g};{b}m■\x1b[0m {label} \x1b[90m{sz} ({pct_v:.1}%)\x1b[0m"
            ));
        } else {
            cur.push_str(&plain_chunk);
        }
        cur_w += chunk_w;
    }
    if !cur.is_empty() {
        lines.push(cur);
    }
    lines
}

fn render_color(placed: &[Placed], w: usize, h: usize, total: u64) -> Vec<String> {
    // Cell grid storing (tile_id, char, bold)
    let mut tile_of = vec![vec![usize::MAX; w]; h];
    let mut ch_grid = vec![vec![' '; w]; h];
    let mut bold_grid = vec![vec![false; w]; h];

    for (tid, p) in placed.iter().enumerate() {
        let r = p.rect;
        for row in tile_of.iter_mut().take((r.y + r.h).min(h)).skip(r.y) {
            for cell in row.iter_mut().take((r.x + r.w).min(w)).skip(r.x) {
                *cell = tid;
            }
        }
        // Leave a 1-column right edge or fill clean inner text
        let inner_w = r.w.saturating_sub(2);
        let pct_v = pct(p.item.size, total);
        let sz = human_size(p.item.size);
        let meta = if inner_w >= sz.len() + 7 {
            format!("{sz} · {pct_v:.0}%")
        } else {
            sz
        };

        if r.h >= 2 && inner_w >= 4 {
            let line1_y = r.y;
            let line2_y = r.y + 1;
            let l1 = truncate(&p.item.label, inner_w);
            let l2 = truncate(&meta, inner_w);
            for (i, c) in l1.chars().enumerate() {
                if r.x + 1 + i < w {
                    ch_grid[line1_y][r.x + 1 + i] = c;
                    bold_grid[line1_y][r.x + 1 + i] = true;
                }
            }
            for (i, c) in l2.chars().enumerate() {
                if r.x + 1 + i < w {
                    ch_grid[line2_y][r.x + 1 + i] = c;
                }
            }
        } else if r.h == 1 && inner_w >= 5 {
            let combined = format!("{} {}", p.item.label, meta);
            let text = if display_width(&combined) <= inner_w {
                combined
            } else {
                truncate(&p.item.label, inner_w)
            };
            for (i, c) in text.chars().enumerate() {
                if r.x + 1 + i < w {
                    ch_grid[r.y][r.x + 1 + i] = c;
                    bold_grid[r.y][r.x + 1 + i] = true;
                }
            }
        }
    }

    let mut lines = Vec::with_capacity(h);
    for y in 0..h {
        let mut s = String::with_capacity(w * 20);
        let mut cur_tid = usize::MAX;
        let mut cur_bold = false;
        for x in 0..w {
            let tid = tile_of[y][x];
            let c = ch_grid[y][x];
            // Thin subtle dark separator on tile boundaries for crisp WizTree feel
            let is_right_sep = x + 1 < w && tile_of[y][x + 1] != tid && c == ' ';
            let b = bold_grid[y][x];

            if tid == usize::MAX {
                if cur_tid != usize::MAX {
                    s.push_str("\x1b[0m");
                    cur_tid = usize::MAX;
                    cur_bold = false;
                }
                s.push(' ');
                continue;
            }
            if is_right_sep {
                s.push_str("\x1b[0m\x1b[48;2;13;17;23m ");
                cur_tid = usize::MAX;
                cur_bold = false;
                continue;
            }
            if tid != cur_tid || b != cur_bold {
                let (r, g, bl) = PALETTE_RGB[placed[tid].item.color_idx];
                if b {
                    s.push_str(&format!("\x1b[0;1;38;2;255;255;255;48;2;{r};{g};{bl}m"));
                } else {
                    s.push_str(&format!("\x1b[0;38;2;235;242;250;48;2;{r};{g};{bl}m"));
                }
                cur_tid = tid;
                cur_bold = b;
            }
            s.push(c);
        }
        s.push_str("\x1b[0m");
        lines.push(s);
    }
    lines
}

fn render_plain(placed: &[Placed], w: usize, h: usize, total: u64) -> Vec<String> {
    let mut grid = vec![vec![' '; w]; h];
    for p in placed {
        let r = p.rect;
        if r.w < 2 || r.h < 2 {
            for row in grid.iter_mut().skip(r.y).take(r.h) {
                for cell in row.iter_mut().skip(r.x).take(r.w) {
                    *cell = '░';
                }
            }
            continue;
        }
        let x2 = (r.x + r.w - 1).min(w - 1);
        let y2 = (r.y + r.h - 1).min(h - 1);
        for cell in grid[r.y].iter_mut().take(x2 + 1).skip(r.x) {
            *cell = '─';
        }
        for cell in grid[y2].iter_mut().take(x2 + 1).skip(r.x) {
            *cell = '─';
        }
        for row in grid.iter_mut().take(y2 + 1).skip(r.y) {
            row[r.x] = '│';
            row[x2] = '│';
        }
        grid[r.y][r.x] = '┌';
        grid[r.y][x2] = '┐';
        grid[y2][r.x] = '└';
        grid[y2][x2] = '┘';

        let inner_w = r.w.saturating_sub(2);
        let inner_h = r.h.saturating_sub(2);
        if inner_h >= 1 && inner_w >= 3 {
            let l1 = pad_to(&p.item.label, inner_w);
            for (i, c) in l1.chars().enumerate() {
                if r.x + 1 + i < x2 {
                    grid[r.y + 1][r.x + 1 + i] = c;
                }
            }
        }
        if inner_h >= 2 && inner_w >= 4 {
            let pct_v = pct(p.item.size, total);
            let meta = format!("{} ({:.0}%)", human_size(p.item.size), pct_v);
            let l2 = truncate(&meta, inner_w);
            for (i, c) in l2.chars().enumerate() {
                if r.x + 1 + i < x2 {
                    grid[r.y + 2][r.x + 1 + i] = c;
                }
            }
        }
    }
    grid.into_iter()
        .map(|row| row.into_iter().collect())
        .collect()
}

/// Print the treemap section directly inside `diskx` / `diskx scan`.
pub fn print_treemap(res: &ScanResult, pal: &Palette, term_width: usize) {
    let w = term_width.saturating_sub(4).clamp(40, 120);
    let h = if w >= 90 { 10 } else { 8 };
    let lines = render_treemap(res, w, h, pal.enabled);
    if lines.is_empty() {
        return;
    }
    println!();
    println!(
        "  {}  {}",
        pal.header("TREEMAP"),
        pal.gray("proportional · top entries · `diskx explore` for interactive zoom")
    );
    for line in lines {
        println!("  {line}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_scan() -> ScanResult {
        let mut names = Vec::new();
        let (off, len) = push_name(&mut names, "root");
        let mut root = Entry::new(0, off, len, KIND_DIR, 0x10, 0, 0, 0, 0);
        root.parent = NONE;
        let mut entries = vec![root];
        let children = [
            ("Videos", KIND_DIR, 500_000u64),
            ("Games", KIND_DIR, 300_000u64),
            ("Code", KIND_DIR, 120_000u64),
            ("dump.iso", KIND_FILE, 80_000u64),
        ];
        for (i, (n, kind, sz)) in children.iter().enumerate() {
            let (o, l) = push_name(&mut names, n);
            let mut e = Entry::new(
                (i + 1) as u64,
                o,
                l,
                *kind,
                if *kind == KIND_DIR { 0x10 } else { 0x80 },
                if *kind == KIND_DIR { 0 } else { *sz },
                if *kind == KIND_DIR { 0 } else { *sz },
                0,
                0,
            );
            e.parent = 0;
            if *kind == KIND_DIR {
                // Attach one dummy file inside each dir so sub_logical > 0.
                let idx = entries.len() as u32;
                entries.push(e);
                let (fo, fl) = push_name(&mut names, "data.bin");
                let mut f = Entry::new(100 + i as u64, fo, fl, KIND_FILE, 0x80, *sz, *sz, 0, 0);
                f.parent = idx;
                entries.push(f);
            } else {
                entries.push(e);
            }
        }
        let mut res = ScanResult {
            meta: ScanMeta::default(),
            names,
            entries,
            unique_allocated: 0,
            unique_files: 0,
        };
        res.rebuild_links();
        res.aggregate(0);
        res
    }

    #[test]
    fn plain_treemap_renders_exact_dimensions_and_labels() {
        let res = synthetic_scan();
        let lines = render_treemap(&res, 80, 10, false);
        assert!(lines.len() >= 10);
        for line in &lines[..10] {
            assert_eq!(line.chars().count(), 80);
        }
        let joined = lines.join("\n");
        assert!(joined.contains("Videos"));
        assert!(joined.contains("Games"));
        assert!(joined.contains("dump.iso"));
    }

    #[test]
    fn color_treemap_emits_truecolor_ansi_and_resets() {
        let res = synthetic_scan();
        let lines = render_treemap(&res, 80, 10, true);
        assert!(lines.len() >= 10);
        assert!(lines[0].contains("\x1b[0;1;38;2;255;255;255;48;2;"));
        assert!(lines.iter().all(|l| l.ends_with("\x1b[0m")));
    }

    #[test]
    fn empty_scan_produces_no_treemap() {
        let mut names = Vec::new();
        let (off, len) = push_name(&mut names, "empty");
        let res = ScanResult {
            meta: ScanMeta::default(),
            names,
            entries: vec![Entry::new(0, off, len, KIND_DIR, 0x10, 0, 0, 0, 0)],
            unique_allocated: 0,
            unique_files: 0,
        };
        assert!(render_treemap(&res, 80, 10, false).is_empty());
    }
}
