//! Interactive terminal UI (Ratatui + Crossterm).

use crate::analysis::{self, ExtRow, FileRow, SortKey};
use crate::format::*;
use crate::model::*;
use crate::scan::{self, ScanOptions};
use crate::util::{extension_label, extension_of};
use crossterm::event::{
    self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEventKind, KeyModifiers,
    MouseButton, MouseEvent, MouseEventKind,
};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};
use ratatui::{Frame, Terminal};
use std::io::{self, Stdout};
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Eq)]
enum View {
    Explorer,
    Treemap,
    Largest,
    Extensions,
    Help,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum InputMode {
    None,
    Search,
    ExtFilter,
}

const TREE_COLORS: [(u8, u8, u8); 14] = [
    (38, 79, 120),
    (63, 111, 159),
    (42, 109, 86),
    (87, 143, 74),
    (138, 109, 59),
    (158, 97, 60),
    (128, 72, 92),
    (106, 82, 140),
    (75, 88, 130),
    (60, 120, 120),
    (120, 110, 60),
    (100, 100, 100),
    (52, 92, 74),
    (116, 66, 110),
];

fn hash_color(s: &str) -> (u8, u8, u8) {
    let mut h: u32 = 2166136261;
    for b in s.bytes() {
        h ^= b as u32;
        h = h.wrapping_mul(16777619);
    }
    TREE_COLORS[(h as usize) % TREE_COLORS.len()]
}

pub struct App {
    res: ScanResult,
    target: PathBuf,
    is_volume: bool,
    scan_opts: ScanOptions,
    cwd: u32,
    selected: usize,
    scroll: usize,
    sort: SortKey,
    view: View,
    prev_view: View,
    search: String,
    ext_filter: String,
    input_mode: InputMode,
    input_buf: String,
    show_meta: bool,
    status: String,
    status_until: Option<Instant>,
    listing: Vec<u32>,
    largest_cache: Option<Vec<FileRow>>,
    ext_cache: Option<Vec<ExtRow>>,
    tree_items: Vec<u32>,
    tree_rects: Vec<(u32, Rect)>,
    hover_pos: Option<(u16, u16)>,
    hover_idx: Option<u32>,
    should_quit: bool,
}

impl App {
    fn new(res: ScanResult, target: PathBuf, is_volume: bool, scan_opts: ScanOptions) -> Self {
        let mut app = App {
            res,
            target,
            is_volume,
            scan_opts,
            cwd: 0,
            selected: 0,
            scroll: 0,
            sort: SortKey::Logical,
            view: View::Explorer,
            prev_view: View::Explorer,
            search: String::new(),
            ext_filter: String::new(),
            input_mode: InputMode::None,
            input_buf: String::new(),
            show_meta: false,
            status: String::new(),
            status_until: None,
            listing: Vec::new(),
            largest_cache: None,
            ext_cache: None,
            tree_items: Vec::new(),
            tree_rects: Vec::new(),
            hover_pos: None,
            hover_idx: None,
            should_quit: false,
        };
        app.refresh_listing();
        app
    }

    fn set_status(&mut self, s: impl Into<String>) {
        self.status = s.into();
        self.status_until = Some(Instant::now() + Duration::from_secs(4));
    }

    fn refresh_listing(&mut self) {
        let mut kids = self.res.children(self.cwd);
        let search = self.search.to_lowercase();
        let ext_filter = self
            .ext_filter
            .trim()
            .trim_start_matches('.')
            .to_lowercase();
        kids.retain(|&idx| {
            let e = &self.res.entries[idx as usize];
            let name = self.res.name(idx);
            if !search.is_empty() && !name.to_lowercase().contains(&search) {
                return false;
            }
            if !ext_filter.is_empty() && !e.is_dir() {
                match extension_of(name) {
                    Some(ext) if ext == ext_filter => {}
                    _ => return false,
                }
            }
            true
        });
        let sort = self.sort;
        let res = &self.res;
        kids.sort_by(|&a, &b| {
            let ea = &res.entries[a as usize];
            let eb = &res.entries[b as usize];
            let name_cmp = res.name(a).to_lowercase().cmp(&res.name(b).to_lowercase());
            match sort {
                SortKey::Name => ea.is_dir().cmp(&eb.is_dir()).reverse().then(name_cmp),
                SortKey::Modified => eb.modified.cmp(&ea.modified).then(name_cmp),
                SortKey::Allocated => eb
                    .sub_allocated
                    .cmp(&ea.sub_allocated)
                    .then_with(|| eb.is_dir().cmp(&ea.is_dir()))
                    .then(name_cmp),
                SortKey::Logical => eb
                    .sub_logical
                    .cmp(&ea.sub_logical)
                    .then_with(|| eb.is_dir().cmp(&ea.is_dir()))
                    .then(name_cmp),
            }
        });
        self.listing = kids;
        if self.selected >= self.listing.len() {
            self.selected = self.listing.len().saturating_sub(1);
        }
        self.scroll = 0;
        // Treemap items: top children by logical size.
        let mut tree = self.res.children(self.cwd);
        tree.sort_by(|&a, &b| {
            let ea = &self.res.entries[a as usize];
            let eb = &self.res.entries[b as usize];
            eb.sub_logical
                .cmp(&ea.sub_logical)
                .then_with(|| res.name(a).cmp(res.name(b)))
        });
        tree.truncate(64);
        self.tree_items = tree;
    }

    fn sort_label(&self) -> &'static str {
        match self.sort {
            SortKey::Logical => "size",
            SortKey::Allocated => "allocated",
            SortKey::Name => "name",
            SortKey::Modified => "modified",
        }
    }

    fn list_len(&self) -> usize {
        match self.view {
            View::Explorer | View::Treemap => self.listing.len(),
            View::Largest => self.largest_cache.as_ref().map(|v| v.len()).unwrap_or(0),
            View::Extensions => self.ext_cache.as_ref().map(|v| v.len()).unwrap_or(0),
            View::Help => 0,
        }
    }

    fn selected_entry(&self) -> Option<u32> {
        match self.view {
            View::Explorer => self.listing.get(self.selected).copied(),
            View::Treemap => self.tree_items.get(self.selected).copied(),
            View::Largest => self
                .largest_cache
                .as_ref()
                .and_then(|v| v.get(self.selected))
                .map(|f| f.idx),
            View::Extensions => None,
            View::Help => None,
        }
    }

    fn ensure_view_data(&mut self) {
        match self.view {
            View::Largest => {
                if self.largest_cache.is_none() {
                    self.largest_cache = Some(analysis::largest_files(
                        &self.res,
                        500,
                        SortKey::Logical,
                        &crate::util::FileFilter::default(),
                    ));
                }
            }
            View::Extensions if self.ext_cache.is_none() => {
                self.ext_cache = Some(analysis::extension_stats(
                    &self.res,
                    &crate::util::FileFilter::default(),
                ));
            }
            _ => {}
        }
        let len = self.list_len();
        if self.selected >= len {
            self.selected = len.saturating_sub(1);
        }
    }

    fn rescan(&mut self) {
        self.set_status("Rescanning...");
        let mut opts = self.scan_opts.clone();
        opts.show_progress = false;
        match scan::scan_path(&self.target, self.is_volume, &opts) {
            Ok(res) => {
                self.res = res;
                self.cwd = 0;
                self.selected = 0;
                self.scroll = 0;
                self.largest_cache = None;
                self.ext_cache = None;
                self.refresh_listing();
                let t = format_duration_ms(self.res.meta.duration_ms);
                let eng = self.res.meta.source.label();
                self.set_status(format!("Rescan complete in {} ({})", t, eng));
            }
            Err(e) => self.set_status(format!("Rescan failed: {}", e)),
        }
    }

    fn open_in_explorer(&mut self) {
        let idx = self.selected_entry().unwrap_or(self.cwd);
        let abs = self.res.abs_path(idx);
        let is_dir = self.res.entries[idx as usize].is_dir();
        match reveal_in_file_manager(&abs, is_dir) {
            Ok(_) => self.set_status(format!("Opened in file manager: {}", abs.display())),
            Err(e) => self.set_status(format!("Could not open file manager: {}", e)),
        }
    }

    fn enter_dir(&mut self, idx: u32) {
        if self.res.entries[idx as usize].is_dir() {
            self.cwd = idx;
            self.selected = 0;
            self.scroll = 0;
            self.search.clear();
            self.ext_filter.clear();
            self.refresh_listing();
        } else {
            self.set_status(format!(
                "{}  ({} logical, {} allocated)",
                self.res.name(idx),
                human_size(self.res.entries[idx as usize].logical),
                human_size(self.res.entries[idx as usize].allocated)
            ));
        }
    }

    fn go_parent(&mut self) {
        if self.cwd == 0 {
            return;
        }
        let old = self.cwd;
        let parent = self.res.entries[old as usize].parent;
        if parent == NONE {
            return;
        }
        self.cwd = parent;
        self.search.clear();
        self.ext_filter.clear();
        self.refresh_listing();
        if let Some(pos) = self.listing.iter().position(|&x| x == old) {
            self.selected = pos;
        }
    }

    fn move_sel(&mut self, delta: i64) {
        let len = self.list_len();
        if len == 0 {
            self.selected = 0;
            return;
        }
        let cur = self.selected as i64;
        let next = (cur + delta).clamp(0, len as i64 - 1);
        self.selected = next as usize;
    }

    fn handle_key(&mut self, code: KeyCode, mods: KeyModifiers) {
        if self.input_mode != InputMode::None {
            match code {
                KeyCode::Esc => {
                    self.input_mode = InputMode::None;
                }
                KeyCode::Enter => {
                    self.input_mode = InputMode::None;
                }
                KeyCode::Backspace => {
                    self.input_buf.pop();
                    self.apply_input();
                }
                KeyCode::Char(c) => {
                    if mods.contains(KeyModifiers::CONTROL) && c == 'c' {
                        self.should_quit = true;
                        return;
                    }
                    self.input_buf.push(c);
                    self.apply_input();
                }
                _ => {}
            }
            return;
        }
        if self.show_meta {
            if matches!(
                code,
                KeyCode::Char('m') | KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q')
            ) {
                self.show_meta = false;
                if code == KeyCode::Char('q') {
                    self.should_quit = true;
                }
            }
            return;
        }
        if mods.contains(KeyModifiers::CONTROL) && matches!(code, KeyCode::Char('c')) {
            self.should_quit = true;
            return;
        }
        match code {
            KeyCode::Char('q') => self.should_quit = true,
            KeyCode::Up | KeyCode::Char('k') => self.move_sel(-1),
            KeyCode::Down | KeyCode::Char('j') => self.move_sel(1),
            KeyCode::PageUp => self.move_sel(-10),
            KeyCode::PageDown => self.move_sel(10),
            KeyCode::Home | KeyCode::Char('g') => self.selected = 0,
            KeyCode::End | KeyCode::Char('G') => {
                let len = self.list_len();
                self.selected = len.saturating_sub(1);
            }
            KeyCode::Enter | KeyCode::Right | KeyCode::Char('l') => {
                if let Some(idx) = self.selected_entry() {
                    if self.view == View::Largest {
                        // Jump to the file's parent directory in the explorer.
                        let parent = self.res.entries[idx as usize].parent;
                        if parent != NONE {
                            self.cwd = parent;
                            self.view = View::Explorer;
                            self.search.clear();
                            self.ext_filter.clear();
                            self.refresh_listing();
                            if let Some(pos) = self.listing.iter().position(|&x| x == idx) {
                                self.selected = pos;
                            }
                        }
                    } else if self.view == View::Extensions {
                        self.set_status("Extensions view: press 1 to return to the explorer");
                    } else {
                        self.enter_dir(idx);
                    }
                }
            }
            KeyCode::Backspace | KeyCode::Left | KeyCode::Char('h') => {
                if self.view == View::Help {
                    self.view = self.prev_view;
                } else {
                    self.go_parent();
                }
            }
            KeyCode::Char('s') => {
                self.sort = match self.sort {
                    SortKey::Logical => SortKey::Allocated,
                    SortKey::Allocated => SortKey::Name,
                    SortKey::Name => SortKey::Modified,
                    SortKey::Modified => SortKey::Logical,
                };
                self.refresh_listing();
                self.set_status(format!("Sort: {}", self.sort_label()));
            }
            KeyCode::Tab => {
                let next = match self.view {
                    View::Explorer => View::Treemap,
                    View::Treemap => View::Largest,
                    View::Largest => View::Extensions,
                    View::Extensions => View::Explorer,
                    View::Help => View::Explorer,
                };
                self.view = next;
                self.selected = 0;
                self.scroll = 0;
                self.ensure_view_data();
            }
            KeyCode::Char('1') => {
                self.view = View::Explorer;
                self.selected = 0;
                self.scroll = 0;
            }
            KeyCode::Char('2') => {
                self.view = View::Treemap;
                self.selected = 0;
                self.scroll = 0;
            }
            KeyCode::Char('3') => {
                self.view = View::Largest;
                self.selected = 0;
                self.scroll = 0;
                self.ensure_view_data();
            }
            KeyCode::Char('4') => {
                self.view = View::Extensions;
                self.selected = 0;
                self.scroll = 0;
                self.ensure_view_data();
            }
            KeyCode::Char('/') => {
                self.input_mode = InputMode::Search;
                self.input_buf = self.search.clone();
                if self.view != View::Explorer && self.view != View::Treemap {
                    self.view = View::Explorer;
                }
            }
            KeyCode::Char('f') => {
                self.input_mode = InputMode::ExtFilter;
                self.input_buf = self.ext_filter.clone();
                if self.view != View::Explorer && self.view != View::Treemap {
                    self.view = View::Explorer;
                }
            }
            KeyCode::Char('c') => {
                self.search.clear();
                self.ext_filter.clear();
                self.selected = 0;
                self.refresh_listing();
                self.set_status("Filters cleared");
            }
            KeyCode::Char('r') => self.rescan(),
            KeyCode::Char('o') => self.open_in_explorer(),
            KeyCode::Char('m') => {
                if self.selected_entry().is_some() {
                    self.show_meta = true;
                }
            }
            KeyCode::Char('?') => {
                if self.view == View::Help {
                    self.view = self.prev_view;
                } else {
                    self.prev_view = self.view;
                    self.view = View::Help;
                }
            }
            KeyCode::Esc => {
                if self.view == View::Help {
                    self.view = self.prev_view;
                } else if !self.search.is_empty() || !self.ext_filter.is_empty() {
                    self.search.clear();
                    self.ext_filter.clear();
                    self.refresh_listing();
                }
            }
            _ => {}
        }
    }

    fn apply_input(&mut self) {
        match self.input_mode {
            InputMode::Search => self.search = self.input_buf.clone(),
            InputMode::ExtFilter => self.ext_filter = self.input_buf.clone(),
            InputMode::None => {}
        }
        self.selected = 0;
        self.refresh_listing();
    }

    fn draw(&mut self, f: &mut Frame) {
        let area = f.area();
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Min(5),
                Constraint::Length(1),
            ])
            .split(area);
        self.draw_header(f, chunks[0]);
        match self.view {
            View::Explorer => self.draw_explorer(f, chunks[1]),
            View::Treemap => self.draw_treemap(f, chunks[1]),
            View::Largest => self.draw_largest(f, chunks[1]),
            View::Extensions => self.draw_extensions(f, chunks[1]),
            View::Help => self.draw_help(f, chunks[1]),
        }
        self.draw_footer(f, chunks[2]);
        if self.show_meta {
            self.draw_meta_popup(f, area);
        }
    }

    fn draw_header(&self, f: &mut Frame, area: Rect) {
        let w = area.width as usize;
        let m = &self.res.meta;
        let title = format!(" DiskX  ·  {}", truncate(&m.target, w.saturating_sub(28)));
        let right = format!("{} ", m.source.label());
        let pad_len = w.saturating_sub(display_width(&title) + display_width(&right));
        let line1 = Line::from(vec![
            Span::styled(
                title,
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" ".repeat(pad_len)),
            Span::styled(right, Style::default().fg(Color::Green)),
        ]);
        let stats = format!(
            " {} logical  ·  {} allocated  ·  {} files  ·  {} dirs  ·  scan {}",
            human_size(self.res.total_logical()),
            human_size(self.res.unique_allocated),
            human_count(self.res.file_count()),
            human_count(self.res.dir_count()),
            format_duration_ms(m.duration_ms)
        );
        let line2 = Line::from(Span::styled(stats, Style::default().fg(Color::Gray)));
        let mut spans: Vec<Span> = Vec::new();
        let tabs: [(&str, View, &str); 4] = [
            ("1", View::Explorer, "Explorer"),
            ("2", View::Treemap, "Treemap"),
            ("3", View::Largest, "Largest"),
            ("4", View::Extensions, "Extensions"),
        ];
        spans.push(Span::raw(" "));
        for (key, view, label) in tabs {
            let active = self.view == view;
            let style = if active {
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Cyan)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::Gray)
            };
            spans.push(Span::styled(format!(" {}) {} ", key, label), style));
            spans.push(Span::raw(" "));
        }
        if !self.search.is_empty() {
            spans.push(Span::styled(
                format!(" search:\"{}\" ", self.search),
                Style::default().fg(Color::Yellow),
            ));
        }
        if !self.ext_filter.is_empty() {
            spans.push(Span::styled(
                format!(" ext:\"{}\" ", self.ext_filter),
                Style::default().fg(Color::Magenta),
            ));
        }
        let line3 = Line::from(spans);
        let text = Text::from(vec![line1, line2, line3]);
        let block = Block::default()
            .borders(Borders::BOTTOM)
            .border_style(Style::default().fg(Color::DarkGray));
        f.render_widget(Paragraph::new(text).block(block), area);
    }

    fn draw_explorer(&mut self, f: &mut Frame, area: Rect) {
        let cwd_path = self.res.abs_path(self.cwd).to_string_lossy().to_string();
        let title = format!(
            " {}  ·  {} items  ·  sort: {} ",
            truncate(&cwd_path, area.width.saturating_sub(40) as usize),
            self.listing.len(),
            self.sort_label()
        );
        let block = Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::DarkGray))
            .title(Span::styled(
                title,
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ));
        let inner = Rect {
            x: area.x + 1,
            y: area.y + 1,
            width: area.width.saturating_sub(2),
            height: area.height.saturating_sub(2),
        };
        f.render_widget(block, area);
        if inner.height == 0 || inner.width == 0 {
            return;
        }
        let visible = inner.height as usize;
        if self.selected < self.scroll {
            self.scroll = self.selected;
        } else if self.selected >= self.scroll + visible {
            self.scroll = self.selected + 1 - visible;
        }
        let total = if self.cwd == 0 {
            self.res.total_logical().max(1)
        } else {
            self.res.entries[self.cwd as usize].sub_logical.max(1)
        };
        let width = inner.width as usize;
        let bar_w = if width >= 100 {
            12
        } else if width >= 78 {
            8
        } else {
            5
        };
        let show_alloc = width >= 92;
        let show_date = width >= 108;
        let fixed = 4
            + 1
            + 10
            + 1
            + 6
            + 1
            + bar_w
            + 1
            + if show_alloc { 11 } else { 0 }
            + if show_date { 11 } else { 0 };
        let name_w = width.saturating_sub(fixed).max(8);
        let mut lines: Vec<Line> = Vec::new();
        if self.listing.is_empty() {
            lines.push(Line::from(Span::styled(
                if self.search.is_empty() && self.ext_filter.is_empty() {
                    "  (empty directory)"
                } else {
                    "  (no entries match the current filter — press c to clear)"
                },
                Style::default().fg(Color::Gray),
            )));
        }
        let end = (self.scroll + visible).min(self.listing.len());
        for row_i in self.scroll..end {
            let idx = self.listing[row_i];
            let e = &self.res.entries[idx as usize];
            let name = self.res.name(idx);
            let sel = row_i == self.selected;
            let base = if sel {
                Style::default()
                    .bg(Color::Rgb(35, 60, 95))
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };
            let is_dir = e.is_dir();
            let size = if is_dir { e.sub_logical } else { e.logical };
            let alloc = if is_dir { e.sub_allocated } else { e.allocated };
            let p = pct(size, total);
            let icon_style = base.fg(if is_dir { Color::Cyan } else { Color::DarkGray });
            let name_style = base.fg(if is_dir { Color::Cyan } else { Color::White });
            let size_style = base.fg(Color::Green);
            let dim_style = base.fg(Color::Gray);
            let bar = make_bar(size, total, bar_w);
            let bar_color = if p >= 50.0 {
                Color::Red
            } else if p >= 20.0 {
                Color::Yellow
            } else if p >= 5.0 {
                Color::Green
            } else {
                Color::Cyan
            };
            let mut spans = vec![
                Span::styled(if is_dir { "DIR " } else { "FILE" }, icon_style),
                Span::raw(" "),
                Span::styled(pad(&truncate(name, name_w), name_w, false), name_style),
                Span::raw(" "),
                Span::styled(pad(&human_size(size), 10, true), size_style),
                Span::raw(" "),
                Span::styled(pad(&format!("{:.1}%", p), 6, true), base.fg(Color::White)),
                Span::raw(" "),
                Span::styled(bar, base.fg(bar_color)),
            ];
            if show_alloc {
                spans.push(Span::raw(" "));
                spans.push(Span::styled(pad(&human_size(alloc), 10, true), dim_style));
            }
            if show_date {
                spans.push(Span::raw(" "));
                spans.push(Span::styled(
                    pad(&format_filetime(e.modified), 16, false),
                    dim_style,
                ));
            }
            lines.push(Line::from(spans));
        }
        f.render_widget(Paragraph::new(Text::from(lines)), inner);
    }

    fn treemap_layout(
        items: &[(u32, u64)],
        area: Rect,
        horizontal: bool,
        out: &mut Vec<(u32, Rect)>,
    ) {
        if items.is_empty() || area.width == 0 || area.height == 0 {
            return;
        }
        if items.len() == 1 {
            out.push((items[0].0, area));
            return;
        }
        let can_h = area.width >= 2;
        let can_v = area.height >= 2;
        if !can_h && !can_v {
            out.push((items[0].0, area));
            return;
        }
        let horizontal = if can_h && can_v { horizontal } else { can_h };
        let total: u64 = items.iter().map(|(_, w)| (*w).max(1)).sum::<u64>().max(1);
        let mut acc = 0u64;
        let mut split = 1usize;
        for (i, (_, w)) in items.iter().enumerate() {
            acc += (*w).max(1);
            if acc * 2 >= total {
                split = (i + 1).clamp(1, items.len() - 1);
                break;
            }
            split = (i + 1).min(items.len() - 1);
        }
        let split = split.clamp(1, items.len() - 1);
        let (left, right) = items.split_at(split);
        let wl: u64 = left.iter().map(|(_, w)| (*w).max(1)).sum();
        let wr: u64 = right.iter().map(|(_, w)| (*w).max(1)).sum();
        if horizontal {
            let lw = ((area.width as u64 * wl) / (wl + wr)).clamp(1, area.width as u64 - 1) as u16;
            let a = Rect {
                x: area.x,
                y: area.y,
                width: lw,
                height: area.height,
            };
            let b = Rect {
                x: area.x + lw,
                y: area.y,
                width: area.width - lw,
                height: area.height,
            };
            Self::treemap_layout(left, a, !horizontal, out);
            Self::treemap_layout(right, b, !horizontal, out);
        } else {
            let lh =
                ((area.height as u64 * wl) / (wl + wr)).clamp(1, area.height as u64 - 1) as u16;
            let a = Rect {
                x: area.x,
                y: area.y,
                width: area.width,
                height: lh,
            };
            let b = Rect {
                x: area.x,
                y: area.y + lh,
                width: area.width,
                height: area.height - lh,
            };
            Self::treemap_layout(left, a, !horizontal, out);
            Self::treemap_layout(right, b, !horizontal, out);
        }
    }

    fn draw_treemap(&mut self, f: &mut Frame, area: Rect) {
        let cwd_path = self.res.abs_path(self.cwd).to_string_lossy().to_string();
        let title = format!(
            " Treemap  ·  {}  ·  {} blocks  ·  hover: tooltip · click/Enter: open ",
            truncate(&cwd_path, area.width.saturating_sub(62) as usize),
            self.tree_items.len()
        );
        let block = Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::DarkGray))
            .title(Span::styled(
                title,
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ));
        let inner = Rect {
            x: area.x + 1,
            y: area.y + 1,
            width: area.width.saturating_sub(2),
            height: area.height.saturating_sub(2),
        };
        f.render_widget(block, area);
        if inner.width == 0 || inner.height == 0 {
            return;
        }
        if self.tree_items.is_empty() {
            f.render_widget(
                Paragraph::new("  (nothing to visualise)").style(Style::default().fg(Color::Gray)),
                inner,
            );
            return;
        }
        if self.selected >= self.tree_items.len() {
            self.selected = self.tree_items.len() - 1;
        }
        let items: Vec<(u32, u64)> = self
            .tree_items
            .iter()
            .map(|&idx| {
                let e = &self.res.entries[idx as usize];
                let w = if e.is_dir() { e.sub_logical } else { e.logical };
                (idx, w.max(1))
            })
            .collect();
        let mut rects: Vec<(u32, Rect)> = Vec::new();
        let horizontal = inner.width >= inner.height;
        Self::treemap_layout(&items, inner, horizontal, &mut rects);
        self.tree_rects = rects.clone();
        self.hover_idx = self.hover_pos.and_then(|(mx, my)| {
            rects
                .iter()
                .find(|(_, r)| mx >= r.x && mx < r.x + r.width && my >= r.y && my < r.y + r.height)
                .map(|(idx, _)| *idx)
        });
        for (idx, rect) in &rects {
            if rect.width == 0 || rect.height == 0 {
                continue;
            }
            let e = &self.res.entries[*idx as usize];
            let name = self.res.name(*idx);
            let size = if e.is_dir() { e.sub_logical } else { e.logical };
            let (cr, cg, cb) = if e.is_dir() {
                hash_color(&format!("dir:{}", name))
            } else {
                hash_color(&extension_label(name))
            };
            let is_sel = self.tree_items.get(self.selected) == Some(idx);
            let is_hover = self.hover_idx == Some(*idx);
            let bg = if is_hover {
                Color::Rgb(
                    cr.saturating_add(28),
                    cg.saturating_add(28),
                    cb.saturating_add(28),
                )
            } else {
                Color::Rgb(cr, cg, cb)
            };
            let fill = Block::default().style(Style::default().bg(bg));
            f.render_widget(fill, *rect);
            if is_sel || is_hover {
                let bcolor = if is_sel { Color::White } else { Color::Cyan };
                let border = Block::default()
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(bcolor).add_modifier(Modifier::BOLD));
                f.render_widget(border, *rect);
            }
            if rect.width >= 4 && rect.height >= 1 {
                let label_w = rect.width.saturating_sub(2) as usize;
                let text_area = if is_sel && rect.height >= 3 && rect.width >= 6 {
                    Rect {
                        x: rect.x + 1,
                        y: rect.y + 1,
                        width: rect.width - 2,
                        height: rect.height - 2,
                    }
                } else {
                    *rect
                };
                let mut spans = vec![Span::styled(
                    truncate(name, label_w),
                    Style::default()
                        .fg(Color::White)
                        .add_modifier(Modifier::BOLD),
                )];
                if text_area.height >= 2 {
                    spans.push(Span::raw("\n"));
                    spans.push(Span::styled(
                        human_size(size),
                        Style::default().fg(Color::Rgb(235, 235, 235)),
                    ));
                }
                f.render_widget(Paragraph::new(Text::from(Line::from(spans))), text_area);
            }
        }
        // Summary of selected item at bottom-right of the block.
        if let Some(&idx) = self.tree_items.get(self.selected) {
            let e = &self.res.entries[idx as usize];
            let size = if e.is_dir() { e.sub_logical } else { e.logical };
            let label = format!(
                " {}  {} ",
                truncate(self.res.name(idx), 40),
                human_size(size)
            );
            let lw = display_width(&label) as u16;
            if lw + 2 < inner.width {
                let r = Rect {
                    x: inner.x + inner.width - lw,
                    y: inner.y + inner.height - 1,
                    width: lw,
                    height: 1,
                };
                f.render_widget(Clear, r);
                f.render_widget(
                    Paragraph::new(Line::from(Span::styled(
                        label,
                        Style::default()
                            .fg(Color::Black)
                            .bg(Color::White)
                            .add_modifier(Modifier::BOLD),
                    ))),
                    r,
                );
            }
        }
        // Floating interactive tooltip card when hovering a tile.
        if let (Some(idx), Some((mx, my))) = (self.hover_idx, self.hover_pos) {
            self.draw_treemap_tooltip(f, inner, idx, mx, my);
        }
    }

    fn draw_treemap_tooltip(&self, f: &mut Frame, bounds: Rect, idx: u32, mx: u16, my: u16) {
        if bounds.width < 28 || bounds.height < 6 {
            return;
        }
        let e = &self.res.entries[idx as usize];
        let name = self.res.name(idx);
        let is_dir = e.is_dir();
        let logical = if is_dir { e.sub_logical } else { e.logical };
        let allocated = if is_dir { e.sub_allocated } else { e.allocated };
        let parent_total = self.res.entries[self.cwd as usize].sub_logical.max(1);
        let share = pct(logical, parent_total);
        let kind = if is_dir { "folder" } else { "file" };
        let items_s = if is_dir {
            format!(
                "{} files · {} dirs",
                human_count(e.sub_files as u64),
                human_count(e.sub_dirs.saturating_sub(1) as u64)
            )
        } else {
            extension_label(name)
        };
        let mod_s = format_filetime(e.modified);
        let tw = 44u16.min(bounds.width.saturating_sub(2));
        let th = 7u16;
        let max_x = (bounds.x + bounds.width).saturating_sub(tw);
        let max_y = (bounds.y + bounds.height).saturating_sub(th);
        let tx = if mx + 2 + tw <= bounds.x + bounds.width {
            mx + 2
        } else {
            mx.saturating_sub(tw + 1).max(bounds.x)
        }
        .min(max_x);
        let ty = if my + 1 + th <= bounds.y + bounds.height {
            my + 1
        } else {
            my.saturating_sub(th).max(bounds.y)
        }
        .min(max_y);
        let tip = Rect {
            x: tx,
            y: ty,
            width: tw,
            height: th,
        };
        let inner_w = tw.saturating_sub(4) as usize;
        let lines = vec![
            Line::from(vec![
                Span::styled(
                    truncate(name, inner_w.saturating_sub(8)),
                    Style::default()
                        .fg(Color::White)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(format!(" [{kind}]"), Style::default().fg(Color::Cyan)),
            ]),
            Line::from(vec![
                Span::styled("Logical  ", Style::default().fg(Color::Gray)),
                Span::styled(
                    format!("{}  ({share:.1}%)", human_size(logical)),
                    Style::default().fg(Color::Green),
                ),
            ]),
            Line::from(vec![
                Span::styled("Alloc    ", Style::default().fg(Color::Gray)),
                Span::styled(human_size(allocated), Style::default().fg(Color::White)),
            ]),
            Line::from(vec![
                Span::styled(
                    if is_dir { "Items    " } else { "Type     " },
                    Style::default().fg(Color::Gray),
                ),
                Span::styled(
                    truncate(&items_s, inner_w.saturating_sub(9)),
                    Style::default().fg(Color::White),
                ),
            ]),
            Line::from(vec![
                Span::styled("Modified ", Style::default().fg(Color::Gray)),
                Span::styled(mod_s, Style::default().fg(Color::DarkGray)),
            ]),
        ];
        let block = Block::default()
            .borders(Borders::ALL)
            .title(" Details (click: open · m: meta) ")
            .border_style(Style::default().fg(Color::Cyan))
            .style(Style::default().bg(Color::Rgb(16, 22, 32)));
        f.render_widget(Clear, tip);
        f.render_widget(Paragraph::new(lines).block(block), tip);
    }

    fn draw_largest(&mut self, f: &mut Frame, area: Rect) {
        self.ensure_view_data();
        let title = " Largest files  ·  ↑↓ scroll, Enter jump to location, o open in Explorer ";
        let block = Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::DarkGray))
            .title(Span::styled(
                title,
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ));
        let inner = Rect {
            x: area.x + 1,
            y: area.y + 1,
            width: area.width.saturating_sub(2),
            height: area.height.saturating_sub(2),
        };
        f.render_widget(block, area);
        if inner.height == 0 || inner.width == 0 {
            return;
        }
        let visible = inner.height as usize;
        let len = self.largest_cache.as_ref().map(|v| v.len()).unwrap_or(0);
        if len == 0 {
            f.render_widget(
                Paragraph::new("  (no files)").style(Style::default().fg(Color::Gray)),
                inner,
            );
            return;
        }
        if self.selected >= len {
            self.selected = len - 1;
        }
        if self.selected < self.scroll {
            self.scroll = self.selected;
        } else if self.selected >= self.scroll + visible {
            self.scroll = self.selected + 1 - visible;
        }
        let width = inner.width as usize;
        let path_w = width.saturating_sub(54).max(12);
        let mut lines: Vec<Line> = Vec::new();
        let rows = self.largest_cache.as_ref().unwrap();
        for (row_i, row) in rows
            .iter()
            .enumerate()
            .take((self.scroll + visible).min(len))
            .skip(self.scroll)
        {
            let sel = row_i == self.selected;
            let base = if sel {
                Style::default()
                    .bg(Color::Rgb(35, 60, 95))
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };
            let path = if row.path.is_empty() {
                &row.name
            } else {
                &row.path
            };
            lines.push(Line::from(vec![
                Span::styled(format!("{:>4} ", row_i + 1), base.fg(Color::DarkGray)),
                Span::styled(
                    pad(&human_size(row.logical), 10, true),
                    base.fg(Color::Green),
                ),
                Span::raw(" "),
                Span::styled(
                    pad(&human_size(row.allocated), 10, true),
                    base.fg(Color::Gray),
                ),
                Span::raw(" "),
                Span::styled(
                    pad(&format_filetime(row.modified), 16, false),
                    base.fg(Color::Gray),
                ),
                Span::raw(" "),
                Span::styled(pad(&row.ext, 8, false), base.fg(Color::Magenta)),
                Span::raw(" "),
                Span::styled(truncate(path, path_w), base.fg(Color::White)),
            ]));
        }
        f.render_widget(Paragraph::new(Text::from(lines)), inner);
    }

    fn draw_extensions(&mut self, f: &mut Frame, area: Rect) {
        self.ensure_view_data();
        let title = " Extension breakdown ";
        let block = Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::DarkGray))
            .title(Span::styled(
                title,
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ));
        let inner = Rect {
            x: area.x + 1,
            y: area.y + 1,
            width: area.width.saturating_sub(2),
            height: area.height.saturating_sub(2),
        };
        f.render_widget(block, area);
        if inner.height == 0 || inner.width == 0 {
            return;
        }
        let visible = inner.height as usize;
        let len = self.ext_cache.as_ref().map(|v| v.len()).unwrap_or(0);
        if len == 0 {
            f.render_widget(
                Paragraph::new("  (no files)").style(Style::default().fg(Color::Gray)),
                inner,
            );
            return;
        }
        if self.selected >= len {
            self.selected = len - 1;
        }
        if self.selected < self.scroll {
            self.scroll = self.selected;
        } else if self.selected >= self.scroll + visible {
            self.scroll = self.selected + 1 - visible;
        }
        let total = self.res.total_logical().max(1);
        let width = inner.width as usize;
        let bar_w = if width >= 90 { 20 } else { 10 };
        let mut lines: Vec<Line> = Vec::new();
        let rows = self.ext_cache.as_ref().unwrap();
        for (row_i, row) in rows
            .iter()
            .enumerate()
            .take((self.scroll + visible).min(len))
            .skip(self.scroll)
        {
            let sel = row_i == self.selected;
            let base = if sel {
                Style::default()
                    .bg(Color::Rgb(35, 60, 95))
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };
            let p = pct(row.logical, total);
            lines.push(Line::from(vec![
                Span::styled(pad(&row.ext, 12, false), base.fg(Color::Cyan)),
                Span::raw(" "),
                Span::styled(
                    pad(&human_count(row.files), 10, true),
                    base.fg(Color::White),
                ),
                Span::raw(" "),
                Span::styled(
                    pad(&human_size(row.logical), 11, true),
                    base.fg(Color::Green),
                ),
                Span::raw(" "),
                Span::styled(
                    pad(&human_size(row.allocated), 11, true),
                    base.fg(Color::Gray),
                ),
                Span::raw(" "),
                Span::styled(pad(&format!("{:.1}%", p), 6, true), base.fg(Color::White)),
                Span::raw(" "),
                Span::styled(make_bar(row.logical, total, bar_w), base.fg(Color::Yellow)),
            ]));
        }
        f.render_widget(Paragraph::new(Text::from(lines)), inner);
    }

    fn draw_help(&self, f: &mut Frame, area: Rect) {
        let block = Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::DarkGray))
            .title(Span::styled(
                " Help ",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ));
        let inner = Rect {
            x: area.x + 1,
            y: area.y + 1,
            width: area.width.saturating_sub(2),
            height: area.height.saturating_sub(2),
        };
        f.render_widget(block, area);
        let keys: [(&str, &str); 14] = [
            ("↑/↓, j/k, PgUp/PgDn, g/G", "Move selection"),
            ("Enter / → / l", "Open directory (or jump to file's folder)"),
            ("Backspace / ← / h", "Go to parent directory"),
            ("s", "Cycle sort: size → allocated → name → modified"),
            ("/", "Search current directory (live substring filter)"),
            ("f", "Filter current directory by extension (e.g. zip)"),
            ("c / Esc", "Clear search and extension filters"),
            (
                "Tab",
                "Cycle views: Explorer → Treemap → Largest → Extensions",
            ),
            (
                "1 / 2 / 3 / 4",
                "Jump directly to Explorer / Treemap / Largest / Extensions",
            ),
            ("m", "Show metadata for the selected entry"),
            ("o", "Open selected item in the system file manager"),
            ("r", "Rescan the target directory"),
            ("?", "Toggle this help"),
            ("q / Ctrl+C", "Quit"),
        ];
        let mut lines: Vec<Line> = vec![
            Line::from(Span::styled(
                " DiskX interactive explorer",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::raw(""),
        ];
        for (k, desc) in keys {
            lines.push(Line::from(vec![
                Span::styled(format!("  {:<28}", k), Style::default().fg(Color::Yellow)),
                Span::raw(desc),
            ]));
        }
        lines.push(Line::raw(""));
        lines.push(Line::from(Span::styled(
            "  Views: Explorer (browse + filters), Treemap (proportional blocks), Largest (top files), Extensions (by type).",
            Style::default().fg(Color::Gray),
        )));
        lines.push(Line::from(Span::styled(
            "  DiskX is read-only: it never deletes or modifies files.",
            Style::default().fg(Color::Gray),
        )));
        f.render_widget(
            Paragraph::new(Text::from(lines)).wrap(Wrap { trim: false }),
            inner,
        );
    }

    fn draw_footer(&self, f: &mut Frame, area: Rect) {
        let line = if self.input_mode != InputMode::None {
            let prompt = match self.input_mode {
                InputMode::Search => " Search: ",
                InputMode::ExtFilter => " Extension filter: ",
                InputMode::None => "",
            };
            Line::from(vec![
                Span::styled(
                    prompt,
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    self.input_buf.clone(),
                    Style::default()
                        .fg(Color::White)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled("█", Style::default().fg(Color::Yellow)),
                Span::styled(
                    "   (Enter confirm · Esc close)",
                    Style::default().fg(Color::DarkGray),
                ),
            ])
        } else if self
            .status_until
            .map(|t| Instant::now() < t)
            .unwrap_or(false)
        {
            Line::from(Span::styled(
                format!(" {}", self.status),
                Style::default().fg(Color::Yellow),
            ))
        } else {
            Line::from(Span::styled(
                " ↑↓ move · Enter open · Backspace up · s sort · / search · f ext · c clear · Tab view · m info · o open · r rescan · ? help · q quit",
                Style::default().fg(Color::DarkGray),
            ))
        };
        f.render_widget(Paragraph::new(line), area);
    }

    fn draw_meta_popup(&self, f: &mut Frame, area: Rect) {
        let Some(idx) = self.selected_entry() else {
            return;
        };
        let e = &self.res.entries[idx as usize];
        let name = self.res.name(idx);
        let abs = self.res.abs_path(idx);
        let w = area.width.saturating_sub(4).min(86);
        let h = area.height.saturating_sub(2).min(15);
        if w < 20 || h < 6 {
            return;
        }
        let rect = Rect {
            x: area.x + (area.width.saturating_sub(w)) / 2,
            y: area.y + (area.height.saturating_sub(h)) / 2,
            width: w,
            height: h,
        };
        f.render_widget(Clear, rect);
        let block = Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Cyan))
            .title(Span::styled(
                " Metadata (m/Esc to close) ",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ));
        let inner_w = w.saturating_sub(4) as usize;
        let mut lines: Vec<Line> = Vec::new();
        let mut kv = |k: &str, v: String| {
            lines.push(Line::from(vec![
                Span::styled(format!(" {:<14}", k), Style::default().fg(Color::Gray)),
                Span::styled(
                    truncate(&v, inner_w.saturating_sub(15)),
                    Style::default().fg(Color::White),
                ),
            ]));
        };
        kv("Name", name.to_string());
        kv(
            "Type",
            if e.is_dir() {
                "Directory".to_string()
            } else {
                "File".to_string()
            },
        );
        kv("Path", abs.to_string_lossy().to_string());
        if e.is_dir() {
            kv(
                "Subtree size",
                format!(
                    "{} logical  ·  {} allocated",
                    human_size(e.sub_logical),
                    human_size(e.sub_allocated)
                ),
            );
            kv(
                "Contains",
                format!(
                    "{} files  ·  {} directories",
                    human_count(e.sub_files as u64),
                    human_count(e.sub_dirs.saturating_sub(1) as u64)
                ),
            );
        } else {
            kv("Logical size", human_size(e.logical));
            kv("Allocated size", human_size(e.allocated));
        }
        kv("Modified (UTC)", format_filetime(e.modified));
        kv("Created (UTC)", format_filetime(e.created));
        kv("Attributes", attribute_string(e.flags));
        let id_label = if matches!(
            self.res.meta.source,
            ScanSource::NtfsMft | ScanSource::Cache
        ) {
            "MFT record"
        } else {
            "Entry ID"
        };
        kv(
            id_label,
            format!(
                "{}{}",
                e.record,
                if e.is_link_dup { "  (hard link)" } else { "" }
            ),
        );
        if !e.is_dir() {
            kv("Extension", extension_label(name));
        }
        f.render_widget(Clear, rect);
        f.render_widget(Paragraph::new(Text::from(lines)).block(block), rect);
    }
}

/// Reveal a path in the platform's file manager.
fn reveal_in_file_manager(abs: &std::path::Path, is_dir: bool) -> io::Result<()> {
    #[cfg(windows)]
    {
        if is_dir {
            Command::new("explorer").arg(abs).spawn().map(|_| ())
        } else {
            Command::new("explorer")
                .arg(format!("/select,{}", abs.display()))
                .spawn()
                .map(|_| ())
        }
    }
    #[cfg(target_os = "macos")]
    {
        if is_dir {
            Command::new("open").arg(abs).spawn().map(|_| ())
        } else {
            Command::new("open").arg("-R").arg(abs).spawn().map(|_| ())
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let target = if is_dir {
            abs.to_path_buf()
        } else {
            abs.parent()
                .map(|p| p.to_path_buf())
                .unwrap_or_else(|| abs.to_path_buf())
        };
        Command::new("xdg-open").arg(target).spawn().map(|_| ())
    }
}

impl App {
    fn handle_mouse(&mut self, mouse: MouseEvent) {
        if self.view != View::Treemap || self.show_meta {
            return;
        }
        match mouse.kind {
            MouseEventKind::Moved | MouseEventKind::Drag(_) => {
                self.hover_pos = Some((mouse.column, mouse.row));
                self.hover_idx = self
                    .tree_rects
                    .iter()
                    .find(|(_, r)| {
                        mouse.column >= r.x
                            && mouse.column < r.x + r.width
                            && mouse.row >= r.y
                            && mouse.row < r.y + r.height
                    })
                    .map(|(idx, _)| *idx);
            }
            MouseEventKind::Down(MouseButton::Left) => {
                let hit = self
                    .tree_rects
                    .iter()
                    .find(|(_, r)| {
                        mouse.column >= r.x
                            && mouse.column < r.x + r.width
                            && mouse.row >= r.y
                            && mouse.row < r.y + r.height
                    })
                    .map(|(idx, _)| *idx);
                if let Some(hit_idx) = hit
                    && let Some(pos) = self.tree_items.iter().position(|&i| i == hit_idx)
                {
                    let already_selected = self.selected == pos;
                    self.selected = pos;
                    self.hover_idx = Some(hit_idx);
                    if already_selected && self.res.entries[hit_idx as usize].is_dir() {
                        self.cwd = hit_idx;
                        self.selected = 0;
                        self.scroll = 0;
                        self.hover_pos = None;
                        self.hover_idx = None;
                        self.refresh_listing();
                    }
                }
            }
            _ => {}
        }
    }
}

fn event_loop(terminal: &mut Terminal<CrosstermBackend<Stdout>>, app: &mut App) -> io::Result<()> {
    loop {
        terminal.draw(|f| app.draw(f))?;
        if event::poll(Duration::from_millis(200))? {
            match event::read()? {
                Event::Key(key)
                    if key.kind == KeyEventKind::Press || key.kind == KeyEventKind::Repeat =>
                {
                    app.handle_key(key.code, key.modifiers);
                    if app.should_quit {
                        break;
                    }
                }
                Event::Mouse(mouse) => app.handle_mouse(mouse),
                _ => {}
            }
        }
    }
    Ok(())
}

pub fn run(
    res: ScanResult,
    target: PathBuf,
    is_volume: bool,
    scan_opts: ScanOptions,
) -> io::Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    if let Err(e) = execute!(stdout, EnterAlternateScreen, EnableMouseCapture) {
        let _ = disable_raw_mode();
        return Err(e);
    }
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    let _ = terminal.clear();
    let mut app = App::new(res, target, is_volume, scan_opts);
    let result = event_loop(&mut terminal, &mut app);
    let _ = disable_raw_mode();
    let _ = execute!(
        terminal.backend_mut(),
        DisableMouseCapture,
        LeaveAlternateScreen
    );
    let _ = terminal.show_cursor();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;

    fn fixture() -> (ScanResult, PathBuf) {
        let base = std::env::temp_dir().join(format!("diskx-tui-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("alpha")).unwrap();
        std::fs::write(base.join("alpha").join("file.txt"), vec![b'x'; 2048]).unwrap();
        std::fs::write(base.join("beta.bin"), vec![b'y'; 4096]).unwrap();
        let opts = ScanOptions {
            engine: crate::scan::EngineArg::Portable,
            cache: false,
            no_cache: false,
            refresh: false,
            show_progress: false,
            excludes: Vec::new(),
        };
        let res = scan::scan_path(&base, false, &opts).unwrap();
        (res, base)
    }

    fn render(app: &mut App, terminal: &mut Terminal<TestBackend>) -> String {
        terminal.draw(|f| app.draw(f)).unwrap();
        let buf = terminal.backend().buffer().clone();
        buf.content
            .iter()
            .map(|c| c.symbol())
            .collect::<Vec<_>>()
            .join("")
    }

    #[test]
    fn tui_renders_and_navigates_without_panicking() {
        let (res, base) = fixture();
        let opts = ScanOptions {
            engine: crate::scan::EngineArg::Portable,
            cache: false,
            no_cache: false,
            refresh: false,
            show_progress: false,
            excludes: Vec::new(),
        };
        let mut app = App::new(res, base.clone(), false, opts);
        let mut terminal = Terminal::new(TestBackend::new(120, 36)).unwrap();
        let text = render(&mut app, &mut terminal);
        assert!(text.contains("DiskX"));
        assert!(text.contains("alpha"));
        assert!(text.contains("beta.bin"));

        // Enter the second row (alpha directory).
        app.handle_key(KeyCode::Down, KeyModifiers::NONE);
        app.handle_key(KeyCode::Enter, KeyModifiers::NONE);
        let text = render(&mut app, &mut terminal);
        assert!(text.contains("file.txt"));
        app.handle_key(KeyCode::Backspace, KeyModifiers::NONE);

        // Views
        for _ in 0..4 {
            app.handle_key(KeyCode::Tab, KeyModifiers::NONE);
            let _ = render(&mut app, &mut terminal);
        }
        app.handle_key(KeyCode::Char('2'), KeyModifiers::NONE);
        let text = render(&mut app, &mut terminal);
        assert!(text.contains("Treemap"));
        app.handle_key(KeyCode::Char('3'), KeyModifiers::NONE);
        let text = render(&mut app, &mut terminal);
        assert!(text.contains("Largest"));
        app.handle_key(KeyCode::Char('4'), KeyModifiers::NONE);
        let text = render(&mut app, &mut terminal);
        assert!(text.contains("Extension"));
        app.handle_key(KeyCode::Char('?'), KeyModifiers::NONE);
        let text = render(&mut app, &mut terminal);
        assert!(text.contains("Help"));
        app.handle_key(KeyCode::Esc, KeyModifiers::NONE);

        // Search input mode
        app.handle_key(KeyCode::Char('1'), KeyModifiers::NONE);
        app.handle_key(KeyCode::Char('/'), KeyModifiers::NONE);
        app.handle_key(KeyCode::Char('a'), KeyModifiers::NONE);
        let text = render(&mut app, &mut terminal);
        assert!(text.contains("Search"));
        app.handle_key(KeyCode::Enter, KeyModifiers::NONE);
        app.handle_key(KeyCode::Char('c'), KeyModifiers::NONE);

        // Extension filter mode
        app.handle_key(KeyCode::Char('f'), KeyModifiers::NONE);
        app.handle_key(KeyCode::Char('b'), KeyModifiers::NONE);
        app.handle_key(KeyCode::Char('i'), KeyModifiers::NONE);
        app.handle_key(KeyCode::Char('n'), KeyModifiers::NONE);
        app.handle_key(KeyCode::Enter, KeyModifiers::NONE);
        let text = render(&mut app, &mut terminal);
        assert!(text.contains("beta.bin"));
        app.handle_key(KeyCode::Char('c'), KeyModifiers::NONE);

        // Metadata popup
        app.handle_key(KeyCode::Char('m'), KeyModifiers::NONE);
        let text = render(&mut app, &mut terminal);
        assert!(text.contains("Metadata"));
        app.handle_key(KeyCode::Esc, KeyModifiers::NONE);

        // Rescan
        app.rescan();
        assert!(
            app.status.contains("Rescan complete"),
            "status: {}",
            app.status
        );

        // Tiny terminal must not panic
        let mut small = Terminal::new(TestBackend::new(40, 10)).unwrap();
        small.draw(|f| app.draw(f)).unwrap();

        app.handle_key(KeyCode::Char('q'), KeyModifiers::NONE);
        assert!(app.should_quit);
        let _ = std::fs::remove_dir_all(&base);
    }
}
