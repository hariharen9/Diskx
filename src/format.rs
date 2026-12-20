//! Formatting helpers: sizes, counts, timestamps, ANSI colours, bars.

use std::io::IsTerminal;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColorMode {
    Auto,
    Always,
    Never,
}

#[derive(Clone, Copy)]
pub struct Palette {
    pub enabled: bool,
}

impl Palette {
    pub fn new(mode: ColorMode) -> Self {
        let enabled = match mode {
            ColorMode::Always => true,
            ColorMode::Never => false,
            ColorMode::Auto => {
                std::env::var_os("NO_COLOR").is_none() && std::io::stdout().is_terminal()
            }
        };
        Palette { enabled }
    }

    fn wrap(&self, code: &str, s: &str) -> String {
        if self.enabled {
            format!("\x1b[{}m{}\x1b[0m", code, s)
        } else {
            s.to_string()
        }
    }

    pub fn bold(&self, s: &str) -> String {
        self.wrap("1", s)
    }
    pub fn cyan(&self, s: &str) -> String {
        self.wrap("36", s)
    }
    pub fn green(&self, s: &str) -> String {
        self.wrap("32", s)
    }
    pub fn yellow(&self, s: &str) -> String {
        self.wrap("33", s)
    }
    pub fn gray(&self, s: &str) -> String {
        self.wrap("90", s)
    }
    pub fn header(&self, s: &str) -> String {
        self.wrap("1;36", s)
    }
}

/// Human readable binary size (IEC-ish units, commonly used by disk tools).
pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KB", "MB", "GB", "TB", "PB"];
    if bytes < 1024 {
        return format!("{} B", bytes);
    }
    let mut v = bytes as f64;
    let mut idx = 0usize;
    while v >= 1024.0 && idx < UNITS.len() - 1 {
        v /= 1024.0;
        idx += 1;
    }
    if v >= 100.0 {
        format!("{:.1} {}", v, UNITS[idx])
    } else {
        format!("{:.2} {}", v, UNITS[idx])
    }
}

/// Thousands separated integer.
pub fn human_count(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    let bytes = s.as_bytes();
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 && (bytes.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(*b as char);
    }
    out
}

pub fn pct(part: u64, total: u64) -> f64 {
    if total == 0 {
        0.0
    } else {
        (part as f64) * 100.0 / (total as f64)
    }
}

/// Proportional bar using block characters.
pub fn make_bar(part: u64, max: u64, width: usize) -> String {
    if width == 0 {
        return String::new();
    }
    let ratio = if max == 0 {
        0.0
    } else {
        (part as f64 / max as f64).clamp(0.0, 1.0)
    };
    let filled = (ratio * width as f64).round() as usize;
    let mut s = String::new();
    for i in 0..width {
        if i < filled {
            s.push('█');
        } else {
            s.push('·');
        }
    }
    s
}

/// Convert Windows FILETIME (100ns ticks since 1601-01-01 UTC) to unix seconds.
pub fn filetime_to_unix(ft: u64) -> i64 {
    if ft == 0 {
        return 0;
    }
    (ft / 10_000_000) as i64 - 11_644_473_600
}

pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Days since 1970-01-01 -> (year, month, day). Howard Hinnant's algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn format_unix_date(unix: i64) -> String {
    if unix <= 0 {
        return "-".to_string();
    }
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let hh = secs / 3600;
    let mm = (secs % 3600) / 60;
    format!("{:04}-{:02}-{:02} {:02}:{:02}", y, m, d, hh, mm)
}

pub fn format_filetime(ft: u64) -> String {
    if ft == 0 {
        return "-".to_string();
    }
    format_unix_date(filetime_to_unix(ft))
}

pub fn format_duration_ms(ms: u64) -> String {
    if ms < 1000 {
        format!("{} ms", ms)
    } else {
        format!("{:.3} s", ms as f64 / 1000.0)
    }
}

/// Terminal width helper.
pub fn term_width() -> usize {
    terminal_size::terminal_size()
        .map(|(w, _)| w.0 as usize)
        .unwrap_or(100)
        .clamp(60, 160)
}

/// Truncate a string to at most `max` characters, adding ellipsis when cut.
pub fn truncate(s: &str, max: usize) -> String {
    if max == 0 {
        return String::new();
    }
    let count = s.chars().count();
    if count <= max {
        return s.to_string();
    }
    if max <= 1 {
        return "…".to_string();
    }
    let mut out: String = s.chars().take(max - 1).collect();
    out.push('…');
    out
}

/// Display width (approximate; handles wide CJK as 2).
pub fn display_width(s: &str) -> usize {
    s.chars()
        .map(|c| {
            let cp = c as u32;
            if cp == 0 {
                0
            } else if (0x1100..=0x115F).contains(&cp)
                || (0x2E80..=0xA4CF).contains(&cp)
                || (0xAC00..=0xD7A3).contains(&cp)
                || (0xF900..=0xFAFF).contains(&cp)
                || (0xFE30..=0xFE4F).contains(&cp)
                || (0xFF00..=0xFF60).contains(&cp)
                || (0xFFE0..=0xFFE6).contains(&cp)
                || (0x20000..=0x3FFFD).contains(&cp)
            {
                2
            } else {
                1
            }
        })
        .sum()
}

/// Pad to a display width (left aligned or right aligned).
pub fn pad(s: &str, width: usize, right: bool) -> String {
    let w = display_width(s);
    if w >= width {
        return s.to_string();
    }
    let fill = " ".repeat(width - w);
    if right {
        format!("{}{}", fill, s)
    } else {
        format!("{}{}", s, fill)
    }
}

/// Windows file attribute names.
pub fn attribute_string(flags: u32) -> String {
    let mut parts: Vec<&str> = Vec::new();
    if flags & 0x1 != 0 {
        parts.push("R");
    }
    if flags & 0x2 != 0 {
        parts.push("H");
    }
    if flags & 0x4 != 0 {
        parts.push("S");
    }
    if flags & 0x20 != 0 {
        parts.push("A");
    }
    if flags & 0x400 != 0 {
        parts.push("Reparse");
    }
    if flags & 0x800 != 0 {
        parts.push("Compressed");
    }
    if flags & 0x1000 != 0 {
        parts.push("Offline");
    }
    if flags & 0x2000 != 0 {
        parts.push("NotIndexed");
    }
    if flags & 0x4000 != 0 {
        parts.push("Encrypted");
    }
    if flags & 0x20000 != 0 {
        parts.push("Pinned");
    }
    if flags & 0x40000 != 0 {
        parts.push("Unpinned");
    }
    if flags & 0x80000 != 0 {
        parts.push("Recall");
    }
    if parts.is_empty() {
        "-".to_string()
    } else {
        parts.join(",")
    }
}
