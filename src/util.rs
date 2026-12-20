//! Small utilities: glob matching, extension extraction, progress reporting.

use std::io::{IsTerminal, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

/// Set by the Ctrl+C handler; long-running scans poll this and stop cleanly.
static CANCELLED: AtomicBool = AtomicBool::new(false);

/// Install a Ctrl+C handler that requests cooperative cancellation.
pub fn install_cancel_handler() {
    let _ = ctrlc::set_handler(|| {
        CANCELLED.store(true, Ordering::SeqCst);
    });
}

pub fn is_cancelled() -> bool {
    CANCELLED.load(Ordering::SeqCst)
}

pub fn request_cancel() {
    CANCELLED.store(true, Ordering::SeqCst);
}

/// Case-insensitive wildcard match supporting `*` and `?`.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();
    glob_match_inner(&p, &t)
}

fn glob_match_inner(p: &[char], t: &[char]) -> bool {
    // Iterative backtracking matcher (linear-ish, no recursion blowup).
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Extract lowercased extension (without dot) from a file name.
/// Returns None for files without an extension (or dotfiles like ".gitignore"? we treat leading dot with no other dot as extension-less).
pub fn extension_of(name: &str) -> Option<String> {
    let dot = name.rfind('.')?;
    if dot == 0 || dot + 1 >= name.len() {
        return None;
    }
    // ignore trailing spaces/dots like Windows does
    let ext = &name[dot + 1..];
    if ext.is_empty() {
        return None;
    }
    Some(ext.to_lowercase())
}

pub fn extension_label(name: &str) -> String {
    match extension_of(name) {
        Some(e) => format!(".{}", e),
        None => "(none)".to_string(),
    }
}

/// Matches a file name against an optional glob filter. Supports comma-separated patterns.
pub fn matches_filter(filter: Option<&str>, name: &str) -> bool {
    match filter {
        None => true,
        Some(f) => f.split(',').any(|p| {
            let p = p.trim();
            if p.is_empty() {
                true
            } else {
                glob_match(p, name)
            }
        }),
    }
}

/// Background progress reporter drawing to stderr when it is a terminal.
pub struct Progress {
    enabled: bool,
    done: Arc<AtomicBool>,
    counter: Arc<AtomicU64>,
    total: Arc<AtomicU64>,
    label: Arc<std::sync::Mutex<String>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Progress {
    pub fn new(enabled: bool, label: &str) -> Self {
        let enabled = enabled && std::io::stderr().is_terminal();
        let done = Arc::new(AtomicBool::new(false));
        let counter = Arc::new(AtomicU64::new(0));
        let total = Arc::new(AtomicU64::new(0));
        let label_arc = Arc::new(std::sync::Mutex::new(label.to_string()));
        let handle = if enabled {
            let done2 = done.clone();
            let counter2 = counter.clone();
            let total2 = total.clone();
            let label2 = label_arc.clone();
            Some(thread::spawn(move || {
                let mut last_line = String::new();
                while !done2.load(Ordering::Relaxed) {
                    let c = counter2.load(Ordering::Relaxed);
                    let t = total2.load(Ordering::Relaxed);
                    let l = label2.lock().map(|s| s.clone()).unwrap_or_default();
                    let line = if t > 0 {
                        let p = (c as f64 / t as f64 * 100.0).clamp(0.0, 100.0);
                        format!(
                            "\r\x1b[2K  {} {:.1}%  ({} / {})",
                            l,
                            p,
                            crate::format::human_count(c),
                            crate::format::human_count(t)
                        )
                    } else {
                        format!("\r\x1b[2K  {}  {}", l, crate::format::human_count(c))
                    };
                    if line != last_line {
                        let mut err = std::io::stderr();
                        let _ = write!(err, "{}", line);
                        let _ = err.flush();
                        last_line = line;
                    }
                    thread::sleep(Duration::from_millis(120));
                }
            }))
        } else {
            None
        };
        Progress {
            enabled,
            done,
            counter,
            total,
            label: label_arc,
            handle,
        }
    }

    pub fn set_total(&self, total: u64) {
        self.total.store(total, Ordering::Relaxed);
    }

    pub fn set_label(&self, label: &str) {
        if let Ok(mut l) = self.label.lock() {
            *l = label.to_string();
        }
    }

    pub fn add(&self, n: u64) {
        if self.enabled {
            self.counter.fetch_add(n, Ordering::Relaxed);
        }
    }

    pub fn set(&self, n: u64) {
        if self.enabled {
            self.counter.store(n, Ordering::Relaxed);
        }
    }

    fn stop(&mut self) {
        if let Some(h) = self.handle.take() {
            self.done.store(true, Ordering::Relaxed);
            let _ = h.join();
            let mut err = std::io::stderr();
            let _ = write!(err, "\r\x1b[2K");
            let _ = err.flush();
        }
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        self.stop();
    }
}
