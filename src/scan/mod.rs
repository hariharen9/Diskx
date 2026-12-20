//! Scanner orchestration: engine selection, path normalisation, fallback.

pub mod ntfs;
pub mod portable;

use crate::errors::ScanError;
use crate::model::ScanResult;
use crate::util::Progress;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum EngineArg {
    /// Use NTFS MFT when available, otherwise fall back to the portable scanner.
    Auto,
    /// Require the NTFS MFT engine (fails if unavailable).
    Ntfs,
    /// Always use the portable recursive scanner.
    Portable,
}

#[derive(Clone, Debug)]
pub struct ScanOptions {
    pub engine: EngineArg,
    pub cache: bool,
    pub no_cache: bool,
    pub refresh: bool,
    pub show_progress: bool,
    /// Name globs to prune from the index (directories are pruned with their subtree).
    pub excludes: Vec<String>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        ScanOptions {
            engine: EngineArg::Auto,
            cache: false,
            no_cache: false,
            refresh: false,
            show_progress: true,
            excludes: Vec::new(),
        }
    }
}

/// Make a path absolute without resolving symlinks, and strip \\?\ prefixes.
pub fn normalize_path(p: &Path) -> PathBuf {
    let abs = std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
    let s = abs.to_string_lossy();
    if let Some(stripped) = s.strip_prefix(r"\\?\") {
        PathBuf::from(stripped)
    } else {
        abs
    }
}

/// User-facing path string (no trailing slash except for drive roots like "C:\").
pub fn display_path(p: &Path) -> String {
    let n = normalize_path(p);
    let s = n.to_string_lossy().to_string();
    if s.len() > 3 && (s.ends_with('\\') || s.ends_with('/')) {
        s.trim_end_matches(['\\', '/']).to_string()
    } else {
        s
    }
}

/// Parse a `--volume` argument. On Windows: "C:", "c", "C:\" → "C:\".
/// On Unix: an absolute mount path such as "/" or "/mnt/data".
pub fn volume_path(arg: &str) -> Result<PathBuf, ScanError> {
    let t = arg.trim();
    #[cfg(windows)]
    {
        let bytes = t.as_bytes();
        let is_drive_letter = bytes.len() == 1 && bytes[0].is_ascii_alphabetic();
        let has_colon = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
        if !is_drive_letter && !has_colon {
            return Err(ScanError::Message(format!(
                "invalid volume '{}': expected a drive letter such as C:",
                arg
            )));
        }
        let letter = bytes[0] as char;
        let rest = if bytes.len() >= 2 { &t[2..] } else { "" };
        if !rest.is_empty() && rest != "\\" && rest != "/" {
            return Err(ScanError::Message(format!(
                "invalid volume '{}': expected a drive letter such as C:",
                arg
            )));
        }
        Ok(PathBuf::from(format!("{}:\\", letter.to_ascii_uppercase())))
    }
    #[cfg(unix)]
    {
        if t.is_empty() || !t.starts_with('/') {
            return Err(ScanError::Message(format!(
                "invalid volume '{}': expected an absolute mount path such as /",
                arg
            )));
        }
        Ok(normalize_path(Path::new(t)))
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = t;
        Err(ScanError::Unsupported(
            "volume analysis is not supported on this platform".into(),
        ))
    }
}

pub fn scan_path(
    path: &Path,
    is_volume: bool,
    opts: &ScanOptions,
) -> Result<ScanResult, ScanError> {
    let target = normalize_path(path);
    if !target.is_dir() {
        return Err(ScanError::Message(format!(
            "'{}' is not an accessible directory",
            target.display()
        )));
    }
    let progress = Progress::new(opts.show_progress, "Scanning");
    let mut result = match opts.engine {
        EngineArg::Portable => portable::scan_portable(&target, is_volume, opts, progress),
        EngineArg::Ntfs => {
            #[cfg(windows)]
            {
                ntfs::scan_ntfs(&target, is_volume, opts, &progress)
            }
            #[cfg(not(windows))]
            {
                let _ = progress;
                Err(ScanError::Unsupported(
                    "the NTFS MFT engine is only available on Windows".into(),
                ))
            }
        }
        EngineArg::Auto => {
            #[cfg(windows)]
            {
                match ntfs::scan_ntfs(&target, is_volume, opts, &progress) {
                    Ok(res) => Ok(res),
                    Err(ScanError::Cancelled) => Err(ScanError::Cancelled),
                    Err(err) => {
                        let hint = match &err {
                            ScanError::AccessDenied(_) => {
                                " — run from an elevated terminal to unlock MFT scanning"
                            }
                            _ => "",
                        };
                        let msg = format!(
                            "NTFS MFT engine unavailable: {}{}; using portable scanner",
                            err, hint
                        );
                        drop(progress);
                        let p2 =
                            Progress::new(opts.show_progress, "Scanning filesystem (portable)");
                        let mut res = portable::scan_portable(&target, is_volume, opts, p2)?;
                        res.meta.warnings.insert(0, msg);
                        Ok(res)
                    }
                }
            }
            #[cfg(not(windows))]
            {
                portable::scan_portable(&target, is_volume, opts, progress)
            }
        }
    }?;
    if !opts.excludes.is_empty() {
        result.apply_excludes(&opts.excludes);
    }
    Ok(result)
}
