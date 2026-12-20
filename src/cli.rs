//! Command line definitions and argument preprocessing.

use crate::analysis::SortKey;
use crate::format::ColorMode;
use crate::scan::EngineArg;
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "diskx",
    version,
    about = "DiskX — high-performance filesystem intelligence CLI",
    long_about = "DiskX analyses disk usage at filesystem-metadata speed on NTFS (direct $MFT parsing when elevated) with a portable fallback, and provides largest files, folder ranking, extension breakdown, duplicate detection, insights, JSON/CSV output and an interactive TUI."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Cmd,
}

#[derive(Subcommand, Debug)]
pub enum Cmd {
    /// Analyse a directory or volume and print a storage report (default)
    Scan(ScanCmd),
    /// List the largest files
    Largest(LargestCmd),
    /// Rank directories by total descendant size
    Folders(FoldersCmd),
    /// Storage breakdown by file extension
    Extensions(ExtensionsCmd),
    /// Find duplicate files (size -> partial hash -> full hash)
    Duplicates(DuplicatesCmd),
    /// Find empty files and directories
    Empty(EmptyCmd),
    /// Storage insights: large/old files, temp dirs, size & age distribution
    Insights(InsightsCmd),
    /// Print a directory tree with sizes
    Tree(TreeCmd),
    /// Launch the interactive terminal UI
    Explore(ExploreCmd),
    /// Show volume/filesystem information and engine availability
    Info(InfoCmd),
    /// Manage the metadata cache
    Cache(CacheCmd),
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum SortArg {
    /// Logical (content) size
    Logical,
    /// Allocated (on-disk) size
    Allocated,
    /// Name
    Name,
    /// Modification time
    Modified,
}

impl From<SortArg> for SortKey {
    fn from(s: SortArg) -> Self {
        match s {
            SortArg::Logical => SortKey::Logical,
            SortArg::Allocated => SortKey::Allocated,
            SortArg::Name => SortKey::Name,
            SortArg::Modified => SortKey::Modified,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum ColorArg {
    Auto,
    Always,
    Never,
}

impl From<ColorArg> for ColorMode {
    fn from(c: ColorArg) -> Self {
        match c {
            ColorArg::Auto => ColorMode::Auto,
            ColorArg::Always => ColorMode::Always,
            ColorArg::Never => ColorMode::Never,
        }
    }
}

#[derive(Args, Debug, Clone)]
pub struct ScanArgs {
    /// Directory to analyse (default: current directory)
    pub path: Option<PathBuf>,
    /// Analyse an entire volume: a drive like C: on Windows, or a mount path like / on Unix
    #[arg(long, value_name = "VOLUME", conflicts_with = "path")]
    pub volume: Option<String>,
    /// Scanner engine: auto, ntfs (require MFT), portable
    #[arg(long, value_enum, default_value_t = EngineArg::Auto)]
    pub engine: EngineArg,
    /// Use the metadata cache when it is valid for the current volume state
    #[arg(long)]
    pub cache: bool,
    /// Disable the metadata cache (default behaviour)
    #[arg(long, conflicts_with = "cache")]
    pub no_cache: bool,
    /// Force a fresh scan and update the metadata cache
    #[arg(long)]
    pub refresh: bool,
    /// Do not print progress information
    #[arg(long)]
    pub no_progress: bool,
    /// Filter files by glob (e.g. "*.zip"; comma separated patterns allowed)
    #[arg(long, value_name = "GLOB")]
    pub filter: Option<String>,
    /// Number of rows / groups to show
    #[arg(long, short = 'n', default_value_t = 20)]
    pub top: usize,
    /// Sort key
    #[arg(long, value_enum, default_value_t = SortArg::Logical)]
    pub sort: SortArg,
}

#[derive(Args, Debug, Clone)]
pub struct OutputArgs {
    /// Print machine-readable JSON to stdout
    #[arg(long)]
    pub json: bool,
    /// Write a full entry-level CSV export to FILE ("-" for stdout)
    #[arg(long, value_name = "FILE")]
    pub csv: Option<String>,
    /// Colour output: auto, always, never
    #[arg(long, value_enum, default_value_t = ColorArg::Auto)]
    pub color: ColorArg,
}

#[derive(Args, Debug)]
pub struct ScanCmd {
    #[command(flatten)]
    pub scan: ScanArgs,
    #[command(flatten)]
    pub out: OutputArgs,
}

#[derive(Args, Debug)]
pub struct LargestCmd {
    #[command(flatten)]
    pub scan: ScanArgs,
    #[command(flatten)]
    pub out: OutputArgs,
}

#[derive(Args, Debug)]
pub struct FoldersCmd {
    #[command(flatten)]
    pub scan: ScanArgs,
    #[command(flatten)]
    pub out: OutputArgs,
    /// Maximum directory depth to include (1 = direct children of the target)
    #[arg(long)]
    pub depth: Option<usize>,
}

#[derive(Args, Debug)]
pub struct ExtensionsCmd {
    #[command(flatten)]
    pub scan: ScanArgs,
    #[command(flatten)]
    pub out: OutputArgs,
}

#[derive(Args, Debug)]
pub struct DuplicatesCmd {
    #[command(flatten)]
    pub scan: ScanArgs,
    #[command(flatten)]
    pub out: OutputArgs,
    /// Minimum file size to consider (e.g. 1MB, 500KB)
    #[arg(long, default_value = "1", value_parser = parse_size_arg)]
    pub min_size: u64,
}

#[derive(Args, Debug)]
pub struct EmptyCmd {
    #[command(flatten)]
    pub scan: ScanArgs,
    #[command(flatten)]
    pub out: OutputArgs,
}

#[derive(Args, Debug)]
pub struct InsightsCmd {
    #[command(flatten)]
    pub scan: ScanArgs,
    #[command(flatten)]
    pub out: OutputArgs,
}

#[derive(Args, Debug)]
pub struct TreeCmd {
    #[command(flatten)]
    pub scan: ScanArgs,
    #[command(flatten)]
    pub out: OutputArgs,
    /// Maximum depth to print
    #[arg(long, default_value_t = 3)]
    pub depth: usize,
}

#[derive(Args, Debug)]
pub struct ExploreCmd {
    #[command(flatten)]
    pub scan: ScanArgs,
}

#[derive(Args, Debug)]
pub struct InfoCmd {
    /// Directory or volume to inspect (default: current directory)
    pub path: Option<PathBuf>,
    /// Print JSON
    #[arg(long)]
    pub json: bool,
    /// Colour output: auto, always, never
    #[arg(long, value_enum, default_value_t = ColorArg::Auto)]
    pub color: ColorArg,
}

#[derive(Args, Debug)]
pub struct CacheCmd {
    #[command(subcommand)]
    pub cmd: CacheSub,
}

#[derive(Subcommand, Debug)]
pub enum CacheSub {
    /// Remove all cached volume snapshots
    Clear,
    /// Show cached volume snapshots
    Status,
}

pub fn parse_size_arg(s: &str) -> Result<u64, String> {
    let t = s.trim().to_lowercase();
    let (num, mult): (&str, u64) =
        if let Some(x) = t.strip_suffix("tb").or_else(|| t.strip_suffix('t')) {
            (x, 1024u64.pow(4))
        } else if let Some(x) = t.strip_suffix("gb").or_else(|| t.strip_suffix('g')) {
            (x, 1024u64.pow(3))
        } else if let Some(x) = t.strip_suffix("mb").or_else(|| t.strip_suffix('m')) {
            (x, 1024u64.pow(2))
        } else if let Some(x) = t.strip_suffix("kb").or_else(|| t.strip_suffix('k')) {
            (x, 1024)
        } else if let Some(x) = t.strip_suffix('b') {
            (x, 1)
        } else {
            (t.as_str(), 1)
        };
    let v: f64 = num
        .trim()
        .parse()
        .map_err(|_| format!("invalid size '{}'", s))?;
    if !v.is_finite() || v < 0.0 {
        return Err(format!("invalid size '{}'", s));
    }
    Ok((v * mult as f64) as u64)
}

/// Transform arguments so that `diskx`, `diskx <path>`, `diskx --json`,
/// `diskx --largest 20`, `diskx --tui` etc. work like the documented shortcuts.
pub fn preprocess_args(args: Vec<String>) -> Vec<String> {
    if args.is_empty() {
        return vec!["diskx".to_string(), "scan".to_string()];
    }
    let prog = args[0].clone();
    if args.len() <= 1 {
        return vec![prog, "scan".to_string()];
    }
    let rest: Vec<String> = args[1..].to_vec();
    let first = rest[0].as_str();
    if first == "-h" || first == "--help" || first == "-V" || first == "--version" {
        return args;
    }
    let known = [
        "scan",
        "largest",
        "folders",
        "extensions",
        "ext",
        "duplicates",
        "dupes",
        "empty",
        "insights",
        "tree",
        "explore",
        "tui",
        "info",
        "cache",
        "help",
    ];
    if known.contains(&first) {
        let cmd = match first {
            "ext" => "extensions",
            "dupes" => "duplicates",
            "tui" => "explore",
            other => other,
        };
        let mut out = vec![prog, cmd.to_string()];
        let tail = &rest[1..];
        let mut start = 0usize;
        if cmd == "largest" && !tail.is_empty() && tail[0].parse::<usize>().is_ok() {
            out.push("--top".to_string());
            out.push(tail[0].clone());
            start = 1;
        }
        out.extend_from_slice(&tail[start..]);
        return out;
    }
    let legacy: [(&str, &str); 10] = [
        ("--largest", "largest"),
        ("--folders", "folders"),
        ("--ext", "extensions"),
        ("--extensions", "extensions"),
        ("--duplicates", "duplicates"),
        ("--empty", "empty"),
        ("--insights", "insights"),
        ("--tree", "tree"),
        ("--tui", "explore"),
        ("--explore", "explore"),
    ];
    for (flag, cmd) in legacy {
        if first == flag {
            let mut out = vec![prog, cmd.to_string()];
            let mut tail: Vec<String> = rest[1..].to_vec();
            if cmd == "largest" && !tail.is_empty() && tail[0].parse::<usize>().is_ok() {
                out.push("--top".to_string());
                out.push(tail.remove(0));
            }
            out.extend(tail);
            return out;
        }
    }
    // Default: treat the arguments as `diskx scan ...`
    let mut out = vec![prog, "scan".to_string()];
    out.extend_from_slice(&rest);
    out
}
