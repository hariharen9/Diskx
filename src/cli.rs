//! Command line definitions and argument preprocessing.

use crate::analysis::SortKey;
use crate::format::ColorMode;
use crate::scan::EngineArg;
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

const AFTER_HELP: &str = r#"QUICK START (HUMAN & AI):
  diskx drives                         List mounted drives, free space & NTFS MFT status
  diskx brief [PATH]                   One-shot digest (health, drivers, git, deduplicated reclaim)
  diskx apps [PATH]                    AI/ML models, dev caches (Xcode/Homebrew/...), VMs, Trash & native commands
  diskx folder <DIR>                   Deep folder forensics (kind, risk, mix, dormancy, caches)
  diskx <FILE>                         File forensics: entropy, PE/ELF, GGUF, ZIP, SQLite, macOS metadata/codesign, VT
  diskx origins [PATH]                 Download-origin domains & URLs (ADS / xattrs)
  diskx recent [WINDOW] [PATH]         Instant triage: files touched in 30m, 1h, 24h, 7d
  diskx health [PATH]                  Tiny hotspots, hard links, case collisions, MAX_PATH
  diskx diff [PATH]                    What changed? (auto-saves rolling baseline; --no-save skips)
  diskx git [PATH]                     Git repo storage: tracked vs gitignored vs .git
  diskx cleanup [PATH]                 Read-only cleanup candidates (+ --export-script FILE)
  diskx report [PATH] -o report.html   Self-contained HTML report with interactive treemap
  diskx explore [PATH]                 Interactive TUI with treemap (alias: tui)
  diskx mcp                            Stdio MCP server for AI agents (21 tools, session cache)

SHORTCUTS & ALIASES:
  diskx [PATH]       Scan directory, or auto-inspect if PATH is a file
  diskx inspect <P>  Auto-routes: folder forensics for dirs, file forensics for files
  caches -> apps | ext -> extensions | dupes -> duplicates | tui -> explore
  diskx largest 20   Numeric arg sets --top N (also: --largest 20, --folders, --ext, --tui)

AI / MACHINE OUTPUT:
  Add --json --compact --no-progress --color never (or --yaml) for token-efficient output.
  Run `diskx mcp --guide` for client setup, or `diskx prompt --copy` for an agent prompt.
  Run `diskx <command> --help` for full flags on any subcommand.

SAFETY:
  Read-only by design — DiskX never deletes or modifies your files."#;

const AFTER_LONG_HELP: &str = r#"QUICK START:
  diskx drives                                  All mounted drives, free space & NTFS MFT status
  diskx brief [PATH] [--with-duplicates]        One-shot brief: health, drivers, git, reclaim math
  diskx apps [PATH]                             AI/ML models, macOS dev caches (Xcode/Homebrew/CocoaPods/SwiftPM/JetBrains), VMs, Trash & native commands
  diskx folder <DIR>                            Deep folder profile: kind, risk, mix, dormancy
  diskx <FILE> [--hash | --vt | --no-hash | --codesign]  File forensics: entropy, PE/ELF/GGUF/ZIP/SQLite/VT; macOS metadata & codesign
  diskx origins [PATH]                          Download origins & URLs (Windows ADS, macOS/Unix xattrs)
  diskx recent [1h|24h|7d] [PATH]               Instant triage of recently created/modified files
  diskx health [PATH]                           Tiny-file hotspots, hard links, case traps, MAX_PATH
  diskx diff [PATH] [--since 30d] [--no-save]   Change tracking (mtime fallback + rolling baseline)
  diskx git [PATH]                              Tracked, gitignored, untracked & .git repo sizes
  diskx search <PATTERN> [PATH] [--type file|dir|any]  Substring or glob (*, ?) search
  diskx duplicates [PATH] --min-size 1MB        Staged BLAKE3 duplicate finder
  diskx cleanup [PATH] [--export-script FILE]   Read-only candidates or reviewable trash script
  diskx report [PATH] -o report.html [--open]   Self-contained HTML report + interactive treemap
  diskx explore [PATH]                          Interactive TUI (explorer, treemap, search, meta)

SHORTCUTS & ALIASES:
  diskx [PATH]              Default scan for directories; auto-inspects single files/symlinks
  diskx inspect <PATH>      Smart route: `folder` for directories, `file` for files
  caches -> apps   |   ext -> extensions   |   dupes -> duplicates   |   tui -> explore
  diskx largest 20          Positional count sets --top N
  Legacy flags:             --largest, --folders, --ext, --duplicates, --empty, --insights, --tree, --tui

COMMON FLAGS (ALL SCAN-BASED COMMANDS):
  --volume <VOL>            Whole volume: drive letter (C:) on Windows or mount path (/) on Unix
  --engine <auto|ntfs|portable>  Force engine (default auto: NTFS $MFT when elevated, else portable)
  --exclude <GLOB,...>      Prune matching names/subtrees from the index (e.g. "node_modules,target")
  --filter <GLOB,...>       Match file names (e.g. "*.zip,*.iso")
  --extension <EXT,...>     Include only extensions (e.g. "zip,iso")
  --min-size / --max-size   Size bounds (e.g. 100MB, 1GB)
  --older-than / --newer-than  Age bounds (e.g. 7d, 90d, 6m, 2y)
  --top, -n <N>             Limit rows/items shown
  --sort <logical|allocated|name|modified>   Sort order (default logical)
  --depth <N>               Directory depth limit (folders, tree)
  --cache / --refresh       Opt-in NTFS USN-validated metadata cache (incremental sync on Windows)
  --elevate                 [Windows] Relaunch in a UAC-elevated window to unlock NTFS $MFT
  --no-progress             Suppress stderr progress output

OUTPUT FORMATS (SCHEMA: diskx/v1):
  --json                    Pretty JSON to stdout
  --yaml                    YAML to stdout
  --compact                 Omit verbose/redundant fields to save LLM context tokens
  --csv <FILE|->            Full entry-level CSV export ("-" writes to stdout)
  --color <auto|always|never>  ANSI color control (also respects NO_COLOR)

AI & MCP INTEGRATION (21 READ-ONLY TOOLS):
  diskx mcp                 Start stdio JSON-RPC 2.0 MCP server with in-memory session cache
  diskx mcp --guide         Print beginner-friendly setup instructions for Claude/Cursor/VS Code
  diskx mcp --print-config  Print just the mcpServers JSON snippet
  diskx prompt [--format json] [--copy]  Print or copy the ready-to-use AI agent guide

  MCP tools: drives, apps, brief, folder, origins, recent, health, scan, search, largest,
             folders, extensions, duplicates, empty, insights, cleanup, file, git, diff,
             snapshot, session.

  Recommended AI workflow:
    1. Orient:       drives --json --compact  ->  brief <path> --json --compact
    2. Investigate:  apps | folder | diff | git | file | duplicates | cleanup | search
    3. Report:       quote logical vs allocated bytes, risk tags, and double_count_avoided_bytes.

SAFETY & ENGINES:
  - Read-only by design: DiskX never deletes, moves, or modifies user files.
  - `cleanup --export-script FILE` only writes a reviewable Recycle Bin / trash script.
  - `snapshot` / auto `diff` baselines write .dxsnap files only in DiskX's own cache directory.
  - NTFS $MFT engine (elevated Windows) gives exact allocation, hard links, sparse/compressed,
    ADS, and USN-synced caching. Portable engine works everywhere (sparse- & inode-aware on Unix).
  - Run `diskx <command> --help` for detailed flags on any subcommand."#;

#[derive(Parser, Debug)]
#[command(
    name = "diskx",
    version,
    about = "DiskX — disk intelligence for the AI era (fast, read-only, NTFS MFT + portable + MCP)",
    long_about = "DiskX is a fast, cross-platform, strictly read-only filesystem intelligence CLI built for both humans and AI agents.\n\nOn elevated Windows NTFS volumes it parses the raw $MFT directly (WizTree-style speed, exact logical vs allocated sizes, hard links, sparse/compressed files, ADS). On non-elevated Windows, macOS, and Linux it uses a parallel portable scanner (sparse- & hard-link-aware on Unix, never follows symlinks).\n\nOne binary gives you mounted-drive health, a one-shot executive brief with deduplicated reclaim math, AI/ML & dev-cache fingerprinting with safe native commands, deep folder & single-file forensics, automatic diffs, Git repo breakdowns, interactive TUI/HTML treemaps, and a 21-tool cached MCP server.",
    after_help = AFTER_HELP,
    after_long_help = AFTER_LONG_HELP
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
    /// List all mounted drives/volumes with free space, filesystem, and NTFS MFT status
    Drives(DrivesCmd),
    /// Detect AI/ML model caches, dev toolchains (incl. macOS Xcode/Homebrew/cocoapods/SwiftPM), virtual disks, Trash, browsers, and system footprints
    Apps(AppsCmd),
    /// One-shot executive brief (health, drivers, git, deduplicated reclaimable space, next actions)
    Brief(BriefCmd),
    /// Deep read-only forensics for a single directory (classification, risk, mix, caches, dormancy)
    Folder(FolderCmd),
    /// Inspect a single file in depth (metadata, on-disk size, links, ADS/xattrs, macOS flags/quarantine/Finder/codesign, magic bytes, BLAKE3)
    File(FileCmd),
    /// Manage the metadata cache
    Cache(CacheCmd),
    /// Save, list, or delete lightweight storage snapshots for diffing over time
    Snapshot(SnapshotCmd),
    /// Compare two snapshots (or a snapshot vs live scan) to see what grew or shrank
    Diff(DiffCmd),
    /// Auto-detect Git repositories and break down tracked, gitignored, untracked, and .git sizes
    Git(GitCmd),
    /// Download-origin forensics: Windows :Zone.Identifier ADS, macOS WhereFroms, Linux xdg xattrs
    Origins(OriginsCmd),
    /// Instant triage: files created or modified within a recent window (e.g. 1h, 24h, 7d)
    Recent(RecentCmd),
    /// Structural diagnostics: tiny-file hotspots, hard-link map, case collisions, MAX_PATH risks
    Health(HealthCmd),
    /// Search files and directories by name/path pattern
    Search(SearchCmd),
    /// Find cleanup candidates (read-only report; never deletes)
    Cleanup(CleanupCmd),
    /// Generate a self-contained HTML report
    Report(ReportCmd),
    /// Print a ready-to-use prompt/guide for AI agents
    Prompt(PromptCmd),
    /// Run a stdio MCP (Model Context Protocol) server for AI agents
    Mcp(McpCmd),
    /// Generate shell completions
    Completions(CompletionsCmd),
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
    /// Exclude entries whose name matches these globs (comma separated, e.g. "node_modules,*.log")
    #[arg(long, value_delimiter = ',', value_name = "GLOB")]
    pub exclude: Vec<String>,
    /// Only include files with these extensions (comma separated, e.g. "zip,iso")
    #[arg(long, value_delimiter = ',', value_name = "EXT")]
    pub extension: Vec<String>,
    /// Only include files at least this size (e.g. 100MB, 1GB)
    #[arg(long, value_parser = parse_size_arg, value_name = "SIZE")]
    pub min_size: Option<u64>,
    /// Only include files at most this size (e.g. 500MB)
    #[arg(long, value_parser = parse_size_arg, value_name = "SIZE")]
    pub max_size: Option<u64>,
    /// Only include files modified more than this age ago (e.g. 90d, 6m, 2y)
    #[arg(long, value_parser = parse_age_arg, value_name = "AGE")]
    pub older_than: Option<u64>,
    /// Only include files modified within this age (e.g. 7d, 30d)
    #[arg(long, value_parser = parse_age_arg, value_name = "AGE")]
    pub newer_than: Option<u64>,
    /// Number of rows / groups to show
    #[arg(long, short = 'n', default_value_t = 20)]
    pub top: usize,
    /// Sort key
    #[arg(long, value_enum, default_value_t = SortArg::Logical)]
    pub sort: SortArg,
}

impl ScanArgs {
    pub fn file_filter(&self) -> crate::util::FileFilter {
        crate::util::FileFilter {
            name_glob: self.filter.clone(),
            extensions: crate::util::normalize_extensions(&self.extension),
            min_size: self.min_size,
            max_size: self.max_size,
            older_than_days: self.older_than,
            newer_than_days: self.newer_than,
        }
    }
}

#[derive(Args, Debug, Clone)]
pub struct OutputArgs {
    /// Print machine-readable JSON to stdout
    #[arg(long)]
    pub json: bool,
    /// Print machine-readable YAML to stdout
    #[arg(long, conflicts_with = "json")]
    pub yaml: bool,
    /// Omit verbose/redundant fields from JSON/YAML output to save tokens
    #[arg(long)]
    pub compact: bool,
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
    /// Hide the inline proportional treemap from the summary report
    #[arg(long)]
    pub no_treemap: bool,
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
    /// Print YAML
    #[arg(long, conflicts_with = "json")]
    pub yaml: bool,
    /// Colour output: auto, always, never
    #[arg(long, value_enum, default_value_t = ColorArg::Auto)]
    pub color: ColorArg,
}

#[derive(Args, Debug)]
pub struct DrivesCmd {
    #[command(flatten)]
    pub out: OutputArgs,
}

#[derive(Args, Debug)]
pub struct AppsCmd {
    #[command(flatten)]
    pub scan: ScanArgs,
    #[command(flatten)]
    pub out: OutputArgs,
}

#[derive(Args, Debug)]
pub struct BriefCmd {
    #[command(flatten)]
    pub scan: ScanArgs,
    /// Include duplicate-file detection (BLAKE3, min 1MB) in reclaimable math
    #[arg(long)]
    pub with_duplicates: bool,
    #[command(flatten)]
    pub out: OutputArgs,
}

#[derive(Args, Debug)]
pub struct FolderCmd {
    #[command(flatten)]
    pub scan: ScanArgs,
    #[command(flatten)]
    pub out: OutputArgs,
}

#[derive(Args, Debug)]
pub struct FileCmd {
    /// File path to inspect
    pub path: PathBuf,
    /// Always compute BLAKE3 and SHA-256 hashes (plus VirusTotal link) regardless of file size
    #[arg(long, alias = "vt", conflicts_with = "no_hash")]
    pub hash: bool,
    /// Skip hash computation (BLAKE3 / SHA-256 / VirusTotal link)
    #[arg(long)]
    pub no_hash: bool,
    /// Skip elevated raw NTFS $MFT record lookup on Windows
    #[arg(long)]
    pub no_mft: bool,
    /// On macOS, also run read-only codesign/spctl checks (signed, hardened runtime, notarization)
    #[arg(long)]
    pub codesign: bool,
    #[command(flatten)]
    pub out: OutputArgs,
}

#[derive(Args, Debug)]
pub struct SnapshotCmd {
    #[command(subcommand)]
    pub cmd: SnapshotSub,
}

#[derive(Subcommand, Debug)]
pub enum SnapshotSub {
    /// Save a snapshot of the current directory or volume
    Save {
        #[command(flatten)]
        scan: Box<ScanArgs>,
        #[command(flatten)]
        out: OutputArgs,
        /// Snapshot name (defaults to timestamped name)
        #[arg(long, value_name = "NAME")]
        name: Option<String>,
        /// Write snapshot directly to this file path instead of the default snapshot directory
        #[arg(long, short = 'o', value_name = "FILE")]
        output: Option<PathBuf>,
        /// Maximum number of largest files to track for file-level diffs
        #[arg(long, default_value_t = 1000)]
        max_files: usize,
    },
    /// List saved snapshots
    List {
        #[command(flatten)]
        out: OutputArgs,
    },
    /// Delete a saved snapshot by name or file path
    Delete {
        /// Snapshot name or file path
        name: String,
    },
}

#[derive(Args, Debug)]
pub struct DiffCmd {
    /// Earlier snapshot (name/file), or a directory path to diff automatically. Omit for cwd.
    pub before: Option<String>,
    /// Later snapshot (name or file path). Omit to compare against a live scan.
    pub after: Option<String>,
    /// Volume to compare against when `after` is omitted (e.g. C: or /)
    #[arg(long, value_name = "VOLUME")]
    pub volume: Option<String>,
    /// Scanner engine for live scans
    #[arg(long, value_enum, default_value_t = EngineArg::Auto)]
    pub engine: EngineArg,
    /// Lookback window for first-run recent-activity fallback when no prior snapshot exists (e.g. 7d, 30d)
    #[arg(long, value_parser = parse_age_arg, default_value = "7d")]
    pub since: u64,
    /// Ignore changes smaller than this size (e.g. 1MB)
    #[arg(long, value_parser = parse_size_arg, default_value = "1024")]
    pub min_delta: u64,
    /// Maximum items to show per section
    #[arg(long, short = 'n', default_value_t = 20)]
    pub top: usize,
    /// Do not automatically save the live scan as the new rolling baseline snapshot
    #[arg(long)]
    pub no_save: bool,
    /// Do not print progress information
    #[arg(long)]
    pub no_progress: bool,
    #[command(flatten)]
    pub out: OutputArgs,
}

#[derive(Args, Debug)]
pub struct GitCmd {
    #[command(flatten)]
    pub scan: ScanArgs,
    #[command(flatten)]
    pub out: OutputArgs,
}

#[derive(Args, Debug)]
pub struct OriginsCmd {
    #[command(flatten)]
    pub scan: ScanArgs,
    #[command(flatten)]
    pub out: OutputArgs,
}

#[derive(Args, Debug)]
pub struct RecentCmd {
    /// Lookback window (e.g. 30m, 1h, 24h, 7d, 2w)
    #[arg(long, default_value = "24h")]
    pub since: String,
    #[command(flatten)]
    pub scan: ScanArgs,
    #[command(flatten)]
    pub out: OutputArgs,
}

#[derive(Args, Debug)]
pub struct HealthCmd {
    #[command(flatten)]
    pub scan: ScanArgs,
    #[command(flatten)]
    pub out: OutputArgs,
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

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum SearchTypeArg {
    File,
    Dir,
    Any,
}

#[derive(Args, Debug)]
pub struct SearchCmd {
    /// Name/path pattern: substring, or glob with * and ?
    pub pattern: String,
    #[command(flatten)]
    pub scan: ScanArgs,
    #[command(flatten)]
    pub out: OutputArgs,
    /// Entry type to search: file, dir, any
    #[arg(long = "type", value_enum, default_value_t = SearchTypeArg::Any)]
    pub kind: SearchTypeArg,
}

#[derive(Args, Debug)]
pub struct CleanupCmd {
    #[command(flatten)]
    pub scan: ScanArgs,
    #[command(flatten)]
    pub out: OutputArgs,
    /// Write an opt-in cleanup script to this file (review it before running; nothing is deleted now)
    #[arg(long, value_name = "FILE")]
    pub export_script: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct ReportCmd {
    #[command(flatten)]
    pub scan: ScanArgs,
    #[command(flatten)]
    pub out: OutputArgs,
    /// Output HTML file (defaults to `diskx-<dir-path>-report.html`)
    #[arg(long, short = 'o', value_name = "FILE")]
    pub output: Option<PathBuf>,
    /// Open the generated report in the default browser
    #[arg(long)]
    pub open: bool,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum PromptFormat {
    Markdown,
    Json,
}

#[derive(Args, Debug)]
pub struct PromptCmd {
    /// Output format: markdown or json
    #[arg(long, value_enum, default_value_t = PromptFormat::Markdown)]
    pub format: PromptFormat,
    /// Copy the prompt to the system clipboard instead of only printing it
    #[arg(long)]
    pub copy: bool,
}

#[derive(Args, Debug)]
pub struct McpCmd {
    /// Print a beginner-friendly guide explaining MCP and how to connect DiskX, then exit
    #[arg(long)]
    pub guide: bool,
    /// Print a ready-to-paste MCP client JSON configuration snippet and exit
    #[arg(long, conflicts_with = "guide")]
    pub print_config: bool,
}

#[derive(Args, Debug)]
pub struct CompletionsCmd {
    /// Shell to generate completions for
    #[arg(value_enum)]
    pub shell: clap_complete::Shell,
}

pub fn parse_age_arg(s: &str) -> Result<u64, String> {
    crate::util::parse_age_days(s)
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
        "drives",
        "apps",
        "caches",
        "brief",
        "folder",
        "file",
        "inspect",
        "cache",
        "snapshot",
        "diff",
        "git",
        "origins",
        "recent",
        "health",
        "search",
        "cleanup",
        "report",
        "prompt",
        "mcp",
        "completions",
        "help",
    ];
    if known.contains(&first) {
        let cmd = match first {
            "ext" => "extensions",
            "dupes" => "duplicates",
            "tui" => "explore",
            "caches" => "apps",
            "inspect" => {
                if rest.len() >= 2 && std::path::Path::new(&rest[1]).is_dir() {
                    "folder"
                } else {
                    "file"
                }
            }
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
        // Allow shorthand `diskx recent 1h [PATH]` / `diskx recent 24h`
        if cmd == "recent"
            && !tail.is_empty()
            && !tail[0].starts_with('-')
            && !std::path::Path::new(&tail[0]).exists()
            && crate::recent::parse_window_seconds(&tail[0]).is_ok()
        {
            out.push("--since".to_string());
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
