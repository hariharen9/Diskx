//! Stdio MCP (Model Context Protocol) server exposing DiskX analyses as read-only tools.
//!
//! Transport: newline-delimited JSON-RPC 2.0 on stdin/stdout.
//!
//! Features:
//! - In-memory session cache keyed by `(target, is_volume, engine, excludes)` so follow-up
//!   tool calls (`search`, `largest`, `folders`, `extensions`, `duplicates`, `empty`,
//!   `insights`, `cleanup`) reuse the already-scanned index in milliseconds.
//! - `refresh: true` to force a fresh scan; `session` tool to inspect or clear the cache.
//! - `compact: true` to trim verbose fields and save LLM context tokens.
//! - Read-only MCP tool `annotations` on every tool.
//! - Friendly setup guide on stderr when launched directly in an interactive terminal
//!   (never touches stdout when running as an MCP server).

use crate::analysis::{self, SearchType, SortKey};
use crate::format::{self, Palette};
use crate::model::ScanResult;
use crate::scan::{self, EngineArg, ScanOptions};
use crate::util::{FileFilter, normalize_extensions, parse_age_days};
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::Path;
use std::time::Instant;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CacheKey {
    target: String,
    is_volume: bool,
    engine: u8,
    excludes: Vec<String>,
}

struct CachedScan {
    res: ScanResult,
    cached_at: Instant,
}

#[derive(Default)]
struct SessionCache {
    entries: HashMap<CacheKey, CachedScan>,
}

impl SessionCache {
    fn get_or_scan(
        &mut self,
        target: &Path,
        is_volume: bool,
        engine: EngineArg,
        excludes: Vec<String>,
        refresh: bool,
    ) -> Result<(&ScanResult, bool, u64, usize), String> {
        let mut sorted_excludes = excludes;
        sorted_excludes.sort();
        sorted_excludes.dedup();
        let engine_id = match engine {
            EngineArg::Auto => 0,
            EngineArg::Ntfs => 1,
            EngineArg::Portable => 2,
        };
        let key = CacheKey {
            target: scan::display_path(target),
            is_volume,
            engine: engine_id,
            excludes: sorted_excludes.clone(),
        };
        let hit = !refresh && self.entries.contains_key(&key);
        if !hit {
            let opts = ScanOptions {
                engine,
                cache: false,
                no_cache: true,
                refresh: false,
                show_progress: false,
                excludes: sorted_excludes,
            };
            let res = scan::scan_path(target, is_volume, &opts).map_err(|e| e.to_string())?;
            self.entries.insert(
                key.clone(),
                CachedScan {
                    res,
                    cached_at: Instant::now(),
                },
            );
        }
        let cached_count = self.entries.len();
        let entry = self.entries.get(&key).expect("present in cache");
        let age = if hit {
            entry.cached_at.elapsed().as_secs()
        } else {
            0
        };
        Ok((&entry.res, hit, age, cached_count))
    }

    fn status_json(&self) -> Value {
        let items: Vec<Value> = self
            .entries
            .iter()
            .map(|(k, v)| {
                json!({
                    "target": k.target,
                    "is_volume": k.is_volume,
                    "engine": v.res.meta.source.json_name(),
                    "excludes": k.excludes,
                    "files": v.res.file_count(),
                    "directories": v.res.dir_count(),
                    "logical_bytes": v.res.total_logical(),
                    "age_seconds": v.cached_at.elapsed().as_secs(),
                })
            })
            .collect();
        json!({
            "schema": crate::output::SCHEMA,
            "command": "session",
            "cached_scans": items.len(),
            "scans": items,
        })
    }

    fn clear(&mut self) -> usize {
        let n = self.entries.len();
        self.entries.clear();
        n
    }
}

/// Ready-to-paste MCP client configuration snippet.
pub fn config_snippet_json() -> Value {
    json!({
        "mcpServers": {
            "diskx": {
                "command": "diskx",
                "args": ["mcp"]
            }
        }
    })
}

/// Print a friendly, beginner-oriented guide explaining what MCP is and how to connect DiskX.
pub fn print_guide(to_stderr: bool) {
    let pal = if to_stderr {
        Palette::new(if io::stderr().is_terminal() {
            format::ColorMode::Always
        } else {
            format::ColorMode::Never
        })
    } else {
        Palette::new(format::ColorMode::Auto)
    };
    let w = format::term_width().saturating_sub(4).clamp(56, 92);
    let line = "─".repeat(w);
    let cfg = serde_json::to_string_pretty(&config_snippet_json()).unwrap_or_default();

    let mut out = String::new();
    out.push('\n');
    out.push_str(&format!(
        "  {}\n",
        pal.header(&format!(
            "DiskX MCP Server  ·  v{}  ·  Model Context Protocol (read-only)",
            env!("CARGO_PKG_VERSION")
        ))
    ));
    out.push_str(&format!("  {}\n\n", pal.gray(&line)));
    out.push_str(&format!("  {}\n", pal.bold("What is this?")));
    out.push_str(
        "  MCP lets AI apps (Claude Desktop, Cursor, VS Code, Windsurf, etc.) talk directly\n",
    );
    out.push_str(
        "  to DiskX over stdin/stdout using JSON-RPC 2.0. This server is strictly read-only:\n",
    );
    out.push_str("  it never deletes, moves, or modifies your files.\n\n");

    out.push_str(&format!("  {}\n", pal.bold("How to connect an AI client")));
    out.push_str(
        "  Add this to your client's MCP configuration file (do not run `diskx mcp` manually):\n\n",
    );
    for l in cfg.lines() {
        out.push_str(&format!("    {}\n", pal.cyan(l)));
    }
    out.push('\n');
    out.push_str(&format!("  {}\n", pal.gray("Common config locations:")));
    out.push_str(&format!(
        "    {}  %APPDATA%\\Claude\\claude_desktop_config.json\n",
        pal.gray("Claude (Win):")
    ));
    out.push_str(&format!(
        "    {}  ~/Library/Application Support/Claude/claude_desktop_config.json\n",
        pal.gray("Claude (Mac):")
    ));
    out.push_str(&format!(
        "    {}  .cursor/mcp.json  or  ~/.cursor/mcp.json\n",
        pal.gray("Cursor:      ")
    ));
    out.push_str(&format!(
        "    {}  .vscode/mcp.json  (Settings → MCP)\n\n",
        pal.gray("VS Code:     ")
    ));

    out.push_str(&format!("  {}\n", pal.bold("Available tools (21)")));
    let tools = [
        (
            "drives",
            "List mounted drives/volumes with free space, FS, and MFT status",
        ),
        (
            "apps",
            "Detect AI/ML models, dev caches (incl. macOS Xcode/Homebrew/CocoaPods/SwiftPM/JetBrains), Docker/VM disks, Trash, and safe native commands",
        ),
        (
            "brief",
            "One-shot executive digest: health, drivers, git, deduplicated reclaim",
        ),
        (
            "folder",
            "Deep folder forensics: kind, risk, dormancy, mix, nested repos/caches",
        ),
        (
            "scan",
            "Summary totals, largest dirs/files, extensions (cached in memory)",
        ),
        (
            "search",
            "Instant substring or glob search over the cached index",
        ),
        ("largest", "Top files by logical or allocated size"),
        ("folders", "Ranked directories by descendant size"),
        ("extensions", "Storage breakdown by file extension"),
        ("duplicates", "Staged BLAKE3 duplicate detection"),
        ("empty", "Empty files and empty directories"),
        (
            "insights",
            "Large/old/cold files, temp dirs, size & age distributions",
        ),
        (
            "cleanup",
            "Categorized cleanup candidates (read-only advice)",
        ),
        (
            "file",
            "Deep single-file inspection (ADS/xattrs, macOS BSD flags/quarantine/WhereFroms/Finder tags, optional codesign/Gatekeeper, MFT, magic bytes, BLAKE3)",
        ),
        (
            "snapshot",
            "Save, list, or delete snapshots for change tracking",
        ),
        (
            "diff",
            "Compare snapshots or snapshot vs live scan ('what ate my disk?')",
        ),
        (
            "git",
            "Auto-detect Git repos: tracked, gitignored, untracked, and .git sizes",
        ),
        (
            "origins",
            "Download-origin domains & URLs (Windows :Zone.Identifier, macOS WhereFroms, Linux xdg xattrs)",
        ),
        (
            "recent",
            "Instant triage of files created/modified in a window (e.g. 1h, 24h)",
        ),
        (
            "health",
            "Structural diagnostics: tiny hotspots, hard links, case collisions, MAX_PATH",
        ),
        ("session", "Inspect or clear the in-memory MCP scan cache"),
    ];
    for (name, desc) in tools {
        out.push_str(&format!(
            "    {}  {}\n",
            pal.green(&format::pad(name, 12, false)),
            desc
        ));
    }
    out.push('\n');
    out.push_str(&format!("  {}\n", pal.bold("Tip")));
    out.push_str(
        "  • Scan once, query many: follow-up tools reuse the in-memory index instantly.\n",
    );
    out.push_str("  • Pass `refresh: true` to rescan, or `compact: true` to save AI tokens.\n");
    out.push_str("  • Run `diskx mcp --print-config` for just the JSON snippet.\n");
    out.push_str("  • Run `diskx mcp --guide` to view this help without starting the server.\n\n");

    if to_stderr {
        out.push_str(&format!(
            "  {} {}\n\n",
            pal.yellow("Waiting for JSON-RPC messages on stdin..."),
            pal.gray("(Ctrl+C to exit)")
        ));
        let mut err = io::stderr();
        let _ = err.write_all(out.as_bytes());
        let _ = err.flush();
    } else {
        let mut stdout = io::stdout();
        let _ = stdout.write_all(out.as_bytes());
        let _ = stdout.flush();
    }
}

fn arg_str(args: &Value, key: &str) -> Option<String> {
    match args.get(key) {
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.clone()),
        Some(Value::Number(n)) => Some(n.to_string()),
        _ => None,
    }
}

fn arg_bool(args: &Value, key: &str) -> bool {
    match args.get(key) {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => matches!(s.trim().to_lowercase().as_str(), "true" | "1" | "yes"),
        _ => false,
    }
}

fn arg_str_list(args: &Value, key: &str) -> Vec<String> {
    let mut out = Vec::new();
    let push_split = |s: &str, out: &mut Vec<String>| {
        for part in s.split(',') {
            let p = part.trim();
            if !p.is_empty() {
                out.push(p.to_string());
            }
        }
    };
    match args.get(key) {
        Some(Value::String(s)) => push_split(s, &mut out),
        Some(Value::Array(arr)) => {
            for v in arr {
                match v {
                    Value::String(s) => push_split(s, &mut out),
                    Value::Number(n) => out.push(n.to_string()),
                    _ => {}
                }
            }
        }
        _ => {}
    }
    out
}

fn arg_usize(args: &Value, key: &str, default: usize) -> usize {
    args.get(key)
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
        })
        .map(|n| n as usize)
        .unwrap_or(default)
}

fn arg_size(args: &Value, key: &str) -> Result<Option<u64>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => Ok(Some(n.as_u64().unwrap_or(0))),
        Some(Value::String(s)) => crate::cli::parse_size_arg(s).map(Some),
        _ => Err(format!("invalid size for '{}'", key)),
    }
}

fn arg_age(args: &Value, key: &str) -> Result<Option<u64>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => Ok(Some(n.as_u64().unwrap_or(0))),
        Some(Value::String(s)) => parse_age_days(s).map(Some),
        _ => Err(format!("invalid age for '{}'", key)),
    }
}

fn parse_sort(args: &Value) -> SortKey {
    match arg_str(args, "sort")
        .unwrap_or_else(|| "logical".into())
        .to_lowercase()
        .as_str()
    {
        "allocated" => SortKey::Allocated,
        "name" => SortKey::Name,
        "modified" => SortKey::Modified,
        _ => SortKey::Logical,
    }
}

fn parse_filter(args: &Value) -> Result<FileFilter, String> {
    Ok(FileFilter {
        name_glob: arg_str(args, "filter"),
        extensions: normalize_extensions(&arg_str_list(args, "extension")),
        min_size: arg_size(args, "min_size")?,
        max_size: arg_size(args, "max_size")?,
        older_than_days: arg_age(args, "older_than")?,
        newer_than_days: arg_age(args, "newer_than")?,
    })
}

fn resolve_target_and_engine(
    args: &Value,
) -> Result<(std::path::PathBuf, bool, EngineArg), String> {
    let engine = match arg_str(args, "engine")
        .unwrap_or_else(|| "auto".into())
        .to_lowercase()
        .as_str()
    {
        "ntfs" => EngineArg::Ntfs,
        "portable" => EngineArg::Portable,
        _ => EngineArg::Auto,
    };
    let (target, is_volume) = if let Some(v) = arg_str(args, "volume") {
        let p = scan::volume_path(&v).map_err(|e| e.to_string())?;
        (p, true)
    } else {
        let p = arg_str(args, "path").unwrap_or_else(|| ".".into());
        (scan::normalize_path(Path::new(&p)), false)
    };
    Ok((target, is_volume, engine))
}

fn attach_session_meta(v: &mut Value, hit: bool, age_secs: u64, cached_scans: usize) {
    if let Some(obj) = v.as_object_mut() {
        obj.insert(
            "session_cache".into(),
            json!({
                "hit": hit,
                "age_seconds": age_secs,
                "cached_scans": cached_scans,
            }),
        );
    }
}

fn read_only_annotations(title: &str) -> Value {
    json!({
        "title": title,
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false
    })
}

fn base_props() -> Map<String, Value> {
    let mut m = Map::new();
    m.insert(
        "path".into(),
        json!({"type": "string", "description": "Directory to analyse (default: current directory)"}),
    );
    m.insert(
        "volume".into(),
        json!({"type": "string", "description": "Whole volume to analyse instead of path, e.g. C: (Windows) or / (Unix)"}),
    );
    m.insert(
        "engine".into(),
        json!({"type": "string", "enum": ["auto", "ntfs", "portable"], "description": "Scanner engine (default auto)"}),
    );
    m.insert(
        "top".into(),
        json!({"type": "integer", "minimum": 1, "maximum": 500, "description": "Maximum rows to return (default 20)"}),
    );
    m.insert(
        "sort".into(),
        json!({"type": "string", "enum": ["logical", "allocated", "name", "modified"], "description": "Sort key (default logical)"}),
    );
    m.insert(
        "exclude".into(),
        json!({"type": "string", "description": "Comma-separated name globs to prune from the index, e.g. node_modules,*.log"}),
    );
    m.insert(
        "filter".into(),
        json!({"type": "string", "description": "File-name glob filter, e.g. *.zip"}),
    );
    m.insert(
        "extension".into(),
        json!({"type": "string", "description": "Comma-separated file extensions, e.g. zip,iso"}),
    );
    m.insert(
        "min_size".into(),
        json!({"type": ["string", "integer"], "description": "Minimum file size, e.g. 100MB (or bytes)"}),
    );
    m.insert(
        "max_size".into(),
        json!({"type": ["string", "integer"], "description": "Maximum file size, e.g. 1GB"}),
    );
    m.insert(
        "older_than".into(),
        json!({"type": ["string", "integer"], "description": "Modified more than this age ago, e.g. 90d, 6m, 2y"}),
    );
    m.insert(
        "newer_than".into(),
        json!({"type": ["string", "integer"], "description": "Modified within this age, e.g. 7d"}),
    );
    m.insert(
        "refresh".into(),
        json!({"type": "boolean", "description": "Bypass the in-memory session cache and rescan from disk (default false)"}),
    );
    m.insert(
        "compact".into(),
        json!({"type": "boolean", "description": "Omit verbose/redundant fields to save context tokens (default false)"}),
    );
    m
}

fn schema(required: &[&str], extra: &[(&str, Value)]) -> Value {
    let mut props = base_props();
    for (k, v) in extra {
        props.insert((*k).to_string(), v.clone());
    }
    let mut s = Map::new();
    s.insert("type".into(), json!("object"));
    s.insert("properties".into(), Value::Object(props));
    if !required.is_empty() {
        s.insert("required".into(), json!(required));
    }
    Value::Object(s)
}

fn tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "drives",
            "description": "List all mounted drives/volumes with capacity, used/free bytes, filesystem type, cluster geometry, and NTFS $MFT engine availability.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "compact": {"type": "boolean", "description": "Omit verbose/redundant fields to save context tokens (default false)"}
                }
            },
            "annotations": read_only_annotations("List Mounted Drives")
        }),
        json!({
            "name": "apps",
            "description": "Detect known AI/ML model caches (HuggingFace, Ollama, LM Studio, pip/uv, loose weights), dev toolchains (Cargo, npm/pnpm/yarn, Python venv, Go, Gradle, Maven, NuGet, Xcode DerivedData/Archives/DeviceSupport/CoreSimulator, Homebrew, CocoaPods, SwiftPM, JetBrains), Docker Desktop (`Docker.raw`)/WSL2/UTM/Parallels/VMware/VirtualBox VM disks, Trash, browser caches, game libraries, and OS system footprints with risk tags and safe native reclaim commands.",
            "inputSchema": schema(&[], &[]),
            "annotations": read_only_annotations("Ecosystem & AI-Model Fingerprinting")
        }),
        json!({
            "name": "brief",
            "description": "One-shot executive brief for a directory or volume: volume health/status, optional snapshot growth rate, top classified drivers, Git summary, deduplicated reclaimable breakdown, and concrete next actions.",
            "inputSchema": schema(&[], &[
                ("with_duplicates", json!({"type": "boolean", "description": "Include BLAKE3 duplicate detection (min 1MB) in reclaim math (default false)"}))
            ]),
            "annotations": read_only_annotations("Executive Brief")
        }),
        json!({
            "name": "folder",
            "description": "Deep read-only forensics for a single directory: semantic kind, risk tag, evidence signals, dormancy, category mix, storage anomalies (cloud/sparse/compressed), nested Git repos, nested caches, and top entries/files.",
            "inputSchema": schema(&[], &[]),
            "annotations": read_only_annotations("Inspect Folder")
        }),
        json!({
            "name": "origins",
            "description": "Download-origin forensics from OS/browser provenance: Windows NTFS :Zone.Identifier ADS (Mark of the Web), macOS com.apple.metadata:kMDItemWhereFroms xattr (binary/XML plist), and Linux user.xdg.origin.url / user.xdg.referrer.url xattrs. Ranks domains by downloaded bytes and lists source HostUrl/ReferrerUrl.",
            "inputSchema": schema(&[], &[]),
            "annotations": read_only_annotations("Download Origins")
        }),
        json!({
            "name": "recent",
            "description": "Instant triage: list all files created or modified within a recent window (e.g. 30m, 1h, 24h, 7d) ranked by size or recency.",
            "inputSchema": schema(&[], &[
                ("since", json!({"type": "string", "description": "Lookback window, e.g. 30m, 1h, 24h, 7d (default 24h)"}))
            ]),
            "annotations": read_only_annotations("Recent Activity")
        }),
        json!({
            "name": "health",
            "description": "Structural filesystem diagnostics over the scanned index: tiny-file hotspots, hard-link groups, case-collision traps, and MAX_PATH (>= 240/260 char) landmines.",
            "inputSchema": schema(&[], &[]),
            "annotations": read_only_annotations("Structural Health Diagnostics")
        }),
        json!({
            "name": "scan",
            "description": "Analyse a directory or volume and return totals, counts, largest directories/files, extensions and warnings. Cached in memory so follow-up calls are instant.",
            "inputSchema": schema(&[], &[]),
            "annotations": read_only_annotations("Scan Directory or Volume")
        }),
        json!({
            "name": "search",
            "description": "Search files and directories by case-insensitive substring or glob (*, ?) across the scanned index.",
            "inputSchema": schema(&["pattern"], &[
                ("pattern", json!({"type": "string", "description": "Substring or glob pattern matched against name and relative path"})),
                ("type", json!({"type": "string", "enum": ["file", "dir", "any"], "description": "Entry type to match (default any)"}))
            ]),
            "annotations": read_only_annotations("Search Index")
        }),
        json!({
            "name": "largest",
            "description": "List the largest files by logical or allocated size.",
            "inputSchema": schema(&[], &[]),
            "annotations": read_only_annotations("Largest Files")
        }),
        json!({
            "name": "folders",
            "description": "Rank directories by total descendant size.",
            "inputSchema": schema(&[], &[
                ("depth", json!({"type": "integer", "minimum": 1, "description": "Maximum directory depth to include"}))
            ]),
            "annotations": read_only_annotations("Largest Folders")
        }),
        json!({
            "name": "extensions",
            "description": "Storage breakdown by file extension.",
            "inputSchema": schema(&[], &[]),
            "annotations": read_only_annotations("Extension Breakdown")
        }),
        json!({
            "name": "duplicates",
            "description": "Find duplicate files using staged hashing (size -> partial hash -> full BLAKE3). min_size defaults to 1MB for speed.",
            "inputSchema": schema(&[], &[]),
            "annotations": read_only_annotations("Find Duplicates")
        }),
        json!({
            "name": "empty",
            "description": "Find empty files and empty directories.",
            "inputSchema": schema(&[], &[]),
            "annotations": read_only_annotations("Empty Files & Directories")
        }),
        json!({
            "name": "insights",
            "description": "Storage insights: large files, old and cold files, temp/cache directories, size and age distributions.",
            "inputSchema": schema(&[], &[]),
            "annotations": read_only_annotations("Storage Insights")
        }),
        json!({
            "name": "cleanup",
            "description": "Read-only cleanup candidate report grouped by category (temp/cache/build dirs, large/old logs, old installers, crash dumps, large old files). Never deletes anything.",
            "inputSchema": schema(&[], &[]),
            "annotations": read_only_annotations("Cleanup Candidates")
        }),
        json!({
            "name": "file",
            "description": "Deep read-only inspection of a single file: logical vs exact on-disk size, hard links, NTFS alternate data streams / Unix xattrs, elevated MFT record internals, cloud placeholder/sparse/compressed flags, magic-byte content type, extension mismatch warnings, text encoding/line endings, and BLAKE3 hash. On macOS also reports BSD flags, WhereFroms download provenance, quarantine, Finder tags/comment/FinderInfo, and optional codesign/Gatekeeper status (codesign: true).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Path to the file to inspect"},
                    "hash": {"type": "string", "enum": ["auto", "always", "never"], "description": "BLAKE3 hashing mode (default auto: files <= 64 MB)"},
                    "use_mft": {"type": "boolean", "description": "Include elevated NTFS $MFT record internals on Windows (default true)"},
                    "codesign": {"type": "boolean", "description": "On macOS, also run read-only codesign/spctl checks (signed, hardened runtime, team ID, notarization; default false)"},
                    "compact": {"type": "boolean", "description": "Omit verbose/redundant fields to save context tokens (default false)"}
                },
                "required": ["path"]
            },
            "annotations": read_only_annotations("Inspect Single File")
        }),
        json!({
            "name": "snapshot",
            "description": "Save, list, or delete lightweight storage snapshots under DiskX's cache directory for tracking disk growth over time.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["save", "list", "delete"], "description": "Action to perform (default list)"},
                    "name": {"type": "string", "description": "Snapshot name (for save/delete)"},
                    "path": {"type": "string", "description": "Directory to snapshot (for save)"},
                    "volume": {"type": "string", "description": "Whole volume to snapshot (for save)"},
                    "engine": {"type": "string", "enum": ["auto", "ntfs", "portable"], "description": "Scanner engine (default auto)"},
                    "exclude": {"type": "string", "description": "Comma-separated name globs to prune"},
                    "refresh": {"type": "boolean", "description": "Bypass session cache when saving"},
                    "compact": {"type": "boolean", "description": "Omit verbose fields"}
                }
            },
            "annotations": {
                "title": "Manage Storage Snapshots",
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": false
            }
        }),
        json!({
            "name": "diff",
            "description": "Compare two saved snapshots, or a saved snapshot against the live/cached scan, to answer 'what ate my disk?'. Returns non-overlapping top growth culprits.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "before": {"type": "string", "description": "Earlier snapshot name or file path (omit to use latest snapshot for target)"},
                    "after": {"type": "string", "description": "Later snapshot name or file path (omit to compare against live/cached scan)"},
                    "path": {"type": "string", "description": "Target directory when locating latest snapshot or scanning live"},
                    "volume": {"type": "string", "description": "Target volume when locating latest snapshot or scanning live"},
                    "min_delta": {"type": ["string", "integer"], "description": "Ignore changes smaller than this size (default 1024 bytes)"},
                    "top": {"type": "integer", "minimum": 1, "maximum": 500, "description": "Maximum rows per section (default 20)"},
                    "refresh": {"type": "boolean", "description": "Force fresh live scan"},
                    "compact": {"type": "boolean", "description": "Omit verbose fields"}
                }
            },
            "annotations": read_only_annotations("Diff Storage Snapshots")
        }),
        json!({
            "name": "git",
            "description": "Auto-detect Git repositories under a path and break down disk usage into tracked, gitignored, untracked, and .git object database sizes plus top ignored folders.",
            "inputSchema": schema(&[], &[]),
            "annotations": read_only_annotations("Git Repository Storage")
        }),
        json!({
            "name": "session",
            "description": "Inspect or clear the in-memory MCP session scan cache.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["status", "clear"], "description": "Action to perform (default status)"}
                }
            },
            "annotations": read_only_annotations("Session Cache Status")
        }),
    ]
}

fn call_tool(name: &str, args: &Value, session: &mut SessionCache) -> Result<Value, String> {
    let to_text = |v: &Value| -> Result<String, String> {
        serde_json::to_string(v).map_err(|e| e.to_string())
    };
    let compact = arg_bool(args, "compact");

    let mut payload = match name {
        "snapshot" => {
            let action = arg_str(args, "action").unwrap_or_else(|| "list".into());
            match action.to_lowercase().as_str() {
                "save" => {
                    let (target, is_volume, engine) = resolve_target_and_engine(args)?;
                    let excludes = arg_str_list(args, "exclude");
                    let refresh = arg_bool(args, "refresh");
                    let (res, hit, age_secs, cached_count) =
                        session.get_or_scan(&target, is_volume, engine, excludes, refresh)?;
                    let name = arg_str(args, "name");
                    let snap = crate::snapshot::Snapshot::from_scan(res, name.as_deref(), 1000);
                    let path = snap.save_named().map_err(|e| e.to_string())?;
                    let mut v = json!({
                        "schema": crate::output::SCHEMA,
                        "command": "snapshot_save",
                        "name": snap.name,
                        "path": path.to_string_lossy(),
                        "target": snap.target,
                        "created_unix": snap.created_unix,
                        "logical_bytes": snap.logical_bytes,
                        "files": snap.files,
                        "directories": snap.directories,
                    });
                    attach_session_meta(&mut v, hit, age_secs, cached_count);
                    v
                }
                "delete" => {
                    let name = arg_str(args, "name")
                        .ok_or_else(|| "missing required argument 'name'".to_string())?;
                    let p = crate::snapshot::delete_snapshot(&name).map_err(|e| e.to_string())?;
                    json!({
                        "schema": crate::output::SCHEMA,
                        "command": "snapshot_delete",
                        "deleted": p.to_string_lossy(),
                    })
                }
                _ => {
                    let list = crate::snapshot::list_snapshots();
                    crate::snapshot::snapshots_list_json(&list)
                }
            }
        }
        "diff" => {
            let before = match arg_str(args, "before") {
                Some(spec) => {
                    Some(crate::snapshot::load_snapshot(&spec).map_err(|e| e.to_string())?)
                }
                None => {
                    let (target, _, _) = resolve_target_and_engine(args)?;
                    let t = scan::display_path(&target);
                    crate::snapshot::latest_snapshot_for(&t)
                }
            };
            let top = arg_usize(args, "top", 20).clamp(1, 500);
            let min_delta = arg_size(args, "min_delta")?.unwrap_or(1024);
            let Some(before) = before else {
                // Zero-snapshot fallback: return recent activity and auto-save a baseline.
                let (target, is_volume, engine) = resolve_target_and_engine(args)?;
                let excludes = arg_str_list(args, "exclude");
                let refresh = arg_bool(args, "refresh");
                let since_days = arg_age(args, "since")?.unwrap_or(7).max(1);
                let (res, _, _, _) =
                    session.get_or_scan(&target, is_volume, engine, excludes, refresh)?;
                let saved = crate::snapshot::save_auto_snapshot(res, 1000)
                    .ok()
                    .map(|p| p.to_string_lossy().to_string());
                let rep = crate::snapshot::recent_activity(res, since_days, top, saved);
                return Ok(json!({
                    "content": [{"type": "text", "text": to_text(&if compact {
                        let mut v = crate::snapshot::recent_json(&rep);
                        crate::output::compact_json(&mut v);
                        v
                    } else {
                        crate::snapshot::recent_json(&rep)
                    })?}],
                    "isError": false
                }));
            };
            let after = match arg_str(args, "after") {
                Some(spec) => crate::snapshot::load_snapshot(&spec).map_err(|e| e.to_string())?,
                None => {
                    let (target, is_volume, engine) =
                        if arg_str(args, "path").is_some() || arg_str(args, "volume").is_some() {
                            resolve_target_and_engine(args)?
                        } else {
                            (
                                scan::normalize_path(Path::new(&before.target)),
                                before.is_volume,
                                EngineArg::Auto,
                            )
                        };
                    let refresh = arg_bool(args, "refresh");
                    let (res, _, _, _) = session.get_or_scan(
                        &target,
                        is_volume,
                        engine,
                        before.excludes.clone(),
                        refresh,
                    )?;
                    let _ = crate::snapshot::save_auto_snapshot(res, 1000);
                    crate::snapshot::Snapshot::from_scan(res, Some("live"), 1000)
                }
            };
            let rep = crate::snapshot::diff_snapshots(&before, &after, top, min_delta);
            crate::snapshot::diff_json(&rep)
        }
        "drives" => {
            let rep = crate::drives::list_drives();
            crate::drives::drives_json(&rep)
        }
        "apps" => {
            let (target, is_volume, engine) = resolve_target_and_engine(args)?;
            let excludes = arg_str_list(args, "exclude");
            let refresh = arg_bool(args, "refresh");
            let top = arg_usize(args, "top", 25).clamp(1, 200);
            let (res, hit, age_secs, cached_count) =
                session.get_or_scan(&target, is_volume, engine, excludes, refresh)?;
            let rep = crate::apps::analyze_apps(res, top);
            let mut v = crate::apps::apps_json(&rep);
            attach_session_meta(&mut v, hit, age_secs, cached_count);
            v
        }
        "brief" => {
            let (target, is_volume, engine) = resolve_target_and_engine(args)?;
            let excludes = arg_str_list(args, "exclude");
            let refresh = arg_bool(args, "refresh");
            let top = arg_usize(args, "top", 5).clamp(1, 50);
            let with_duplicates = arg_bool(args, "with_duplicates");
            let (res, hit, age_secs, cached_count) =
                session.get_or_scan(&target, is_volume, engine, excludes, refresh)?;
            let rep = crate::brief::build_brief(res, top, with_duplicates);
            let mut v = crate::brief::brief_json(&rep);
            attach_session_meta(&mut v, hit, age_secs, cached_count);
            v
        }
        "folder" => {
            let (target, is_volume, engine) = resolve_target_and_engine(args)?;
            let excludes = arg_str_list(args, "exclude");
            let refresh = arg_bool(args, "refresh");
            let top = arg_usize(args, "top", 10).clamp(1, 100);
            let (res, hit, age_secs, cached_count) =
                session.get_or_scan(&target, is_volume, engine, excludes, refresh)?;
            let rep = crate::folder_inspect::inspect_folder(res, top);
            let mut v = crate::folder_inspect::folder_profile_json(&rep);
            attach_session_meta(&mut v, hit, age_secs, cached_count);
            v
        }
        "origins" => {
            let (target, is_volume, engine) = resolve_target_and_engine(args)?;
            let excludes = arg_str_list(args, "exclude");
            let refresh = arg_bool(args, "refresh");
            let top = arg_usize(args, "top", 20).clamp(1, 500);
            let (res, hit, age_secs, cached_count) =
                session.get_or_scan(&target, is_volume, engine, excludes, refresh)?;
            let rep = crate::origins::analyze_origins(res, top);
            let mut v = crate::origins::origins_json(&rep);
            attach_session_meta(&mut v, hit, age_secs, cached_count);
            v
        }
        "recent" => {
            let (target, is_volume, engine) = resolve_target_and_engine(args)?;
            let excludes = arg_str_list(args, "exclude");
            let refresh = arg_bool(args, "refresh");
            let top = arg_usize(args, "top", 25).clamp(1, 500);
            let since = arg_str(args, "since").unwrap_or_else(|| "24h".into());
            let secs = crate::recent::parse_window_seconds(&since)?;
            let sort = parse_sort(args);
            let (res, hit, age_secs, cached_count) =
                session.get_or_scan(&target, is_volume, engine, excludes, refresh)?;
            let rep = crate::recent::analyze_recent(res, &since, secs, sort, top);
            let mut v = crate::recent::recent_json(&rep);
            attach_session_meta(&mut v, hit, age_secs, cached_count);
            v
        }
        "health" => {
            let (target, is_volume, engine) = resolve_target_and_engine(args)?;
            let excludes = arg_str_list(args, "exclude");
            let refresh = arg_bool(args, "refresh");
            let top = arg_usize(args, "top", 20).clamp(1, 200);
            let (res, hit, age_secs, cached_count) =
                session.get_or_scan(&target, is_volume, engine, excludes, refresh)?;
            let rep = crate::health::analyze_health(res, top);
            let mut v = crate::health::health_json(&rep);
            attach_session_meta(&mut v, hit, age_secs, cached_count);
            v
        }
        "git" => {
            let (target, is_volume, engine) = resolve_target_and_engine(args)?;
            let excludes = arg_str_list(args, "exclude");
            let refresh = arg_bool(args, "refresh");
            let top = arg_usize(args, "top", 20).clamp(1, 500);
            let (res, hit, age_secs, cached_count) =
                session.get_or_scan(&target, is_volume, engine, excludes, refresh)?;
            let rep = crate::git_info::analyze_git_repos(res, top);
            let mut v = crate::git_info::git_report_json(&rep);
            attach_session_meta(&mut v, hit, age_secs, cached_count);
            v
        }
        "session" => {
            let action = arg_str(args, "action").unwrap_or_else(|| "status".into());
            match action.to_lowercase().as_str() {
                "clear" => {
                    let removed = session.clear();
                    json!({
                        "schema": crate::output::SCHEMA,
                        "command": "session",
                        "action": "clear",
                        "removed_scans": removed,
                        "cached_scans": 0,
                    })
                }
                _ => session.status_json(),
            }
        }
        "file" => {
            let path = arg_str(args, "path")
                .ok_or_else(|| "missing required argument 'path'".to_string())?;
            let hash = match arg_str(args, "hash")
                .unwrap_or_else(|| "auto".into())
                .to_lowercase()
                .as_str()
            {
                "always" => crate::inspect::HashMode::Always,
                "never" => crate::inspect::HashMode::Never,
                _ => crate::inspect::HashMode::Auto,
            };
            let use_mft = args
                .get("use_mft")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let opts = crate::inspect::InspectOptions {
                hash,
                use_mft,
                codesign: arg_bool(args, "codesign"),
            };
            let report =
                crate::inspect::inspect_file(Path::new(&path), &opts).map_err(|e| e.to_string())?;
            crate::inspect::file_report_json(&report)
        }
        "scan" | "search" | "largest" | "folders" | "extensions" | "duplicates" | "empty"
        | "insights" | "cleanup" => {
            let (target, is_volume, engine) = resolve_target_and_engine(args)?;
            let excludes = arg_str_list(args, "exclude");
            let refresh = arg_bool(args, "refresh");
            let mut filter = parse_filter(args)?;
            if name == "duplicates" && filter.min_size.is_none() {
                filter.min_size = Some(1024 * 1024);
            }
            let top = arg_usize(args, "top", 20).clamp(1, 500);
            let sort = parse_sort(args);

            let (res, hit, age_secs, cached_count) =
                session.get_or_scan(&target, is_volume, engine, excludes, refresh)?;

            let mut v = match name {
                "scan" => crate::output::summary_json(res, top, &filter, sort),
                "search" => {
                    let pattern = arg_str(args, "pattern")
                        .ok_or_else(|| "missing required argument 'pattern'".to_string())?;
                    let st = match arg_str(args, "type")
                        .unwrap_or_else(|| "any".into())
                        .to_lowercase()
                        .as_str()
                    {
                        "file" => SearchType::File,
                        "dir" | "directory" => SearchType::Dir,
                        _ => SearchType::Any,
                    };
                    let (rows, total) = analysis::search(res, &pattern, st, &filter, sort, top);
                    crate::output::search_json(res, &rows, total, &pattern, st, &filter, sort)
                }
                "largest" => {
                    let rows = analysis::largest_files(res, top, sort, &filter);
                    crate::output::largest_json(res, &rows, sort, &filter)
                }
                "folders" => {
                    let depth = args
                        .get("depth")
                        .and_then(|v| v.as_u64())
                        .map(|d| d.max(1) as usize);
                    let rows = analysis::largest_dirs(res, top, sort, depth);
                    crate::output::folders_json(res, &rows, depth, sort)
                }
                "extensions" => {
                    let rows = analysis::extension_stats(res, &filter);
                    crate::output::extensions_json(res, &rows, &filter)
                }
                "duplicates" => {
                    let rep = analysis::find_duplicates(res, &filter, None);
                    crate::output::duplicates_json(res, &rep, &filter)
                }
                "empty" => {
                    let rep = analysis::find_empty(res, &filter);
                    crate::output::empty_json(res, &rep, &filter)
                }
                "insights" => {
                    let ins = analysis::insights(res);
                    crate::output::insights_json(res, &ins)
                }
                "cleanup" => {
                    let rep = analysis::cleanup_candidates(res, &filter, top);
                    crate::output::cleanup_json(res, &rep, &filter)
                }
                _ => unreachable!(),
            };
            attach_session_meta(&mut v, hit, age_secs, cached_count);
            v
        }
        other => return Err(format!("unknown tool '{}'", other)),
    };

    if compact {
        crate::output::compact_json(&mut payload);
    }

    let text = to_text(&payload)?;
    Ok(json!({
        "content": [{"type": "text", "text": text}],
        "isError": false
    }))
}

/// Run the MCP server on stdin/stdout until EOF.
pub fn run_mcp() -> Result<(), String> {
    if io::stdin().is_terminal() {
        print_guide(true);
    }
    let mut session = SessionCache::default();
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    for line in stdin.lock().lines() {
        let line = line.map_err(|e| format!("failed to read stdin: {}", e))?;
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(e) => {
                let resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": {"code": -32700, "message": format!("Parse error: {}", e)}
                });
                let _ = writeln!(out, "{}", resp);
                let _ = out.flush();
                continue;
            }
        };
        let id = req.get("id").cloned();
        let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or(Value::Null);

        // Notifications (no id) never receive a response.
        let Some(id) = id else {
            continue;
        };

        let resp = match method {
            "initialize" => {
                let protocol = params
                    .get("protocolVersion")
                    .and_then(|v| v.as_str())
                    .unwrap_or("2024-11-05");
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": protocol,
                        "capabilities": {"tools": {"listChanged": false}},
                        "serverInfo": {"name": "diskx", "version": env!("CARGO_PKG_VERSION")},
                        "instructions": "DiskX is a read-only filesystem intelligence tool. Use scan first (it caches the index in memory for instant follow-up queries), then drill down with search, largest, folders, extensions, duplicates, empty, insights, cleanup, or file (for deep single-file inspection). Pass refresh: true to rescan or compact: true to save tokens. Use session to inspect/clear cached scans. All tools return JSON strings."
                    }
                })
            }
            "ping" => json!({"jsonrpc": "2.0", "id": id, "result": {}}),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {"tools": tool_definitions()}
            }),
            "tools/call" => {
                let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                match call_tool(name, &args, &mut session) {
                    Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
                    Err(e) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{"type": "text", "text": format!("Error: {}", e)}],
                            "isError": true
                        }
                    }),
                }
            }
            "resources/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {"resources": []}
            }),
            "prompts/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {"prompts": []}
            }),
            other => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {"code": -32601, "message": format!("Method not found: {}", other)}
            }),
        };
        writeln!(out, "{}", resp).map_err(|e| format!("failed to write stdout: {}", e))?;
        out.flush()
            .map_err(|e| format!("failed to flush stdout: {}", e))?;
    }
    Ok(())
}
