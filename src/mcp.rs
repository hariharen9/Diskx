//! Minimal stdio MCP (Model Context Protocol) server exposing DiskX analyses as tools.
//!
//! Transport: newline-delimited JSON-RPC 2.0 on stdin/stdout. Only read-only tools are exposed.

use crate::analysis::{self, SearchType, SortKey};
use crate::model::ScanResult;
use crate::scan::{self, EngineArg, ScanOptions};
use crate::util::{normalize_extensions, parse_age_days, FileFilter};
use serde_json::{json, Map, Value};
use std::io::{self, BufRead, Write};
use std::path::Path;

fn arg_str(args: &Value, key: &str) -> Option<String> {
    match args.get(key) {
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.clone()),
        Some(Value::Number(n)) => Some(n.to_string()),
        _ => None,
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

struct Prepared {
    res: ScanResult,
    filter: FileFilter,
    top: usize,
}

fn prepare(args: &Value) -> Result<Prepared, String> {
    let excludes = arg_str_list(args, "exclude");
    let engine = match arg_str(args, "engine")
        .unwrap_or_else(|| "auto".into())
        .to_lowercase()
        .as_str()
    {
        "ntfs" => EngineArg::Ntfs,
        "portable" => EngineArg::Portable,
        _ => EngineArg::Auto,
    };
    let opts = ScanOptions {
        engine,
        cache: false,
        no_cache: true,
        refresh: false,
        show_progress: false,
        excludes,
    };
    let (target, is_volume) = if let Some(v) = arg_str(args, "volume") {
        let p = scan::volume_path(&v).map_err(|e| e.to_string())?;
        (p, true)
    } else {
        let p = arg_str(args, "path").unwrap_or_else(|| ".".into());
        (scan::normalize_path(Path::new(&p)), false)
    };
    let res = scan::scan_path(&target, is_volume, &opts).map_err(|e| e.to_string())?;
    let filter = FileFilter {
        name_glob: arg_str(args, "filter"),
        extensions: normalize_extensions(&arg_str_list(args, "extension")),
        min_size: arg_size(args, "min_size")?,
        max_size: arg_size(args, "max_size")?,
        older_than_days: arg_age(args, "older_than")?,
        newer_than_days: arg_age(args, "newer_than")?,
    };
    let top = arg_usize(args, "top", 20).clamp(1, 500);
    Ok(Prepared { res, filter, top })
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
            "name": "scan",
            "description": "Analyse a directory or volume and return totals, counts, largest directories/files, extensions and warnings. Start with this tool.",
            "inputSchema": schema(&[], &[])
        }),
        json!({
            "name": "search",
            "description": "Search files and directories by case-insensitive substring or glob (*, ?) across the scanned index.",
            "inputSchema": schema(&["pattern"], &[
                ("pattern", json!({"type": "string", "description": "Substring or glob pattern matched against name and relative path"})),
                ("type", json!({"type": "string", "enum": ["file", "dir", "any"], "description": "Entry type to match (default any)"}))
            ])
        }),
        json!({
            "name": "largest",
            "description": "List the largest files by logical or allocated size.",
            "inputSchema": schema(&[], &[])
        }),
        json!({
            "name": "folders",
            "description": "Rank directories by total descendant size.",
            "inputSchema": schema(&[], &[
                ("depth", json!({"type": "integer", "minimum": 1, "description": "Maximum directory depth to include"}))
            ])
        }),
        json!({
            "name": "extensions",
            "description": "Storage breakdown by file extension.",
            "inputSchema": schema(&[], &[])
        }),
        json!({
            "name": "duplicates",
            "description": "Find duplicate files using staged hashing (size -> partial hash -> full BLAKE3). min_size defaults to 1MB for speed.",
            "inputSchema": schema(&[], &[])
        }),
        json!({
            "name": "empty",
            "description": "Find empty files and empty directories.",
            "inputSchema": schema(&[], &[])
        }),
        json!({
            "name": "insights",
            "description": "Storage insights: large files, old and cold files, temp/cache directories, size and age distributions.",
            "inputSchema": schema(&[], &[])
        }),
        json!({
            "name": "cleanup",
            "description": "Read-only cleanup candidate report grouped by category (temp/cache/build dirs, large/old logs, old installers, crash dumps, large old files). Never deletes anything.",
            "inputSchema": schema(&[], &[])
        }),
        json!({
            "name": "file",
            "description": "Deep read-only inspection of a single file: logical vs exact on-disk size, hard links, NTFS alternate data streams / Unix xattrs, elevated MFT record internals, cloud placeholder/sparse/compressed flags, magic-byte content type, extension mismatch warnings, text encoding/line endings, and BLAKE3 hash.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Path to the file to inspect"},
                    "hash": {"type": "string", "enum": ["auto", "always", "never"], "description": "BLAKE3 hashing mode (default auto: files <= 64 MB)"},
                    "use_mft": {"type": "boolean", "description": "Include elevated NTFS $MFT record internals on Windows (default true)"}
                },
                "required": ["path"]
            }
        }),
    ]
}

fn call_tool(name: &str, args: &Value) -> Result<Value, String> {
    let to_text = |v: &Value| -> Result<String, String> {
        serde_json::to_string(v).map_err(|e| e.to_string())
    };
    let text = match name {
        "scan" => {
            let p = prepare(args)?;
            let sort = parse_sort(args);
            to_text(&crate::output::summary_json(&p.res, p.top, &p.filter, sort))?
        }
        "search" => {
            let pattern = arg_str(args, "pattern")
                .ok_or_else(|| "missing required argument 'pattern'".to_string())?;
            let p = prepare(args)?;
            let st = match arg_str(args, "type")
                .unwrap_or_else(|| "any".into())
                .to_lowercase()
                .as_str()
            {
                "file" => SearchType::File,
                "dir" | "directory" => SearchType::Dir,
                _ => SearchType::Any,
            };
            let sort = parse_sort(args);
            let (rows, total) = analysis::search(&p.res, &pattern, st, &p.filter, sort, p.top);
            to_text(&crate::output::search_json(
                &p.res, &rows, total, &pattern, st, &p.filter, sort,
            ))?
        }
        "largest" => {
            let p = prepare(args)?;
            let sort = parse_sort(args);
            let rows = analysis::largest_files(&p.res, p.top, sort, &p.filter);
            to_text(&crate::output::largest_json(&p.res, &rows, sort, &p.filter))?
        }
        "folders" => {
            let p = prepare(args)?;
            let sort = parse_sort(args);
            let depth = args
                .get("depth")
                .and_then(|v| v.as_u64())
                .map(|d| d.max(1) as usize);
            let rows = analysis::largest_dirs(&p.res, p.top, sort, depth);
            to_text(&crate::output::folders_json(&p.res, &rows, depth, sort))?
        }
        "extensions" => {
            let p = prepare(args)?;
            let rows = analysis::extension_stats(&p.res, &p.filter);
            to_text(&crate::output::extensions_json(&p.res, &rows, &p.filter))?
        }
        "duplicates" => {
            let mut a = args.clone();
            if a.get("min_size").is_none() {
                if let Some(o) = a.as_object_mut() {
                    o.insert("min_size".into(), json!("1MB"));
                }
            }
            let p = prepare(&a)?;
            let rep = analysis::find_duplicates(&p.res, &p.filter, None);
            to_text(&crate::output::duplicates_json(&p.res, &rep, &p.filter))?
        }
        "empty" => {
            let p = prepare(args)?;
            let rep = analysis::find_empty(&p.res, &p.filter);
            to_text(&crate::output::empty_json(&p.res, &rep, &p.filter))?
        }
        "insights" => {
            let p = prepare(args)?;
            let ins = analysis::insights(&p.res);
            to_text(&crate::output::insights_json(&p.res, &ins))?
        }
        "cleanup" => {
            let p = prepare(args)?;
            let rep = analysis::cleanup_candidates(&p.res, &p.filter, p.top);
            to_text(&crate::output::cleanup_json(&p.res, &rep, &p.filter))?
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
            let opts = crate::inspect::InspectOptions { hash, use_mft };
            let report =
                crate::inspect::inspect_file(Path::new(&path), &opts).map_err(|e| e.to_string())?;
            to_text(&crate::inspect::file_report_json(&report))?
        }
        other => return Err(format!("unknown tool '{}'", other)),
    };
    Ok(json!({
        "content": [{"type": "text", "text": text}],
        "isError": false
    }))
}

/// Run the MCP server on stdin/stdout until EOF.
pub fn run_mcp() -> Result<(), String> {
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
                        "instructions": "DiskX is a read-only filesystem intelligence tool. Use scan first, then drill down with search, largest, folders, extensions, duplicates, empty, insights and cleanup. All tools return JSON strings."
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
                match call_tool(name, &args) {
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
