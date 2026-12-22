//! Tests for AI-era features: search, filters, cleanup report/script, YAML,
//! HTML report, prompt, completions and the MCP stdio server.

use serde_json::Value;
use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, SystemTime};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_diskx")
}

fn fixture(tag: &str) -> PathBuf {
    let base = std::env::temp_dir().join(format!("diskx-ai-test-{}-{}", std::process::id(), tag));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(base.join("node_modules").join("pkg")).unwrap();
    fs::create_dir_all(base.join("logs")).unwrap();
    fs::create_dir_all(base.join("data")).unwrap();
    fs::create_dir_all(base.join("empty")).unwrap();
    fs::write(
        base.join("node_modules").join("pkg").join("index.js"),
        vec![b'j'; 5000],
    )
    .unwrap();
    fs::write(base.join("logs").join("old.log"), vec![b'L'; 200_000]).unwrap();
    fs::write(base.join("data").join("readme.txt"), vec![b'a'; 1202]).unwrap();
    fs::write(base.join("data").join("copy.txt"), vec![b'a'; 1202]).unwrap();
    fs::write(base.join("data").join("photo.jpg"), vec![b'x'; 3000]).unwrap();
    fs::write(base.join("data").join("installer.msi"), vec![b'm'; 1000]).unwrap();

    let old = SystemTime::now() - Duration::from_secs(200 * 86_400);
    let mid = SystemTime::now() - Duration::from_secs(120 * 86_400);
    let times_old = fs::FileTimes::new().set_modified(old);
    File::options()
        .write(true)
        .open(base.join("logs").join("old.log"))
        .unwrap()
        .set_times(times_old)
        .unwrap();
    let times_mid = fs::FileTimes::new().set_modified(mid);
    File::options()
        .write(true)
        .open(base.join("data").join("installer.msi"))
        .unwrap()
        .set_times(times_mid)
        .unwrap();
    base
}

fn run(args: &[&str]) -> Output {
    Command::new(bin()).args(args).output().expect("run diskx")
}

fn run_json(args: &[&str]) -> Value {
    let out = run(args);
    assert!(
        out.status.success(),
        "diskx {:?} failed: {:?}\n{}",
        args,
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON: {}\n{}",
            e,
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

#[test]
fn search_filters_and_excludes() {
    let base = fixture("search");
    let p = base.to_string_lossy().to_string();

    // Exclude a directory by name: node_modules and its file disappear everywhere.
    let j = run_json(&[
        "scan",
        &p,
        "--exclude",
        "node_modules",
        "--no-progress",
        "--json",
    ]);
    assert_eq!(j["counts"]["files"], 5);
    assert_eq!(
        j["sizes"]["logical_bytes"],
        1202 + 1202 + 3000 + 1000 + 200_000
    );
    assert_eq!(j["meta"]["excludes"][0], "node_modules");

    // Glob exclusion.
    let j = run_json(&[
        "scan",
        &p,
        "--exclude",
        "*.log,node_modules",
        "--no-progress",
        "--json",
    ]);
    assert_eq!(j["counts"]["files"], 4);
    assert_eq!(j["sizes"]["logical_bytes"], 1202 + 1202 + 3000 + 1000);

    // Search by glob (name/path, case-insensitive).
    let j = run_json(&["search", "*.txt", &p, "--no-progress", "--json"]);
    assert_eq!(j["command"], "search");
    assert_eq!(j["total_matches"], 2);
    let names: Vec<&str> = j["matches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"copy.txt") && names.contains(&"readme.txt"));

    // Substring search with type filter.
    let j = run_json(&[
        "search",
        "log",
        &p,
        "--type",
        "file",
        "--no-progress",
        "--json",
    ]);
    assert_eq!(j["total_matches"], 1);
    assert_eq!(j["matches"][0]["name"], "old.log");

    // Directory search.
    let j = run_json(&[
        "search",
        "data",
        &p,
        "--type",
        "dir",
        "--no-progress",
        "--json",
    ]);
    assert_eq!(j["total_matches"], 1);
    assert_eq!(j["matches"][0]["type"], "directory");

    // Extension + min-size filter.
    let j = run_json(&[
        "largest",
        &p,
        "--extension",
        "txt",
        "--min-size",
        "1KB",
        "--no-progress",
        "--json",
    ]);
    let files = j["files"].as_array().unwrap();
    assert_eq!(files.len(), 2);
    assert!(files.iter().all(|f| f["extension"] == ".txt"));

    // Max-size filter.
    let j = run_json(&[
        "largest",
        &p,
        "--max-size",
        "1500",
        "--no-progress",
        "--json",
    ]);
    let names: Vec<&str> = j["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"installer.msi"));
    assert!(names.contains(&"readme.txt"));
    assert!(!names.contains(&"old.log"));

    // Age filters (fixture has old.log ~200d and installer.msi ~120d).
    let j = run_json(&[
        "largest",
        &p,
        "--older-than",
        "100d",
        "--no-progress",
        "--json",
    ]);
    let names: Vec<&str> = j["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"old.log") && names.contains(&"installer.msi"));
    assert!(!names.contains(&"readme.txt"));
    let j = run_json(&[
        "largest",
        &p,
        "--newer-than",
        "30d",
        "--no-progress",
        "--json",
    ]);
    let names: Vec<&str> = j["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["name"].as_str().unwrap())
        .collect();
    assert!(!names.contains(&"old.log") && !names.contains(&"installer.msi"));
    assert!(names.contains(&"readme.txt"));

    // Summary reflects file filters in `filtered` and empty listings.
    let j = run_json(&["scan", &p, "--min-size", "1MB", "--no-progress", "--json"]);
    assert_eq!(j["filtered"]["files"], 0);
    assert_eq!(j["filtered"]["logical_bytes"], 0);
    assert!(j["largest_files"].as_array().unwrap().is_empty());
    assert_eq!(j["filters"]["min_size_bytes"], 1024 * 1024);

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn cleanup_report_and_opt_in_script() {
    let base = fixture("cleanup");
    let p = base.to_string_lossy().to_string();

    let j = run_json(&["cleanup", &p, "--no-progress", "--json"]);
    assert_eq!(j["command"], "cleanup");
    let cats = j["categories"].as_array().unwrap();
    let temp = cats
        .iter()
        .find(|c| c["id"] == "temp_cache")
        .expect("temp_cache category");
    let names: Vec<&str> = temp["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"node_modules") && names.contains(&"logs"));
    let inst = cats
        .iter()
        .find(|c| c["id"] == "old_installers")
        .expect("old_installers category");
    assert_eq!(inst["items"][0]["name"], "installer.msi");
    assert!(j["totals"]["candidates"].as_u64().unwrap() >= 3);

    // Human output mentions the read-only guarantee.
    let out = run(&["cleanup", &p, "--no-progress", "--color", "never"]);
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("CLEANUP CANDIDATES"));
    assert!(text.contains("never deletes"));

    // Opt-in script export writes a reviewable script and deletes nothing.
    let script = base.join(if cfg!(windows) {
        "cleanup.ps1"
    } else {
        "cleanup.sh"
    });
    let s = script.to_string_lossy().to_string();
    let out = run(&[
        "cleanup",
        &p,
        "--no-progress",
        "--export-script",
        &s,
        "--json",
    ]);
    assert!(out.status.success());
    let script_text = fs::read_to_string(&script).expect("script written");
    if cfg!(windows) {
        assert!(script_text.contains("SendToRecycleBin"));
        assert!(script_text.contains("REVIEW CAREFULLY"));
        assert!(script_text.contains("node_modules"));
    } else {
        assert!(script_text.contains("move_to_trash"));
        assert!(script_text.contains("REVIEW CAREFULLY"));
        assert!(script_text.contains("node_modules"));
    }
    assert!(
        base.join("logs").join("old.log").exists(),
        "nothing may be deleted"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn yaml_report_prompt_and_completions() {
    let base = fixture("yaml");
    let p = base.to_string_lossy().to_string();

    // YAML output.
    let out = run(&["scan", &p, "--no-progress", "--yaml"]);
    assert!(out.status.success());
    let yaml = String::from_utf8_lossy(&out.stdout);
    assert!(yaml.contains("command: scan"));
    assert!(yaml.contains("counts:"));
    assert!(yaml.contains("  files: 6"), "yaml indentation:\n{}", yaml);

    // JSON and YAML are mutually exclusive.
    let out = run(&["scan", &p, "--no-progress", "--json", "--yaml"]);
    assert!(!out.status.success());

    // HTML report.
    let report = base.join("report.html");
    let r = report.to_string_lossy().to_string();
    let out = run(&["report", &p, "--no-progress", "--output", &r]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let html = fs::read_to_string(&report).unwrap();
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.contains("DiskX Report"));
    assert!(html.contains("Largest directories"));
    assert!(html.contains("Cleanup candidates"));
    assert!(html.contains("filterable"));

    // Prompt for AI agents.
    let out = run(&["prompt"]);
    assert!(out.status.success());
    let md = String::from_utf8_lossy(&out.stdout);
    assert!(md.contains("diskx scan"));
    assert!(md.contains("diskx mcp"));
    let j = run_json(&["prompt", "--format", "json"]);
    assert_eq!(j["command"], "prompt");
    assert_eq!(j["mcp"]["command"], "diskx");
    assert!(j["prompt"].as_str().unwrap().len() > 500);

    // Shell completions.
    let out = run(&["completions", "bash"]);
    assert!(out.status.success());
    let comp = String::from_utf8_lossy(&out.stdout);
    assert!(comp.contains("diskx"));
    assert!(comp.len() > 200);

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn mcp_server_protocol() {
    let base = fixture("mcp");
    let p = base.to_string_lossy().to_string();

    let mut child = Command::new(bin())
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp server");
    {
        let stdin = child.stdin.as_mut().unwrap();
        let lines = [
            serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}),
            serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
            serde_json::json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"scan","arguments":{"path": p, "exclude":"node_modules","top":3}}}),
            serde_json::json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"search","arguments":{"path": p, "pattern":"*.txt"}}}),
            serde_json::json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"nope","arguments":{}}}),
        ];
        for line in lines {
            writeln!(stdin, "{}", line).unwrap();
        }
        stdin.flush().unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "mcp exited with {:?}",
        out.status.code()
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let responses: Vec<Value> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid json-rpc line"))
        .collect();
    assert_eq!(
        responses.len(),
        5,
        "expected 5 responses, got {}",
        responses.len()
    );

    // initialize
    assert_eq!(responses[0]["id"], 1);
    assert_eq!(responses[0]["result"]["serverInfo"]["name"], "diskx");
    assert!(responses[0]["result"]["capabilities"]["tools"].is_object());

    // tools/list
    assert_eq!(responses[1]["id"], 2);
    let tools: Vec<&str> = responses[1]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    for expected in [
        "scan",
        "search",
        "largest",
        "folders",
        "extensions",
        "duplicates",
        "empty",
        "insights",
        "cleanup",
    ] {
        assert!(tools.contains(&expected), "missing tool {}", expected);
    }

    // tools/call scan
    assert_eq!(responses[2]["id"], 3);
    assert_eq!(responses[2]["result"]["isError"], false);
    let scan: Value = serde_json::from_str(
        responses[2]["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(scan["command"], "scan");
    assert_eq!(scan["counts"]["files"], 5);
    assert_eq!(scan["meta"]["excludes"][0], "node_modules");

    // tools/call search
    assert_eq!(responses[3]["id"], 4);
    let search: Value = serde_json::from_str(
        responses[3]["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(search["total_matches"], 2);

    // unknown tool returns isError
    assert_eq!(responses[4]["id"], 5);
    assert_eq!(responses[4]["result"]["isError"], true);

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn mcp_session_cache_compact_and_guide() {
    // --guide prints beginner instructions cleanly.
    let guide = run(&["mcp", "--guide"]);
    assert!(guide.status.success());
    let gtext = String::from_utf8_lossy(&guide.stdout);
    assert!(gtext.contains("Model Context Protocol"));
    assert!(gtext.contains("mcpServers"));
    assert!(gtext.contains("session"));

    // --print-config outputs valid JSON snippet.
    let cfg = run_json(&["mcp", "--print-config"]);
    assert_eq!(cfg["mcpServers"]["diskx"]["command"], "diskx");
    assert_eq!(cfg["mcpServers"]["diskx"]["args"][0], "mcp");

    let base = fixture("mcp_cache");
    let p = base.to_string_lossy().to_string();

    let mut child = Command::new(bin())
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp server");
    {
        let stdin = child.stdin.as_mut().unwrap();
        let lines = [
            serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
            serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"scan","arguments":{"path": p, "compact": true}}}),
            serde_json::json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"largest","arguments":{"path": p, "compact": true, "top": 2}}}),
            serde_json::json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"session","arguments":{"action":"status"}}}),
            serde_json::json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"largest","arguments":{"path": p, "refresh": true, "top": 2}}}),
            serde_json::json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"session","arguments":{"action":"clear"}}}),
        ];
        for line in lines {
            writeln!(stdin, "{}", line).unwrap();
        }
        stdin.flush().unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let responses: Vec<Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(responses.len(), 6);

    // Every tool is non-destructive; only `snapshot` writes to DiskX's own cache dir.
    for tool in responses[0]["result"]["tools"].as_array().unwrap() {
        assert_eq!(tool["annotations"]["destructiveHint"], false);
        if tool["name"] != "snapshot" {
            assert_eq!(tool["annotations"]["readOnlyHint"], true);
        }
    }

    let parse_payload = |idx: usize| -> Value {
        serde_json::from_str(
            responses[idx]["result"]["content"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap()
    };

    // First scan is a cache miss; compact omits absolute_path.
    let s1 = parse_payload(1);
    assert_eq!(s1["session_cache"]["hit"], false);
    assert!(s1["largest_files"][0].get("absolute_path").is_none());

    // Second call with same target is an instant cache hit.
    let l1 = parse_payload(2);
    assert_eq!(l1["session_cache"]["hit"], true);
    assert_eq!(l1["session_cache"]["cached_scans"], 1);

    // Session status shows 1 cached scan.
    let st = parse_payload(3);
    assert_eq!(st["cached_scans"], 1);

    // refresh: true forces a fresh scan (miss).
    let l2 = parse_payload(4);
    assert_eq!(l2["session_cache"]["hit"], false);

    // session clear empties the cache.
    let clr = parse_payload(5);
    assert_eq!(clr["removed_scans"], 1);
    assert_eq!(clr["cached_scans"], 0);

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn tree_json_yaml_compact_and_html_treemap() {
    let base = fixture("tree_compact_html");
    let p = base.to_string_lossy().to_string();

    // tree --json
    let tj = run_json(&["tree", &p, "--depth", "2", "--json", "--no-progress"]);
    assert_eq!(tj["schema"], "diskx/v1");
    assert_eq!(tj["command"], "tree");
    assert_eq!(tj["root"]["type"], "dir");
    assert!(tj["root"]["children"].as_array().unwrap().len() >= 2);

    // tree --yaml
    let ty = run(&["tree", &p, "--depth", "1", "--yaml", "--no-progress"]);
    assert!(ty.status.success());
    let ytext = String::from_utf8_lossy(&ty.stdout);
    assert!(ytext.contains("command: tree"));

    // scan --json --compact strips verbose/empty fields
    let sc = run_json(&["scan", &p, "--json", "--compact", "--no-progress"]);
    assert_eq!(sc["command"], "scan");
    assert!(sc.get("filters").is_none());
    assert!(sc.get("filter").is_none());
    assert!(sc["meta"].get("engine_label").is_none());
    assert!(sc["largest_files"][0].get("absolute_path").is_none());

    // upgraded HTML report includes interactive treemap
    let report = base.join("treemap.html");
    let r = report.to_string_lossy().to_string();
    let out = run(&["report", &p, "--no-progress", "--output", &r]);
    assert!(out.status.success());
    let html = fs::read_to_string(&report).unwrap();
    assert!(html.contains("Executive brief"));
    assert!(html.contains("Deduplicated reclaim breakdown"));
    assert!(html.contains("Truly reclaimable"));
    assert!(html.contains("Apps &amp; ecosystems"));
    assert!(html.contains("Interactive treemap"));
    assert!(html.contains("tm-tile"));
    assert!(html.contains("data-filter="));
    assert!(html.contains("clearq"));

    let _ = fs::remove_dir_all(&base);
}
