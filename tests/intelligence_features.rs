use serde_json::Value;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_diskx")
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "diskx_intel_{}_{}_{}",
            prefix,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }

    fn write(&self, rel: &str, bytes: &[u8]) {
        let full = self.0.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(full, bytes).unwrap();
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_json(args: &[&str]) -> Value {
    let out = Command::new(bin()).args(args).output().unwrap();
    assert!(
        out.status.success(),
        "diskx {:?} failed: stderr={}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("invalid JSON from {:?}: {}\n{}", args, e, stdout);
    })
}

#[test]
fn drives_json_reports_mounted_volumes() {
    let v = run_json(&["drives", "--json", "--compact", "--color", "never"]);
    assert_eq!(v["schema"], "diskx/v1");
    assert_eq!(v["command"], "drives");
    let count = v["drive_count"].as_u64().unwrap();
    assert!(count >= 1, "expected at least one mounted drive");
    let drives = v["drives"].as_array().unwrap();
    assert_eq!(drives.len() as u64, count);
    assert!(v["totals"]["total_bytes"].as_u64().unwrap() > 0);
}

#[test]
fn folder_forensics_classifies_rust_project_and_caches() {
    let tmp = TempDir::new("folder_rust");
    tmp.write(
        "Cargo.toml",
        b"[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
    );
    tmp.write("src/main.rs", b"fn main() { println!(\"hi\"); }\n");
    tmp.write("target/debug/artifact.bin", &vec![0u8; 4096]);
    tmp.write("README.md", b"# Demo\n");

    let p = tmp.0.to_string_lossy().to_string();
    let v = run_json(&["folder", &p, "--json", "--no-progress", "--color", "never"]);
    assert_eq!(v["schema"], "diskx/v1");
    assert_eq!(v["command"], "folder");
    assert_eq!(v["classification"]["kind"], "rust_project");
    assert_eq!(v["classification"]["risk"], "user_data");
    assert!(
        v["nested_caches"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["path"] == "target")
    );
    assert!(v["sizes"]["logical_bytes"].as_u64().unwrap() >= 4096);

    // `diskx inspect <dir>` routes to folder forensics automatically
    let v2 = run_json(&["inspect", &p, "--json", "--no-progress", "--color", "never"]);
    assert_eq!(v2["command"], "folder");
    assert_eq!(v2["classification"]["kind"], "rust_project");
}

#[test]
fn brief_returns_deduplicated_reclaimable_and_drivers() {
    let tmp = TempDir::new("brief");
    tmp.write("app/package.json", b"{}");
    tmp.write("app/node_modules/pkg/index.js", &vec![b'a'; 8192]);
    tmp.write("notes.txt", b"hello world");
    // Two identical 2MB files outside cache dirs to verify --with-duplicates
    let big = vec![42u8; 2 * 1024 * 1024];
    tmp.write("copy1.bin", &big);
    tmp.write("copy2.bin", &big);

    let p = tmp.0.to_string_lossy().to_string();
    let v = run_json(&["brief", &p, "--json", "--no-progress", "--color", "never"]);
    assert_eq!(v["schema"], "diskx/v1");
    assert_eq!(v["command"], "brief");
    assert_eq!(v["reclaimable"]["duplicates_checked"], false);
    assert!(v["reclaimable"]["regenerable_bytes"].as_u64().unwrap() >= 8192);
    assert!(!v["top_drivers"].as_array().unwrap().is_empty());
    assert!(!v["next_actions"].as_array().unwrap().is_empty());

    let v_dup = run_json(&[
        "brief",
        &p,
        "--with-duplicates",
        "--json",
        "--no-progress",
        "--color",
        "never",
    ]);
    assert_eq!(v_dup["reclaimable"]["duplicates_checked"], true);
    assert!(v_dup["reclaimable"]["duplicates_bytes"].as_u64().unwrap() >= 2 * 1024 * 1024);
    assert!(
        v_dup["reclaimable"]["truly_reclaimable_bytes"]
            .as_u64()
            .unwrap()
            >= v_dup["reclaimable"]["regenerable_bytes"].as_u64().unwrap()
                + v_dup["reclaimable"]["duplicates_bytes"].as_u64().unwrap()
    );
}

#[test]
fn mcp_exposes_drives_brief_and_folder_tools() {
    let tmp = TempDir::new("mcp_intel");
    tmp.write("Cargo.toml", b"[package]\nname = \"mcp_demo\"\n");
    tmp.write("src/lib.rs", b"pub fn ok() {}\n");
    let p = tmp.0.to_string_lossy().to_string();

    let mut child = Command::new(bin())
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    {
        let stdin = child.stdin.as_mut().unwrap();
        let reqs = [
            serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}),
            serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"drives","arguments":{"compact":true}}}),
            serde_json::json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"brief","arguments":{"path":p,"compact":true}}}),
            serde_json::json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"folder","arguments":{"path":p,"compact":true}}}),
        ];
        for r in reqs {
            writeln!(stdin, "{}", r).unwrap();
        }
    }

    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    let lines: Vec<Value> = stdout
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 4);

    let tool_names: Vec<&str> = lines[0]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(tool_names.contains(&"drives"));
    assert!(tool_names.contains(&"brief"));
    assert!(tool_names.contains(&"folder"));

    let drives_txt = lines[1]["result"]["content"][0]["text"].as_str().unwrap();
    let drives_json: Value = serde_json::from_str(drives_txt).unwrap();
    assert_eq!(drives_json["command"], "drives");

    let brief_txt = lines[2]["result"]["content"][0]["text"].as_str().unwrap();
    let brief_json: Value = serde_json::from_str(brief_txt).unwrap();
    assert_eq!(brief_json["command"], "brief");

    let folder_txt = lines[3]["result"]["content"][0]["text"].as_str().unwrap();
    let folder_json: Value = serde_json::from_str(folder_txt).unwrap();
    assert_eq!(folder_json["command"], "folder");
    assert_eq!(folder_json["classification"]["kind"], "rust_project");
}

#[test]
fn apps_fingerprints_ai_and_dev_ecosystems_with_risk_and_commands() {
    let tmp = TempDir::new("apps");
    tmp.write(".ollama/models/blobs/sha256-demo", &vec![1u8; 4096]);
    tmp.write("proj/Cargo.toml", b"[package]\nname = \"demo\"\n");
    tmp.write("proj/target/debug/bin", &vec![2u8; 8192]);
    tmp.write("web/node_modules/pkg/index.js", &vec![3u8; 2048]);
    tmp.write("py/.venv/pyvenv.cfg", b"home = /usr/bin\n");
    tmp.write("py/.venv/lib/mod.py", &vec![4u8; 1024]);

    let p = tmp.0.to_string_lossy().to_string();
    let v = run_json(&["apps", &p, "--json", "--no-progress", "--color", "never"]);
    assert_eq!(v["schema"], "diskx/v1");
    assert_eq!(v["command"], "apps");
    let items = v["items"].as_array().unwrap();
    assert!(items.iter().any(|i| i["ecosystem"] == "ollama"
        && i["category"] == "ai_ml"
        && i["risk"] == "review"
        && i["suggested_command"] == "ollama list"));
    assert!(items.iter().any(|i| i["ecosystem"] == "cargo_target"
        && i["risk"] == "regenerable"
        && i["suggested_command"] == "cargo clean"));
    assert!(
        items
            .iter()
            .any(|i| i["ecosystem"] == "npm" && i["risk"] == "regenerable")
    );
    assert!(
        items
            .iter()
            .any(|i| i["ecosystem"] == "python_venv" && i["risk"] == "regenerable")
    );

    // Alias `diskx caches` works identically
    let v2 = run_json(&["caches", &p, "--json", "--no-progress", "--color", "never"]);
    assert_eq!(v2["command"], "apps");

    // Cleanup output includes risk tags
    let cl = run_json(&["cleanup", &p, "--json", "--no-progress", "--color", "never"]);
    let cats = cl["categories"].as_array().unwrap();
    assert!(!cats.is_empty());
    assert!(cats[0]["risk"].is_string());
    assert!(cats[0]["items"][0]["risk"].is_string());
}

#[test]
fn brief_reclaim_avoids_double_counting_duplicates_inside_caches() {
    let tmp = TempDir::new("dedup_reclaim");
    let dup_payload = vec![7u8; 2 * 1024 * 1024];
    // Duplicate pair strictly INSIDE regenerable node_modules/
    tmp.write("node_modules/a/dup.bin", &dup_payload);
    tmp.write("node_modules/b/dup.bin", &dup_payload);

    let p = tmp.0.to_string_lossy().to_string();
    let v = run_json(&[
        "brief",
        &p,
        "--with-duplicates",
        "--json",
        "--no-progress",
        "--color",
        "never",
    ]);
    let rec = &v["reclaimable"];
    // Duplicates inside node_modules MUST NOT be added on top of node_modules' bytes.
    assert_eq!(rec["duplicates_bytes"].as_u64().unwrap(), 0);
    assert!(rec["double_count_avoided_bytes"].as_u64().unwrap() >= 2 * 1024 * 1024);
    assert_eq!(
        rec["truly_reclaimable_bytes"].as_u64().unwrap(),
        rec["regenerable_bytes"].as_u64().unwrap()
    );
}

#[test]
fn recent_health_and_origins_commands_work() {
    let tmp = TempDir::new("diagnostics");
    tmp.write("fresh.bin", &vec![9u8; 4096]);
    // 110 tiny files to trigger a tiny-file hotspot in `health`
    for i in 0..110 {
        tmp.write(&format!("tiny/f_{}.txt", i), b"x");
    }

    let p = tmp.0.to_string_lossy().to_string();

    // `diskx recent 1h <dir>` shorthand
    let rec = run_json(&[
        "recent",
        "1h",
        &p,
        "--json",
        "--no-progress",
        "--color",
        "never",
    ]);
    assert_eq!(rec["schema"], "diskx/v1");
    assert_eq!(rec["command"], "recent");
    assert_eq!(rec["window"], "1h");
    assert!(rec["totals"]["files"].as_u64().unwrap() >= 111);

    // `diskx health <dir>` detects tiny-file hotspot
    let h = run_json(&["health", &p, "--json", "--no-progress", "--color", "never"]);
    assert_eq!(h["schema"], "diskx/v1");
    assert_eq!(h["command"], "health");
    assert!(
        h["tiny_hotspots"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["path"] == "tiny" && x["direct_files"] == 110)
    );

    // `diskx origins <dir>` runs cleanly on all platforms
    let orig = run_json(&["origins", &p, "--json", "--no-progress", "--color", "never"]);
    assert_eq!(orig["schema"], "diskx/v1");
    assert_eq!(orig["command"], "origins");
    #[cfg(windows)]
    assert_eq!(orig["supported"], true);
}
