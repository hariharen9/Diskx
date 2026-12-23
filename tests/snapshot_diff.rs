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

fn temp_dir(prefix: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("diskx_{}_{}_{}", prefix, std::process::id(), id));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn run_with_cache(args: &[&str], cache_root: &PathBuf) -> std::process::Output {
    Command::new(bin())
        .args(args)
        .env("LOCALAPPDATA", cache_root)
        .env("XDG_CACHE_HOME", cache_root)
        .output()
        .unwrap()
}

#[test]
fn snapshot_save_list_diff_and_delete() {
    let root = temp_dir("snap_root");
    let cache = temp_dir("snap_cache");
    let target = root.join("proj");
    fs::create_dir_all(target.join("build").join("cache")).unwrap();
    fs::create_dir_all(target.join("docs")).unwrap();
    fs::write(
        target.join("build").join("cache").join("a.bin"),
        vec![1u8; 4096],
    )
    .unwrap();
    fs::write(target.join("docs").join("old.txt"), vec![2u8; 4096]).unwrap();

    let tp = target.to_string_lossy().to_string();

    // 1) Save "before" snapshot.
    let out = run_with_cache(
        &[
            "snapshot",
            "save",
            &tp,
            "--name",
            "before",
            "--json",
            "--no-progress",
        ],
        &cache,
    );
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let saved: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(saved["command"], "snapshot_save");
    assert_eq!(saved["name"], "before");

    // 2) Mutate folder: grow build/cache by +20 KB, add newdir/big.bin, remove docs/old.txt.
    fs::write(
        target.join("build").join("cache").join("a.bin"),
        vec![1u8; 24_576],
    )
    .unwrap();
    fs::create_dir_all(target.join("newdir")).unwrap();
    fs::write(target.join("newdir").join("big.bin"), vec![3u8; 16_384]).unwrap();
    fs::remove_file(target.join("docs").join("old.txt")).unwrap();

    // 3) Live diff against "before" (with --save? no, just live compare first).
    let diff_out = run_with_cache(
        &["diff", "before", "--json", "--compact", "--no-progress"],
        &cache,
    );
    assert!(
        diff_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&diff_out.stderr)
    );
    let d: Value = serde_json::from_slice(&diff_out.stdout).unwrap();
    assert_eq!(d["command"], "diff");
    assert!(d["totals"]["logical_delta_bytes"].as_i64().unwrap() > 0);

    // Culprits must pinpoint build/cache (deep child) instead of only umbrella "build".
    let culprit_paths: Vec<&str> = d["culprits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["path"].as_str().unwrap())
        .collect();
    assert!(
        culprit_paths.iter().any(|p| p.contains("cache")),
        "expected build/cache in culprits, got {:?}",
        culprit_paths
    );
    assert!(
        culprit_paths.iter().any(|p| p.contains("newdir")),
        "expected newdir in culprits, got {:?}",
        culprit_paths
    );
    assert!(!d["files"]["added"].as_array().unwrap().is_empty());
    assert!(!d["files"]["removed"].as_array().unwrap().is_empty());

    // 4) Save "after" to an explicit file path and diff before vs explicit file.
    let after_file = root.join("after.dxsnap");
    let af = after_file.to_string_lossy().to_string();
    let out2 = run_with_cache(
        &[
            "snapshot",
            "save",
            &tp,
            "--name",
            "after",
            "-o",
            &af,
            "--no-progress",
        ],
        &cache,
    );
    assert!(out2.status.success());

    let diff_pair = run_with_cache(&["diff", "before", &af, "--color", "never"], &cache);
    assert!(diff_pair.status.success());
    let human = String::from_utf8_lossy(&diff_pair.stdout);
    assert!(human.contains("STORAGE DIFF"));
    assert!(human.contains("Top culprits"));

    // 5) List shows "before" plus the auto-saved rolling snapshot from the live diff.
    let list = run_with_cache(&["snapshot", "list", "--json"], &cache);
    assert!(list.status.success());
    let lv: Value = serde_json::from_slice(&list.stdout).unwrap();
    let snaps = lv["snapshots"].as_array().unwrap();
    assert!(snaps.iter().any(|s| s["name"] == "before"));
    assert!(
        snaps
            .iter()
            .any(|s| s["name"].as_str().unwrap().starts_with("auto-"))
    );

    // 6) Delete "before".
    let del = run_with_cache(&["snapshot", "delete", "before"], &cache);
    assert!(del.status.success());
    let list2 = run_with_cache(&["snapshot", "list", "--json"], &cache);
    let lv2: Value = serde_json::from_slice(&list2.stdout).unwrap();
    assert!(
        !lv2["snapshots"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["name"] == "before")
    );

    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&cache);
}

#[test]
fn mcp_snapshot_and_diff_tools() {
    let root = temp_dir("snap_mcp_root");
    let cache = temp_dir("snap_mcp_cache");
    fs::write(root.join("one.bin"), vec![0u8; 4096]).unwrap();
    let rp = root.to_string_lossy().to_string();

    let mut child = Command::new(bin())
        .arg("mcp")
        .env("LOCALAPPDATA", &cache)
        .env("XDG_CACHE_HOME", &cache)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        let reqs = [
            serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"snapshot","arguments":{"action":"save","name":"s1","path": rp}}}),
            serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"snapshot","arguments":{"action":"list"}}}),
            serde_json::json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"diff","arguments":{"before":"s1","path": rp}}}),
        ];
        for r in reqs {
            writeln!(stdin, "{}", r).unwrap();
        }
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let lines: Vec<Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["result"]["isError"], false);
    assert_eq!(lines[1]["result"]["isError"], false);
    assert_eq!(lines[2]["result"]["isError"], false);
    let diff_payload: Value =
        serde_json::from_str(lines[2]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(diff_payload["command"], "diff");
    assert_eq!(diff_payload["totals"]["logical_delta_bytes"], 0);

    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&cache);
}

#[test]
fn auto_diff_works_with_zero_manual_snapshots() {
    let root = temp_dir("autodiff_root");
    let cache = temp_dir("autodiff_cache");
    fs::create_dir_all(root.join("logs")).unwrap();
    fs::write(root.join("logs").join("init.log"), vec![1u8; 8192]).unwrap();
    let rp = root.to_string_lossy().to_string();

    // First run: no prior snapshot exists → falls back to recent activity & auto-saves baseline.
    let first = run_with_cache(
        &["diff", &rp, "--json", "--since", "7d", "--no-progress"],
        &cache,
    );
    assert!(
        first.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    let v1: Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(v1["command"], "diff");
    assert_eq!(v1["mode"], "recent_activity_fallback");
    assert!(v1["baseline_saved"].is_string());
    assert!(v1["totals"]["recent_bytes"].as_u64().unwrap() >= 8192);

    // Grow the folder by +32 KB.
    fs::write(root.join("logs").join("spike.log"), vec![2u8; 32_768]).unwrap();

    // Second run: automatically compares against the saved baseline!
    let second = run_with_cache(&["diff", &rp, "--json", "--no-progress"], &cache);
    assert!(second.status.success());
    let v2: Value = serde_json::from_slice(&second.stdout).unwrap();
    assert_eq!(v2["command"], "diff");
    assert!(v2.get("mode").is_none(), "expected real diff, got {:?}", v2);
    assert_eq!(v2["totals"]["logical_delta_bytes"], 32_768);
    assert!(
        v2["culprits"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["path"].as_str().unwrap().contains("logs"))
    );

    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&cache);
}
