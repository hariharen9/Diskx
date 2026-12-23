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

fn git_available() -> bool {
    Command::new("git")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

#[test]
fn git_repo_detection_and_classification() {
    if !git_available() {
        eprintln!("skipping git_info test: git not available");
        return;
    }

    let workspace = temp_dir("git_ws");
    let repo = workspace.join("demo-repo");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("target")).unwrap();

    // Initialize repo.
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&repo)
            .status()
            .unwrap()
            .success()
    );

    fs::write(repo.join(".gitignore"), "target/\n").unwrap();
    fs::write(repo.join("src").join("main.rs"), vec![b'a'; 1000]).unwrap();
    fs::write(repo.join("target").join("build.bin"), vec![b'b'; 8192]).unwrap();
    fs::write(repo.join("notes.tmp"), vec![b'c'; 512]).unwrap();

    assert!(
        Command::new("git")
            .args(["add", ".gitignore", "src/main.rs"])
            .current_dir(&repo)
            .status()
            .unwrap()
            .success()
    );

    // Scan the parent workspace folder: should auto-detect `demo-repo`.
    let wp = workspace.to_string_lossy().to_string();
    let out = Command::new(bin())
        .args(["git", &wp, "--json", "--compact", "--no-progress"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["schema"], "diskx/v1");
    assert_eq!(v["command"], "git");
    assert_eq!(v["git_available"], true);
    assert_eq!(v["repo_count"], 1);

    let r = &v["repositories"][0];
    assert_eq!(r["name"], "demo-repo");
    assert!(r["tracked"]["files"].as_u64().unwrap() >= 2);
    assert!(r["tracked"]["logical_bytes"].as_u64().unwrap() >= 1000);
    assert_eq!(r["ignored"]["files"], 1);
    assert_eq!(r["ignored"]["logical_bytes"], 8192);
    assert_eq!(r["untracked"]["files"], 1);
    assert_eq!(r["untracked"]["logical_bytes"], 512);
    assert!(r["git_dir"]["logical_bytes"].as_u64().unwrap() > 0);
    assert_eq!(r["top_ignored_dirs"][0]["path"], "target");

    // Human output succeeds.
    let h = Command::new(bin())
        .args(["git", &wp, "--color", "never", "--no-progress"])
        .output()
        .unwrap();
    assert!(h.status.success());
    let text = String::from_utf8_lossy(&h.stdout);
    assert!(text.contains("GIT REPOSITORY STORAGE"));
    assert!(text.contains("demo-repo"));
    assert!(text.contains("ignored"));

    // MCP `git` tool works and reuses SessionCache.
    let mut child = Command::new(bin())
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        let reqs = [
            serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"scan","arguments":{"path": wp}}}),
            serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"git","arguments":{"path": wp}}}),
        ];
        for req in reqs {
            writeln!(stdin, "{}", req).unwrap();
        }
    }
    let mout = child.wait_with_output().unwrap();
    assert!(mout.status.success());
    let lines: Vec<Value> = String::from_utf8_lossy(&mout.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines[1]["result"]["isError"], false);
    let gp: Value =
        serde_json::from_str(lines[1]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(gp["command"], "git");
    assert_eq!(gp["repo_count"], 1);
    assert_eq!(gp["session_cache"]["hit"], true);

    let _ = fs::remove_dir_all(&workspace);
}
