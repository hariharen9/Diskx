use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_diskx")
}

fn make_fixture() -> PathBuf {
    let base = std::env::temp_dir().join(format!("diskx-cli-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(base.join("docs")).unwrap();
    fs::create_dir_all(base.join("nested").join("deep")).unwrap();
    fs::create_dir_all(base.join("empty_dir").join("empty_child")).unwrap();
    fs::create_dir_all(base.join("archive")).unwrap();

    // 1000 bytes of 'A'
    let a = vec![b'A'; 1000];
    fs::write(base.join("docs").join("a.txt"), &a).unwrap();
    fs::write(base.join("docs").join("a_copy.txt"), &a).unwrap();
    fs::write(base.join("nested").join("b.txt"), &a).unwrap();
    fs::write(base.join("nested").join("deep").join("c.log"), b"hello").unwrap();
    fs::write(base.join("archive").join("pack.zip"), vec![b'Z'; 4096]).unwrap();
    fs::write(base.join("zero.bin"), b"").unwrap();
    fs::write(base.join("docs").join("zero2.bin"), b"").unwrap();
    base
}

fn run(args: &[&str], cwd: Option<&Path>) -> String {
    let mut cmd = Command::new(bin());
    cmd.args(args);
    if let Some(c) = cwd {
        cmd.current_dir(c);
    }
    let out = cmd.output().expect("run diskx");
    assert!(
        out.status.success(),
        "diskx {:?} failed: status {:?}\nstdout: {}\nstderr: {}",
        args,
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn run_json(args: &[&str], cwd: Option<&Path>) -> Value {
    let s = run(args, cwd);
    serde_json::from_str(&s).unwrap_or_else(|e| panic!("invalid JSON: {}\n{}", e, s))
}

#[test]
fn end_to_end_portable_cli() {
    let base = make_fixture();
    let p = base.to_string_lossy().to_string();
    let common = ["--engine", "portable", "--no-progress"];

    // Default-style invocation with path positional + JSON
    let mut args = vec!["scan", p.as_str(), "--json"];
    args.extend(common);
    let j = run_json(&args, None);
    assert_eq!(j["command"], "scan");
    assert_eq!(j["meta"]["engine"], "portable");
    assert_eq!(j["counts"]["files"], 7);
    assert_eq!(j["counts"]["directories"], 6);
    // logical: 3*1000 + 5 + 4096 = 7101
    assert_eq!(j["sizes"]["logical_bytes"], 7101);
    assert_eq!(j["sizes"]["allocated_estimated"], cfg!(windows));
    let dirs = j["largest_directories"].as_array().unwrap();
    assert_eq!(dirs.len(), 4);
    assert_eq!(dirs[0]["name"], "archive");
    assert_eq!(dirs[0]["logical_bytes"], 4096);

    // Default command when run from inside the directory (no subcommand, no path)
    let j2 = run_json(
        &["--json", "--engine", "portable", "--no-progress"],
        Some(&base),
    );
    assert_eq!(j2["sizes"]["logical_bytes"], 7101);
    assert_eq!(j2["meta"]["is_volume"], false);

    // largest with numeric shortcut
    let mut args = vec!["largest", "2", p.as_str(), "--json"];
    args.extend(common);
    let j = run_json(&args, None);
    let files = j["files"].as_array().unwrap();
    assert_eq!(files.len(), 2);
    assert_eq!(files[0]["logical_bytes"], 4096);
    assert_eq!(files[1]["logical_bytes"], 1000);

    // legacy --largest N flag
    let mut args = vec!["--largest", "3", p.as_str(), "--json"];
    args.extend(common);
    let j = run_json(&args, None);
    assert_eq!(j["files"].as_array().unwrap().len(), 3);

    // folders with depth
    let mut args = vec!["folders", "--depth", "1", p.as_str(), "--json"];
    args.extend(common);
    let j = run_json(&args, None);
    let dirs = j["directories"].as_array().unwrap();
    assert_eq!(dirs.len(), 4);
    assert_eq!(dirs[0]["name"], "archive");
    assert_eq!(dirs[0]["logical_bytes"], 4096);

    // extensions
    let mut args = vec!["extensions", p.as_str(), "--json"];
    args.extend(common);
    let j = run_json(&args, None);
    let exts = j["extensions"].as_array().unwrap();
    let txt = exts.iter().find(|e| e["extension"] == ".txt").unwrap();
    assert_eq!(txt["files"], 3);
    assert_eq!(txt["logical_bytes"], 3000);
    let bin_ext = exts.iter().find(|e| e["extension"] == ".bin").unwrap();
    assert_eq!(bin_ext["files"], 2);
    assert_eq!(bin_ext["logical_bytes"], 0);

    // filter
    let mut args = vec!["extensions", p.as_str(), "--filter", "*.txt", "--json"];
    args.extend(common);
    let j = run_json(&args, None);
    let exts = j["extensions"].as_array().unwrap();
    assert_eq!(exts.len(), 1);
    assert_eq!(exts[0]["extension"], ".txt");

    // duplicates
    let mut args = vec!["duplicates", p.as_str(), "--json"];
    args.extend(common);
    let j = run_json(&args, None);
    assert_eq!(j["totals"]["groups"], 1);
    assert_eq!(j["totals"]["duplicate_files"], 3);
    assert_eq!(j["totals"]["wasted_bytes"], 2000);
    let g = &j["groups"][0];
    assert_eq!(g["size"], 1000);
    assert_eq!(g["files"].as_array().unwrap().len(), 3);

    // duplicates with min-size filter excludes 1000-byte files
    let mut args = vec!["duplicates", p.as_str(), "--min-size", "2KB", "--json"];
    args.extend(common);
    let j = run_json(&args, None);
    assert_eq!(j["totals"]["groups"], 0);

    // empty
    let mut args = vec!["empty", p.as_str(), "--json"];
    args.extend(common);
    let j = run_json(&args, None);
    assert_eq!(j["totals"]["empty_files"], 2);
    assert_eq!(j["totals"]["empty_directories"], 2); // empty_dir and empty_dir\empty_child
    assert_eq!(j["totals"]["leaf_empty_directories"], 1);

    // insights
    let mut args = vec!["insights", p.as_str(), "--json"];
    args.extend(common);
    let j = run_json(&args, None);
    assert_eq!(j["large_files"]["count"], 0);
    assert_eq!(j["size_distribution"].as_array().unwrap().len(), 5);
    assert_eq!(j["age_distribution"].as_array().unwrap().len(), 5);

    // tree (human)
    let mut args = vec!["tree", p.as_str(), "--depth", "1", "--top", "3"];
    args.extend(common);
    let out = run(&args, None);
    assert!(out.contains("archive"));
    assert!(out.contains("more entries"));

    // CSV export
    let csv_path = base.join("export.csv");
    let csv_str = csv_path.to_string_lossy().to_string();
    let mut args = vec!["scan", p.as_str(), "--csv", csv_str.as_str(), "--json"];
    args.extend(common);
    let _ = run_json(&args, None);
    let csv = fs::read_to_string(&csv_path).unwrap();
    assert!(csv.starts_with("path,name,type,logical_bytes"));
    assert_eq!(csv.lines().count(), 1 + 1 + 7 + 6); // header + root + files + dirs

    // Info command
    let j = run_json(&["info", p.as_str(), "--json"], None);
    assert_eq!(j["command"], "info");
    assert_eq!(j["is_directory"], true);
    // GitHub's Windows runners are elevated, so MFT availability depends on the environment.
    assert!(j["mft_engine_available"].is_boolean());

    // Human summary runs and contains the key sections
    let mut args = vec!["scan", p.as_str(), "--color", "never"];
    args.extend(common);
    let out = run(&args, None);
    for needle in [
        "FILESYSTEM ANALYSIS",
        "LARGEST DIRECTORIES",
        "LARGEST FILES",
        "EXTENSIONS",
        "Portable",
    ] {
        assert!(
            out.contains(needle),
            "missing '{}' in output:\n{}",
            needle,
            out
        );
    }

    // Explicit --engine ntfs must fail clearly when not elevated.
    let out = Command::new(bin())
        .args(["scan", p.as_str(), "--engine", "ntfs", "--no-progress"])
        .output()
        .unwrap();
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("access denied")
                || err.contains("administrator")
                || err.contains("Windows"),
            "stderr: {}",
            err
        );
    }

    // Cache status / clear should work.
    let out = run(&["cache", "status"], None);
    assert!(out.contains("Cache") || out.contains("cache"));
    let _ = run(&["cache", "clear"], None);

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn preprocess_shortcuts() {
    use diskx::cli::preprocess_args;
    let f =
        |v: &[&str]| -> Vec<String> { preprocess_args(v.iter().map(|s| s.to_string()).collect()) };
    assert_eq!(f(&["diskx"]), vec!["diskx", "scan"]);
    assert_eq!(f(&["diskx", "."]), vec!["diskx", "scan", "."]);
    assert_eq!(f(&["diskx", "--json"]), vec!["diskx", "scan", "--json"]);
    assert_eq!(
        f(&["diskx", "--largest", "20"]),
        vec!["diskx", "largest", "--top", "20"]
    );
    assert_eq!(
        f(&["diskx", "largest", "50", "--sort", "allocated"]),
        vec!["diskx", "largest", "--top", "50", "--sort", "allocated"]
    );
    assert_eq!(
        f(&["diskx", "largest", "C:\\Games"]),
        vec!["diskx", "largest", "C:\\Games"]
    );
    assert_eq!(f(&["diskx", "--tui"]), vec!["diskx", "explore"]);
    assert_eq!(f(&["diskx", "--ext"]), vec!["diskx", "extensions"]);
    assert_eq!(f(&["diskx", "ext", "."]), vec!["diskx", "extensions", "."]);
    assert_eq!(f(&["diskx", "--help"]), vec!["diskx", "--help"]);
}
