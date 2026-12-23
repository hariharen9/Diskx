#![cfg(unix)]
//! Unix-specific portable engine tests: hard links, symlinks, sparse files,
//! path separators, `--volume`, `info` and cache flags.

use serde_json::Value;
use std::fs::{self, File};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_diskx")
}

fn fixture() -> PathBuf {
    let base = std::env::temp_dir().join(format!("diskx-unix-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(base.join("a")).unwrap();
    fs::create_dir_all(base.join("b")).unwrap();
    fs::create_dir_all(base.join("empty").join("nested")).unwrap();
    fs::write(base.join("a").join("file.bin"), vec![b'x'; 10_000]).unwrap();
    fs::hard_link(
        base.join("a").join("file.bin"),
        base.join("b").join("link.bin"),
    )
    .unwrap();
    fs::write(base.join("empty.txt"), b"").unwrap();
    // Sparse file: logical 1 MiB, no allocated blocks.
    let f = File::create(base.join("sparse.bin")).unwrap();
    f.set_len(1_048_576).unwrap();
    drop(f);
    symlink(base.join("a"), base.join("dir_link")).unwrap();
    symlink(base.join("a").join("file.bin"), base.join("file_link")).unwrap();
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
fn unix_portable_handles_links_sparse_symlinks_and_volumes() {
    let base = fixture();
    let p = base.to_string_lossy().to_string();
    let _ = Path::new(&p);

    let j = run_json(&["scan", &p, "--json", "--no-progress"]);
    assert_eq!(j["meta"]["engine"], "portable");
    assert_eq!(j["sizes"]["allocated_estimated"], false);
    assert_eq!(j["counts"]["directories"], 4);
    assert_eq!(j["counts"]["files"], 6);
    assert_eq!(j["counts"]["unique_files"], 5);
    assert_eq!(j["counts"]["hard_links"], 1);
    assert_eq!(j["counts"]["reparse_points"], 2);

    // Volume statistics come from statvfs / statfs.
    assert!(j["meta"]["volume"]["total_bytes"].as_u64().unwrap() > 0);
    assert!(
        !j["meta"]["volume"]["filesystem"]
            .as_str()
            .unwrap()
            .is_empty()
    );

    // Sparse file: 1 MiB logical, 0 allocated.
    let files = j["largest_files"].as_array().unwrap();
    let sparse = files
        .iter()
        .find(|f| f["name"] == "sparse.bin")
        .expect("sparse file in largest files");
    assert_eq!(sparse["logical_bytes"], 1_048_576);
    assert_eq!(sparse["allocated_bytes"], 0);
    assert_eq!(sparse["path"], "sparse.bin");

    // Hard link: allocated counted once, logical counted per entry.
    let primary = files
        .iter()
        .find(|f| f["path"] == "a/file.bin")
        .expect("hard link primary");
    let alloc = primary["allocated_bytes"].as_u64().unwrap();
    assert!(alloc > 0, "hard-linked file should have allocated blocks");
    let logical = j["sizes"]["logical_bytes"].as_u64().unwrap();
    assert!(logical >= 1_048_576 + 20_000, "logical={}", logical);
    let allocated = j["sizes"]["allocated_bytes"].as_u64().unwrap();
    let unique = j["sizes"]["unique_allocated_bytes"].as_u64().unwrap();
    assert_eq!(
        allocated - unique,
        alloc,
        "hard-link allocation must be counted once"
    );

    // Symlink to a directory must not be traversed.
    let folders = run_json(&["folders", &p, "--json", "--no-progress", "--top", "50"]);
    let dirs = folders["directories"].as_array().unwrap();
    assert!(!dirs.is_empty());
    assert!(
        dirs.iter()
            .all(|d| !d["path"].as_str().unwrap().starts_with("dir_link"))
    );

    // `--volume` accepts an absolute mount path on Unix.
    let vol = run_json(&["scan", "--volume", &p, "--json", "--no-progress"]);
    assert_eq!(vol["meta"]["is_volume"], true);
    assert_eq!(vol["sizes"]["logical_bytes"], logical);

    // `info` reports the MFT engine as unavailable with a clear reason.
    let info = run_json(&["info", &p, "--json"]);
    assert_eq!(info["mft_engine_available"], false);
    assert!(
        info["mft_engine_error"]
            .as_str()
            .unwrap()
            .contains("Windows")
    );
    assert!(info["volume"]["total_bytes"].as_u64().unwrap() > 0);

    // Explicit NTFS engine fails clearly on Unix.
    let out = run(&["scan", &p, "--engine", "ntfs", "--no-progress"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("Windows"));

    // Cache flags are accepted on portable scans and explained in warnings.
    let cached = run_json(&["scan", &p, "--cache", "--json", "--no-progress"]);
    let warnings = cached["meta"]["warnings"].as_array().unwrap();
    assert!(
        warnings
            .iter()
            .any(|w| w.as_str().unwrap().contains("cache"))
    );

    let _ = fs::remove_dir_all(&base);
}
