#![cfg(windows)]
//! Live NTFS MFT engine tests.
//!
//! These tests require an elevated (Administrator) process to open the raw
//! volume. GitHub's `windows-latest` runners run elevated, so the live engine
//! is exercised there; on a non-elevated developer machine the tests skip
//! cleanly with a note.

use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_diskx")
}

fn fixture(tag: &str) -> PathBuf {
    let base = std::env::temp_dir().join(format!("diskx-mft-live-{}-{}", std::process::id(), tag));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(base.join("docs")).unwrap();
    fs::create_dir_all(base.join("nested").join("deep")).unwrap();
    fs::create_dir_all(base.join("empty_dir").join("empty_child")).unwrap();
    fs::create_dir_all(base.join("archive")).unwrap();
    fs::write(base.join("docs").join("a.txt"), vec![b'A'; 1000]).unwrap();
    fs::write(base.join("docs").join("a_copy.txt"), vec![b'A'; 1000]).unwrap();
    fs::write(base.join("nested").join("b.txt"), vec![b'A'; 1000]).unwrap();
    fs::write(
        base.join("nested").join("deep").join("c.log"),
        vec![b'C'; 5000],
    )
    .unwrap();
    fs::write(base.join("archive").join("pack.zip"), vec![b'Z'; 4096]).unwrap();
    fs::write(base.join("zero.bin"), b"").unwrap();
    fs::write(base.join("docs").join("zero2.bin"), b"").unwrap();
    // Hard link: 5000-byte file linked into another directory.
    fs::hard_link(
        base.join("nested").join("deep").join("c.log"),
        base.join("archive").join("c_link.log"),
    )
    .unwrap();
    base
}

fn run_cmd(args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(bin());
    cmd.args(args);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().expect("run diskx")
}

fn parse_json(out: &Output, what: &str) -> Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "{} produced invalid JSON: {}\nstdout: {}\nstderr: {}",
            what,
            e,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn is_not_elevated(out: &Output) -> bool {
    let err = String::from_utf8_lossy(&out.stderr);
    err.contains("access denied") || err.contains("administrator")
}

#[test]
fn live_mft_matches_portable_and_handles_hard_links() {
    let base = fixture("match");
    let p = base.to_string_lossy().to_string();

    let port_out = run_cmd(
        &[
            "scan",
            &p,
            "--engine",
            "portable",
            "--no-progress",
            "--json",
        ],
        &[],
    );
    assert!(port_out.status.success());
    let port = parse_json(&port_out, "portable scan");

    let out = run_cmd(
        &["scan", &p, "--engine", "ntfs", "--no-progress", "--json"],
        &[],
    );
    if !out.status.success() {
        if is_not_elevated(&out) {
            eprintln!(
                "skipping live MFT test (process is not elevated): {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
            let _ = fs::remove_dir_all(&base);
            return;
        }
        panic!(
            "live MFT scan failed unexpectedly: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let mft = parse_json(&out, "mft scan");

    assert_eq!(mft["meta"]["engine"], "ntfs-mft");
    assert_eq!(mft["sizes"]["allocated_estimated"], false);
    assert_eq!(mft["counts"]["files"], 8);
    assert_eq!(mft["counts"]["unique_files"], 7);
    assert_eq!(mft["counts"]["hard_links"], 1);
    assert_eq!(mft["counts"]["directories"], 6);
    assert_eq!(mft["sizes"]["logical_bytes"], 17_096);

    // The portable engine must agree on logical sizes, counts and (for these
    // regular non-resident files) cluster-rounded allocation.
    assert_eq!(
        mft["sizes"]["logical_bytes"],
        port["sizes"]["logical_bytes"]
    );
    assert_eq!(mft["counts"]["files"], port["counts"]["files"]);
    assert_eq!(mft["counts"]["directories"], port["counts"]["directories"]);
    assert_eq!(
        mft["sizes"]["allocated_bytes"],
        port["sizes"]["allocated_bytes"]
    );

    // Largest files (paths + logical sizes) must match exactly.
    let top = |v: &Value| -> Vec<(String, u64)> {
        v["largest_files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| {
                (
                    f["path"].as_str().unwrap().to_string(),
                    f["logical_bytes"].as_u64().unwrap(),
                )
            })
            .collect()
    };
    assert_eq!(top(&mft), top(&port));

    // Hard link accounting: unique allocation excludes the linked copy once.
    let files = mft["largest_files"].as_array().unwrap();
    let c_log = files
        .iter()
        .find(|f| f["path"] == "nested\\deep\\c.log")
        .expect("c.log in largest files");
    let c_alloc = c_log["allocated_bytes"].as_u64().unwrap();
    assert!(c_alloc > 0);
    let allocated = mft["sizes"]["allocated_bytes"].as_u64().unwrap();
    let unique = mft["sizes"]["unique_allocated_bytes"].as_u64().unwrap();
    assert_eq!(allocated - unique, c_alloc);

    // Duplicate detection through MFT-reconstructed paths.
    let dup_out = run_cmd(
        &[
            "duplicates",
            &p,
            "--engine",
            "ntfs",
            "--no-progress",
            "--json",
        ],
        &[],
    );
    assert!(
        dup_out.status.success(),
        "duplicates via MFT failed: {}",
        String::from_utf8_lossy(&dup_out.stderr)
    );
    let dup = parse_json(&dup_out, "duplicates via mft");
    assert_eq!(dup["totals"]["groups"], 1);
    assert_eq!(dup["totals"]["duplicate_files"], 3);
    assert_eq!(dup["totals"]["wasted_bytes"], 2000);
    assert_eq!(dup["totals"]["hardlinks_skipped"], 1);

    // `info` must report the MFT engine as available when elevated.
    let info_out = run_cmd(&["info", &p, "--json"], &[]);
    assert!(info_out.status.success());
    let info = parse_json(&info_out, "info");
    assert_eq!(info["mft_engine_available"], true);
    assert!(info["ntfs"]["mft_record_count"].as_u64().unwrap() > 0);

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn live_mft_cache_refresh_validation_and_clear() {
    let base = fixture("cache");
    let cache_home =
        std::env::temp_dir().join(format!("diskx-mft-cachehome-{}", std::process::id()));
    let _ = fs::remove_dir_all(&cache_home);
    fs::create_dir_all(&cache_home).unwrap();
    let p = base.to_string_lossy().to_string();
    let ch = cache_home.to_string_lossy().to_string();
    let envs: [(&str, &str); 1] = [("LOCALAPPDATA", ch.as_str())];

    // First scan: --refresh writes a validated cache snapshot.
    let out = run_cmd(
        &[
            "scan",
            &p,
            "--engine",
            "ntfs",
            "--refresh",
            "--no-progress",
            "--json",
        ],
        &envs,
    );
    if !out.status.success() {
        if is_not_elevated(&out) {
            eprintln!(
                "skipping live MFT cache test (process is not elevated): {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
            let _ = fs::remove_dir_all(&base);
            let _ = fs::remove_dir_all(&cache_home);
            return;
        }
        panic!(
            "MFT refresh scan failed unexpectedly: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let j1 = parse_json(&out, "refresh scan");
    assert_eq!(j1["meta"]["engine"], "ntfs-mft");

    let cache_dir = cache_home.join("DiskX").join("cache");
    let cache_files = || -> Vec<PathBuf> {
        fs::read_dir(&cache_dir)
            .map(|rd| {
                rd.flatten()
                    .map(|e| e.path())
                    .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("dxc"))
                    .collect()
            })
            .unwrap_or_default()
    };
    assert_eq!(
        cache_files().len(),
        1,
        "expected one cached volume snapshot in {}",
        cache_dir.display()
    );

    let st = run_cmd(&["cache", "status"], &envs);
    assert!(st.status.success());
    assert!(String::from_utf8_lossy(&st.stdout).contains(".dxc"));

    // Immediate --cache scan: results must match; a hit is reported if the
    // live volume's USN journal has not moved (busy system volumes may miss).
    let out2 = run_cmd(
        &[
            "scan",
            &p,
            "--engine",
            "ntfs",
            "--cache",
            "--no-progress",
            "--json",
        ],
        &envs,
    );
    assert!(
        out2.status.success(),
        "cached MFT scan failed: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let j2 = parse_json(&out2, "cached scan");
    assert_eq!(j2["sizes"]["logical_bytes"], j1["sizes"]["logical_bytes"]);
    assert_eq!(
        j2["sizes"]["allocated_bytes"],
        j1["sizes"]["allocated_bytes"]
    );
    assert_eq!(
        j2["sizes"]["unique_allocated_bytes"],
        j1["sizes"]["unique_allocated_bytes"]
    );
    assert_eq!(j2["counts"]["files"], j1["counts"]["files"]);
    assert_eq!(j2["counts"]["directories"], j1["counts"]["directories"]);
    assert_eq!(j2["counts"]["hard_links"], j1["counts"]["hard_links"]);
    if j2["meta"]["cache"]["used"] == true {
        assert_eq!(j2["meta"]["engine"], "ntfs-mft-cache");
    } else {
        eprintln!("note: cache miss because the live volume changed between scans");
    }

    // Modify the fixture: --refresh must produce a fresh snapshot.
    fs::write(base.join("new_file.txt"), vec![b'N'; 2500]).unwrap();
    let out3 = run_cmd(
        &[
            "scan",
            &p,
            "--engine",
            "ntfs",
            "--refresh",
            "--no-progress",
            "--json",
        ],
        &envs,
    );
    assert!(out3.status.success());
    let j3 = parse_json(&out3, "second refresh scan");
    assert_eq!(
        j3["sizes"]["logical_bytes"].as_u64().unwrap(),
        j1["sizes"]["logical_bytes"].as_u64().unwrap() + 2500
    );
    assert_eq!(
        j3["counts"]["files"].as_u64().unwrap(),
        j1["counts"]["files"].as_u64().unwrap() + 1
    );

    // Clear removes the cached snapshot.
    let cl = run_cmd(&["cache", "clear"], &envs);
    assert!(cl.status.success());
    assert!(
        cache_files().is_empty(),
        "cache should be empty after clear"
    );

    let _ = fs::remove_dir_all(&base);
    let _ = fs::remove_dir_all(&cache_home);
}
