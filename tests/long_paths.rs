//! Paths longer than the legacy 260-character Windows limit must scan correctly.

use serde_json::Value;
use std::fs;
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_diskx")
}

#[test]
fn scans_paths_longer_than_260_characters() {
    let base = std::env::temp_dir().join(format!("diskx-longpath-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let mut dir = base.clone();
    for i in 0..8 {
        dir.push(format!("long_directory_segment_{:02}_abcdefghij", i));
    }
    fs::create_dir_all(&dir).expect("create long nested directory tree");
    let file = dir.join("deep_file.bin");
    fs::write(&file, vec![b'x'; 1500]).expect("write deep file");
    let full_len = file.to_string_lossy().len();
    assert!(
        full_len > 260,
        "test path should exceed 260 chars (got {})",
        full_len
    );

    let p = base.to_string_lossy().to_string();
    let out = Command::new(bin())
        .args([
            "scan",
            &p,
            "--engine",
            "portable",
            "--no-progress",
            "--json",
        ])
        .output()
        .expect("run diskx");
    assert!(
        out.status.success(),
        "scan failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let j: Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(j["counts"]["files"], 1);
    assert_eq!(j["sizes"]["logical_bytes"], 1500);
    let path = j["largest_files"][0]["path"].as_str().unwrap();
    assert!(path.ends_with("deep_file.bin"));
    assert!(
        path.len() > 240,
        "relative path should be long: {}",
        path.len()
    );

    let _ = fs::remove_dir_all(&base);
}
