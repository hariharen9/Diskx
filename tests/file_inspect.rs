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

#[test]
fn inspect_text_file_via_default_command_and_json() {
    let dir = temp_dir("inspect_text");
    let f = dir.join("hello.txt");
    fs::write(&f, "line1\r\nline2\r\nline3\r\n").unwrap();

    // `diskx <file> --json` auto-routes to file inspection.
    let out = Command::new(bin()).arg(&f).arg("--json").output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["schema"], "diskx/v1");
    assert_eq!(v["command"], "file");
    assert_eq!(v["name"], "hello.txt");
    assert_eq!(v["sizes"]["logical_bytes"], 21);
    assert_eq!(v["content"]["is_text"], true);
    assert_eq!(v["content"]["line_endings"], "CRLF (Windows)");
    assert_eq!(v["content"]["sample_lines"], 3);
    assert!(v["content"]["blake3"].as_str().unwrap().len() == 64);
    let sha = v["content"]["sha256"].as_str().unwrap();
    assert_eq!(sha.len(), 64);
    assert_eq!(
        v["content"]["virustotal_url"].as_str().unwrap(),
        format!("https://www.virustotal.com/gui/file/{}", sha)
    );

    // Human output succeeds without error.
    let h = Command::new(bin())
        .arg(&f)
        .args(["--color", "never"])
        .output()
        .unwrap();
    assert!(h.status.success());
    let text = String::from_utf8_lossy(&h.stdout);
    assert!(text.contains("FILE INSPECTION"));
    assert!(text.contains("hello.txt"));
    assert!(text.contains("SHA-256"));
    assert!(text.contains("VirusTotal"));
    assert!(text.contains("https://www.virustotal.com/gui/file/"));
    assert!(text.contains("Entropy"));
    assert!(v["content"]["entropy"].as_f64().unwrap() > 0.0);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn inspect_peeks_renamed_safetensors_model_and_entropy() {
    let dir = temp_dir("inspect_ai_model");
    // Intentionally renamed to `.bin` to prove detection works by content, not extension.
    let f = dir.join("mystery_blob.bin");
    let hdr = br#"{"__metadata__":{"format":"pt"},"layer.weight":{"dtype":"BF16","shape":[2048,2048],"data_offsets":[0,8388608]}}"#;
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&(hdr.len() as u64).to_le_bytes());
    bytes.extend_from_slice(hdr);
    bytes.extend_from_slice(&[0u8; 64]);
    fs::write(&f, &bytes).unwrap();

    let out = Command::new(bin()).arg(&f).arg("--json").output().unwrap();
    assert!(out.status.success());
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["content"]["ai_model"]["format"], "Safetensors");
    assert_eq!(v["content"]["ai_model"]["tensor_count"], 1);
    assert_eq!(
        v["content"]["ai_model"]["param_count_estimate"],
        2048 * 2048
    );
    assert_eq!(v["content"]["ai_model"]["dtypes"]["BF16"], 1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn inspect_magic_bytes_and_extension_mismatch() {
    let dir = temp_dir("inspect_magic");
    let f = dir.join("disguised.txt");
    fs::write(&f, b"\x89PNG\r\n\x1A\n\x00\x00\x00\rIHDR").unwrap();

    let out = Command::new(bin())
        .args(["file"])
        .arg(&f)
        .args(["--json", "--no-hash"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["content"]["category"], "image");
    assert!(
        v["content"]["detected_type"]
            .as_str()
            .unwrap()
            .contains("PNG")
    );
    assert!(v["content"]["extension_mismatch"].is_string());
    assert!(v["content"]["blake3"].is_null());

    // `inspect` alias + YAML output
    let y = Command::new(bin())
        .args(["inspect"])
        .arg(&f)
        .args(["--yaml", "--no-hash"])
        .output()
        .unwrap();
    assert!(y.status.success());
    let ytext = String::from_utf8_lossy(&y.stdout);
    assert!(ytext.contains("command: file"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn inspect_hard_links_and_empty_file() {
    let dir = temp_dir("inspect_links");
    let a = dir.join("a.bin");
    let b = dir.join("b.bin");
    fs::write(&a, b"\x7FELF\x02\x01\x01\x00payload").unwrap();
    let linked = fs::hard_link(&a, &b).is_ok();

    let out = Command::new(bin())
        .args(["file"])
        .arg(&a)
        .arg("--json")
        .output()
        .unwrap();
    assert!(out.status.success());
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["content"]["category"], "executable");
    if linked {
        assert!(v["links"]["hard_link_count"].as_u64().unwrap() >= 2);
    }

    let empty = dir.join("empty.dat");
    fs::write(&empty, b"").unwrap();
    let out2 = Command::new(bin())
        .args(["file"])
        .arg(&empty)
        .arg("--json")
        .output()
        .unwrap();
    assert!(out2.status.success());
    let v2: Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert_eq!(v2["sizes"]["logical_bytes"], 0);
    assert_eq!(v2["content"]["category"], "empty");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn mcp_exposes_file_tool() {
    let dir = temp_dir("inspect_mcp");
    let f = dir.join("note.txt");
    fs::write(&f, "hello mcp\n").unwrap();

    let mut child = Command::new(bin())
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        let reqs = [
            serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
            serde_json::json!({
                "jsonrpc":"2.0",
                "id":2,
                "method":"tools/call",
                "params":{"name":"file","arguments":{"path": f.to_string_lossy()}}
            }),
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
    assert_eq!(lines.len(), 2);
    let tools = lines[0]["result"]["tools"].as_array().unwrap();
    assert!(tools.iter().any(|t| t["name"] == "file"));
    assert_eq!(lines[1]["result"]["isError"], false);
    let payload: Value =
        serde_json::from_str(lines[1]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(payload["command"], "file");
    assert_eq!(payload["name"], "note.txt");

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(target_os = "macos")]
fn set_macos_xattr(path: &std::path::Path, name: &str, value: &[u8]) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let Ok(cname) = CString::new(name) else {
        return false;
    };
    unsafe {
        libc::setxattr(
            cpath.as_ptr(),
            cname.as_ptr(),
            value.as_ptr() as *const libc::c_void,
            value.len(),
            0,
            0,
        ) == 0
    }
}

#[cfg(target_os = "macos")]
#[test]
fn inspect_reports_macos_metadata_xattrs_and_bsd_flags() {
    let dir = temp_dir("inspect_macos_meta");
    let f = dir.join("report.zip");
    fs::write(&f, b"PK\x03\x04demo payload").unwrap();

    let quarantine = b"0081;652f3f2c;Safari;11111111-2222-3333-4444-555555555555";
    let where_froms = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><array>
<string>https://downloads.example.com/files/report.zip</string>
<string>https://example.com/projects</string>
</array></plist>"#;
    let tags = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><array>
<string>Work
4</string>
<string>Urgent</string>
</array></plist>"#;
    let comment = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><string>Quarterly report</string></plist>"#;
    let mut finder_info = [0u8; 32];
    finder_info[0..4].copy_from_slice(b"ZIP ");
    finder_info[4..8].copy_from_slice(b"SafA");
    finder_info[8..10].copy_from_slice(&0x0400u16.to_be_bytes()); // custom icon

    let set_ok = set_macos_xattr(&f, "com.apple.quarantine", quarantine)
        && set_macos_xattr(&f, "com.apple.metadata:kMDItemWhereFroms", where_froms)
        && set_macos_xattr(&f, "com.apple.metadata:_kMDItemUserTags", tags)
        && set_macos_xattr(&f, "com.apple.metadata:kMDItemFinderComment", comment)
        && set_macos_xattr(&f, "com.apple.FinderInfo", &finder_info);
    if !set_ok {
        eprintln!("skipping macOS metadata test: filesystem lacks xattr support");
        let _ = fs::remove_dir_all(&dir);
        return;
    }

    // BSD UF_HIDDEN flag (read back through FileReport.macos.bsd_flags).
    let flags_set = {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let cpath = CString::new(f.as_os_str().as_bytes()).unwrap();
        unsafe { libc::chflags(cpath.as_ptr(), libc::UF_HIDDEN as libc::c_uint) == 0 }
    };

    let out = Command::new(bin())
        .args(["file"])
        .arg(&f)
        .args(["--json", "--color", "never"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    let mac = &v["macos"];
    assert_eq!(mac["quarantine"]["flags"], 0x81);
    assert_eq!(mac["quarantine"]["flags_hex"], "0x0081");
    assert_eq!(mac["quarantine"]["timestamp_unix"], 0x652f3f2c_u64);
    assert_eq!(mac["quarantine"]["agent"], "Safari");
    assert_eq!(
        mac["quarantine"]["uuid"],
        "11111111-2222-3333-4444-555555555555"
    );
    assert_eq!(
        mac["where_froms"][0],
        "https://downloads.example.com/files/report.zip"
    );
    assert_eq!(mac["where_froms"][1], "https://example.com/projects");
    assert_eq!(mac["finder"]["tags"][0]["name"], "Work");
    assert_eq!(mac["finder"]["tags"][0]["color"], 4);
    assert_eq!(mac["finder"]["tags"][0]["color_name"], "blue");
    assert_eq!(mac["finder"]["tags"][1]["name"], "Urgent");
    assert!(mac["finder"]["tags"][1]["color"].is_null());
    assert_eq!(mac["finder"]["comment"], "Quarterly report");
    assert_eq!(mac["finder"]["type"], "ZIP ");
    assert_eq!(mac["finder"]["creator"], "SafA");
    assert_eq!(mac["finder"]["flags"], 0x0400);
    assert!(
        mac["finder"]["flag_labels"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l == "custom-icon")
    );
    assert_eq!(mac["compressed"], false);
    assert_eq!(mac["dataless"], false);
    assert!(mac["codesign"].is_null());
    let storage_flags = v["storage_flags"].as_array().unwrap();
    assert!(storage_flags.iter().any(|f| f == "quarantined"));
    if flags_set {
        assert_ne!(mac["bsd_flags"].as_u64().unwrap() & 0x8000, 0);
        assert!(
            mac["bsd_flag_labels"]
                .as_array()
                .unwrap()
                .iter()
                .any(|l| l == "hidden")
        );
        assert!(storage_flags.iter().any(|f| f == "hidden"));
    }

    // Human-readable output surfaces the same macOS metadata.
    let human = Command::new(bin())
        .args(["file"])
        .arg(&f)
        .args(["--color", "never"])
        .output()
        .unwrap();
    assert!(human.status.success());
    let text = String::from_utf8_lossy(&human.stdout);
    assert!(text.contains("Quarantine"), "{text}");
    assert!(text.contains("Safari"), "{text}");
    assert!(text.contains("Downloaded from"), "{text}");
    assert!(text.contains("Finder tags"), "{text}");
    assert!(text.contains("Work (blue)"), "{text}");
    assert!(text.contains("Finder comment"), "{text}");

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(target_os = "macos")]
#[test]
fn inspect_macos_codesign_is_opt_in_and_read_only() {
    // Signed Apple binary reports signature details only when requested.
    let plain = Command::new(bin())
        .args(["file", "/bin/ls", "--json", "--color", "never"])
        .output()
        .unwrap();
    assert!(plain.status.success());
    let pv: Value = serde_json::from_slice(&plain.stdout).unwrap();
    assert!(pv["macos"]["codesign"].is_null());

    let signed = Command::new(bin())
        .args([
            "file",
            "/bin/ls",
            "--codesign",
            "--json",
            "--color",
            "never",
        ])
        .output()
        .unwrap();
    assert!(
        signed.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&signed.stderr)
    );
    let sv: Value = serde_json::from_slice(&signed.stdout).unwrap();
    let cs = &sv["macos"]["codesign"];
    assert_eq!(cs["signed"], true);
    assert_eq!(cs["identifier"], "com.apple.ls");
    assert!(!cs["authorities"].as_array().unwrap().is_empty());
    assert!(cs["error"].is_null());

    // Unsigned file: codesign is reported as unsigned, with an explanatory error.
    let dir = temp_dir("inspect_macos_unsigned");
    let f = dir.join("unsigned.sh");
    fs::write(&f, b"#!/bin/sh\necho hi\n").unwrap();
    let out = Command::new(bin())
        .args(["file"])
        .arg(&f)
        .args(["--codesign", "--json", "--color", "never"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let uv: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(uv["macos"]["codesign"]["signed"], false);
    assert!(
        uv["macos"]["codesign"]["error"]
            .as_str()
            .unwrap()
            .contains("not signed")
    );

    // Human output includes the signature summary.
    let human = Command::new(bin())
        .args(["file", "/bin/ls", "--codesign", "--color", "never"])
        .output()
        .unwrap();
    assert!(human.status.success());
    assert!(String::from_utf8_lossy(&human.stdout).contains("Code signature"));

    let _ = fs::remove_dir_all(&dir);
}
