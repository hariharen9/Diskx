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
