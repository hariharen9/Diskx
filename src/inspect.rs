//! Deep, read-only single-file forensics for Windows (NTFS + Win32) and Unix (macOS/Linux).

use crate::errors::ScanError;
use crate::format::{self, Palette, human_count, human_size};
use crate::scan::{self, portable};
use crate::util::extension_of;
use serde_json::{Value, json};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Default threshold for automatic BLAKE3 hashing when inspecting a file (64 MiB).
pub const AUTO_HASH_MAX_BYTES: u64 = 64 * 1024 * 1024;
const SNIFF_BYTES: usize = 64 * 1024;
const HASH_BUF_BYTES: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashMode {
    /// Automatically compute BLAKE3 for files up to `AUTO_HASH_MAX_BYTES`.
    Auto,
    /// Always compute BLAKE3 regardless of file size.
    Always,
    /// Never compute BLAKE3.
    Never,
}

#[derive(Clone, Debug)]
pub struct InspectOptions {
    pub hash: HashMode,
    /// Also query NTFS raw `$MFT` metadata when running elevated on Windows NTFS.
    pub use_mft: bool,
    /// On macOS, also run read-only `codesign`/`spctl` checks (signed, hardened runtime, notarization).
    pub codesign: bool,
}

impl Default for InspectOptions {
    fn default() -> Self {
        InspectOptions {
            hash: HashMode::Auto,
            use_mft: true,
            codesign: false,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct StreamInfo {
    pub name: String,
    pub size: u64,
    pub is_default: bool,
    pub preview: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct XattrInfo {
    pub name: String,
    pub size: u64,
}

#[derive(Clone, Debug, Default)]
pub struct ContentInfo {
    pub detected_type: String,
    pub category: String,
    pub magic_hex: String,
    pub is_text: bool,
    pub encoding: Option<String>,
    pub line_endings: Option<String>,
    pub sample_lines: Option<u64>,
    pub extension_mismatch: Option<String>,
    pub blake3: Option<String>,
    pub sha256: Option<String>,
    pub virustotal_url: Option<String>,
    pub entropy: Option<f64>,
    pub entropy_label: Option<String>,
    pub binary: Option<crate::peek::BinaryInfo>,
    pub ai_model: Option<crate::peek::AiModelInfo>,
    pub archive: Option<crate::peek::ArchiveInfo>,
    pub sqlite: Option<crate::peek::SqliteInfo>,
    pub hash_skipped_reason: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct MftFileInfo {
    pub record_num: u64,
    pub sequence: u16,
    pub hard_links: u16,
    pub record_flags: u16,
    pub resident: bool,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub extent_count: usize,
    pub sparse_extents: usize,
    pub fragmented: bool,
}

#[derive(Clone, Debug, Default)]
pub struct UnixMeta {
    pub inode: u64,
    pub device: u64,
    pub mode: u32,
    pub permissions: String,
    pub uid: u32,
    pub gid: u32,
    pub blksize: u64,
    pub blocks: u64,
    pub rdev: u64,
    pub is_executable: bool,
    pub is_setuid: bool,
    pub is_setgid: bool,
    pub is_sticky: bool,
}

#[derive(Clone, Debug, Default)]
pub struct FinderTag {
    pub name: String,
    /// Finder color index (0 = none, 1 gray, 2 green, 3 purple, 4 blue, 5 yellow, 6 red, 7 orange).
    pub color: Option<u8>,
    pub color_name: Option<&'static str>,
}

#[derive(Clone, Debug, Default)]
pub struct FinderMeta {
    pub tags: Vec<FinderTag>,
    pub comment: Option<String>,
    pub file_type: Option<String>,
    pub creator: Option<String>,
    pub flags: Option<u16>,
    pub flag_labels: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct QuarantineInfo {
    pub flags: Option<u32>,
    pub flags_hex: Option<String>,
    pub timestamp_unix: Option<i64>,
    pub timestamp: Option<String>,
    pub agent: Option<String>,
    pub uuid: Option<String>,
    pub raw: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct CodeSignInfo {
    pub signed: bool,
    pub identifier: Option<String>,
    pub format: Option<String>,
    pub flags: Option<String>,
    pub hardened_runtime: bool,
    pub ad_hoc: bool,
    pub team_id: Option<String>,
    pub authorities: Vec<String>,
    pub timestamp: Option<String>,
    pub notarized: Option<bool>,
    pub gatekeeper_accepted: Option<bool>,
    pub gatekeeper_source: Option<String>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct MacosMeta {
    pub bsd_flags: u32,
    pub bsd_flag_labels: Vec<String>,
    pub compressed: bool,
    pub dataless: bool,
    pub where_froms: Vec<String>,
    pub quarantine: Option<QuarantineInfo>,
    pub finder: FinderMeta,
    pub codesign: Option<CodeSignInfo>,
}

#[derive(Clone, Debug, Default)]
pub struct WindowsMeta {
    pub file_id: Option<u64>,
    pub volume_serial: Option<u32>,
    pub attributes: u32,
    pub attributes_label: String,
    pub is_hidden: bool,
    pub is_system: bool,
    pub is_readonly: bool,
    pub is_archive: bool,
    pub is_compressed: bool,
    pub is_encrypted: bool,
    pub is_sparse: bool,
    pub is_reparse_point: bool,
    pub is_cloud_placeholder: bool,
    pub is_offline: bool,
    pub is_pinned: bool,
    pub is_unpinned: bool,
}

#[derive(Clone, Debug, Default)]
pub struct FileReport {
    pub path: String,
    pub canonical_path: Option<String>,
    pub name: String,
    pub parent: String,
    pub extension: Option<String>,
    pub file_type: String,
    pub is_symlink: bool,
    pub symlink_target: Option<String>,
    pub symlink_broken: bool,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub allocated_estimated: bool,
    pub cluster_waste_bytes: i64,
    pub compression_ratio: Option<f64>,
    pub hard_link_count: u64,
    pub hard_links: Vec<String>,
    pub hard_links_truncated: bool,
    pub created_unix: Option<i64>,
    pub modified_unix: Option<i64>,
    pub accessed_unix: Option<i64>,
    pub changed_unix: Option<i64>,
    pub age_days: Option<i64>,
    pub volume_name: String,
    pub volume_filesystem: String,
    pub volume_total_bytes: u64,
    pub volume_free_bytes: u64,
    pub bytes_per_cluster: u32,
    pub content: ContentInfo,
    pub streams: Vec<StreamInfo>,
    pub streams_total_extra_bytes: u64,
    pub xattrs: Vec<XattrInfo>,
    pub windows: Option<WindowsMeta>,
    pub unix: Option<UnixMeta>,
    pub macos: Option<MacosMeta>,
    pub mft: Option<MftFileInfo>,
    pub storage_flags: Vec<String>,
    pub notes: Vec<String>,
    pub warnings: Vec<String>,
}

fn system_time_to_unix(t: SystemTime) -> Option<i64> {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => Some(d.as_secs() as i64),
        Err(e) => Some(-(e.duration().as_secs() as i64)),
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 3);
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0F) as usize] as char);
    }
    s
}

fn hex_compact(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0F) as usize] as char);
    }
    s
}

fn sniff_magic(buf: &[u8], name: &str) -> (&'static str, &'static str, &'static [&'static str]) {
    if buf.is_empty() {
        return ("Empty file", "empty", &[]);
    }
    let ext = extension_of(name).unwrap_or_default();
    let starts = |pat: &[u8]| buf.len() >= pat.len() && &buf[..pat.len()] == pat;

    // Binaries / executables
    if starts(b"MZ") {
        return (
            "Windows PE executable / DLL",
            "executable",
            &[
                "exe", "dll", "sys", "scr", "ocx", "efi", "drv", "cpl", "pyd", "node",
            ],
        );
    }
    if starts(b"\x7FELF") {
        return (
            "ELF binary (Linux/Unix executable or library)",
            "executable",
            &["", "so", "bin", "o", "elf", "out", "axf"],
        );
    }
    if starts(&[0xFE, 0xED, 0xFA, 0xCE])
        || starts(&[0xCE, 0xFA, 0xED, 0xFE])
        || starts(&[0xFE, 0xED, 0xFA, 0xCF])
        || starts(&[0xCF, 0xFA, 0xED, 0xFE])
    {
        return (
            "Mach-O binary (macOS executable or library)",
            "executable",
            &["", "dylib", "so", "bundle", "o"],
        );
    }
    if starts(b"\xCA\xFE\xBA\xBE") {
        return (
            "Mach-O universal binary / Java class file",
            "executable",
            &["", "class", "dylib"],
        );
    }
    if starts(b"\x00asm") {
        return ("WebAssembly module", "executable", &["wasm"]);
    }

    // AI / ML / Data formats
    if starts(b"GGUF") {
        return ("GGUF local LLM model", "model", &["gguf"]);
    }
    if starts(b"PAR1") {
        return ("Apache Parquet columnar data", "data", &["parquet"]);
    }
    if starts(b"SQLite format 3\0") {
        return (
            "SQLite 3 database",
            "database",
            &["sqlite", "sqlite3", "db", "db3", "sdb", "mbtiles"],
        );
    }
    if starts(b"\x93NUMPY") {
        return ("NumPy array (.npy)", "data", &["npy"]);
    }
    if starts(b"\x89HDF\r\n\x1A\n") {
        return (
            "HDF5 scientific data / model",
            "data",
            &["h5", "hdf5", "keras", "nc"],
        );
    }

    // Archives & compressed formats
    if starts(b"PK\x03\x04") || starts(b"PK\x05\x06") || starts(b"PK\x07\x08") {
        return (
            "ZIP archive (or Office/JAR/EPUB/APK container)",
            "archive",
            &[
                "zip", "jar", "war", "ear", "docx", "xlsx", "pptx", "odt", "ods", "odp", "epub",
                "apk", "aab", "ipa", "whl", "nupkg", "vsix", "xpi", "crx", "npz", "cbz", "kmz",
                "3mf", "sketch", "numbers", "pages", "key", "pk3", "pk4", "egg", "aar",
            ],
        );
    }
    if starts(b"\x1F\x8B") {
        return (
            "GZIP compressed data",
            "archive",
            &["gz", "tgz", "svgz", "gzip", "dxc"],
        );
    }
    if starts(b"BZh") {
        return ("BZIP2 compressed data", "archive", &["bz2", "tbz2", "tbz"]);
    }
    if starts(b"\xFD7zXZ\x00") {
        return ("XZ compressed data", "archive", &["xz", "txz"]);
    }
    if starts(b"\x28\xB5\x2F\xFD") {
        return (
            "Zstandard (zstd) compressed data",
            "archive",
            &["zst", "tzst"],
        );
    }
    if starts(b"7z\xBC\xAF\x27\x1C") {
        return ("7-Zip archive", "archive", &["7z", "cb7"]);
    }
    if starts(b"Rar!\x1A\x07") {
        return ("RAR archive", "archive", &["rar", "cbr"]);
    }
    if buf.len() >= 262 && &buf[257..262] == b"ustar" {
        return ("TAR archive", "archive", &["tar", "gem", "ova"]);
    }

    // Documents
    if starts(b"%PDF-") {
        return ("PDF document", "document", &["pdf"]);
    }
    if starts(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        return (
            "Microsoft Compound File (DOC/XLS/PPT/MSI)",
            "document",
            &[
                "doc", "xls", "ppt", "msi", "msp", "msg", "pub", "vsd", "thumbs",
            ],
        );
    }
    if starts(b"{\\rtf") {
        return ("RTF document", "document", &["rtf"]);
    }

    // Images
    if starts(b"\x89PNG\r\n\x1A\n") {
        return ("PNG image", "image", &["png", "apng"]);
    }
    if starts(&[0xFF, 0xD8, 0xFF]) {
        return ("JPEG image", "image", &["jpg", "jpeg", "jpe", "jfif"]);
    }
    if starts(b"GIF87a") || starts(b"GIF89a") {
        return ("GIF image", "image", &["gif"]);
    }
    if starts(b"BM") && buf.len() >= 14 {
        return ("BMP image", "image", &["bmp", "dib"]);
    }
    if starts(b"II*\0") || starts(b"MM\0*") {
        return (
            "TIFF image (or RAW camera format)",
            "image",
            &["tif", "tiff", "dng", "cr2", "nef", "arw"],
        );
    }
    if starts(b"RIFF") && buf.len() >= 12 {
        let fourcc = &buf[8..12];
        if fourcc == b"WEBP" {
            return ("WebP image", "image", &["webp"]);
        }
        if fourcc == b"WAVE" {
            return ("WAV audio", "audio", &["wav", "wave"]);
        }
        if fourcc == b"AVI " {
            return ("AVI video", "video", &["avi"]);
        }
    }
    if starts(b"\x00\x00\x01\x00") {
        return ("Windows icon (ICO)", "image", &["ico", "cur"]);
    }

    // Audio / Video
    if starts(b"fLaC") {
        return ("FLAC audio", "audio", &["flac"]);
    }
    if starts(b"OggS") {
        return (
            "Ogg container (audio/video)",
            "media",
            &["ogg", "oga", "ogv", "opus", "spx"],
        );
    }
    if starts(b"ID3")
        || (buf.len() >= 2
            && buf[0] == 0xFF
            && (buf[1] == 0xFB || buf[1] == 0xF3 || buf[1] == 0xF2))
    {
        return ("MP3 audio", "audio", &["mp3"]);
    }
    if starts(b"\x1A\x45\xDF\xA3") {
        return (
            "Matroska / WebM container",
            "video",
            &["mkv", "webm", "mka", "mks"],
        );
    }
    if buf.len() >= 12 && &buf[4..8] == b"ftyp" {
        return (
            "ISO BMFF media (MP4/MOV/M4A/AVIF/HEIC)",
            "media",
            &["mp4", "m4v", "m4a", "mov", "3gp", "avif", "heic", "heif"],
        );
    }

    // Virtual disks / dumps / fonts
    if starts(b"vhdxfile") {
        return (
            "Hyper-V / WSL2 virtual disk (VHDX)",
            "disk-image",
            &["vhdx"],
        );
    }
    if starts(b"MDMP") {
        return ("Windows Minidump crash dump", "dump", &["dmp", "mdmp"]);
    }
    if starts(b"wOF2") {
        return ("WOFF2 web font", "font", &["woff2"]);
    }
    if starts(b"wOFF") {
        return ("WOFF web font", "font", &["woff"]);
    }
    if starts(b"\x00\x01\x00\x00") || starts(b"OTTO") {
        return ("TrueType / OpenType font", "font", &["ttf", "otf", "ttc"]);
    }

    // Text-based formats
    if starts(b"#!") {
        return ("Script (shebang text file)", "text", &[]);
    }
    if ext == "safetensors" {
        return ("Safetensors ML model weights", "model", &["safetensors"]);
    }
    ("Unknown / binary data", "binary", &[])
}

fn looks_like_text(buf: &[u8]) -> (bool, Option<String>, Option<String>, Option<u64>) {
    if buf.is_empty() {
        return (false, None, None, None);
    }
    let (encoding, body) = if buf.starts_with(&[0xEF, 0xBB, 0xBF]) {
        ("UTF-8 (with BOM)", &buf[3..])
    } else if buf.starts_with(&[0xFF, 0xFE]) && buf.len() >= 2 {
        return (true, Some("UTF-16 LE (BOM)".to_string()), None, None);
    } else if buf.starts_with(&[0xFE, 0xFF]) && buf.len() >= 2 {
        return (true, Some("UTF-16 BE (BOM)".to_string()), None, None);
    } else {
        ("UTF-8", buf)
    };

    // Fast reject if NUL byte present.
    if body.contains(&0) {
        return (false, None, None, None);
    }
    // Allow truncated trailing UTF-8 sequence at the sample boundary.
    let valid_text = match std::str::from_utf8(body) {
        Ok(s) => s,
        Err(e) => {
            if e.error_len().is_none() && e.valid_up_to() > 0 {
                std::str::from_utf8(&body[..e.valid_up_to()]).unwrap_or("")
            } else {
                return (false, None, None, None);
            }
        }
    };
    let control_bad = valid_text
        .chars()
        .filter(|c| c.is_control() && !matches!(*c, '\n' | '\r' | '\t'))
        .count();
    if control_bad > valid_text.len() / 50 + 2 {
        return (false, None, None, None);
    }

    let mut crlf = 0u64;
    let mut lf = 0u64;
    let mut cr = 0u64;
    let bytes = valid_text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\r' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                    crlf += 1;
                    i += 1;
                } else {
                    cr += 1;
                }
            }
            b'\n' => lf += 1,
            _ => {}
        }
        i += 1;
    }
    let endings = match (crlf > 0, lf > 0, cr > 0) {
        (true, false, false) => Some("CRLF (Windows)".to_string()),
        (false, true, false) => Some("LF (Unix)".to_string()),
        (false, false, true) => Some("CR (classic Mac)".to_string()),
        (false, false, false) => None,
        _ => Some("Mixed".to_string()),
    };
    let lines = crlf
        + lf
        + cr
        + if !bytes.is_empty() && !matches!(bytes.last(), Some(b'\n' | b'\r')) {
            1
        } else {
            0
        };
    (true, Some(encoding.to_string()), endings, Some(lines))
}

fn inspect_content(
    path: &Path,
    name: &str,
    logical_bytes: u64,
    is_symlink: bool,
    is_cloud_placeholder: bool,
    hash_mode: HashMode,
) -> ContentInfo {
    let mut info = ContentInfo::default();
    if is_symlink {
        info.detected_type = "Symbolic link".to_string();
        info.category = "symlink".to_string();
        return info;
    }
    if logical_bytes == 0 {
        info.detected_type = "Empty file".to_string();
        info.category = "empty".to_string();
        if hash_mode != HashMode::Never {
            info.blake3 = Some(hex_compact(blake3::hash(&[]).as_bytes()));
            let s256 = crate::sha256::digest_hex(&[]);
            info.virustotal_url = Some(crate::sha256::virustotal_file_url(&s256));
            info.sha256 = Some(s256);
        }
        return info;
    }
    if is_cloud_placeholder {
        info.detected_type = "Cloud placeholder (online-only; content not read)".to_string();
        info.category = "cloud-placeholder".to_string();
        info.hash_skipped_reason =
            Some("skipped reading content to avoid triggering a cloud download".to_string());
        return info;
    }

    let Ok(mut f) = File::open(path) else {
        info.detected_type = "Unreadable".to_string();
        info.category = "error".to_string();
        info.hash_skipped_reason = Some("could not open file for reading".to_string());
        return info;
    };

    let mut sample = vec![0u8; SNIFF_BYTES.min(logical_bytes as usize)];
    let mut sample_len = 0usize;
    while sample_len < sample.len() {
        match f.read(&mut sample[sample_len..]) {
            Ok(0) => break,
            Ok(n) => sample_len += n,
            Err(_) => break,
        }
    }
    sample.truncate(sample_len);
    info.magic_hex = hex_bytes(&sample[..sample.len().min(16)]);

    let (dtype, cat, expected_exts) = sniff_magic(&sample, name);
    let (is_text, encoding, line_endings, sample_lines) = looks_like_text(&sample);
    if cat == "binary" && is_text {
        info.detected_type = "Plain text".to_string();
        info.category = "text".to_string();
    } else {
        info.detected_type = dtype.to_string();
        info.category = cat.to_string();
    }
    info.is_text = is_text;
    info.encoding = encoding;
    info.line_endings = line_endings;
    info.sample_lines = sample_lines;

    if let Some((ent, lbl)) = crate::peek::shannon_entropy(&sample) {
        info.entropy = Some(ent);
        info.entropy_label = Some(lbl.to_string());
    }
    info.binary = crate::peek::peek_binary(&sample, info.entropy);
    info.ai_model = crate::peek::peek_ai_model(&mut f, &sample, logical_bytes);
    info.archive = crate::peek::peek_zip(&mut f, &sample, logical_bytes);
    info.sqlite = crate::peek::peek_sqlite(&sample);
    if let Some(ref m) = info.ai_model
        && (info.category == "binary" || info.category == "unknown")
    {
        info.detected_type = format!("{} model", m.format);
        info.category = "ai-model".to_string();
    }

    if !expected_exts.is_empty() {
        let actual_ext = extension_of(name).unwrap_or_default();
        if !actual_ext.is_empty() && !expected_exts.contains(&actual_ext.as_str()) {
            info.extension_mismatch = Some(format!(
                "file has extension '.{}' but content header looks like {}",
                actual_ext, info.detected_type
            ));
        }
    }

    let should_hash = match hash_mode {
        HashMode::Always => true,
        HashMode::Never => false,
        HashMode::Auto => logical_bytes <= AUTO_HASH_MAX_BYTES,
    };
    if should_hash {
        let mut hasher = blake3::Hasher::new();
        let mut sha = crate::sha256::Sha256::new();
        hasher.update(&sample);
        sha.update(&sample);
        if logical_bytes > sample.len() as u64 {
            let mut buf = vec![0u8; HASH_BUF_BYTES];
            let mut ok = true;
            loop {
                if crate::util::is_cancelled() {
                    info.hash_skipped_reason = Some("cancelled".to_string());
                    ok = false;
                    break;
                }
                match f.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        hasher.update(&buf[..n]);
                        sha.update(&buf[..n]);
                    }
                    Err(e) => {
                        info.hash_skipped_reason = Some(format!("read error: {}", e));
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                info.blake3 = Some(hex_compact(hasher.finalize().as_bytes()));
                let s256 = crate::sha256::to_hex(&sha.finalize());
                info.virustotal_url = Some(crate::sha256::virustotal_file_url(&s256));
                info.sha256 = Some(s256);
            }
        } else {
            info.blake3 = Some(hex_compact(hasher.finalize().as_bytes()));
            let s256 = crate::sha256::to_hex(&sha.finalize());
            info.virustotal_url = Some(crate::sha256::virustotal_file_url(&s256));
            info.sha256 = Some(s256);
        }
    } else if hash_mode == HashMode::Auto {
        info.hash_skipped_reason = Some(format!(
            "file exceeds auto-hash limit ({}); pass --hash or --vt to compute hashes",
            human_size(AUTO_HASH_MAX_BYTES)
        ));
    }
    info
}

#[cfg(unix)]
fn unix_perms(mode: u32) -> String {
    let ftype = match mode & 0o170000 {
        0o040000 => 'd',
        0o120000 => 'l',
        0o060000 => 'b',
        0o020000 => 'c',
        0o010000 => 'p',
        0o140000 => 's',
        _ => '-',
    };
    let bit = |mask: u32, ch: char| if mode & mask != 0 { ch } else { '-' };
    let ux = match (mode & 0o100 != 0, mode & 0o4000 != 0) {
        (true, true) => 's',
        (false, true) => 'S',
        (true, false) => 'x',
        (false, false) => '-',
    };
    let gx = match (mode & 0o010 != 0, mode & 0o2000 != 0) {
        (true, true) => 's',
        (false, true) => 'S',
        (true, false) => 'x',
        (false, false) => '-',
    };
    let ox = match (mode & 0o001 != 0, mode & 0o1000 != 0) {
        (true, true) => 't',
        (false, true) => 'T',
        (true, false) => 'x',
        (false, false) => '-',
    };
    format!(
        "{}{}{}{}{}{}{}{}{}{}",
        ftype,
        bit(0o400, 'r'),
        bit(0o200, 'w'),
        ux,
        bit(0o040, 'r'),
        bit(0o020, 'w'),
        gx,
        bit(0o004, 'r'),
        bit(0o002, 'w'),
        ox
    )
}

#[cfg(unix)]
fn list_xattrs(path: &Path) -> Vec<XattrInfo> {
    use std::ffi::{CStr, CString};
    use std::os::unix::ffi::OsStrExt;
    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
        return Vec::new();
    };
    #[cfg(target_os = "linux")]
    let len = unsafe { libc::llistxattr(cpath.as_ptr(), std::ptr::null_mut(), 0) };
    #[cfg(target_os = "macos")]
    let len = unsafe {
        libc::listxattr(
            cpath.as_ptr(),
            std::ptr::null_mut(),
            0,
            libc::XATTR_NOFOLLOW,
        )
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let len: isize = 0;

    if len <= 0 {
        return Vec::new();
    }
    let mut buf = vec![0u8; len as usize];
    #[cfg(target_os = "linux")]
    let got = unsafe {
        libc::llistxattr(
            cpath.as_ptr(),
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
        )
    };
    #[cfg(target_os = "macos")]
    let got = unsafe {
        libc::listxattr(
            cpath.as_ptr(),
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
            libc::XATTR_NOFOLLOW,
        )
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let got: isize = 0;

    if got <= 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    for slice in buf[..got as usize].split(|&b| b == 0) {
        if slice.is_empty() {
            continue;
        }
        let name = String::from_utf8_lossy(slice).to_string();
        let Ok(cname) = CString::new(slice) else {
            continue;
        };
        #[cfg(target_os = "linux")]
        let sz =
            unsafe { libc::lgetxattr(cpath.as_ptr(), cname.as_ptr(), std::ptr::null_mut(), 0) };
        #[cfg(target_os = "macos")]
        let sz = unsafe {
            libc::getxattr(
                cpath.as_ptr(),
                cname.as_ptr(),
                std::ptr::null_mut(),
                0,
                0,
                libc::XATTR_NOFOLLOW,
            )
        };
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let sz: isize = 0;
        let _ = CStr::from_bytes_with_nul;
        out.push(XattrInfo {
            name,
            size: sz.max(0) as u64,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

#[cfg(target_os = "macos")]
const MACOS_UF_DATAVAULT: u32 = 0x0000_0080;
#[cfg(target_os = "macos")]
const MACOS_SF_RESTRICTED: u32 = 0x0008_0000;
#[cfg(target_os = "macos")]
const MACOS_SF_NOUNLINK: u32 = 0x0010_0000;
#[cfg(target_os = "macos")]
const MACOS_SF_FIRMLINK: u32 = 0x0080_0000;
#[cfg(target_os = "macos")]
const MACOS_SF_DATALESS: u32 = 0x4000_0000;

#[cfg(target_os = "macos")]
const MACOS_BSD_FLAG_BITS: &[(u32, &str)] = &[
    (libc::UF_NODUMP, "nodump"),
    (libc::UF_IMMUTABLE, "immutable"),
    (libc::UF_APPEND, "append-only"),
    (libc::UF_OPAQUE, "opaque"),
    (libc::UF_COMPRESSED, "compressed"),
    (libc::UF_TRACKED, "tracked"),
    (MACOS_UF_DATAVAULT, "datavault"),
    (libc::UF_HIDDEN, "hidden"),
    (libc::SF_ARCHIVED, "archived"),
    (libc::SF_IMMUTABLE, "system-immutable"),
    (libc::SF_APPEND, "system-append-only"),
    (MACOS_SF_RESTRICTED, "restricted"),
    (MACOS_SF_NOUNLINK, "nounlink"),
    (MACOS_SF_FIRMLINK, "firmlink"),
    (MACOS_SF_DATALESS, "dataless"),
];

#[cfg(target_os = "macos")]
fn macos_flag_labels(flags: u32) -> Vec<String> {
    MACOS_BSD_FLAG_BITS
        .iter()
        .filter(|(bit, _)| flags & bit != 0)
        .map(|(_, label)| (*label).to_string())
        .collect()
}

#[cfg(any(target_os = "macos", test))]
const FINDER_FLAG_BITS: &[(u16, &str)] = &[
    (0x0001, "on-desktop"),
    (0x0040, "shared"),
    (0x0080, "no-inits"),
    (0x0100, "inited"),
    (0x0400, "custom-icon"),
    (0x0800, "stationery"),
    (0x1000, "name-locked"),
    (0x2000, "bundle"),
    (0x4000, "hidden"),
    (0x8000, "alias"),
];

#[cfg(any(target_os = "macos", test))]
fn finder_flag_labels(flags: u16) -> Vec<String> {
    FINDER_FLAG_BITS
        .iter()
        .filter(|(bit, _)| flags & bit != 0)
        .map(|(_, label)| (*label).to_string())
        .collect()
}

#[cfg(any(target_os = "macos", test))]
fn fourcc(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 4 || bytes[..4].iter().all(|&b| b == 0) {
        return None;
    }
    if bytes[..4].iter().all(|b| (0x20..=0x7E).contains(b)) {
        Some(String::from_utf8_lossy(&bytes[..4]).to_string())
    } else {
        Some(format!("0x{}", hex_compact(&bytes[..4])))
    }
}

#[cfg(any(target_os = "macos", test))]
fn parse_quarantine_bytes(bytes: &[u8]) -> QuarantineInfo {
    let raw = String::from_utf8_lossy(bytes)
        .trim_matches(|c: char| c == '\0' || c.is_whitespace())
        .to_string();
    let mut q = QuarantineInfo {
        raw: Some(raw.clone()),
        ..Default::default()
    };
    let mut parts = raw.splitn(4, ';');
    if let Some(flags) = parts.next() {
        let flags = flags.trim().trim_start_matches("0x");
        if let Ok(v) = u32::from_str_radix(flags, 16) {
            q.flags = Some(v);
            q.flags_hex = Some(format!("0x{:04x}", v));
        }
    }
    if let Some(ts) = parts.next() {
        let ts = ts.trim().trim_start_matches("0x");
        if let Ok(v) = i64::from_str_radix(ts, 16)
            && v > 0
        {
            q.timestamp_unix = Some(v);
            q.timestamp = Some(format::format_unix_date(v));
        }
    }
    if let Some(agent) = parts.next() {
        let agent = agent.trim();
        if !agent.is_empty() {
            q.agent = Some(agent.to_string());
        }
    }
    if let Some(uuid) = parts.next() {
        let uuid = uuid.trim();
        if !uuid.is_empty() {
            q.uuid = Some(uuid.to_string());
        }
    }
    q
}

#[cfg(any(target_os = "macos", test))]
fn tag_color_name(color: u8) -> Option<&'static str> {
    match color {
        1 => Some("gray"),
        2 => Some("green"),
        3 => Some("purple"),
        4 => Some("blue"),
        5 => Some("yellow"),
        6 => Some("red"),
        7 => Some("orange"),
        _ => None,
    }
}

#[cfg(any(target_os = "macos", test))]
fn parse_finder_tag(raw: &str) -> FinderTag {
    if let Some((name, color)) = raw.rsplit_once('\n')
        && let Ok(c) = color.trim().parse::<u8>()
        && c <= 7
        && !name.is_empty()
    {
        return FinderTag {
            name: name.to_string(),
            color: Some(c),
            color_name: tag_color_name(c),
        };
    }
    FinderTag {
        name: raw.to_string(),
        color: None,
        color_name: None,
    }
}

#[cfg(target_os = "macos")]
fn inspect_finder(path: &Path) -> FinderMeta {
    let mut finder = FinderMeta::default();
    if let Some(bytes) = crate::xattr::read_xattr(path, "com.apple.metadata:_kMDItemUserTags") {
        for tag in crate::plist::parse_plist_strings(&bytes) {
            let tag = tag.trim();
            if !tag.is_empty() {
                finder.tags.push(parse_finder_tag(tag));
            }
        }
    }
    if let Some(bytes) = crate::xattr::read_xattr(path, "com.apple.metadata:kMDItemFinderComment")
        && let Some(comment) = crate::plist::parse_plist_strings(&bytes).into_iter().next()
    {
        let comment = comment.trim();
        if !comment.is_empty() {
            finder.comment = Some(comment.to_string());
        }
    }
    if let Some(bytes) = crate::xattr::read_xattr(path, "com.apple.FinderInfo")
        && bytes.len() >= 10
    {
        finder.file_type = fourcc(&bytes[0..4]);
        finder.creator = fourcc(&bytes[4..8]);
        let flags = u16::from_be_bytes([bytes[8], bytes[9]]);
        finder.flags = Some(flags);
        finder.flag_labels = finder_flag_labels(flags);
    }
    finder
}

#[cfg(any(target_os = "macos", test))]
fn parse_codesign_output(text: &str, info: &mut CodeSignInfo) {
    for line in text.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("Identifier=") {
            let v = v.trim();
            if !v.is_empty() {
                info.identifier = Some(v.to_string());
            }
        } else if let Some(v) = line.strip_prefix("Format=") {
            let v = v.trim();
            if !v.is_empty() {
                info.format = Some(v.to_string());
            }
        } else if let Some(v) = line.strip_prefix("TeamIdentifier=") {
            let v = v.trim();
            if !v.is_empty() && v != "not set" {
                info.team_id = Some(v.to_string());
            }
        } else if let Some(v) = line.strip_prefix("Authority=") {
            let v = v.trim();
            if !v.is_empty() {
                info.authorities.push(v.to_string());
            }
        } else if let Some(v) = line.strip_prefix("Timestamp=") {
            let v = v.trim();
            if !v.is_empty() {
                info.timestamp = Some(v.to_string());
            }
        } else if let Some(v) = line.strip_prefix("Signature=") {
            if v.trim().eq_ignore_ascii_case("adhoc") {
                info.ad_hoc = true;
            }
        } else if let Some(idx) = line.find("flags=") {
            let rest = &line[idx + "flags=".len()..];
            let token = rest.split_whitespace().next().unwrap_or("");
            if !token.is_empty() {
                info.flags = Some(token.to_string());
                info.hardened_runtime = token.contains("runtime");
                if token.contains("adhoc") {
                    info.ad_hoc = true;
                }
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn run_codesign_check(path: &Path) -> CodeSignInfo {
    let mut info = CodeSignInfo::default();
    match std::process::Command::new("/usr/bin/codesign")
        .args(["-dv", "--verbose=2"])
        .arg(path)
        .output()
    {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            let text = format!("{}\n{}", stdout, stderr);
            if out.status.success() {
                info.signed = true;
                parse_codesign_output(&text, &mut info);
            } else {
                let msg = text
                    .lines()
                    .map(str::trim)
                    .rfind(|l| !l.is_empty())
                    .unwrap_or("")
                    .to_string();
                if msg.to_lowercase().contains("not signed") {
                    info.error = Some("not signed".to_string());
                } else if msg.is_empty() {
                    info.error = Some(format!("codesign exited with status {}", out.status));
                } else {
                    info.error = Some(msg);
                }
            }
        }
        Err(e) => info.error = Some(format!("failed to run codesign: {}", e)),
    }

    // Gatekeeper assessment gives a local (offline-cache) notarization signal.
    if let Ok(out) = std::process::Command::new("/usr/sbin/spctl")
        .args(["--assess", "--type", "execute", "--verbose=2"])
        .arg(path)
        .output()
    {
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let text = format!("{}\n{}", stdout, stderr);
        info.gatekeeper_accepted = Some(out.status.success());
        parse_spctl_output(&text, &mut info);
    }
    info
}

#[cfg(any(target_os = "macos", test))]
fn parse_spctl_output(text: &str, info: &mut CodeSignInfo) {
    for line in text.lines() {
        let line = line.trim();
        if let Some(src) = line.strip_prefix("source=") {
            let src = src.trim();
            if !src.is_empty() {
                let lower = src.to_lowercase();
                info.notarized = if lower.starts_with("notarized") {
                    Some(true)
                } else if lower.starts_with("unnotarized") {
                    Some(false)
                } else {
                    None
                };
                info.gatekeeper_source = Some(src.to_string());
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn inspect_macos(
    path: &Path,
    meta: &fs::Metadata,
    xattrs: &[XattrInfo],
    opts: &InspectOptions,
) -> MacosMeta {
    use std::os::macos::fs::MetadataExt;
    let bsd_flags = meta.st_flags();
    let compressed = bsd_flags & libc::UF_COMPRESSED != 0
        || xattrs.iter().any(|x| x.name == "com.apple.decmpfs");
    let dataless = bsd_flags & MACOS_SF_DATALESS != 0;
    let mut m = MacosMeta {
        bsd_flags,
        bsd_flag_labels: macos_flag_labels(bsd_flags),
        compressed,
        dataless,
        ..Default::default()
    };
    if let Some(bytes) = crate::xattr::read_xattr(path, "com.apple.metadata:kMDItemWhereFroms") {
        m.where_froms = crate::plist::parse_plist_strings(&bytes)
            .into_iter()
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty())
            .collect();
    }
    if let Some(bytes) = crate::xattr::read_xattr(path, "com.apple.quarantine") {
        m.quarantine = Some(parse_quarantine_bytes(&bytes));
    }
    m.finder = inspect_finder(path);
    if opts.codesign {
        m.codesign = Some(run_codesign_check(path));
    }
    m
}

#[cfg(windows)]
struct WindowsDetails {
    meta: WindowsMeta,
    allocated: Option<u64>,
    link_count: u64,
    hard_links: Vec<String>,
    hl_truncated: bool,
    streams: Vec<StreamInfo>,
    canonical: Option<String>,
    mft: Option<MftFileInfo>,
}

#[cfg(windows)]
fn inspect_windows(
    path: &Path,
    meta: &fs::Metadata,
    logical_bytes: u64,
    volume_name: &str,
    sector_size: u32,
    use_mft: bool,
) -> WindowsDetails {
    use crate::scan::ntfs::mft::parse_record;
    use crate::scan::ntfs::volume::{VolumeHandle, to_wide_path};
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        FindClose, FindFirstFileNameW, FindFirstStreamW, FindNextFileNameW, FindNextStreamW,
        FindStreamInfoStandard, GetCompressedFileSizeW, GetFileInformationByHandle,
        GetFinalPathNameByHandleW, OPEN_EXISTING, WIN32_FIND_STREAM_DATA,
    };

    const ATTR_READONLY: u32 = 0x1;
    const ATTR_HIDDEN: u32 = 0x2;
    const ATTR_SYSTEM: u32 = 0x4;
    const ATTR_ARCHIVE: u32 = 0x20;
    const ATTR_SPARSE: u32 = 0x200;
    const ATTR_REPARSE: u32 = 0x400;
    const ATTR_COMPRESSED: u32 = 0x800;
    const ATTR_OFFLINE: u32 = 0x1000;
    const ATTR_ENCRYPTED: u32 = 0x4000;
    const ATTR_RECALL_ON_OPEN: u32 = 0x0004_0000;
    const ATTR_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
    const ATTR_PINNED: u32 = 0x0008_0000;
    const ATTR_UNPINNED: u32 = 0x0010_0000;

    let attrs = meta.file_attributes();
    let is_cloud = attrs & (ATTR_RECALL_ON_OPEN | ATTR_RECALL_ON_DATA_ACCESS | ATTR_OFFLINE) != 0;
    let mut wm = WindowsMeta {
        file_id: None,
        volume_serial: None,
        attributes: attrs,
        attributes_label: format::attribute_string(attrs),
        is_hidden: attrs & ATTR_HIDDEN != 0,
        is_system: attrs & ATTR_SYSTEM != 0,
        is_readonly: attrs & ATTR_READONLY != 0,
        is_archive: attrs & ATTR_ARCHIVE != 0,
        is_compressed: attrs & ATTR_COMPRESSED != 0,
        is_encrypted: attrs & ATTR_ENCRYPTED != 0,
        is_sparse: attrs & ATTR_SPARSE != 0,
        is_reparse_point: attrs & ATTR_REPARSE != 0,
        is_cloud_placeholder: is_cloud,
        is_offline: attrs & ATTR_OFFLINE != 0,
        is_pinned: attrs & ATTR_PINNED != 0,
        is_unpinned: attrs & ATTR_UNPINNED != 0,
    };

    let wide = to_wide_path(path);
    let mut link_count = 1u64;
    let mut canonical: Option<String> = None;

    // Handle opened without following reparse points.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle != INVALID_HANDLE_VALUE {
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe { GetFileInformationByHandle(handle, &mut info) } != 0 {
            let id = ((info.nFileIndexHigh as u64) << 32) | info.nFileIndexLow as u64;
            wm.file_id = Some(id & 0x0000_FFFF_FFFF_FFFF);
            wm.volume_serial = Some(info.dwVolumeSerialNumber);
            link_count = info.nNumberOfLinks.max(1) as u64;
        }
        let mut cbuf = vec![0u16; 1024];
        let clen =
            unsafe { GetFinalPathNameByHandleW(handle, cbuf.as_mut_ptr(), cbuf.len() as u32, 0) };
        if clen > 0 && (clen as usize) < cbuf.len() {
            let s = String::from_utf16_lossy(&cbuf[..clen as usize]);
            let s = s.strip_prefix(r"\\?\").unwrap_or(&s).to_string();
            canonical = Some(s);
        }
        unsafe {
            CloseHandle(handle);
        }
    }

    // Exact on-disk allocated/compressed size without requiring elevation.
    let mut high = 0u32;
    let low = unsafe { GetCompressedFileSizeW(wide.as_ptr(), &mut high) };
    let allocated =
        if low == u32::MAX && unsafe { windows_sys::Win32::Foundation::GetLastError() } != 0 {
            None
        } else {
            Some(((high as u64) << 32) | low as u64)
        };

    // Enumerate hard links (capped at 64).
    let mut hard_links: Vec<String> = Vec::new();
    let mut hl_truncated = false;
    if link_count > 1 {
        let mut lbuf = vec![0u16; 1024];
        let mut llen = lbuf.len() as u32;
        let fh = unsafe { FindFirstFileNameW(wide.as_ptr(), 0, &mut llen, lbuf.as_mut_ptr()) };
        if fh != INVALID_HANDLE_VALUE {
            loop {
                let len = lbuf.iter().position(|&c| c == 0).unwrap_or(lbuf.len());
                let rel = String::from_utf16_lossy(&lbuf[..len]);
                let full = if !volume_name.is_empty() && rel.starts_with('\\') {
                    format!("{}{}", volume_name, rel)
                } else {
                    rel
                };
                hard_links.push(full);
                if hard_links.len() >= 64 {
                    hl_truncated = true;
                    break;
                }
                llen = lbuf.len() as u32;
                if unsafe { FindNextFileNameW(fh, &mut llen, lbuf.as_mut_ptr()) } == 0 {
                    break;
                }
            }
            unsafe {
                FindClose(fh);
            }
        }
    }

    // Enumerate NTFS Alternate Data Streams (e.g. :Zone.Identifier).
    let mut streams: Vec<StreamInfo> = Vec::new();
    if !is_cloud {
        let mut sdata: WIN32_FIND_STREAM_DATA = unsafe { std::mem::zeroed() };
        let sh = unsafe {
            FindFirstStreamW(
                wide.as_ptr(),
                FindStreamInfoStandard,
                &mut sdata as *mut _ as *mut _,
                0,
            )
        };
        if sh != INVALID_HANDLE_VALUE {
            loop {
                let len = sdata
                    .cStreamName
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(sdata.cStreamName.len());
                let sname = String::from_utf16_lossy(&sdata.cStreamName[..len]);
                let size = sdata.StreamSize.max(0) as u64;
                let is_default = sname.eq_ignore_ascii_case("::$DATA");
                let preview = if !is_default
                    && sname.to_lowercase().contains("zone.identifier")
                    && size > 0
                    && size <= 4096
                {
                    let ads_path = format!("{}{}", path.to_string_lossy(), sname);
                    fs::read_to_string(&ads_path)
                        .ok()
                        .map(|t| t.lines().take(6).collect::<Vec<_>>().join(" | "))
                } else {
                    None
                };
                streams.push(StreamInfo {
                    name: sname,
                    size,
                    is_default,
                    preview,
                });
                if streams.len() >= 64 {
                    break;
                }
                if unsafe { FindNextStreamW(sh, &mut sdata as *mut _ as *mut _) } == 0 {
                    break;
                }
            }
            unsafe {
                FindClose(sh);
            }
        }
    }

    // Optional elevated NTFS $MFT record internals.
    let mut mft_info: Option<MftFileInfo> = None;
    if use_mft
        && !volume_name.is_empty()
        && let Some(rec_num) = wm.file_id
        && let Ok(vol) = VolumeHandle::open(volume_name, sector_size)
        && let Ok(vdata) = vol.ntfs_data()
    {
        let rec_size = vdata.bytes_per_file_record_segment as usize;
        let cluster = vdata.bytes_per_cluster as u64;
        if (512..=65536).contains(&rec_size) && cluster > 0 {
            let rec0_off = (vdata.mft_start_lcn as u64).saturating_mul(cluster);
            let mut buf0 = vec![0u8; rec_size];
            if vol.read_exact_at(rec0_off, &mut buf0).is_ok() {
                let p0 = parse_record(&mut buf0, 0, true);
                let mut target_buf = vec![0u8; rec_size];
                let target_off = rec_num.saturating_mul(rec_size as u64);
                let mut read_ok = false;
                for r in &p0.data_runs {
                    let s = r.vcn.saturating_mul(cluster);
                    let e = s.saturating_add(r.len.saturating_mul(cluster));
                    if target_off >= s && target_off + rec_size as u64 <= e {
                        if let Some(lcn) = r.lcn {
                            let disk = lcn.saturating_mul(cluster).saturating_add(target_off - s);
                            if vol.read_exact_at(disk, &mut target_buf).is_ok() {
                                read_ok = true;
                            }
                        }
                        break;
                    }
                }
                if read_ok {
                    let pr = parse_record(&mut target_buf, rec_num, true);
                    if pr.valid && pr.in_use {
                        let sparse_extents =
                            pr.data_runs.iter().filter(|r| r.lcn.is_none()).count();
                        let extent_count = pr.data_runs.len();
                        let resident = pr.has_data && extent_count == 0 && pr.allocated == 0;
                        mft_info = Some(MftFileInfo {
                            record_num: rec_num,
                            sequence: pr.seq,
                            hard_links: pr.hard_links,
                            record_flags: pr.flags,
                            resident,
                            logical_bytes: pr.logical.max(logical_bytes),
                            allocated_bytes: pr.allocated,
                            extent_count,
                            sparse_extents,
                            fragmented: extent_count > 1,
                        });
                    }
                }
            }
        }
    }

    WindowsDetails {
        meta: wm,
        allocated,
        link_count,
        hard_links,
        hl_truncated,
        streams,
        canonical,
        mft: mft_info,
    }
}

/// Inspect a single file in depth. Strictly read-only.
pub fn inspect_file(path: &Path, opts: &InspectOptions) -> Result<FileReport, ScanError> {
    let norm = scan::normalize_path(path);
    let meta = fs::symlink_metadata(&norm)
        .map_err(|e| ScanError::Message(format!("cannot inspect '{}': {}", norm.display(), e)))?;
    let ft = meta.file_type();
    if ft.is_dir() {
        return Err(ScanError::Message(format!(
            "'{}' is a directory",
            norm.display()
        )));
    }

    let name = norm
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| norm.to_string_lossy().to_string());
    let parent = norm
        .parent()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();
    let extension = extension_of(&name);
    let is_symlink = ft.is_symlink();
    let symlink_target = if is_symlink {
        fs::read_link(&norm)
            .ok()
            .map(|p| p.to_string_lossy().to_string())
    } else {
        None
    };
    let symlink_broken = is_symlink && !norm.exists();

    let stats = portable::volume_stats(norm.parent().unwrap_or(&norm));
    let logical_bytes = if is_symlink { 0 } else { meta.len() };
    let created_unix = meta.created().ok().and_then(system_time_to_unix);
    let modified_unix = meta.modified().ok().and_then(system_time_to_unix);
    let accessed_unix = meta.accessed().ok().and_then(system_time_to_unix);
    let age_days = modified_unix.map(|m| ((format::now_unix() - m) / 86_400).max(0));

    let mut report = FileReport {
        path: scan::display_path(&norm),
        canonical_path: fs::canonicalize(&norm).ok().map(|p| {
            let s = p.to_string_lossy().to_string();
            s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
        }),
        name: name.clone(),
        parent,
        extension,
        file_type: if is_symlink {
            "symlink".to_string()
        } else if ft.is_file() {
            "file".to_string()
        } else {
            "special".to_string()
        },
        is_symlink,
        symlink_target,
        symlink_broken,
        logical_bytes,
        volume_name: stats.name.clone(),
        volume_filesystem: stats.filesystem.clone(),
        volume_total_bytes: stats.total_bytes,
        volume_free_bytes: stats.free_bytes,
        bytes_per_cluster: stats.bytes_per_cluster,
        created_unix,
        modified_unix,
        accessed_unix,
        age_days,
        hard_link_count: 1,
        ..Default::default()
    };

    #[cfg(windows)]
    {
        let wd = inspect_windows(
            &norm,
            &meta,
            logical_bytes,
            &stats.name,
            stats.bytes_per_sector,
            opts.use_mft,
        );
        let wm = wd.meta;
        let alloc_opt = wd.allocated;
        let link_count = wd.link_count;
        let hard_links = wd.hard_links;
        let hl_trunc = wd.hl_truncated;
        let streams = wd.streams;
        let canonical = wd.canonical;
        let mft = wd.mft;
        report.hard_link_count = link_count;
        report.hard_links = hard_links;
        report.hard_links_truncated = hl_trunc;
        if let Some(a) = alloc_opt {
            report.allocated_bytes = a;
            report.allocated_estimated = false;
        } else {
            let c = stats.bytes_per_cluster.max(512) as u64;
            report.allocated_bytes = if logical_bytes == 0 {
                0
            } else {
                logical_bytes.div_ceil(c) * c
            };
            report.allocated_estimated = true;
        }
        report.streams_total_extra_bytes = streams
            .iter()
            .filter(|s| !s.is_default)
            .map(|s| s.size)
            .sum();
        report.streams = streams;
        if canonical.is_some() {
            report.canonical_path = canonical;
        }
        if wm.is_hidden {
            report.storage_flags.push("hidden".into());
        }
        if wm.is_system {
            report.storage_flags.push("system".into());
        }
        if wm.is_readonly {
            report.storage_flags.push("readonly".into());
        }
        if wm.is_compressed {
            report.storage_flags.push("compressed".into());
        }
        if wm.is_encrypted {
            report.storage_flags.push("encrypted".into());
        }
        if wm.is_sparse {
            report.storage_flags.push("sparse".into());
        }
        if wm.is_reparse_point {
            report.storage_flags.push("reparse-point".into());
        }
        if wm.is_cloud_placeholder {
            report.storage_flags.push("cloud-placeholder".into());
            report.notes.push(
                "Cloud placeholder / offline file: logical size does not reflect local disk space used.".into(),
            );
        }
        if let Some(ref mf) = mft {
            if mf.resident {
                report.storage_flags.push("mft-resident".into());
            }
            if mf.fragmented {
                report.storage_flags.push("fragmented".into());
            }
        }
        report.windows = Some(wm);
        report.mft = mft;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let mode = meta.mode();
        let blocks = meta.blocks();
        report.allocated_bytes = if is_symlink {
            0
        } else {
            blocks.saturating_mul(512)
        };
        report.allocated_estimated = false;
        report.hard_link_count = meta.nlink();
        report.changed_unix = Some(meta.ctime());
        if ft.is_fifo() {
            report.file_type = "fifo".to_string();
        } else if ft.is_socket() {
            report.file_type = "socket".to_string();
        } else if ft.is_block_device() {
            report.file_type = "block-device".to_string();
        } else if ft.is_char_device() {
            report.file_type = "char-device".to_string();
        }
        let um = UnixMeta {
            inode: meta.ino(),
            device: meta.dev(),
            mode,
            permissions: unix_perms(mode),
            uid: meta.uid(),
            gid: meta.gid(),
            blksize: meta.blksize(),
            blocks,
            rdev: meta.rdev(),
            is_executable: mode & 0o111 != 0,
            is_setuid: mode & 0o4000 != 0,
            is_setgid: mode & 0o2000 != 0,
            is_sticky: mode & 0o1000 != 0,
        };
        if um.is_executable {
            report.storage_flags.push("executable".into());
        }
        if um.is_setuid {
            report.storage_flags.push("setuid".into());
        }
        if um.is_setgid {
            report.storage_flags.push("setgid".into());
        }
        if um.is_sticky {
            report.storage_flags.push("sticky".into());
        }
        if logical_bytes > 0 && report.allocated_bytes < logical_bytes {
            report.storage_flags.push("sparse".into());
        }
        report.xattrs = list_xattrs(&norm);
        report.unix = Some(um);
    }

    #[cfg(target_os = "macos")]
    {
        let mm = inspect_macos(&norm, &meta, &report.xattrs, opts);
        for label in &mm.bsd_flag_labels {
            if !report.storage_flags.iter().any(|f| f == label) {
                report.storage_flags.push(label.clone());
            }
        }
        if mm.compressed && !report.storage_flags.iter().any(|f| f == "compressed") {
            report.storage_flags.push("compressed".into());
        }
        if mm.dataless && !report.storage_flags.iter().any(|f| f == "dataless") {
            report.storage_flags.push("dataless".into());
        }
        if mm.dataless
            && !report
                .storage_flags
                .iter()
                .any(|f| f == "cloud-placeholder")
        {
            report.storage_flags.push("cloud-placeholder".into());
        }
        if mm.quarantine.is_some() && !report.storage_flags.iter().any(|f| f == "quarantined") {
            report.storage_flags.push("quarantined".into());
        }
        if mm.finder.flag_labels.iter().any(|l| l == "hidden")
            && !report.storage_flags.iter().any(|f| f == "hidden")
        {
            report.storage_flags.push("hidden".into());
        }
        report.macos = Some(mm);
    }

    #[cfg(not(any(windows, unix)))]
    {
        let c = stats.bytes_per_cluster.max(512) as u64;
        report.allocated_bytes = if logical_bytes == 0 {
            0
        } else {
            logical_bytes.div_ceil(c) * c
        };
        report.allocated_estimated = true;
    }

    let is_cloud_placeholder = report
        .windows
        .as_ref()
        .is_some_and(|w| w.is_cloud_placeholder)
        || report.macos.as_ref().is_some_and(|m| m.dataless);
    report.cluster_waste_bytes = report.allocated_bytes as i64 - report.logical_bytes as i64;
    if report.logical_bytes > 0
        && report.allocated_bytes > 0
        && report.allocated_bytes < report.logical_bytes
    {
        report.compression_ratio = Some(
            (report.allocated_bytes as f64 / report.logical_bytes as f64 * 100.0).round() / 100.0,
        );
        if !report.storage_flags.contains(&"sparse".to_string())
            && !report.storage_flags.contains(&"compressed".to_string())
            && !is_cloud_placeholder
        {
            report.notes.push(
                "Allocated size is smaller than logical size (sparse, compressed, or filesystem-deduplicated).".into(),
            );
        }
    }
    if report.hard_link_count > 1 {
        report.storage_flags.push("hard-linked".into());
        report.notes.push(format!(
            "Hard-linked ({} directory entries share the same data); removing one path does not free disk space until all links are removed.",
            report.hard_link_count
        ));
    }
    #[cfg(target_os = "macos")]
    if let Some(ref mm) = report.macos {
        if mm.dataless {
            report.notes.push(
                "Dataless (iCloud/File Provider) placeholder: content is not stored locally; reading it would trigger a download.".into(),
            );
        }
        if mm.compressed {
            report.notes.push(
                "macOS filesystem-compressed file (decmpfs/UF_COMPRESSED); allocated size is smaller than logical size.".into(),
            );
        }
    }
    #[cfg(not(target_os = "macos"))]
    if opts.codesign {
        report
            .warnings
            .push("--codesign is only available on macOS; skipped.".into());
    }
    if report.symlink_broken {
        report
            .warnings
            .push("Broken symbolic link (target does not exist).".into());
    }
    if report.path.len() > 260 {
        report.notes.push(format!(
            "Long path ({} characters, exceeds legacy 260-char MAX_PATH).",
            report.path.len()
        ));
    }
    if name.ends_with(' ') || name.ends_with('.') {
        report
            .warnings
            .push("Filename has a trailing space or dot, which can confuse some tools.".into());
    }

    report.content = inspect_content(
        &norm,
        &name,
        logical_bytes,
        is_symlink,
        is_cloud_placeholder,
        opts.hash,
    );
    if let Some(ref mismatch) = report.content.extension_mismatch {
        report.warnings.push(mismatch.clone());
    }
    if !report.streams.is_empty() && report.streams.iter().any(|s| !s.is_default) {
        report.notes.push(format!(
            "Contains {} NTFS alternate data stream(s) totaling {}.",
            report.streams.iter().filter(|s| !s.is_default).count(),
            human_size(report.streams_total_extra_bytes)
        ));
    }

    Ok(report)
}

/// Convert a `FileReport` into `diskx/v1` JSON.
pub fn file_report_json(r: &FileReport) -> Value {
    let binary_json = r.content.binary.as_ref().map(|b| {
        json!({
            "format": b.format,
            "arch": b.arch,
            "kind": b.kind,
            "subsystem": b.subsystem,
            "section_count": b.section_count,
            "compile_timestamp_unix": b.compile_timestamp_unix,
            "compile_timestamp": b.compile_timestamp,
            "high_entropy_warning": b.high_entropy_warning,
        })
    });
    let ai_model_json = r.content.ai_model.as_ref().map(|m| {
        json!({
            "format": m.format,
            "version": m.version,
            "architecture": m.architecture,
            "name": m.name,
            "size_label": m.size_label,
            "context_length": m.context_length,
            "block_count": m.block_count,
            "tensor_count": m.tensor_count,
            "metadata_count": m.metadata_count,
            "param_count_estimate": m.param_count_estimate,
            "dtypes": m.dtypes,
            "format_tag": m.format_tag,
        })
    });
    let archive_json = r.content.archive.as_ref().map(|a| {
        json!({
            "format": a.format,
            "entry_count": a.entry_count,
            "file_count": a.file_count,
            "compressed_bytes": a.compressed_bytes,
            "uncompressed_bytes": a.uncompressed_bytes,
            "compression_ratio": a.compression_ratio,
            "zip_bomb_warning": a.zip_bomb_warning,
            "top_entries": a.top_entries.iter().map(|e| json!({
                "name": e.name,
                "uncompressed_bytes": e.uncompressed_bytes,
                "compressed_bytes": e.compressed_bytes,
            })).collect::<Vec<_>>(),
        })
    });
    let sqlite_json = r.content.sqlite.as_ref().map(|s| {
        json!({
            "page_size": s.page_size,
            "page_count": s.page_count,
            "freelist_pages": s.freelist_pages,
            "wasted_bytes": s.wasted_bytes,
            "wasted_percent": s.wasted_percent,
            "schema_version": s.schema_version,
            "user_version": s.user_version,
            "encoding": s.encoding,
        })
    });
    let macos_json = r.macos.as_ref().map(|m| {
        let quarantine_json = m.quarantine.as_ref().map(|q| {
            json!({
                "flags": q.flags,
                "flags_hex": q.flags_hex,
                "timestamp_unix": q.timestamp_unix,
                "timestamp": q.timestamp,
                "agent": q.agent,
                "uuid": q.uuid,
                "raw": q.raw,
            })
        });
        let tags_json: Vec<Value> = m
            .finder
            .tags
            .iter()
            .map(|t| {
                json!({
                    "name": t.name,
                    "color": t.color,
                    "color_name": t.color_name,
                })
            })
            .collect();
        let codesign_json = m.codesign.as_ref().map(|c| {
            json!({
                "signed": c.signed,
                "identifier": c.identifier,
                "format": c.format,
                "flags": c.flags,
                "hardened_runtime": c.hardened_runtime,
                "ad_hoc": c.ad_hoc,
                "team_id": c.team_id,
                "authorities": c.authorities,
                "timestamp": c.timestamp,
                "notarized": c.notarized,
                "gatekeeper_accepted": c.gatekeeper_accepted,
                "gatekeeper_source": c.gatekeeper_source,
                "error": c.error,
            })
        });
        json!({
            "bsd_flags": m.bsd_flags,
            "bsd_flags_hex": format!("0x{:08x}", m.bsd_flags),
            "bsd_flag_labels": m.bsd_flag_labels,
            "compressed": m.compressed,
            "dataless": m.dataless,
            "where_froms": m.where_froms,
            "quarantine": quarantine_json,
            "finder": {
                "tags": tags_json,
                "comment": m.finder.comment,
                "type": m.finder.file_type,
                "creator": m.finder.creator,
                "flags": m.finder.flags,
                "flag_labels": m.finder.flag_labels,
            },
            "codesign": codesign_json,
        })
    });
    json!({
        "schema": crate::output::SCHEMA,
        "command": "file",
        "path": r.path,
        "canonical_path": r.canonical_path,
        "name": r.name,
        "parent": r.parent,
        "extension": r.extension,
        "type": r.file_type,
        "symlink": {
            "is_symlink": r.is_symlink,
            "target": r.symlink_target,
            "broken": r.symlink_broken,
        },
        "sizes": {
            "logical_bytes": r.logical_bytes,
            "allocated_bytes": r.allocated_bytes,
            "allocated_estimated": r.allocated_estimated,
            "cluster_waste_bytes": r.cluster_waste_bytes,
            "allocated_to_logical_ratio": r.compression_ratio,
            "streams_extra_bytes": r.streams_total_extra_bytes,
        },
        "links": {
            "hard_link_count": r.hard_link_count,
            "paths": r.hard_links,
            "truncated": r.hard_links_truncated,
        },
        "timestamps": {
            "created": r.created_unix.map(format::format_unix_date),
            "created_unix": r.created_unix,
            "modified": r.modified_unix.map(format::format_unix_date),
            "modified_unix": r.modified_unix,
            "accessed": r.accessed_unix.map(format::format_unix_date),
            "accessed_unix": r.accessed_unix,
            "changed": r.changed_unix.map(format::format_unix_date),
            "changed_unix": r.changed_unix,
            "age_days": r.age_days,
        },
        "volume": {
            "name": r.volume_name,
            "filesystem": r.volume_filesystem,
            "total_bytes": r.volume_total_bytes,
            "free_bytes": r.volume_free_bytes,
            "bytes_per_cluster": r.bytes_per_cluster,
        },
        "content": {
            "detected_type": r.content.detected_type,
            "category": r.content.category,
            "magic_hex": r.content.magic_hex,
            "is_text": r.content.is_text,
            "encoding": r.content.encoding,
            "line_endings": r.content.line_endings,
            "sample_lines": r.content.sample_lines,
            "extension_mismatch": r.content.extension_mismatch,
            "blake3": r.content.blake3,
            "sha256": r.content.sha256,
            "virustotal_url": r.content.virustotal_url,
            "entropy": r.content.entropy,
            "entropy_label": r.content.entropy_label,
            "binary": binary_json,
            "ai_model": ai_model_json,
            "archive": archive_json,
            "sqlite": sqlite_json,
            "hash_skipped_reason": r.content.hash_skipped_reason,
        },
        "streams": r.streams.iter().map(|s| json!({
            "name": s.name,
            "size_bytes": s.size,
            "is_default": s.is_default,
            "preview": s.preview,
        })).collect::<Vec<_>>(),
        "xattrs": r.xattrs.iter().map(|x| json!({
            "name": x.name,
            "size_bytes": x.size,
        })).collect::<Vec<_>>(),
        "windows": r.windows.as_ref().map(|w| json!({
            "file_id": w.file_id,
            "volume_serial": w.volume_serial.map(|s| format!("{:08X}", s)),
            "attributes": w.attributes,
            "attributes_label": w.attributes_label,
            "hidden": w.is_hidden,
            "system": w.is_system,
            "readonly": w.is_readonly,
            "archive": w.is_archive,
            "compressed": w.is_compressed,
            "encrypted": w.is_encrypted,
            "sparse": w.is_sparse,
            "reparse_point": w.is_reparse_point,
            "cloud_placeholder": w.is_cloud_placeholder,
            "offline": w.is_offline,
            "pinned": w.is_pinned,
            "unpinned": w.is_unpinned,
        })),
        "unix": r.unix.as_ref().map(|u| json!({
            "inode": u.inode,
            "device": u.device,
            "mode_octal": format!("{:o}", u.mode),
            "permissions": u.permissions,
            "uid": u.uid,
            "gid": u.gid,
            "blksize": u.blksize,
            "blocks": u.blocks,
            "rdev": u.rdev,
            "executable": u.is_executable,
            "setuid": u.is_setuid,
            "setgid": u.is_setgid,
            "sticky": u.is_sticky,
        })),
        "macos": macos_json,
        "mft": r.mft.as_ref().map(|m| json!({
            "record_number": m.record_num,
            "sequence": m.sequence,
            "hard_links": m.hard_links,
            "record_flags": m.record_flags,
            "resident": m.resident,
            "logical_bytes": m.logical_bytes,
            "allocated_bytes": m.allocated_bytes,
            "extent_count": m.extent_count,
            "sparse_extents": m.sparse_extents,
            "fragmented": m.fragmented,
        })),
        "storage_flags": r.storage_flags,
        "notes": r.notes,
        "warnings": r.warnings,
    })
}

/// Print a human-readable single-file inspection report.
pub fn print_file_report(r: &FileReport, pal: &Palette) {
    let w = format::term_width();
    println!();
    println!("  {}", pal.header("DiskX  ·  FILE INSPECTION"));
    println!("  {}", pal.gray(&"─".repeat(w.saturating_sub(4))));
    let kv = |k: &str, v: String| println!("  {}  {}", pal.gray(&format::pad(k, 17, false)), v);

    kv("Path", pal.bold(&r.path));
    if let Some(ref c) = r.canonical_path
        && c != &r.path
    {
        kv("Canonical", c.clone());
    }
    let type_str = if r.is_symlink {
        format!(
            "symlink → {}{}",
            r.symlink_target.as_deref().unwrap_or("?"),
            if r.symlink_broken { " (BROKEN)" } else { "" }
        )
    } else {
        r.file_type.clone()
    };
    kv("Type", type_str);
    kv(
        "Content",
        format!(
            "{}  {}",
            pal.cyan(&r.content.detected_type),
            pal.gray(&format!("[{}]", r.content.category))
        ),
    );
    if !r.content.magic_hex.is_empty() {
        kv("Magic bytes", pal.gray(&r.content.magic_hex));
    }
    if r.content.is_text {
        let mut tparts = Vec::new();
        if let Some(ref enc) = r.content.encoding {
            tparts.push(enc.clone());
        }
        if let Some(ref le) = r.content.line_endings {
            tparts.push(le.clone());
        }
        if let Some(lines) = r.content.sample_lines {
            tparts.push(format!("{} lines in sample", human_count(lines)));
        }
        if !tparts.is_empty() {
            kv("Text", tparts.join("  ·  "));
        }
    }
    if let Some(ref h) = r.content.blake3 {
        kv("BLAKE3", h.clone());
    } else if let Some(ref reason) = r.content.hash_skipped_reason {
        kv("BLAKE3", pal.gray(&format!("({})", reason)));
    }
    if let Some(ref s) = r.content.sha256 {
        kv("SHA-256", s.clone());
    }
    if let Some(ref url) = r.content.virustotal_url {
        kv("VirusTotal", pal.cyan(url));
    }
    if let (Some(ent), Some(lbl)) = (r.content.entropy, &r.content.entropy_label) {
        let ent_s = format!("{:.2} / 8.00  ·  {}", ent, lbl);
        kv(
            "Entropy",
            if ent >= 7.5 {
                pal.yellow(&ent_s)
            } else {
                ent_s
            },
        );
    }
    if let Some(ref b) = r.content.binary {
        let mut parts = vec![b.format.clone(), b.arch.clone(), b.kind.clone()];
        if let Some(ref ss) = b.subsystem {
            parts.push(ss.clone());
        }
        if let Some(sc) = b.section_count {
            parts.push(format!("{} sections", sc));
        }
        if let Some(ref ts) = b.compile_timestamp {
            parts.push(format!("built {} UTC", ts));
        }
        if b.high_entropy_warning {
            parts.push("high entropy (possibly packed/encrypted)".into());
        }
        kv("Executable", parts.join("  ·  "));
    }
    if let Some(ref m) = r.content.ai_model {
        let mut parts = vec![m.format.clone()];
        if let Some(v) = m.version {
            parts.push(format!("v{}", v));
        }
        if let Some(ref arch) = m.architecture {
            parts.push(arch.clone());
        }
        if let Some(ref nm) = m.name {
            parts.push(nm.clone());
        }
        if let Some(p) = m.param_count_estimate {
            parts.push(format!("~{} params", crate::peek::human_params(p)));
        }
        if let Some(tc) = m.tensor_count {
            parts.push(format!("{} tensors", human_count(tc)));
        }
        if let Some(ctx) = m.context_length {
            parts.push(format!("ctx {}", human_count(ctx)));
        }
        if !m.dtypes.is_empty() {
            let dt: Vec<String> = m
                .dtypes
                .iter()
                .map(|(k, v)| format!("{}:{}", k, v))
                .collect();
            parts.push(dt.join(", "));
        }
        kv("AI Model", pal.cyan(&parts.join("  ·  ")));
    }
    if let Some(ref a) = r.content.archive {
        let mut parts = vec![
            format!(
                "{} files ({} entries)",
                human_count(a.file_count),
                human_count(a.entry_count)
            ),
            format!(
                "{} -> {}",
                human_size(a.compressed_bytes),
                human_size(a.uncompressed_bytes)
            ),
        ];
        if let Some(ratio) = a.compression_ratio {
            parts.push(format!("{:.2}x ratio", ratio));
        }
        if a.zip_bomb_warning {
            parts.push("ZIP BOMB WARNING (extreme expansion ratio)".into());
        }
        kv(
            "Archive",
            if a.zip_bomb_warning {
                pal.yellow(&parts.join("  ·  "))
            } else {
                parts.join("  ·  ")
            },
        );
        for e in &a.top_entries {
            println!(
                "    {}  {}",
                pal.gray(&format::pad(&human_size(e.uncompressed_bytes), 10, true)),
                format::truncate(&e.name, 72)
            );
        }
    }
    if let Some(ref s) = r.content.sqlite {
        let msg = format!(
            "page {} B · {} pages · {} free ({:.1}% wasted, {}) · {}",
            s.page_size,
            human_count(s.page_count),
            human_count(s.freelist_pages),
            s.wasted_percent,
            human_size(s.wasted_bytes),
            s.encoding
        );
        kv(
            "SQLite",
            if s.wasted_percent >= 25.0 {
                pal.yellow(&msg)
            } else {
                msg
            },
        );
    }

    let est = if r.allocated_estimated {
        pal.yellow(" (estimated)")
    } else {
        String::new()
    };
    let ratio = r
        .compression_ratio
        .map(|v| format!("  ·  {:.0}% of logical", v * 100.0))
        .unwrap_or_default();
    kv(
        "Logical size",
        format!(
            "{}  {}",
            pal.green(&human_size(r.logical_bytes)),
            pal.gray(&format!("({} bytes)", human_count(r.logical_bytes)))
        ),
    );
    kv(
        "Allocated",
        format!(
            "{}{}{}{}",
            pal.green(&human_size(r.allocated_bytes)),
            pal.gray(&format!(" ({} bytes)", human_count(r.allocated_bytes))),
            est,
            ratio
        ),
    );
    if !r.storage_flags.is_empty() {
        kv("Flags", pal.yellow(&r.storage_flags.join(", ")));
    }

    if let Some(m) = r.modified_unix {
        let age = r
            .age_days
            .map(|d| format!("  ({}d ago)", d))
            .unwrap_or_default();
        kv(
            "Modified (UTC)",
            format!("{}{}", format::format_unix_date(m), age),
        );
    }
    if let Some(c) = r.created_unix {
        kv("Created (UTC)", format::format_unix_date(c));
    }
    if let Some(a) = r.accessed_unix {
        kv("Accessed (UTC)", format::format_unix_date(a));
    }
    if let Some(ch) = r.changed_unix {
        kv("Changed (UTC)", format::format_unix_date(ch));
    }

    if !r.volume_name.is_empty() || !r.volume_filesystem.is_empty() {
        kv(
            "Volume",
            format!(
                "{}  {}  ·  {} bytes/cluster",
                pal.bold(&r.volume_name),
                r.volume_filesystem,
                r.bytes_per_cluster
            ),
        );
    }

    if let Some(ref wm) = r.windows {
        if let Some(fid) = wm.file_id {
            let ser = wm
                .volume_serial
                .map(|s| format!("  ·  serial {:08X}", s))
                .unwrap_or_default();
            kv("File ID", format!("{}{}", fid, ser));
        }
        kv(
            "Attributes",
            format!("{}  (0x{:X})", wm.attributes_label, wm.attributes),
        );
    }
    if let Some(ref um) = r.unix {
        kv(
            "Permissions",
            format!(
                "{}  ({:o})  ·  uid {}  gid {}",
                um.permissions,
                um.mode & 0o7777,
                um.uid,
                um.gid
            ),
        );
        kv(
            "Inode / Dev",
            format!(
                "inode {}  ·  dev {}  ·  {} blocks ({}B)",
                um.inode, um.device, um.blocks, um.blksize
            ),
        );
    }
    if let Some(ref mm) = r.macos {
        if mm.bsd_flags != 0 || !mm.bsd_flag_labels.is_empty() {
            let labels = if mm.bsd_flag_labels.is_empty() {
                "(none)".to_string()
            } else {
                mm.bsd_flag_labels.join(", ")
            };
            kv("BSD flags", format!("{}  (0x{:X})", labels, mm.bsd_flags));
        }
        if !mm.where_froms.is_empty() {
            kv("Downloaded from", pal.cyan(&mm.where_froms[0]));
            for url in mm.where_froms.iter().skip(1) {
                println!("    {} {}", pal.gray("•"), url);
            }
        }
        if let Some(ref q) = mm.quarantine {
            let mut parts = Vec::new();
            if let Some(ref hex) = q.flags_hex {
                parts.push(format!("flags {}", hex));
            }
            if let Some(ref ts) = q.timestamp {
                parts.push(format!("since {}", ts));
            }
            if let Some(ref agent) = q.agent {
                parts.push(format!("agent {}", agent));
            }
            if let Some(ref uuid) = q.uuid {
                parts.push(format!("id {}", uuid));
            }
            let text = if parts.is_empty() {
                q.raw.clone().unwrap_or_default()
            } else {
                parts.join("  ·  ")
            };
            kv("Quarantine", pal.yellow(&text));
        }
        if !mm.finder.tags.is_empty() {
            let tags: Vec<String> = mm
                .finder
                .tags
                .iter()
                .map(|t| match t.color_name {
                    Some(color) => format!("{} ({})", t.name, color),
                    None => t.name.clone(),
                })
                .collect();
            kv("Finder tags", tags.join(", "));
        }
        if let Some(ref comment) = mm.finder.comment {
            kv("Finder comment", comment.clone());
        }
        if mm.finder.file_type.is_some() || mm.finder.creator.is_some() || mm.finder.flags.is_some()
        {
            let mut parts = Vec::new();
            if let Some(ref ft) = mm.finder.file_type {
                parts.push(format!("type {}", ft));
            }
            if let Some(ref cr) = mm.finder.creator {
                parts.push(format!("creator {}", cr));
            }
            if let Some(flags) = mm.finder.flags {
                let lbl = if mm.finder.flag_labels.is_empty() {
                    format!("0x{:04X}", flags)
                } else {
                    format!("0x{:04X} ({})", flags, mm.finder.flag_labels.join(", "))
                };
                parts.push(format!("flags {}", lbl));
            }
            kv("Finder info", parts.join("  ·  "));
        }
        if let Some(ref cs) = mm.codesign {
            let mut parts = vec![if cs.signed {
                "signed".to_string()
            } else {
                "unsigned".to_string()
            }];
            if let Some(ref id) = cs.identifier {
                parts.push(format!("id {}", id));
            }
            if let Some(ref team) = cs.team_id {
                parts.push(format!("team {}", team));
            }
            if cs.hardened_runtime {
                parts.push("hardened runtime".into());
            }
            if cs.ad_hoc {
                parts.push("ad-hoc".into());
            }
            if let Some(ref fmt) = cs.format {
                parts.push(fmt.clone());
            }
            let line = parts.join("  ·  ");
            kv(
                "Code signature",
                if cs.signed {
                    pal.green(&line)
                } else {
                    pal.yellow(&line)
                },
            );
            if let Some(ref src) = cs.gatekeeper_source {
                let notar = match cs.notarized {
                    Some(true) => "notarized",
                    Some(false) => "not notarized",
                    None => "notarization unknown",
                };
                kv("Gatekeeper", format!("{}  ·  {}", src, notar));
            } else if let Some(accepted) = cs.gatekeeper_accepted {
                kv(
                    "Gatekeeper",
                    if accepted {
                        "accepted".to_string()
                    } else {
                        "not accepted".to_string()
                    },
                );
            }
            if let Some(ref err) = cs.error {
                kv("Codesign note", pal.gray(err));
            }
            for authority in &cs.authorities {
                println!("    {} {}", pal.gray("•"), authority);
            }
        }
    }
    if let Some(ref mf) = r.mft {
        let layout = if mf.resident {
            "resident (inline inside MFT record)".to_string()
        } else {
            format!(
                "{} extent(s){}{}",
                mf.extent_count,
                if mf.sparse_extents > 0 {
                    format!(", {} sparse", mf.sparse_extents)
                } else {
                    String::new()
                },
                if mf.fragmented { " (fragmented)" } else { "" }
            )
        };
        kv(
            "NTFS MFT",
            format!(
                "record #{} (seq {})  ·  {}",
                mf.record_num, mf.sequence, layout
            ),
        );
    }

    if r.hard_link_count > 1 || !r.hard_links.is_empty() {
        kv(
            "Hard links",
            format!(
                "{}{}",
                r.hard_link_count,
                if r.hard_links_truncated {
                    " (first 64 shown)"
                } else {
                    ""
                }
            ),
        );
        for hl in &r.hard_links {
            println!("    {} {}", pal.gray("•"), hl);
        }
    }

    let extra_streams: Vec<&StreamInfo> = r.streams.iter().filter(|s| !s.is_default).collect();
    if !extra_streams.is_empty() {
        kv(
            "Alt streams",
            format!(
                "{} extra ({} total)",
                extra_streams.len(),
                human_size(r.streams_total_extra_bytes)
            ),
        );
        for s in extra_streams {
            println!("    {} {}  ({})", pal.gray("•"), s.name, human_size(s.size));
            if let Some(ref prev) = s.preview {
                println!("      {}", pal.gray(prev));
            }
        }
    }

    if !r.xattrs.is_empty() {
        kv("Extended attrs", format!("{} attribute(s)", r.xattrs.len()));
        for x in &r.xattrs {
            println!("    {} {}  ({} B)", pal.gray("•"), x.name, x.size);
        }
    }

    for n in &r.notes {
        println!("  {} {}", pal.cyan("i"), n);
    }
    for warn in &r.warnings {
        println!("  {} {}", pal.yellow("!"), pal.yellow(warn));
    }
    println!();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_macos_quarantine_and_finder_metadata() {
        let q = parse_quarantine_bytes(b"0081;652f3f2c;Safari;1234-5678\n");
        assert_eq!(q.flags, Some(0x0081));
        assert_eq!(q.flags_hex.as_deref(), Some("0x0081"));
        assert_eq!(q.timestamp_unix, Some(0x652f_3f2c));
        assert!(q.timestamp.is_some());
        assert_eq!(q.agent.as_deref(), Some("Safari"));
        assert_eq!(q.uuid.as_deref(), Some("1234-5678"));

        let tag = parse_finder_tag("Work\n4");
        assert_eq!(tag.name, "Work");
        assert_eq!(tag.color, Some(4));
        assert_eq!(tag.color_name, Some("blue"));
        let plain = parse_finder_tag("Urgent");
        assert_eq!(plain.name, "Urgent");
        assert_eq!(plain.color, None);

        assert_eq!(fourcc(b"ZIP ").as_deref(), Some("ZIP "));
        assert_eq!(fourcc(&[0, 0, 0, 0]), None);
        assert_eq!(
            fourcc(&[0x01, 0x02, 0x03, 0x04]).as_deref(),
            Some("0x01020304")
        );
        let labels = finder_flag_labels(0x0400 | 0x4000);
        assert!(labels.contains(&"custom-icon".to_string()));
        assert!(labels.contains(&"hidden".to_string()));
    }

    #[test]
    fn parses_codesign_and_gatekeeper_output() {
        let mut cs = CodeSignInfo {
            signed: true,
            ..Default::default()
        };
        parse_codesign_output(
            "Identifier=com.example.tool\nFormat=Mach-O thin (arm64)\n\
             CodeDirectory v=20500 size=400 flags=0x10002(adhoc,runtime) hashes=5+7\n\
             Authority=Developer ID Application: Example Corp (TEAM123)\n\
             Timestamp=1 Jan 2026 at 00:00:00\nTeamIdentifier=TEAM123\n",
            &mut cs,
        );
        assert_eq!(cs.identifier.as_deref(), Some("com.example.tool"));
        assert_eq!(cs.format.as_deref(), Some("Mach-O thin (arm64)"));
        assert_eq!(cs.team_id.as_deref(), Some("TEAM123"));
        assert!(cs.hardened_runtime);
        assert!(cs.ad_hoc);
        assert_eq!(cs.authorities.len(), 1);
        assert_eq!(cs.timestamp.as_deref(), Some("1 Jan 2026 at 00:00:00"));

        let mut accepted = CodeSignInfo::default();
        parse_spctl_output("accepted\nsource=Notarized Developer ID\n", &mut accepted);
        assert_eq!(accepted.notarized, Some(true));
        assert_eq!(
            accepted.gatekeeper_source.as_deref(),
            Some("Notarized Developer ID")
        );

        let mut rejected = CodeSignInfo::default();
        parse_spctl_output("rejected\nsource=Unnotarized Developer ID\n", &mut rejected);
        assert_eq!(rejected.notarized, Some(false));
    }
}
