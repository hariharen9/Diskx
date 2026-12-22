//! Zero-dependency, read-only header peeking & Shannon entropy analysis for `diskx file`.
//!
//! All parsers are strictly bounds-checked and run purely on in-memory header bytes
//! (with bounded reads for GGUF / Safetensors headers only when magic matches):
//! - **Shannon entropy** (`0.00–8.00` bits/byte) on the 64 KB sample already read
//! - **Executable headers**: Windows PE (`PE32`/`PE32+`), Linux ELF (`ELF32`/`ELF64`),
//!   and macOS Mach-O (`32`/`64`/Fat)
//! - **AI model headers**: `.gguf` and `.safetensors` (detected by content, even if renamed)

use crate::format;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

const MAX_SAFETENSORS_HEADER: u64 = 16 * 1024 * 1024;
const MAX_GGUF_READ: usize = 512 * 1024;

#[derive(Clone, Debug, Default)]
pub struct BinaryInfo {
    pub format: String,
    pub arch: String,
    pub kind: String,
    pub subsystem: Option<String>,
    pub section_count: Option<u32>,
    pub compile_timestamp_unix: Option<i64>,
    pub compile_timestamp: Option<String>,
    pub high_entropy_warning: bool,
}

#[derive(Clone, Debug, Default)]
pub struct ArchiveEntry {
    pub name: String,
    pub uncompressed_bytes: u64,
    pub compressed_bytes: u64,
}

#[derive(Clone, Debug, Default)]
pub struct ArchiveInfo {
    pub format: String,
    pub entry_count: u64,
    pub file_count: u64,
    pub compressed_bytes: u64,
    pub uncompressed_bytes: u64,
    pub compression_ratio: Option<f64>,
    pub zip_bomb_warning: bool,
    pub top_entries: Vec<ArchiveEntry>,
}

#[derive(Clone, Debug, Default)]
pub struct SqliteInfo {
    pub page_size: u32,
    pub page_count: u64,
    pub freelist_pages: u64,
    pub wasted_bytes: u64,
    pub wasted_percent: f64,
    pub schema_version: u32,
    pub user_version: u32,
    pub encoding: String,
}

#[derive(Clone, Debug, Default)]
pub struct AiModelInfo {
    pub format: String,
    pub version: Option<u32>,
    pub architecture: Option<String>,
    pub name: Option<String>,
    pub size_label: Option<String>,
    pub context_length: Option<u64>,
    pub block_count: Option<u64>,
    pub tensor_count: Option<u64>,
    pub metadata_count: Option<u64>,
    pub param_count_estimate: Option<u64>,
    pub dtypes: BTreeMap<String, u64>,
    pub format_tag: Option<String>,
}

/// Compute Shannon entropy (bits per byte, `0.00..=8.00`) and a concise label.
pub fn shannon_entropy(data: &[u8]) -> Option<(f64, &'static str)> {
    if data.is_empty() {
        return None;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut h = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            h -= p * p.log2();
        }
    }
    let h = (h * 100.0).round() / 100.0;
    let label = if h < 2.0 {
        "very low (sparse / repetitive)"
    } else if h < 4.5 {
        "low (plain text / structured)"
    } else if h < 7.0 {
        "moderate (code / normal binary)"
    } else if h < 7.5 {
        "high (compressed / encrypted)"
    } else {
        "very high (packed / encrypted / random)"
    };
    Some((h, label))
}

#[inline]
fn u16_le(b: &[u8], o: usize) -> Option<u16> {
    let s = b.get(o..o + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}
#[inline]
fn u16_be(b: &[u8], o: usize) -> Option<u16> {
    let s = b.get(o..o + 2)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}
#[inline]
fn u32_le(b: &[u8], o: usize) -> Option<u32> {
    let s = b.get(o..o + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
#[inline]
fn u32_be(b: &[u8], o: usize) -> Option<u32> {
    let s = b.get(o..o + 4)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}
#[inline]
fn u64_le(b: &[u8], o: usize) -> Option<u64> {
    let s = b.get(o..o + 8)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

/// Inspect PE / ELF / Mach-O executable headers purely from bytes in `sample`.
pub fn peek_binary(sample: &[u8], entropy: Option<f64>) -> Option<BinaryInfo> {
    let high_ent = entropy.is_some_and(|e| e >= 7.2);
    if sample.starts_with(b"MZ") {
        return peek_pe(sample, high_ent);
    }
    if sample.starts_with(b"\x7fELF") {
        return peek_elf(sample, high_ent);
    }
    if sample.len() >= 4 {
        let m_le = u32_le(sample, 0).unwrap_or(0);
        let m_be = u32_be(sample, 0).unwrap_or(0);
        if matches!(m_le, 0xFEED_FACE | 0xFEED_FACF) || matches!(m_be, 0xFEED_FACE | 0xFEED_FACF) {
            return peek_macho(sample, high_ent);
        }
        if m_be == 0xCAFE_BABE && sample.len() >= 8 {
            let nfat = u32_be(sample, 4).unwrap_or(0);
            if nfat > 0 && nfat <= 16 {
                return Some(BinaryInfo {
                    format: "Mach-O Universal (Fat)".into(),
                    arch: format!("{} arch(s)", nfat),
                    kind: "universal binary".into(),
                    subsystem: None,
                    section_count: None,
                    compile_timestamp_unix: None,
                    compile_timestamp: None,
                    high_entropy_warning: high_ent,
                });
            }
        }
    }
    None
}

fn peek_pe(b: &[u8], high_ent: bool) -> Option<BinaryInfo> {
    let pe_off = u32_le(b, 0x3C)? as usize;
    if b.get(pe_off..pe_off + 4)? != b"PE\0\0" {
        return None;
    }
    let coff = pe_off + 4;
    let machine = u16_le(b, coff)?;
    let sections = u16_le(b, coff + 2)? as u32;
    let ts = u32_le(b, coff + 4)? as i64;
    let opt_size = u16_le(b, coff + 16)? as usize;
    let chars = u16_le(b, coff + 18)?;

    let arch = match machine {
        0x8664 => "x86_64",
        0x014C => "x86",
        0xAA64 => "ARM64",
        0x01C0 | 0x01C4 => "ARM",
        0x0200 => "IA-64",
        _ => "unknown",
    };
    let kind = if chars & 0x2000 != 0 {
        "DLL"
    } else if chars & 0x0002 != 0 {
        "EXE"
    } else {
        "COFF/PE"
    };

    let opt = coff + 20;
    let mut format = "PE".to_string();
    let mut subsystem = None;
    if opt_size >= 2 {
        let magic = u16_le(b, opt).unwrap_or(0);
        format = match magic {
            0x020B => "PE32+".into(),
            0x010B => "PE32".into(),
            _ => "PE".into(),
        };
        if opt_size >= 70 {
            if let Some(ss) = u16_le(b, opt + 68) {
                subsystem = Some(
                    match ss {
                        1 => "Native / Driver",
                        2 => "Windows GUI",
                        3 => "Windows Console",
                        7 => "POSIX Console",
                        9 => "Windows CE GUI",
                        10 => "EFI Application",
                        11 => "EFI Boot Driver",
                        12 => "EFI Runtime Driver",
                        16 => "Windows Boot App",
                        _ => "Other",
                    }
                    .to_string(),
                );
            }
        }
    }

    let (compile_timestamp_unix, compile_timestamp) = if ts > 0 && ts < 4_102_444_800 {
        (Some(ts), Some(format::format_unix_date(ts)))
    } else {
        (None, None)
    };

    Some(BinaryInfo {
        format,
        arch: arch.into(),
        kind: kind.into(),
        subsystem,
        section_count: Some(sections),
        compile_timestamp_unix,
        compile_timestamp,
        high_entropy_warning: high_ent,
    })
}

fn peek_elf(b: &[u8], high_ent: bool) -> Option<BinaryInfo> {
    if b.len() < 52 {
        return None;
    }
    let class = b[4];
    let data = b[5];
    let format = match class {
        1 => "ELF32",
        2 => "ELF64",
        _ => return None,
    };
    let le = match data {
        1 => true,
        2 => false,
        _ => return None,
    };
    let rd16 = |o: usize| if le { u16_le(b, o) } else { u16_be(b, o) };
    let e_type = rd16(16)?;
    let e_machine = rd16(18)?;
    let e_shnum = if class == 2 {
        rd16(60).map(|v| v as u32)
    } else {
        rd16(48).map(|v| v as u32)
    };

    let arch = match e_machine {
        0x3E => "x86_64",
        0x03 => "x86",
        0xB7 => "ARM64",
        0x28 => "ARM",
        0xF3 => "RISC-V",
        0x08 => "MIPS",
        0x14 | 0x15 => "PowerPC",
        _ => "unknown",
    };
    let kind = match e_type {
        1 => "relocatable object",
        2 => "executable",
        3 => "shared object / PIE",
        4 => "core dump",
        _ => "ELF binary",
    };

    Some(BinaryInfo {
        format: format!("{}{}", format, if le { " (LE)" } else { " (BE)" }),
        arch: arch.into(),
        kind: kind.into(),
        subsystem: None,
        section_count: e_shnum,
        compile_timestamp_unix: None,
        compile_timestamp: None,
        high_entropy_warning: high_ent,
    })
}

fn peek_macho(b: &[u8], high_ent: bool) -> Option<BinaryInfo> {
    if b.len() < 28 {
        return None;
    }
    let m_le = u32_le(b, 0)?;
    let (is_64, le) = match m_le {
        0xFEED_FACE => (false, true),
        0xFEED_FACF => (true, true),
        0xCEFA_EDFE => (false, false),
        0xCFFA_EDFE => (true, false),
        _ => return None,
    };
    let rd32 = |o: usize| if le { u32_le(b, o) } else { u32_be(b, o) };
    let cputype = rd32(4)?;
    let filetype = rd32(12)?;
    let ncmds = rd32(16)?;

    let arch = match cputype {
        0x0100_0007 => "x86_64",
        0x0000_0007 => "x86",
        0x0100_000C => "ARM64",
        0x0000_000C => "ARM",
        _ => "unknown",
    };
    let kind = match filetype {
        1 => "object",
        2 => "executable",
        6 => "dylib",
        8 => "bundle",
        _ => "Mach-O",
    };

    Some(BinaryInfo {
        format: if is_64 { "Mach-O 64" } else { "Mach-O 32" }.into(),
        arch: arch.into(),
        kind: kind.into(),
        subsystem: None,
        section_count: Some(ncmds),
        compile_timestamp_unix: None,
        compile_timestamp: None,
        high_entropy_warning: high_ent,
    })
}

/// Detect and parse `.gguf` or `.safetensors` headers even if the file was renamed.
pub fn peek_ai_model(f: &mut File, sample: &[u8], logical_bytes: u64) -> Option<AiModelInfo> {
    if sample.starts_with(b"GGUF") {
        let mut buf = sample.to_vec();
        if logical_bytes > buf.len() as u64 && buf.len() < MAX_GGUF_READ {
            let want = (MAX_GGUF_READ - buf.len()).min((logical_bytes - buf.len() as u64) as usize);
            let mut extra = vec![0u8; want];
            if f.seek(SeekFrom::Start(buf.len() as u64)).is_ok() {
                if let Ok(n) = f.read(&mut extra) {
                    extra.truncate(n);
                    buf.extend_from_slice(&extra);
                }
            }
        }
        return parse_gguf_header(&buf);
    }

    // Safetensors: 8-byte LE header length followed immediately by a JSON object starting with `{"`
    if sample.len() >= 10 {
        let hdr_len = u64_le(sample, 0).unwrap_or(0);
        if (2..=MAX_SAFETENSORS_HEADER).contains(&hdr_len)
            && hdr_len <= logical_bytes.saturating_sub(8)
            && sample[8] == b'{'
            && (sample[9] == b'"' || sample[9] == b'}' || sample[9].is_ascii_whitespace())
        {
            let total = hdr_len as usize;
            let json_bytes = if sample.len() >= 8 + total {
                sample[8..8 + total].to_vec()
            } else {
                let mut buf = vec![0u8; total];
                if f.seek(SeekFrom::Start(8)).is_err() || f.read_exact(&mut buf).is_err() {
                    return None;
                }
                buf
            };
            return parse_safetensors_header(&json_bytes);
        }
    }

    None
}

/// Parse a GGUF header (v1–v3) from raw bytes.
pub fn parse_gguf_header(buf: &[u8]) -> Option<AiModelInfo> {
    if buf.len() < 24 || !buf.starts_with(b"GGUF") {
        return None;
    }
    let version = u32_le(buf, 4)?;
    if !(1..=10).contains(&version) {
        return None;
    }
    let tensor_count = u64_le(buf, 8)?;
    let kv_count = u64_le(buf, 16)?;

    let mut pos = 24usize;
    let mut architecture: Option<String> = None;
    let mut name: Option<String> = None;
    let mut size_label: Option<String> = None;
    let mut context_length: Option<u64> = None;
    let mut block_count: Option<u64> = None;

    let read_str = |b: &[u8], p: &mut usize| -> Option<String> {
        let len = u64_le(b, *p)? as usize;
        *p += 8;
        if len > 1024 * 1024 || *p + len > b.len() {
            return None;
        }
        let s = String::from_utf8_lossy(&b[*p..*p + len]).into_owned();
        *p += len;
        Some(s)
    };

    let skip_val = |b: &[u8], p: &mut usize, vtype: u32| -> Option<()> {
        match vtype {
            0 | 1 | 7 => {
                *p = p.checked_add(1)?;
            }
            2 | 3 => {
                *p = p.checked_add(2)?;
            }
            4..=6 => {
                *p = p.checked_add(4)?;
            }
            10..=12 => {
                *p = p.checked_add(8)?;
            }
            8 => {
                let len = u64_le(b, *p)? as usize;
                *p = p.checked_add(8)?.checked_add(len)?;
            }
            9 => {
                let elem_type = u32_le(b, *p)?;
                let count = u64_le(b, *p + 4)? as usize;
                *p = p.checked_add(12)?;
                let fixed_size = match elem_type {
                    0 | 1 | 7 => Some(1usize),
                    2 | 3 => Some(2usize),
                    4..=6 => Some(4usize),
                    10..=12 => Some(8usize),
                    _ => None,
                };
                let sz = fixed_size?;
                *p = p.checked_add(count.checked_mul(sz)?)?;
            }
            _ => return None,
        }
        if *p > b.len() {
            None
        } else {
            Some(())
        }
    };

    for _ in 0..kv_count.min(256) {
        let Some(key) = read_str(buf, &mut pos) else {
            break;
        };
        let Some(vtype) = u32_le(buf, pos) else {
            break;
        };
        pos += 4;

        match (key.as_str(), vtype) {
            ("general.architecture", 8) => {
                let Some(s) = read_str(buf, &mut pos) else {
                    break;
                };
                architecture = Some(s);
            }
            ("general.name", 8) => {
                let Some(s) = read_str(buf, &mut pos) else {
                    break;
                };
                name = Some(s);
            }
            ("general.size_label", 8) => {
                let Some(s) = read_str(buf, &mut pos) else {
                    break;
                };
                size_label = Some(s);
            }
            (k, 4 | 5) if k.ends_with(".context_length") => {
                let Some(v) = u32_le(buf, pos) else { break };
                pos += 4;
                context_length = Some(v as u64);
            }
            (k, 10 | 11) if k.ends_with(".context_length") => {
                let Some(v) = u64_le(buf, pos) else { break };
                pos += 8;
                context_length = Some(v);
            }
            (k, 4 | 5) if k.ends_with(".block_count") => {
                let Some(v) = u32_le(buf, pos) else { break };
                pos += 4;
                block_count = Some(v as u64);
            }
            (k, 10 | 11) if k.ends_with(".block_count") => {
                let Some(v) = u64_le(buf, pos) else { break };
                pos += 8;
                block_count = Some(v);
            }
            _ => {
                if skip_val(buf, &mut pos, vtype).is_none() {
                    break;
                }
            }
        }
    }

    Some(AiModelInfo {
        format: "GGUF".into(),
        version: Some(version),
        architecture,
        name,
        size_label,
        context_length,
        block_count,
        tensor_count: Some(tensor_count),
        metadata_count: Some(kv_count),
        param_count_estimate: None,
        dtypes: BTreeMap::new(),
        format_tag: None,
    })
}

/// Parse a Safetensors JSON header from raw UTF-8 JSON bytes.
pub fn parse_safetensors_header(json_bytes: &[u8]) -> Option<AiModelInfo> {
    let val: Value = serde_json::from_slice(json_bytes).ok()?;
    let obj = val.as_object()?;

    let mut tensor_count = 0u64;
    let mut param_count = 0u64;
    let mut dtypes: BTreeMap<String, u64> = BTreeMap::new();
    let mut format_tag = None;

    for (k, v) in obj {
        if k == "__metadata__" {
            if let Some(meta) = v.as_object() {
                if let Some(fmt) = meta.get("format").and_then(|x| x.as_str()) {
                    format_tag = Some(fmt.to_string());
                }
            }
            continue;
        }
        let Some(t) = v.as_object() else { continue };
        let Some(dtype) = t.get("dtype").and_then(|x| x.as_str()) else {
            continue;
        };
        let Some(shape) = t.get("shape").and_then(|x| x.as_array()) else {
            continue;
        };
        tensor_count += 1;
        *dtypes.entry(dtype.to_string()).or_insert(0) += 1;
        let mut elems = 1u64;
        for dim in shape {
            let d = dim.as_u64().unwrap_or(1);
            elems = elems.saturating_mul(d);
        }
        param_count = param_count.saturating_add(elems);
    }

    if tensor_count == 0 {
        return None;
    }

    Some(AiModelInfo {
        format: "Safetensors".into(),
        version: None,
        architecture: None,
        name: None,
        size_label: None,
        context_length: None,
        block_count: None,
        tensor_count: Some(tensor_count),
        metadata_count: None,
        param_count_estimate: Some(param_count),
        dtypes,
        format_tag,
    })
}

/// Format a parameter count cleanly (e.g. `7.6B`, `124.4M`, `4.2K`).
pub fn human_params(n: u64) -> String {
    if n >= 1_000_000_000 {
        format!("{:.2}B", n as f64 / 1e9)
    } else if n >= 1_000_000 {
        format!("{:.1}M", n as f64 / 1e6)
    } else if n >= 1_000 {
        format!("{:.1}K", n as f64 / 1e3)
    } else {
        format!("{}", n)
    }
}

/// Peek into a SQLite 3 database header (first 100 bytes, zero external crates).
pub fn peek_sqlite(sample: &[u8]) -> Option<SqliteInfo> {
    if sample.len() < 100 || !sample.starts_with(b"SQLite format 3\0") {
        return None;
    }
    let raw_ps = u16_be(sample, 16)? as u32;
    let page_size = if raw_ps == 1 { 65_536 } else { raw_ps };
    if page_size < 512 || !page_size.is_power_of_two() {
        return None;
    }
    let page_count = u32_be(sample, 28)? as u64;
    let freelist_pages = u32_be(sample, 36)? as u64;
    let schema_version = u32_be(sample, 40)?;
    let enc_code = u32_be(sample, 56)?;
    let user_version = u32_be(sample, 60)?;
    let encoding = match enc_code {
        1 => "UTF-8",
        2 => "UTF-16le",
        3 => "UTF-16be",
        _ => "unknown",
    }
    .to_string();
    let wasted_bytes = freelist_pages.saturating_mul(page_size as u64);
    let wasted_percent = if page_count > 0 {
        ((freelist_pages as f64 * 100.0 / page_count as f64) * 100.0).round() / 100.0
    } else {
        0.0
    };
    Some(SqliteInfo {
        page_size,
        page_count,
        freelist_pages,
        wasted_bytes,
        wasted_percent,
        schema_version,
        user_version,
        encoding,
    })
}

/// Peek into a ZIP archive's central directory without extracting any data.
/// Supports `.zip`, `.jar`, `.whl`, `.apk`, `.docx`, `.xlsx`, `.pptx`, `.epub`.
pub fn peek_zip(f: &mut File, sample: &[u8], logical_bytes: u64) -> Option<ArchiveInfo> {
    if logical_bytes < 22 || !sample.starts_with(b"PK\x03\x04") {
        return None;
    }
    // Read tail (up to 64 KB + 22 bytes) to locate End of Central Directory (EOCD).
    const MAX_TAIL: u64 = 65_557;
    let tail_len = logical_bytes.min(MAX_TAIL);
    let tail_start = logical_bytes - tail_len;
    let mut tail = vec![0u8; tail_len as usize];
    if f.seek(SeekFrom::Start(tail_start)).is_err() || f.read_exact(&mut tail).is_err() {
        return None;
    }
    let eocd_pos = (0..=tail.len().saturating_sub(22))
        .rev()
        .find(|&i| &tail[i..i + 4] == b"PK\x05\x06")?;

    let mut total_entries = u16_le(&tail, eocd_pos + 10)? as u64;
    let mut cd_size = u32_le(&tail, eocd_pos + 12)? as u64;
    let mut cd_offset = u32_le(&tail, eocd_pos + 16)? as u64;

    // Best-effort ZIP64 End of Central Directory lookup when sentinel values appear.
    if (total_entries == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF)
        && eocd_pos >= 20
        && &tail[eocd_pos - 20..eocd_pos - 16] == b"PK\x06\x07"
    {
        if let Some(z64_off) = u64_le(&tail, eocd_pos - 12) {
            if z64_off + 56 <= logical_bytes {
                let mut z64 = [0u8; 56];
                if f.seek(SeekFrom::Start(z64_off)).is_ok()
                    && f.read_exact(&mut z64).is_ok()
                    && &z64[0..4] == b"PK\x06\x06"
                {
                    total_entries = u64_le(&z64, 32).unwrap_or(total_entries);
                    cd_size = u64_le(&z64, 40).unwrap_or(cd_size);
                    cd_offset = u64_le(&z64, 48).unwrap_or(cd_offset);
                }
            }
        }
    }

    // Bound central directory read to 16 MB so malformed files cannot OOM.
    const MAX_CD: u64 = 16 * 1024 * 1024;
    if cd_offset >= logical_bytes || cd_size == 0 || cd_size > MAX_CD {
        return Some(ArchiveInfo {
            format: "ZIP".into(),
            entry_count: total_entries,
            file_count: total_entries,
            compressed_bytes: logical_bytes,
            uncompressed_bytes: 0,
            compression_ratio: None,
            zip_bomb_warning: false,
            top_entries: Vec::new(),
        });
    }

    let read_len = cd_size.min(logical_bytes - cd_offset) as usize;
    let mut cd = vec![0u8; read_len];
    if f.seek(SeekFrom::Start(cd_offset)).is_err() || f.read_exact(&mut cd).is_err() {
        return None;
    }

    let mut pos = 0usize;
    let mut entries = 0u64;
    let mut files = 0u64;
    let mut comp_total = 0u64;
    let mut uncomp_total = 0u64;
    let mut all_entries: Vec<ArchiveEntry> = Vec::new();

    while pos + 46 <= cd.len() && &cd[pos..pos + 4] == b"PK\x01\x02" {
        let comp = u32_le(&cd, pos + 20).unwrap_or(0) as u64;
        let uncomp = u32_le(&cd, pos + 24).unwrap_or(0) as u64;
        let name_len = u16_le(&cd, pos + 28).unwrap_or(0) as usize;
        let extra_len = u16_le(&cd, pos + 30).unwrap_or(0) as usize;
        let comment_len = u16_le(&cd, pos + 32).unwrap_or(0) as usize;
        let name_end = pos + 46 + name_len;
        let next = name_end + extra_len + comment_len;
        if next > cd.len() {
            break;
        }
        let name = String::from_utf8_lossy(&cd[pos + 46..name_end]).into_owned();
        entries += 1;
        if !name.ends_with('/') {
            files += 1;
            comp_total = comp_total.saturating_add(comp);
            uncomp_total = uncomp_total.saturating_add(uncomp);
            all_entries.push(ArchiveEntry {
                name,
                uncompressed_bytes: uncomp,
                compressed_bytes: comp,
            });
        }
        pos = next;
    }

    all_entries.sort_by_key(|e| std::cmp::Reverse(e.uncompressed_bytes));
    all_entries.truncate(5);

    let ratio = if comp_total > 0 {
        Some(((uncomp_total as f64 / comp_total as f64) * 100.0).round() / 100.0)
    } else {
        None
    };
    let zip_bomb_warning = ratio.is_some_and(|r| {
        (uncomp_total >= 100 * 1024 * 1024 && r >= 50.0)
            || (uncomp_total >= 10 * 1024 * 1024 * 1024 && r >= 20.0)
    });

    Some(ArchiveInfo {
        format: "ZIP".into(),
        entry_count: entries.max(total_entries),
        file_count: files,
        compressed_bytes: comp_total,
        uncompressed_bytes: uncomp_total,
        compression_ratio: ratio,
        zip_bomb_warning,
        top_entries: all_entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_distinguishes_uniform_and_varied_bytes() {
        let zeros = vec![0u8; 4096];
        let (h0, _) = shannon_entropy(&zeros).unwrap();
        assert!(h0 < 0.01);

        let all_bytes: Vec<u8> = (0u8..=255).cycle().take(4096).collect();
        let (h8, lbl) = shannon_entropy(&all_bytes).unwrap();
        assert!(h8 > 7.99);
        assert!(lbl.contains("very high"));
    }

    #[test]
    fn parses_synthetic_pe32_plus_header() {
        let mut buf = vec![0u8; 256];
        buf[0..2].copy_from_slice(b"MZ");
        buf[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        buf[0x80..0x84].copy_from_slice(b"PE\0\0");
        buf[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); // x86_64
        buf[0x86..0x88].copy_from_slice(&6u16.to_le_bytes()); // 6 sections
        buf[0x88..0x8C].copy_from_slice(&1_700_000_000u32.to_le_bytes()); // timestamp
        buf[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes()); // optional header size
        buf[0x96..0x98].copy_from_slice(&0x0022u16.to_le_bytes()); // EXE
        buf[0x98..0x9A].copy_from_slice(&0x020Bu16.to_le_bytes()); // PE32+
        buf[0x98 + 68..0x98 + 70].copy_from_slice(&3u16.to_le_bytes()); // Console

        let info = peek_binary(&buf, Some(6.1)).unwrap();
        assert_eq!(info.format, "PE32+");
        assert_eq!(info.arch, "x86_64");
        assert_eq!(info.kind, "EXE");
        assert_eq!(info.subsystem.as_deref(), Some("Windows Console"));
        assert_eq!(info.section_count, Some(6));
        assert!(!info.high_entropy_warning);
    }

    #[test]
    fn parses_synthetic_elf64_header() {
        let mut buf = vec![0u8; 64];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // 64-bit
        buf[5] = 1; // LE
        buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        buf[18..20].copy_from_slice(&0x3Eu16.to_le_bytes()); // x86_64
        buf[60..62].copy_from_slice(&28u16.to_le_bytes()); // 28 sections

        let info = peek_binary(&buf, Some(7.8)).unwrap();
        assert!(info.format.starts_with("ELF64"));
        assert_eq!(info.arch, "x86_64");
        assert_eq!(info.section_count, Some(28));
        assert!(info.high_entropy_warning);
    }

    #[test]
    fn parses_synthetic_safetensors_header() {
        let hdr = br#"{"__metadata__":{"format":"pt"},"w1":{"dtype":"BF16","shape":[1024,1024],"data_offsets":[0,2097152]},"b1":{"dtype":"F32","shape":[1024],"data_offsets":[2097152,2101248]}}"#;
        let info = parse_safetensors_header(hdr).unwrap();
        assert_eq!(info.format, "Safetensors");
        assert_eq!(info.tensor_count, Some(2));
        assert_eq!(info.param_count_estimate, Some(1024 * 1024 + 1024));
        assert_eq!(info.dtypes.get("BF16"), Some(&1));
        assert_eq!(info.dtypes.get("F32"), Some(&1));
        assert_eq!(info.format_tag.as_deref(), Some("pt"));
    }

    #[test]
    fn parses_synthetic_gguf_header() {
        fn push_str(out: &mut Vec<u8>, s: &str) {
            out.extend_from_slice(&(s.len() as u64).to_le_bytes());
            out.extend_from_slice(s.as_bytes());
        }
        let mut buf = Vec::new();
        buf.extend_from_slice(b"GGUF");
        buf.extend_from_slice(&3u32.to_le_bytes()); // version 3
        buf.extend_from_slice(&291u64.to_le_bytes()); // tensors
        buf.extend_from_slice(&3u64.to_le_bytes()); // 3 kv entries

        push_str(&mut buf, "general.architecture");
        buf.extend_from_slice(&8u32.to_le_bytes()); // string
        push_str(&mut buf, "llama");

        push_str(&mut buf, "general.name");
        buf.extend_from_slice(&8u32.to_le_bytes()); // string
        push_str(&mut buf, "TinyLlama-1.1B");

        push_str(&mut buf, "llama.context_length");
        buf.extend_from_slice(&4u32.to_le_bytes()); // u32
        buf.extend_from_slice(&4096u32.to_le_bytes());

        let info = parse_gguf_header(&buf).unwrap();
        assert_eq!(info.format, "GGUF");
        assert_eq!(info.version, Some(3));
        assert_eq!(info.tensor_count, Some(291));
        assert_eq!(info.architecture.as_deref(), Some("llama"));
        assert_eq!(info.name.as_deref(), Some("TinyLlama-1.1B"));
        assert_eq!(info.context_length, Some(4096));
    }

    #[test]
    fn truncated_headers_never_panic() {
        assert!(peek_binary(b"MZ", None).is_none());
        assert!(peek_binary(b"\x7fELF", None).is_none());
        assert!(parse_gguf_header(b"GGUF\x03").is_none());
        assert!(parse_safetensors_header(b"not json").is_none());
        assert!(peek_sqlite(b"SQLite format 3\0").is_none());
    }

    #[test]
    fn parses_synthetic_sqlite_header_and_bloat() {
        let mut hdr = vec![0u8; 100];
        hdr[0..16].copy_from_slice(b"SQLite format 3\0");
        hdr[16..18].copy_from_slice(&4096u16.to_be_bytes()); // page_size
        hdr[28..32].copy_from_slice(&1000u32.to_be_bytes()); // page_count
        hdr[36..40].copy_from_slice(&680u32.to_be_bytes()); // freelist_pages (68%)
        hdr[40..44].copy_from_slice(&4u32.to_be_bytes()); // schema_version
        hdr[56..60].copy_from_slice(&1u32.to_be_bytes()); // UTF-8
        hdr[60..64].copy_from_slice(&7u32.to_be_bytes()); // user_version

        let info = peek_sqlite(&hdr).unwrap();
        assert_eq!(info.page_size, 4096);
        assert_eq!(info.page_count, 1000);
        assert_eq!(info.freelist_pages, 680);
        assert_eq!(info.wasted_bytes, 680 * 4096);
        assert!((info.wasted_percent - 68.0).abs() < 0.01);
        assert_eq!(info.encoding, "UTF-8");
        assert_eq!(info.user_version, 7);
    }

    #[test]
    fn parses_synthetic_zip_central_directory() {
        let fname = b"hello.txt";
        let mut zip = Vec::new();
        // Local file header (minimal stub so magic matches PK\x03\x04)
        zip.extend_from_slice(b"PK\x03\x04");
        zip.extend_from_slice(&[0u8; 26]);
        let cd_off = zip.len() as u32;
        // Central directory file header (46 bytes + fname)
        zip.extend_from_slice(b"PK\x01\x02");
        zip.extend_from_slice(&[0u8; 16]); // up to comp_size at +20
        zip.extend_from_slice(&50u32.to_le_bytes()); // compressed size
        zip.extend_from_slice(&250u32.to_le_bytes()); // uncompressed size
        zip.extend_from_slice(&(fname.len() as u16).to_le_bytes()); // name len
        zip.extend_from_slice(&0u16.to_le_bytes()); // extra len
        zip.extend_from_slice(&0u16.to_le_bytes()); // comment len
        zip.extend_from_slice(&[0u8; 12]); // disk/attrs/local header offset
        zip.extend_from_slice(fname);
        let cd_size = (zip.len() as u32) - cd_off;
        // EOCD (22 bytes)
        zip.extend_from_slice(b"PK\x05\x06");
        zip.extend_from_slice(&[0u8; 6]); // disk nums + entries on disk
        zip.extend_from_slice(&1u16.to_le_bytes()); // total entries
        zip.extend_from_slice(&cd_size.to_le_bytes());
        zip.extend_from_slice(&cd_off.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes()); // comment len

        let tmp = std::env::temp_dir().join(format!("diskx_zip_peek_{}.zip", std::process::id()));
        std::fs::write(&tmp, &zip).unwrap();
        let mut f = std::fs::File::open(&tmp).unwrap();
        let info = peek_zip(&mut f, &zip, zip.len() as u64).unwrap();
        let _ = std::fs::remove_file(&tmp);

        assert_eq!(info.file_count, 1);
        assert_eq!(info.compressed_bytes, 50);
        assert_eq!(info.uncompressed_bytes, 250);
        assert_eq!(info.compression_ratio, Some(5.0));
        assert!(!info.zip_bomb_warning);
        assert_eq!(info.top_entries[0].name, "hello.txt");
    }
}
