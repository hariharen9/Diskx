//! Download-origin forensics (`diskx origins`).
//!
//! Strictly read-only. Origin metadata is read from the OS/browser-provided
//! download provenance attached to each file:
//! - Windows NTFS: `:Zone.Identifier` ADS (Mark of the Web: `ZoneId`, `HostUrl`, `ReferrerUrl`)
//! - macOS: `com.apple.metadata:kMDItemWhereFroms` xattr (binary or XML plist URL array)
//! - Linux: `user.xdg.origin.url` / `user.xdg.referrer.url` xattrs
//!
//! `diskx origins` aggregates downloaded files by source domain so you can
//! instantly see which websites filled a folder (e.g. `~/Downloads`).

use crate::format::{self, Palette, human_count, human_size, pct};
use crate::model::*;
use serde_json::{Value, json};
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
use std::collections::HashMap;

#[derive(Clone, Debug, Default)]
struct OriginMeta {
    zone_id: Option<u32>,
    host_url: Option<String>,
    referrer_url: Option<String>,
}

#[derive(Clone, Debug)]
pub struct OriginFile {
    pub path: String,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub zone_id: Option<u32>,
    pub domain: String,
    pub host_url: Option<String>,
    pub referrer_url: Option<String>,
}

#[derive(Clone, Debug)]
pub struct DomainStat {
    pub domain: String,
    pub files: u64,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub sample_url: Option<String>,
}

#[derive(Clone, Debug)]
pub struct OriginsReport {
    pub target: String,
    pub supported: bool,
    pub note: Option<String>,
    pub files_scanned: u64,
    pub files_with_origin: u64,
    pub total_logical_bytes: u64,
    pub domains: Vec<DomainStat>,
    pub top_files: Vec<OriginFile>,
}

/// Extract host/domain from an HTTP(S)/file URL without pulling in a `url` crate.
pub fn extract_domain(raw_url: &str) -> String {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return "(unknown)".to_string();
    }
    let after_scheme = match trimmed.split_once("://") {
        Some((_scheme, rest)) => rest,
        None => trimmed,
    };
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(after_scheme);
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    let host = if host_port.starts_with('[') {
        host_port
            .split(']')
            .next()
            .map(|h| format!("{}]", h))
            .unwrap_or_else(|| host_port.to_string())
    } else {
        host_port
            .split(':')
            .next()
            .unwrap_or(host_port)
            .to_lowercase()
    };
    if host.is_empty() {
        "(local / about)".to_string()
    } else {
        host
    }
}

/// Parse INI-style `:Zone.Identifier` content.
pub fn parse_zone_identifier(text: &str) -> (Option<u32>, Option<String>, Option<String>) {
    let mut zone_id = None;
    let mut host_url = None;
    let mut referrer_url = None;
    for line in text.lines() {
        let l = line.trim();
        if let Some((k, v)) = l.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if val.is_empty() {
                continue;
            }
            match key.as_str() {
                "zoneid" => zone_id = val.parse::<u32>().ok(),
                "hosturl" => host_url = Some(val.to_string()),
                "referrerurl" => referrer_url = Some(val.to_string()),
                _ => {}
            }
        }
    }
    (zone_id, host_url, referrer_url)
}

/// Read a single extended attribute (no-follow) on macOS or Linux.
#[cfg(any(target_os = "macos", target_os = "linux"))]
const MAX_ORIGIN_XATTR_BYTES: isize = 256 * 1024;

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn read_xattr(path: &std::path::Path, name: &str) -> Option<Vec<u8>> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let cpath = CString::new(path.as_os_str().as_bytes()).ok()?;
    let cname = CString::new(name).ok()?;
    #[cfg(target_os = "macos")]
    let size = unsafe {
        libc::getxattr(
            cpath.as_ptr(),
            cname.as_ptr(),
            std::ptr::null_mut(),
            0,
            0,
            libc::XATTR_NOFOLLOW,
        )
    };
    #[cfg(target_os = "linux")]
    let size = unsafe { libc::lgetxattr(cpath.as_ptr(), cname.as_ptr(), std::ptr::null_mut(), 0) };
    if size <= 0 || size > MAX_ORIGIN_XATTR_BYTES {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    #[cfg(target_os = "macos")]
    let got = unsafe {
        libc::getxattr(
            cpath.as_ptr(),
            cname.as_ptr(),
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
            0,
            libc::XATTR_NOFOLLOW,
        )
    };
    #[cfg(target_os = "linux")]
    let got = unsafe {
        libc::lgetxattr(
            cpath.as_ptr(),
            cname.as_ptr(),
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
        )
    };
    if got <= 0 {
        return None;
    }
    buf.truncate(got as usize);
    Some(buf)
}

#[cfg(target_os = "linux")]
fn read_xattr_string(path: &std::path::Path, name: &str) -> Option<String> {
    let bytes = read_xattr(path, name)?;
    let text = String::from_utf8_lossy(&bytes);
    let trimmed = text.trim_matches(|c: char| c == '\0' || c.is_whitespace());
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

#[cfg(any(target_os = "macos", test))]
fn read_be(bytes: &[u8], pos: usize, len: usize) -> Option<u64> {
    let end = pos.checked_add(len)?;
    if len == 0 || len > 8 || end > bytes.len() {
        return None;
    }
    let mut value = 0u64;
    for &byte in &bytes[pos..end] {
        value = (value << 8) | byte as u64;
    }
    Some(value)
}

/// Decode a binary-plist object length/count (nibble 0xF means an integer follows).
#[cfg(any(target_os = "macos", test))]
fn bplist_count(bytes: &[u8], pos: &mut usize, low: u8) -> Option<usize> {
    if low < 0x0F {
        return Some(low as usize);
    }
    let marker = *bytes.get(*pos)?;
    if marker >> 4 != 0x1 {
        return None;
    }
    let shift = (marker & 0x0F) as u32;
    if shift > 3 {
        return None;
    }
    let n = 1usize << shift;
    *pos = (*pos).checked_add(1)?;
    let value = read_be(bytes, *pos, n)?;
    *pos = (*pos).checked_add(n)?;
    usize::try_from(value).ok()
}

#[cfg(any(target_os = "macos", test))]
fn collect_bplist_strings(
    bytes: &[u8],
    offsets: &[usize],
    ref_size: usize,
    obj_idx: usize,
    depth: usize,
    out: &mut Vec<String>,
) -> Option<()> {
    if depth > 8 || obj_idx >= offsets.len() {
        return None;
    }
    let off = offsets[obj_idx];
    let marker = *bytes.get(off)?;
    let kind = marker >> 4;
    let low = marker & 0x0F;
    let mut pos = off.checked_add(1)?;
    match kind {
        0x5 => {
            // ASCII string.
            let len = bplist_count(bytes, &mut pos, low)?;
            let end = pos.checked_add(len)?;
            if end > bytes.len() {
                return None;
            }
            out.push(String::from_utf8_lossy(&bytes[pos..end]).into_owned());
        }
        0x6 => {
            // UTF-16BE string.
            let chars = bplist_count(bytes, &mut pos, low)?;
            let end = pos.checked_add(chars.checked_mul(2)?)?;
            if end > bytes.len() {
                return None;
            }
            let mut units = Vec::with_capacity(chars);
            for chunk in bytes[pos..end].as_chunks::<2>().0 {
                units.push(u16::from_be_bytes(*chunk));
            }
            out.push(String::from_utf16_lossy(&units));
        }
        0xA => {
            // Array of object references.
            let count = bplist_count(bytes, &mut pos, low)?;
            if count > 10_000 {
                return None;
            }
            for _ in 0..count {
                let child = read_be(bytes, pos, ref_size)? as usize;
                pos = pos.checked_add(ref_size)?;
                collect_bplist_strings(bytes, offsets, ref_size, child, depth + 1, out)?;
            }
        }
        0xD => {
            // Dictionary: skip key references, collect string values.
            let count = bplist_count(bytes, &mut pos, low)?;
            if count > 10_000 {
                return None;
            }
            pos = pos.checked_add(count.checked_mul(ref_size)?)?;
            for _ in 0..count {
                let child = read_be(bytes, pos, ref_size)? as usize;
                pos = pos.checked_add(ref_size)?;
                collect_bplist_strings(bytes, offsets, ref_size, child, depth + 1, out)?;
            }
        }
        _ => {}
    }
    Some(())
}

#[cfg(any(target_os = "macos", test))]
fn parse_bplist_strings(bytes: &[u8]) -> Vec<String> {
    let Some(parsed) = parse_bplist_strings_opt(bytes) else {
        return Vec::new();
    };
    parsed
}

#[cfg(any(target_os = "macos", test))]
fn parse_bplist_strings_opt(bytes: &[u8]) -> Option<Vec<String>> {
    if bytes.len() < 40 || !bytes.starts_with(b"bplist00") {
        return None;
    }
    let trailer = &bytes[bytes.len() - 32..];
    let offset_size = trailer[6] as usize;
    let ref_size = trailer[7] as usize;
    if offset_size == 0 || offset_size > 8 || ref_size == 0 || ref_size > 8 {
        return None;
    }
    let num_objects = read_be(trailer, 8, 8)? as usize;
    let top_object = read_be(trailer, 16, 8)? as usize;
    let offset_table = read_be(trailer, 24, 8)? as usize;
    if num_objects == 0 || num_objects > 100_000 || top_object >= num_objects {
        return None;
    }
    let table_end = offset_table.checked_add(num_objects.checked_mul(offset_size)?)?;
    if table_end > bytes.len() {
        return None;
    }
    let mut offsets = Vec::with_capacity(num_objects);
    for i in 0..num_objects {
        let off = read_be(bytes, offset_table + i * offset_size, offset_size)? as usize;
        if off >= bytes.len() {
            return None;
        }
        offsets.push(off);
    }
    let mut out = Vec::new();
    collect_bplist_strings(bytes, &offsets, ref_size, top_object, 0, &mut out)?;
    Some(out)
}

#[cfg(any(target_os = "macos", test))]
fn xml_unescape(text: &str) -> String {
    text.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

#[cfg(any(target_os = "macos", test))]
fn parse_xml_plist_strings(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("<string>") {
        let after = &rest[start + "<string>".len()..];
        let Some(end) = after.find("</string>") else {
            break;
        };
        let decoded = xml_unescape(after[..end].trim());
        if !decoded.is_empty() {
            out.push(decoded);
        }
        rest = &after[end + "</string>".len()..];
    }
    out
}

/// Parse a macOS `kMDItemWhereFroms` xattr (binary plist, XML plist, or raw string).
#[cfg(any(target_os = "macos", test))]
fn parse_where_froms(bytes: &[u8]) -> Vec<String> {
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    if bytes.starts_with(b"bplist00") {
        return parse_bplist_strings(bytes);
    }
    if bytes.contains(&b'<') {
        let parsed = parse_xml_plist_strings(&String::from_utf8_lossy(bytes));
        if !parsed.is_empty() {
            return parsed;
        }
    }
    match std::str::from_utf8(bytes) {
        Ok(text) => text
            .split(['\0', '\n'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect(),
        Err(_) => Vec::new(),
    }
}

#[cfg(windows)]
fn read_origin_meta(path: &std::path::Path) -> Option<OriginMeta> {
    let text = read_zone_identifier(path)?;
    let (zone_id, host_url, referrer_url) = parse_zone_identifier(&text);
    Some(OriginMeta {
        zone_id,
        host_url,
        referrer_url,
    })
}

#[cfg(target_os = "macos")]
fn read_origin_meta(path: &std::path::Path) -> Option<OriginMeta> {
    let bytes = read_xattr(path, "com.apple.metadata:kMDItemWhereFroms")?;
    let urls: Vec<String> = parse_where_froms(&bytes)
        .into_iter()
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty())
        .collect();
    if urls.is_empty() {
        return None;
    }
    let host_idx = urls.iter().position(|u| u.contains("://")).unwrap_or(0);
    let host_url = Some(urls[host_idx].clone());
    let referrer_url = urls
        .iter()
        .enumerate()
        .skip(host_idx + 1)
        .find(|(_, u)| u.contains("://"))
        .map(|(_, u)| u.clone());
    Some(OriginMeta {
        zone_id: None,
        host_url,
        referrer_url,
    })
}

#[cfg(target_os = "linux")]
fn read_origin_meta(path: &std::path::Path) -> Option<OriginMeta> {
    let host_url = read_xattr_string(path, "user.xdg.origin.url");
    let referrer_url = read_xattr_string(path, "user.xdg.referrer.url")
        .or_else(|| read_xattr_string(path, "user.xdg.origin.referrer"))
        .or_else(|| read_xattr_string(path, "user.xdg.origin.referrer.url"));
    if host_url.is_none() && referrer_url.is_none() {
        return None;
    }
    Some(OriginMeta {
        zone_id: None,
        host_url,
        referrer_url,
    })
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
fn read_origin_meta(_path: &std::path::Path) -> Option<OriginMeta> {
    None
}

#[cfg(windows)]
fn read_zone_identifier(path: &std::path::Path) -> Option<String> {
    let p_str = path.to_string_lossy();
    let ads_path = if p_str.starts_with(r"\\?\") {
        format!("{}:Zone.Identifier", p_str)
    } else {
        format!(r"\\?\{}:Zone.Identifier", p_str)
    };
    let bytes = std::fs::read(&ads_path).ok()?;
    if bytes.is_empty() || bytes.len() > 64 * 1024 {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

pub fn analyze_origins(res: &ScanResult, top: usize) -> OriginsReport {
    #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
    {
        let mut by_domain: HashMap<String, (u64, u64, u64, Option<String>)> = HashMap::new();
        let mut files: Vec<OriginFile> = Vec::new();
        let mut files_scanned = 0u64;
        let mut total_logical_bytes = 0u64;

        for (idx, e) in res.files() {
            if e.is_link_dup || e.is_reparse() {
                continue;
            }
            files_scanned += 1;
            let abs = res.abs_path(idx);
            let Some(meta) = read_origin_meta(&abs) else {
                continue;
            };
            let (zone_id, host_url, referrer_url) =
                (meta.zone_id, meta.host_url, meta.referrer_url);
            let best_url = host_url.as_deref().or(referrer_url.as_deref());
            let domain = best_url
                .map(extract_domain)
                .unwrap_or_else(|| format!("zone-{}", zone_id.unwrap_or(0)));
            total_logical_bytes = total_logical_bytes.saturating_add(e.logical);

            let slot = by_domain.entry(domain.clone()).or_insert((0, 0, 0, None));
            slot.0 += 1;
            slot.1 = slot.1.saturating_add(e.logical);
            slot.2 = slot.2.saturating_add(e.allocated);
            if slot.3.is_none() {
                slot.3 = host_url.clone().or_else(|| referrer_url.clone());
            }

            files.push(OriginFile {
                path: res.rel_path(idx),
                logical_bytes: e.logical,
                allocated_bytes: e.allocated,
                zone_id,
                domain,
                host_url,
                referrer_url,
            });
        }

        let files_with_origin = files.len() as u64;
        let mut domains: Vec<DomainStat> = by_domain
            .into_iter()
            .map(
                |(domain, (count, logical_bytes, allocated_bytes, sample_url))| DomainStat {
                    domain,
                    files: count,
                    logical_bytes,
                    allocated_bytes,
                    sample_url,
                },
            )
            .collect();
        domains.sort_by_key(|d| std::cmp::Reverse(d.logical_bytes));
        domains.truncate(top.max(1));

        files.sort_by_key(|f| std::cmp::Reverse(f.logical_bytes));
        files.truncate(top.max(1));

        OriginsReport {
            target: res.meta.target.clone(),
            supported: true,
            note: None,
            files_scanned,
            files_with_origin,
            total_logical_bytes,
            domains,
            top_files: files,
        }
    }

    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        let _ = top;
        OriginsReport {
            target: res.meta.target.clone(),
            supported: false,
            note: Some(
                "download-origin metadata is supported on Windows (:Zone.Identifier), macOS (WhereFroms xattr), and Linux (user.xdg origin xattrs)".to_string(),
            ),
            files_scanned: res.file_count(),
            files_with_origin: 0,
            total_logical_bytes: 0,
            domains: Vec::new(),
            top_files: Vec::new(),
        }
    }
}

pub fn origins_json(rep: &OriginsReport) -> Value {
    json!({
        "schema": crate::output::SCHEMA,
        "command": "origins",
        "target": rep.target,
        "supported": rep.supported,
        "note": rep.note,
        "totals": {
            "files_scanned": rep.files_scanned,
            "files_with_origin": rep.files_with_origin,
            "logical_bytes": rep.total_logical_bytes,
        },
        "domains": rep.domains.iter().map(|d| json!({
            "domain": d.domain,
            "files": d.files,
            "logical_bytes": d.logical_bytes,
            "allocated_bytes": d.allocated_bytes,
            "percent": (pct(d.logical_bytes, rep.total_logical_bytes.max(1)) * 100.0).round() / 100.0,
            "sample_url": d.sample_url,
        })).collect::<Vec<_>>(),
        "files": rep.top_files.iter().map(|f| json!({
            "path": f.path,
            "domain": f.domain,
            "zone_id": f.zone_id,
            "logical_bytes": f.logical_bytes,
            "allocated_bytes": f.allocated_bytes,
            "host_url": f.host_url,
            "referrer_url": f.referrer_url,
        })).collect::<Vec<_>>(),
    })
}

pub fn print_origins(rep: &OriginsReport, pal: &Palette) {
    let w = format::term_width().saturating_sub(4);
    println!();
    println!("  {}", pal.header("DiskX  ·  DOWNLOAD ORIGINS"));
    println!("  {}", pal.gray(&"─".repeat(w)));
    if let Some(ref note) = rep.note {
        println!("  {}", pal.yellow(note));
        println!();
        return;
    }
    if rep.domains.is_empty() {
        println!(
            "  {}",
            pal.gray(&format!(
                "No download-origin metadata found across {} file(s).",
                human_count(rep.files_scanned)
            ))
        );
        println!();
        return;
    }

    println!(
        "  {}  {} downloaded file(s) ({}) from {} domain(s)  {}",
        pal.gray("Totals "),
        human_count(rep.files_with_origin),
        pal.bold(&human_size(rep.total_logical_bytes)),
        rep.domains.len(),
        pal.gray(&format!("({} scanned)", human_count(rep.files_scanned)))
    );

    println!();
    println!("  {}", pal.header("By domain"));
    let total = rep.total_logical_bytes.max(1);
    for d in &rep.domains {
        let p = pct(d.logical_bytes, total);
        let bar = format::make_bar(d.logical_bytes, total, 16);
        println!(
            "    {}  {}  {}  {:>5.1}%  {}",
            pal.cyan(&format::pad(&format::truncate(&d.domain, 28), 28, false)),
            format::pad(&human_size(d.logical_bytes), 10, true),
            bar,
            p,
            pal.gray(&format!("{} files", human_count(d.files)))
        );
    }

    if !rep.top_files.is_empty() {
        println!();
        println!("  {}", pal.header("Largest downloaded files"));
        for f in rep.top_files.iter().take(12) {
            println!(
                "    {}  {}  {}",
                format::pad(&human_size(f.logical_bytes), 10, true),
                pal.bold(&format::truncate(&f.domain, 24)),
                format::truncate(&f.path, w.saturating_sub(40))
            );
            if let Some(ref url) = f.host_url {
                println!(
                    "               {}",
                    pal.gray(&format::truncate(url, w.saturating_sub(18)))
                );
            }
        }
    }
    println!();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_domains_and_zone_identifier() {
        assert_eq!(
            extract_domain("https://objects.githubusercontent.com/releases/foo.exe?tok=1"),
            "objects.githubusercontent.com"
        );
        assert_eq!(extract_domain("http://EXAMPLE.COM:8080/a/b"), "example.com");
        assert_eq!(extract_domain("about:internet"), "about");

        let ini = "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://github.com/org/repo\r\nHostUrl=https://github.com/org/repo/releases/download/v1/app.zip\r\n";
        let (zid, host, ref_u) = parse_zone_identifier(ini);
        assert_eq!(zid, Some(3));
        assert!(host.unwrap().contains("app.zip"));
        assert!(ref_u.unwrap().contains("github.com"));
    }

    fn test_bplist(urls: &[&str]) -> Vec<u8> {
        let mut objects: Vec<Vec<u8>> = Vec::new();
        let mut array = vec![0xA0 | (urls.len() as u8)];
        for i in 0..urls.len() {
            array.push((i + 1) as u8);
        }
        objects.push(array);
        for url in urls {
            let bytes = url.as_bytes();
            let mut obj = vec![0x5F];
            if bytes.len() < 256 {
                obj.push(0x10);
                obj.push(bytes.len() as u8);
            } else {
                obj.push(0x11);
                obj.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
            }
            obj.extend_from_slice(bytes);
            objects.push(obj);
        }
        let mut out = b"bplist00".to_vec();
        let mut offsets = Vec::new();
        for obj in &objects {
            offsets.push((out.len() as u16).to_be_bytes());
            out.extend_from_slice(obj);
        }
        let table_off = out.len() as u64;
        for off in &offsets {
            out.extend_from_slice(off);
        }
        let mut trailer = vec![0u8; 32];
        trailer[6] = 2; // offset table entry size
        trailer[7] = 1; // object reference size
        trailer[8..16].copy_from_slice(&(objects.len() as u64).to_be_bytes());
        trailer[24..32].copy_from_slice(&table_off.to_be_bytes());
        out.extend_from_slice(&trailer);
        out
    }

    #[test]
    fn parses_where_froms_binary_and_xml_plists() {
        let urls = [
            "https://example.com/files/some-long-name.zip",
            "https://google.com/search?q=test",
        ];
        let binary = test_bplist(&urls);
        assert_eq!(parse_where_froms(&binary), urls);

        let long = format!("https://example.com/files/{}.zip", "x".repeat(300));
        let long_urls = [
            "https://example.com/files/some-long-name.zip",
            long.as_str(),
        ];
        let binary_long = test_bplist(&long_urls);
        assert_eq!(parse_where_froms(&binary_long), long_urls);

        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><array>
<string>https://cdn.example.org/a.zip?x=1&amp;y=2</string>
<string>https://example.org/page</string>
</array></plist>"#;
        assert_eq!(
            parse_where_froms(xml.as_bytes()),
            vec![
                "https://cdn.example.org/a.zip?x=1&y=2".to_string(),
                "https://example.org/page".to_string()
            ]
        );
        assert_eq!(
            parse_where_froms(b"https://raw.example.com/file.bin"),
            vec!["https://raw.example.com/file.bin".to_string()]
        );
        assert!(parse_where_froms(b"").is_empty());
    }
}
