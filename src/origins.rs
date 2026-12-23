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
    let bytes = crate::xattr::read_xattr(path, "com.apple.metadata:kMDItemWhereFroms")?;
    let urls: Vec<String> = crate::plist::parse_plist_strings(&bytes)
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
    let host_url = crate::xattr::read_xattr_string(path, "user.xdg.origin.url");
    let referrer_url = crate::xattr::read_xattr_string(path, "user.xdg.referrer.url")
        .or_else(|| crate::xattr::read_xattr_string(path, "user.xdg.origin.referrer"))
        .or_else(|| crate::xattr::read_xattr_string(path, "user.xdg.origin.referrer.url"));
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
}
