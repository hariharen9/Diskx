//! Minimal zero-dependency parser for macOS property-list (plist) strings.
//!
//! macOS stores several useful metadata values in xattrs as binary (`bplist00`)
//! or XML plists: download provenance (`kMDItemWhereFroms`), Finder tags
//! (`_kMDItemUserTags`), Finder comments, etc. This module extracts all string
//! values (recursing into arrays/dictionaries) without pulling in a plist crate.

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

fn parse_bplist_strings(bytes: &[u8]) -> Vec<String> {
    let Some(parsed) = parse_bplist_strings_opt(bytes) else {
        return Vec::new();
    };
    parsed
}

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

fn xml_unescape(text: &str) -> String {
    text.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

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

/// Extract all strings from a binary plist, XML plist, or plain UTF-8 value.
pub fn parse_plist_strings(bytes: &[u8]) -> Vec<String> {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn test_bplist(values: &[&str]) -> Vec<u8> {
        let mut objects: Vec<Vec<u8>> = Vec::new();
        let mut array = vec![0xA0 | (values.len() as u8)];
        for i in 0..values.len() {
            array.push((i + 1) as u8);
        }
        objects.push(array);
        for value in values {
            let bytes = value.as_bytes();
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
    fn parses_binary_and_xml_plist_strings() {
        let urls = [
            "https://example.com/files/some-long-name.zip",
            "https://google.com/search?q=test",
        ];
        let binary = test_bplist(&urls);
        assert_eq!(parse_plist_strings(&binary), urls);

        let long = format!("https://example.com/files/{}.zip", "x".repeat(300));
        let long_urls = [
            "https://example.com/files/some-long-name.zip",
            long.as_str(),
        ];
        let binary_long = test_bplist(&long_urls);
        assert_eq!(parse_plist_strings(&binary_long), long_urls);

        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><array>
<string>https://cdn.example.org/a.zip?x=1&amp;y=2</string>
<string>https://example.org/page</string>
</array></plist>"#;
        assert_eq!(
            parse_plist_strings(xml.as_bytes()),
            vec![
                "https://cdn.example.org/a.zip?x=1&y=2".to_string(),
                "https://example.org/page".to_string()
            ]
        );
        assert_eq!(
            parse_plist_strings(b"https://raw.example.com/file.bin"),
            vec!["https://raw.example.com/file.bin".to_string()]
        );
        assert!(parse_plist_strings(b"").is_empty());
    }
}
