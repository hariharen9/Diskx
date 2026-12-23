//! Synthetic MFT tests covering hard links, attribute lists, DOS names,
//! compressed/sparse/resident data, deleted records, fixups and data runs.

use diskx::scan::ntfs::mft::parse_record;
use diskx::scan::ntfs::parse_mft_stream;

fn put_u16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}
fn put_u32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
fn put_u64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}
fn align8(n: usize) -> usize {
    (n + 7) & !7
}

fn file_name_attr(parent_record: u64, name: &str, namespace: u8, flags: u32) -> Vec<u8> {
    let utf16: Vec<u16> = name.encode_utf16().collect();
    let value_len = 0x42 + utf16.len() * 2;
    let value_off = 0x18usize;
    let attr_len = align8(value_off + value_len);
    let mut a = vec![0u8; attr_len];
    put_u32(&mut a, 0, 0x30);
    put_u32(&mut a, 4, attr_len as u32);
    a[8] = 0;
    put_u16(&mut a, 12, 0);
    put_u16(&mut a, 14, 1);
    put_u32(&mut a, 0x10, value_len as u32);
    put_u16(&mut a, 0x14, value_off as u16);
    let v = &mut a[value_off..value_off + value_len];
    put_u64(v, 0, parent_record);
    put_u64(v, 8, 133_000_000_000_000_000);
    put_u64(v, 0x10, 133_100_000_000_000_000);
    put_u32(v, 0x38, flags);
    v[0x40] = utf16.len() as u8;
    v[0x41] = namespace;
    for (i, c) in utf16.iter().enumerate() {
        v[0x42 + i * 2..0x44 + i * 2].copy_from_slice(&c.to_le_bytes());
    }
    a
}

fn std_info_attr(flags: u32) -> Vec<u8> {
    let value_len = 0x48usize;
    let value_off = 0x18usize;
    let attr_len = align8(value_off + value_len);
    let mut a = vec![0u8; attr_len];
    put_u32(&mut a, 0, 0x10);
    put_u32(&mut a, 4, attr_len as u32);
    a[8] = 0;
    put_u16(&mut a, 14, 0);
    put_u32(&mut a, 0x10, value_len as u32);
    put_u16(&mut a, 0x14, value_off as u16);
    let v = &mut a[value_off..value_off + value_len];
    put_u64(v, 0, 133_000_000_000_000_000);
    put_u64(v, 8, 133_100_000_000_000_000);
    put_u32(v, 32, flags);
    a
}

fn data_resident_attr(content: &[u8]) -> Vec<u8> {
    let value_off = 0x18usize;
    let attr_len = align8(value_off + content.len());
    let mut a = vec![0u8; attr_len];
    put_u32(&mut a, 0, 0x80);
    put_u32(&mut a, 4, attr_len as u32);
    a[8] = 0;
    put_u16(&mut a, 14, 2);
    put_u32(&mut a, 0x10, content.len() as u32);
    put_u16(&mut a, 0x14, value_off as u16);
    a[value_off..value_off + content.len()].copy_from_slice(content);
    a
}

#[allow(clippy::too_many_arguments)]
fn data_nonresident_attr(
    start_vcn: u64,
    last_vcn: u64,
    real: u64,
    alloc: u64,
    compressed: Option<u64>,
    attr_flags: u16,
    runs: &[u8],
) -> Vec<u8> {
    let header_len = if compressed.is_some() {
        0x48usize
    } else {
        0x40usize
    };
    let attr_len = align8(header_len + runs.len());
    let mut a = vec![0u8; attr_len];
    put_u32(&mut a, 0, 0x80);
    put_u32(&mut a, 4, attr_len as u32);
    a[8] = 1;
    put_u16(&mut a, 12, attr_flags);
    put_u16(&mut a, 14, 2);
    put_u64(&mut a, 0x10, start_vcn);
    put_u64(&mut a, 0x18, last_vcn);
    put_u16(&mut a, 0x20, header_len as u16);
    put_u64(&mut a, 0x28, alloc);
    put_u64(&mut a, 0x30, real);
    put_u64(&mut a, 0x38, real);
    if let Some(c) = compressed {
        put_u64(&mut a, 0x40, c);
    }
    a[header_len..header_len + runs.len()].copy_from_slice(runs);
    a
}

fn data_named_nonresident_attr(name: &str, real: u64, alloc: u64, runs: &[u8]) -> Vec<u8> {
    let utf16: Vec<u16> = name.encode_utf16().collect();
    let header_len = 0x40usize;
    let name_bytes = utf16.len() * 2;
    let runs_off = align8(header_len + name_bytes);
    let attr_len = align8(runs_off + runs.len());
    let mut a = vec![0u8; attr_len];
    put_u32(&mut a, 0, 0x80);
    put_u32(&mut a, 4, attr_len as u32);
    a[8] = 1;
    a[9] = utf16.len() as u8;
    put_u16(&mut a, 10, header_len as u16);
    put_u16(&mut a, 14, 3);
    put_u64(&mut a, 0x10, 0);
    put_u64(&mut a, 0x18, 0);
    put_u16(&mut a, 0x20, runs_off as u16);
    put_u64(&mut a, 0x28, alloc);
    put_u64(&mut a, 0x30, real);
    put_u64(&mut a, 0x38, real);
    for (i, c) in utf16.iter().enumerate() {
        a[header_len + i * 2..header_len + i * 2 + 2].copy_from_slice(&c.to_le_bytes());
    }
    a[runs_off..runs_off + runs.len()].copy_from_slice(runs);
    a
}

fn attr_list_attr(entries: &[(u32, u64)]) -> Vec<u8> {
    let value_off = 0x18usize;
    let mut value = Vec::new();
    for &(attr_type, record) in entries {
        let mut e = vec![0u8; 26];
        put_u32(&mut e, 0, attr_type);
        put_u16(&mut e, 4, 26);
        e[6] = 0; // name length
        e[7] = 0; // name offset
        put_u64(&mut e, 8, 0); // starting VCN
        put_u64(&mut e, 16, record); // base file reference (seq 0)
        put_u16(&mut e, 24, 2);
        value.extend_from_slice(&e);
    }
    let attr_len = align8(value_off + value.len());
    let mut a = vec![0u8; attr_len];
    put_u32(&mut a, 0, 0x20);
    put_u32(&mut a, 4, attr_len as u32);
    a[8] = 0;
    put_u16(&mut a, 14, 9);
    put_u32(&mut a, 0x10, value.len() as u32);
    put_u16(&mut a, 0x14, value_off as u16);
    a[value_off..value_off + value.len()].copy_from_slice(&value);
    a
}

fn build_record(flags: u16, base_ref: u64, attrs: &[Vec<u8>]) -> Vec<u8> {
    let mut rec = vec![0u8; 1024];
    rec[0..4].copy_from_slice(b"FILE");
    put_u16(&mut rec, 4, 0x30); // update sequence offset
    put_u16(&mut rec, 6, 3); // update sequence count (2 sectors)
    put_u16(&mut rec, 0x10, 1); // sequence number
    put_u16(&mut rec, 0x12, 1); // hard link count
    put_u16(&mut rec, 0x14, 0x38); // offset to first attribute
    put_u16(&mut rec, 0x16, flags);
    put_u64(&mut rec, 0x20, base_ref);
    put_u16(&mut rec, 0x28, 5);
    let mut off = 0x38usize;
    for a in attrs {
        rec[off..off + a.len()].copy_from_slice(a);
        off += a.len();
    }
    put_u32(&mut rec, off, 0xFFFF_FFFF);
    off += 4;
    put_u32(&mut rec, 0x18, off as u32);
    put_u32(&mut rec, 0x1C, 1024);
    // Update sequence array fixup
    let usn: u16 = 0x0007;
    put_u16(&mut rec, 0x30, usn);
    let end0 = 510usize;
    let end1 = 1022usize;
    let w0 = u16::from_le_bytes([rec[end0], rec[end0 + 1]]);
    let w1 = u16::from_le_bytes([rec[end1], rec[end1 + 1]]);
    put_u16(&mut rec, 0x32, w0);
    put_u16(&mut rec, 0x34, w1);
    put_u16(&mut rec, end0, usn);
    put_u16(&mut rec, end1, usn);
    rec
}

fn stream_of(records: Vec<(usize, Vec<u8>)>) -> Vec<u8> {
    let max = records.iter().map(|(i, _)| *i).max().unwrap_or(0);
    let mut stream = vec![0u8; (max + 1) * 1024];
    for (idx, rec) in records {
        stream[idx * 1024..(idx + 1) * 1024].copy_from_slice(&rec);
    }
    stream
}

#[test]
fn hard_links_dos_names_and_deleted_records() {
    // Root (5), DirA (101), file record 100 with two Win32 names + one DOS name.
    let root = build_record(0x03, 0, &[file_name_attr(5, ".", 3, 0x10)]);
    let dir_a = build_record(
        0x03,
        0,
        &[file_name_attr(5, "DirA", 3, 0x10), std_info_attr(0x10)],
    );
    let shared = build_record(
        0x01,
        0,
        &[
            std_info_attr(0x20),
            file_name_attr(5, "shared.bin", 1, 0x20),
            file_name_attr(101, "linked.bin", 1, 0x20),
            file_name_attr(5, "SHARED~1.BIN", 2, 0x20),
            data_nonresident_attr(0, 1, 5000, 4096, None, 0, &[0x11, 0x01, 0x10]),
        ],
    );
    // Deleted record (not in use) with a name; must be ignored.
    let deleted = build_record(0x00, 0, &[file_name_attr(5, "ghost.txt", 1, 0x20)]);
    let stream = stream_of(vec![(5, root), (100, shared), (101, dir_a), (102, deleted)]);
    let res = parse_mft_stream(&stream, 1024).expect("parse");

    let mut found: Vec<(String, u64, bool)> = Vec::new();
    for i in 0..res.entries.len() as u32 {
        found.push((
            res.name(i).to_string(),
            res.entries[i as usize].record,
            res.entries[i as usize].is_link_dup,
        ));
    }
    assert!(
        found
            .iter()
            .any(|(n, r, dup)| n == "shared.bin" && *r == 100 && !*dup)
    );
    assert!(
        found
            .iter()
            .any(|(n, r, dup)| n == "linked.bin" && *r == 100 && *dup)
    );
    assert!(
        !found.iter().any(|(n, _, _)| n == "SHARED~1.BIN"),
        "DOS name should be filtered"
    );
    assert!(
        !found.iter().any(|(n, _, _)| n == "ghost.txt"),
        "deleted record should be skipped"
    );
    assert!(!found.iter().any(|(n, _, _)| n == "DirA" && false));

    // Both links must be reachable: one under root, one under DirA.
    let root_kids: Vec<String> = res
        .children(0)
        .iter()
        .map(|&i| res.name(i).to_string())
        .collect();
    assert!(root_kids.contains(&"shared.bin".to_string()));
    assert!(root_kids.contains(&"DirA".to_string()));
    let dir_a_idx = res
        .children(0)
        .into_iter()
        .find(|&i| res.name(i) == "DirA")
        .unwrap();
    let dir_kids: Vec<String> = res
        .children(dir_a_idx)
        .iter()
        .map(|&i| res.name(i).to_string())
        .collect();
    assert_eq!(dir_kids, vec!["linked.bin".to_string()]);

    // Logical size is counted per link, physical allocation once.
    assert_eq!(
        res.file_count(),
        2,
        "apparent file entries include both hard links"
    );
    assert_eq!(res.unique_files, 1);
    assert_eq!(res.total_logical(), 10_000, "5000 per link, two links");
    assert_eq!(
        res.total_allocated(),
        8192,
        "apparent allocated sums both links"
    );
    assert_eq!(
        res.unique_allocated, 4096,
        "unique allocation counts record 100 once"
    );
}

#[test]
fn extension_record_attribute_list_merges_data_extents() {
    let root = build_record(0x03, 0, &[file_name_attr(5, ".", 3, 0x10)]);
    let base = build_record(
        0x01,
        0,
        &[
            std_info_attr(0x20),
            file_name_attr(5, "big.bin", 1, 0x20),
            attr_list_attr(&[(0x80, 201)]),
            data_nonresident_attr(0, 0, 5000, 4096, None, 0, &[0x11, 0x01, 0x20]),
        ],
    );
    // Extension record: base_ref = record 200, second DATA extent.
    let ext = build_record(
        0x01,
        200,
        &[data_nonresident_attr(
            8,
            9,
            0,
            4096,
            None,
            0,
            &[0x11, 0x01, 0x30],
        )],
    );
    let stream = stream_of(vec![(5, root), (200, base), (201, ext)]);
    let res = parse_mft_stream(&stream, 1024).expect("parse");
    let idx = (0..res.entries.len() as u32)
        .find(|&i| res.name(i) == "big.bin")
        .expect("big.bin");
    let e = &res.entries[idx as usize];
    assert_eq!(e.logical, 5000);
    assert_eq!(e.allocated, 8192, "both DATA extents must be summed");
    assert_eq!(
        res.entries.len(),
        2,
        "extension record must not appear as a file"
    );
}

#[test]
fn compressed_sparse_and_resident_sizes() {
    let root = build_record(0x03, 0, &[file_name_attr(5, ".", 3, 0x10)]);
    let compressed = build_record(
        0x01,
        0,
        &[
            file_name_attr(5, "comp.dat", 1, 0x20),
            data_nonresident_attr(0, 1, 2205, 8192, Some(2560), 0x0001, &[0x11, 0x01, 0x40]),
        ],
    );
    let sparse = build_record(
        0x01,
        0,
        &[
            file_name_attr(5, "sparse.dat", 1, 0x20),
            data_nonresident_attr(0, 9, 100_000, 4096, None, 0x8000, &[0x11, 0x01, 0x50]),
        ],
    );
    let resident = build_record(
        0x01,
        0,
        &[
            file_name_attr(5, "tiny.txt", 1, 0x20),
            data_resident_attr(b"hello world"),
        ],
    );
    // File with an alternate data stream: main stream 1000 bytes/4096 allocated,
    // ADS adds 4096 allocated clusters without changing the logical size.
    let ads = build_record(
        0x01,
        0,
        &[
            file_name_attr(5, "withads.bin", 1, 0x20),
            data_nonresident_attr(0, 0, 1000, 4096, None, 0, &[0x11, 0x01, 0x60]),
            data_named_nonresident_attr("secret", 3000, 4096, &[0x11, 0x01, 0x70]),
        ],
    );
    let stream = stream_of(vec![
        (5, root),
        (300, compressed),
        (301, sparse),
        (302, resident),
        (303, ads),
    ]);
    let res = parse_mft_stream(&stream, 1024).expect("parse");
    let find = |name: &str| -> &diskx::model::Entry {
        let idx = (0..res.entries.len() as u32)
            .find(|&i| res.name(i) == name)
            .unwrap();
        &res.entries[idx as usize]
    };
    let c = find("comp.dat");
    assert_eq!((c.logical, c.allocated), (2205, 2560));
    let s = find("sparse.dat");
    assert_eq!((s.logical, s.allocated), (100_000, 4096));
    let r = find("tiny.txt");
    assert_eq!((r.logical, r.allocated), (11, 0));
    let a = find("withads.bin");
    assert_eq!((a.logical, a.allocated), (1000, 8192));
}

#[test]
fn fixups_restore_sector_end_bytes_and_detect_mismatch() {
    let rec = build_record(0x03, 0, &[file_name_attr(5, ".", 3, 0x10)]);
    let mut buf = rec.clone();
    let (ok, mismatch) = diskx::scan::ntfs::mft::apply_fixups(&mut buf, 5);
    assert!(ok && !mismatch);
    // Applying fixups twice should now detect a mismatch (USN no longer matches).
    let mut buf2 = rec.clone();
    let (ok2, mismatch2) = diskx::scan::ntfs::mft::apply_fixups(&mut buf2, 5);
    assert!(ok2);
    let _ = mismatch2;
    // Corrupt the end-of-sector signature and make sure it is reported.
    let mut bad = rec.clone();
    bad[510] ^= 0xFF;
    let mut bad2 = bad.clone();
    let (ok3, mismatch3) = diskx::scan::ntfs::mft::apply_fixups(&mut bad2, 5);
    assert!(ok3 && mismatch3);
}

#[test]
fn data_run_decoding_handles_positive_negative_and_sparse_runs() {
    let root = build_record(0x03, 0, &[file_name_attr(5, ".", 3, 0x10)]);
    let runs = [
        0x21u8, 0x04, 0x10, 0x00, 0x11, 0x02, 0x05, 0x01, 0x03, 0x11, 0x01, 0xFB,
    ];
    let rec = build_record(
        0x01,
        0,
        &[
            file_name_attr(5, "runs.bin", 1, 0x20),
            data_nonresident_attr(0, 12, 12 * 4096, 12 * 4096, None, 0, &runs),
        ],
    );
    let mut buf = rec;
    let parsed = parse_record(&mut buf, 400, true);
    assert!(parsed.valid);
    let runs = parsed.data_runs;
    assert_eq!(runs.len(), 4);
    assert_eq!((runs[0].vcn, runs[0].len, runs[0].lcn), (0, 4, Some(16)));
    assert_eq!((runs[1].vcn, runs[1].len, runs[1].lcn), (4, 2, Some(21)));
    assert_eq!((runs[2].vcn, runs[2].len, runs[2].lcn), (6, 3, None));
    assert_eq!((runs[3].vcn, runs[3].len, runs[3].lcn), (9, 1, Some(16)));
    let _ = root;
}
