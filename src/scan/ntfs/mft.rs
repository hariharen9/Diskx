//! Raw NTFS MFT record parser (FILE records, fixups, attributes, data runs).

pub const ATTR_STANDARD_INFORMATION: u32 = 0x10;
pub const ATTR_ATTRIBUTE_LIST: u32 = 0x20;
pub const ATTR_FILE_NAME: u32 = 0x30;
pub const ATTR_DATA: u32 = 0x80;
pub const ATTR_END: u32 = 0xFFFF_FFFF;

/// DOS-only (8.3) short filename namespace; skipped when a long name exists.
pub const NS_DOS: u8 = 2;

#[derive(Clone, Debug)]
pub struct DataRun {
    /// Starting VCN of this run.
    pub vcn: u64,
    /// Length in clusters.
    pub len: u64,
    /// Target LCN, or None for sparse.
    pub lcn: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct ParsedName {
    pub parent_record: u64,
    pub name: String,
    pub namespace: u8,
    pub flags: u32,
    pub created: u64,
    pub modified: u64,
}

#[derive(Default, Debug)]
pub struct ParsedRecord {
    pub record_num: u64,
    pub seq: u16,
    pub flags: u16,
    pub hard_links: u16,
    pub base_record: u64,
    pub names: Vec<ParsedName>,
    pub std_created: u64,
    pub std_modified: u64,
    pub std_flags: u32,
    pub has_std: bool,
    pub logical: u64,
    pub allocated: u64,
    pub has_data: bool,
    pub data_runs: Vec<DataRun>,
    pub attr_list_data_records: Vec<u64>,
    pub valid: bool,
    pub in_use: bool,
    pub fixup_mismatch: bool,
}

#[inline]
fn u16_at(b: &[u8], o: usize) -> u16 {
    if o + 2 <= b.len() {
        u16::from_le_bytes([b[o], b[o + 1]])
    } else {
        0
    }
}
#[inline]
fn u32_at(b: &[u8], o: usize) -> u32 {
    if o + 4 <= b.len() {
        u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
    } else {
        0
    }
}
#[inline]
fn u64_at(b: &[u8], o: usize) -> u64 {
    if o + 8 <= b.len() {
        u64::from_le_bytes([
            b[o],
            b[o + 1],
            b[o + 2],
            b[o + 3],
            b[o + 4],
            b[o + 5],
            b[o + 6],
            b[o + 7],
        ])
    } else {
        0
    }
}

/// Apply the update-sequence-array fixup in place. Returns false if the record
/// header is too broken to trust.
pub fn apply_fixups(buf: &mut [u8], record_num: u64) -> (bool, bool) {
    let len = buf.len();
    if len < 48 || &buf[0..4] != b"FILE" {
        return (false, false);
    }
    let usa_off = u16_at(buf, 4) as usize;
    let usa_count = u16_at(buf, 6) as usize;
    if usa_count < 1 || usa_off + usa_count * 2 > len {
        return (false, false);
    }
    if usa_count == 1 {
        return (true, false);
    }
    let sectors = usa_count - 1;
    if !len.is_multiple_of(sectors) {
        return (false, false);
    }
    let sector_size = len / sectors;
    let usn = [buf[usa_off], buf[usa_off + 1]];
    let mut mismatch = false;
    for i in 1..usa_count {
        let pos = i * sector_size;
        if pos < 2 || pos > len {
            return (false, false);
        }
        let end = pos - 2;
        if buf[end] != usn[0] || buf[end + 1] != usn[1] {
            mismatch = true;
        }
        buf[end] = buf[usa_off + i * 2];
        buf[end + 1] = buf[usa_off + i * 2 + 1];
    }
    let _ = record_num;
    (true, mismatch)
}

/// Decode NTFS data runs into (vcn, len, lcn) triples.
fn decode_runs(data: &[u8], start_vcn: u64, out: &mut Vec<DataRun>) -> bool {
    let mut pos = 0usize;
    let mut vcn = start_vcn;
    let mut lcn: i64 = 0;
    while pos < data.len() {
        let hdr = data[pos];
        if hdr == 0 {
            break;
        }
        pos += 1;
        let len_size = (hdr & 0x0F) as usize;
        let off_size = (hdr >> 4) as usize;
        if len_size == 0 || len_size > 8 || off_size > 8 {
            return false;
        }
        if pos + len_size + off_size > data.len() {
            return false;
        }
        let mut run_len: u64 = 0;
        for i in 0..len_size {
            run_len |= (data[pos + i] as u64) << (8 * i);
        }
        pos += len_size;
        let lcn_opt = if off_size == 0 {
            None
        } else {
            let mut raw: i64 = 0;
            for i in 0..off_size {
                raw |= (data[pos + i] as i64) << (8 * i);
            }
            let bits = off_size * 8;
            if off_size < 8 && (raw & (1i64 << (bits - 1))) != 0 {
                raw |= !0i64 << bits;
            }
            lcn += raw;
            if lcn < 0 {
                return false;
            }
            Some(lcn as u64)
        };
        pos += off_size;
        if run_len == 0 {
            return false;
        }
        out.push(DataRun {
            vcn,
            len: run_len,
            lcn: lcn_opt,
        });
        vcn = vcn.saturating_add(run_len);
    }
    true
}

/// Parse one in-place MFT record (after applying fixups).
pub fn parse_record(buf: &mut [u8], record_num: u64, collect_runs: bool) -> ParsedRecord {
    let mut rec = ParsedRecord {
        record_num,
        ..Default::default()
    };
    let (ok, mismatch) = apply_fixups(buf, record_num);
    if !ok {
        return rec;
    }
    rec.fixup_mismatch = mismatch;
    let len = buf.len();
    rec.seq = u16_at(buf, 0x10);
    rec.hard_links = u16_at(buf, 0x12);
    rec.flags = u16_at(buf, 0x16);
    rec.in_use = rec.flags & 0x01 != 0;
    // Only in-use records are real files/directories, but a well-formed
    // unused (deleted) record is not a parse error.
    if !rec.in_use {
        rec.valid = true;
        return rec;
    }
    let base_ref = u64_at(buf, 0x20);
    rec.base_record = base_ref & 0x0000_FFFF_FFFF_FFFF;
    let mut off = u16_at(buf, 0x14) as usize;
    let mut guard = 0usize;
    while off + 4 <= len && guard < 512 {
        guard += 1;
        let attr_type = u32_at(buf, off);
        if attr_type == ATTR_END {
            break;
        }
        let attr_len = u32_at(buf, off + 4) as usize;
        if attr_len < 16 || off + attr_len > len {
            break;
        }
        let non_resident = buf[off + 8];
        let name_len = buf[off + 9] as usize;
        let name_off = u16_at(buf, off + 10) as usize;
        let attr_flags = u16_at(buf, off + 12);
        match attr_type {
            ATTR_STANDARD_INFORMATION if non_resident == 0 => {
                let vlen = u32_at(buf, off + 0x10) as usize;
                let voff = u16_at(buf, off + 0x14) as usize;
                if voff + vlen <= attr_len && vlen >= 36 {
                    let v = &buf[off + voff..off + voff + vlen];
                    rec.std_created = u64_at(v, 0);
                    rec.std_modified = u64_at(v, 8);
                    rec.std_flags = u32_at(v, 32);
                    rec.has_std = true;
                }
            }
            ATTR_FILE_NAME if non_resident == 0 => {
                let vlen = u32_at(buf, off + 0x10) as usize;
                let voff = u16_at(buf, off + 0x14) as usize;
                if voff + vlen <= attr_len && vlen >= 0x42 {
                    let v = &buf[off + voff..off + voff + vlen];
                    let parent_ref = u64_at(v, 0);
                    let chars = v[0x40] as usize;
                    let namespace = v[0x41];
                    let name_end = 0x42 + chars * 2;
                    if name_end <= vlen {
                        let mut utf16 = Vec::with_capacity(chars);
                        for i in 0..chars {
                            utf16.push(u16::from_le_bytes([v[0x42 + i * 2], v[0x42 + i * 2 + 1]]));
                        }
                        let name = String::from_utf16_lossy(&utf16);
                        rec.names.push(ParsedName {
                            parent_record: parent_ref & 0x0000_FFFF_FFFF_FFFF,
                            name,
                            namespace,
                            flags: u32_at(v, 0x38),
                            created: u64_at(v, 8),
                            modified: u64_at(v, 0x10),
                        });
                    }
                }
            }
            ATTR_DATA if name_len == 0 => {
                rec.has_data = true;
                if non_resident == 0 {
                    let vlen = u32_at(buf, off + 0x10) as u64;
                    if vlen > rec.logical {
                        rec.logical = vlen;
                    }
                    // Resident data lives inside the MFT record: no clusters allocated.
                } else {
                    if attr_len < 0x40 {
                        off += attr_len;
                        continue;
                    }
                    let start_vcn = u64_at(buf, off + 0x10);
                    let run_off = u16_at(buf, off + 0x20) as usize;
                    let alloc_field = u64_at(buf, off + 0x28);
                    let real = u64_at(buf, off + 0x30);
                    // For compressed attributes the header's AllocatedSize includes
                    // the full compression unit; CompressedSize is the real on-disk
                    // footprint of the stream.
                    let mut alloc = alloc_field;
                    if attr_flags & 0x0001 != 0 && start_vcn == 0 && attr_len >= 0x48 {
                        let compressed = u64_at(buf, off + 0x40);
                        if compressed > 0 && compressed <= alloc_field {
                            alloc = compressed;
                        }
                    }
                    rec.allocated = rec.allocated.saturating_add(alloc);
                    if start_vcn == 0 || real > rec.logical {
                        rec.logical = real;
                    }
                    if collect_runs && run_off >= 0x40 && run_off < attr_len {
                        let _ = decode_runs(
                            &buf[off + run_off..off + attr_len],
                            start_vcn,
                            &mut rec.data_runs,
                        );
                    }
                }
            }
            ATTR_DATA => {
                // Named alternate data stream: its non-resident clusters count
                // toward physical allocation, but the file's logical size is
                // the size of the unnamed main stream.
                if non_resident == 1 && attr_len >= 0x40 {
                    let start_vcn = u64_at(buf, off + 0x10);
                    let alloc_field = u64_at(buf, off + 0x28);
                    let mut alloc = alloc_field;
                    if attr_flags & 0x0001 != 0 && start_vcn == 0 && attr_len >= 0x48 {
                        let compressed = u64_at(buf, off + 0x40);
                        if compressed > 0 && compressed <= alloc_field {
                            alloc = compressed;
                        }
                    }
                    rec.allocated = rec.allocated.saturating_add(alloc);
                }
            }
            ATTR_ATTRIBUTE_LIST if non_resident == 0 => {
                let vlen = u32_at(buf, off + 0x10) as usize;
                let voff = u16_at(buf, off + 0x14) as usize;
                if voff + vlen <= attr_len {
                    let mut p = 0usize;
                    let v = &buf[off + voff..off + voff + vlen];
                    while p + 26 <= v.len() {
                        let e_type = u32_at(v, p);
                        let e_len = u16_at(v, p + 4) as usize;
                        if e_len < 26 || p + e_len > v.len() {
                            break;
                        }
                        let e_name_len = v[p + 6];
                        let file_ref = u64_at(v, p + 16);
                        if e_type == ATTR_DATA && e_name_len == 0 {
                            rec.attr_list_data_records
                                .push(file_ref & 0x0000_FFFF_FFFF_FFFF);
                        }
                        p += e_len;
                    }
                }
            }
            _ => {
                // Skip unnamed attribute list name field usage warnings.
                let _ = name_off;
            }
        }
        off += attr_len;
    }
    rec.valid = true;
    rec
}
