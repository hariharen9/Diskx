//! Optional persistent metadata cache for NTFS volume snapshots.
//!
//! A cache entry is only considered valid when the volume serial, MFT valid
//! data length, USN journal id and next USN all match the live volume, so a
//! cached snapshot can never silently be returned when anything changed.

use crate::format::now_unix;
use crate::model::*;
use std::fs;
use std::io::Write;
use std::path::PathBuf;

const MAGIC: &[u8; 8] = b"DXCACHE1";
const VERSION: u32 = 1;

pub fn cache_dir() -> Option<PathBuf> {
    // Windows: %LOCALAPPDATA%\DiskX\cache. The env var is also honoured on
    // other platforms (useful for tests / custom setups).
    if let Some(p) = std::env::var_os("LOCALAPPDATA") {
        return Some(PathBuf::from(p).join("DiskX").join("cache"));
    }
    #[cfg(unix)]
    {
        if let Some(p) = std::env::var_os("XDG_CACHE_HOME") {
            if !p.is_empty() {
                return Some(PathBuf::from(p).join("diskx"));
            }
        }
        if let Some(p) = std::env::var_os("HOME") {
            if !p.is_empty() {
                return Some(PathBuf::from(p).join(".cache").join("diskx"));
            }
        }
    }
    None
}

pub fn cache_path(serial: u32) -> Option<PathBuf> {
    cache_dir().map(|d| d.join(format!("{:08X}.dxc", serial)))
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn put_i64(out: &mut Vec<u8>, v: i64) {
    out.extend_from_slice(&v.to_le_bytes());
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.pos + n > self.data.len() {
            return None;
        }
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Some(s)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|s| s[0])
    }
    fn u32(&mut self) -> Option<u32> {
        self.take(4)
            .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }
    fn u64(&mut self) -> Option<u64> {
        self.take(8)
            .map(|s| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
    }
    fn i64(&mut self) -> Option<i64> {
        self.u64().map(|v| v as i64)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct CacheStamp {
    pub serial: u32,
    pub mft_valid_length: u64,
    pub journal_id: u64,
    pub next_usn: i64,
}

pub fn save(res: &ScanResult, stamp: CacheStamp, saved_at: u64) -> std::io::Result<PathBuf> {
    let path = cache_path(stamp.serial).ok_or_else(|| std::io::Error::other("no LOCALAPPDATA"))?;
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let mut payload: Vec<u8> = Vec::with_capacity(res.entries.len() * 72 + res.names.len());
    for e in &res.entries {
        put_u64(&mut payload, e.record);
        put_u32(&mut payload, e.parent);
        put_u32(&mut payload, e.name_off);
        put_u32(&mut payload, e.name_len);
        payload.push(e.kind);
        put_u32(&mut payload, e.flags);
        put_u64(&mut payload, e.logical);
        put_u64(&mut payload, e.allocated);
        put_u64(&mut payload, e.created);
        put_u64(&mut payload, e.modified);
        put_u64(&mut payload, e.sub_logical);
        put_u64(&mut payload, e.sub_allocated);
        put_u32(&mut payload, e.sub_files);
        put_u32(&mut payload, e.sub_dirs);
        payload.push(if e.is_link_dup { 1 } else { 0 });
    }
    payload.extend_from_slice(&res.names);
    let hash = blake3::hash(&payload);
    let mut out: Vec<u8> = Vec::with_capacity(payload.len() + 128);
    out.extend_from_slice(MAGIC);
    put_u32(&mut out, VERSION);
    put_u32(&mut out, stamp.serial);
    put_u64(&mut out, stamp.mft_valid_length);
    put_u64(&mut out, stamp.journal_id);
    put_i64(&mut out, stamp.next_usn);
    put_u64(&mut out, saved_at);
    put_u32(&mut out, res.meta.bytes_per_cluster);
    put_u32(&mut out, res.meta.bytes_per_sector);
    put_u64(&mut out, res.meta.total_bytes);
    put_u64(&mut out, res.meta.free_bytes);
    put_u64(&mut out, res.entries.len() as u64);
    put_u64(&mut out, res.names.len() as u64);
    out.extend_from_slice(hash.as_bytes());
    out.extend_from_slice(&payload);
    let tmp = path.with_extension("tmp");
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(&out)?;
        f.sync_all().ok();
    }
    fs::rename(&tmp, &path)?;
    Ok(path)
}

/// Load and validate a cached volume snapshot.
pub fn load(stamp: CacheStamp) -> Option<ScanResult> {
    let (res, cached_stamp) = load_matching_journal(stamp.serial, stamp.journal_id)?;
    if cached_stamp.mft_valid_length != stamp.mft_valid_length
        || cached_stamp.next_usn != stamp.next_usn
    {
        return None;
    }
    Some(res)
}

/// Load a cached volume snapshot whose volume serial and USN journal ID match,
/// returning its stored stamp so the caller can decide between an exact hit,
/// incremental USN sync, or a full rescan.
pub fn load_matching_journal(serial: u32, journal_id: u64) -> Option<(ScanResult, CacheStamp)> {
    let path = cache_path(serial)?;
    let data = fs::read(&path).ok()?;
    let mut r = Reader {
        data: &data,
        pos: 0,
    };
    if r.take(8)? != MAGIC {
        return None;
    }
    if r.u32()? != VERSION {
        return None;
    }
    let file_serial = r.u32()?;
    let mft_valid_length = r.u64()?;
    let file_journal_id = r.u64()?;
    let next_usn = r.i64()?;
    let saved_at = r.u64()?;
    let cluster = r.u32()?;
    let sector = r.u32()?;
    let total_bytes = r.u64()?;
    let free_bytes = r.u64()?;
    let entry_count = r.u64()? as usize;
    let names_len = r.u64()? as usize;
    let hash_bytes = r.take(32)?;
    let payload = &data[r.pos..];
    if file_serial != serial || file_journal_id != journal_id {
        return None;
    }
    let expected_len = entry_count.checked_mul(82)?.checked_add(names_len)?;
    if payload.len() != expected_len {
        return None;
    }
    let hash = blake3::hash(payload);
    if hash.as_bytes() != hash_bytes {
        return None;
    }
    let mut pr = Reader {
        data: payload,
        pos: 0,
    };
    let mut entries = Vec::with_capacity(entry_count);
    for _ in 0..entry_count {
        let record = pr.u64()?;
        let parent = pr.u32()?;
        let name_off = pr.u32()?;
        let name_len = pr.u32()?;
        let kind = pr.u8()?;
        let flags = pr.u32()?;
        let logical = pr.u64()?;
        let allocated = pr.u64()?;
        let created = pr.u64()?;
        let modified = pr.u64()?;
        let sub_logical = pr.u64()?;
        let sub_allocated = pr.u64()?;
        let sub_files = pr.u32()?;
        let sub_dirs = pr.u32()?;
        let is_link_dup = pr.u8()? != 0;
        entries.push(Entry {
            record,
            parent,
            first_child: NONE,
            next_sibling: NONE,
            name_off,
            name_len,
            kind,
            flags,
            logical,
            allocated,
            created,
            modified,
            sub_logical,
            sub_allocated,
            sub_files,
            sub_dirs,
            is_link_dup,
        });
    }
    let names = pr.take(names_len)?.to_vec();
    let now = now_unix();
    let age = (now - saved_at as i64).max(0) as u64;
    let meta = ScanMeta {
        target: String::new(),
        volume: String::new(),
        volume_serial: serial,
        filesystem: "NTFS".to_string(),
        source: ScanSource::Cache,
        is_volume: true,
        duration_ms: 0,
        bytes_per_cluster: cluster,
        bytes_per_sector: sector,
        total_bytes,
        free_bytes,
        allocated_estimated: false,
        hard_links: 0,
        reparse_points: 0,
        skipped_errors: 0,
        warnings: Vec::new(),
        cache_used: true,
        cache_age_secs: Some(age),
        excludes: Vec::new(),
    };
    let mut res = ScanResult {
        meta,
        names,
        entries,
        unique_allocated: 0,
        unique_files: 0,
    };
    res.rebuild_links();
    res.aggregate(0);
    Some((
        res,
        CacheStamp {
            serial: file_serial,
            mft_valid_length,
            journal_id: file_journal_id,
            next_usn,
        },
    ))
}

/// Delete cached snapshots. Returns number of files removed.
pub fn clear() -> usize {
    let Some(dir) = cache_dir() else { return 0 };
    let mut n = 0;
    if let Ok(rd) = fs::read_dir(&dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().and_then(|s| s.to_str()) == Some("dxc") && fs::remove_file(&p).is_ok()
            {
                n += 1;
            }
        }
    }
    n
}
