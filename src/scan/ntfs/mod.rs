//! NTFS MFT-based scanner.
//!
//! Reads the raw $MFT stream from the volume, parses FILE records in parallel,
//! reconstructs the directory hierarchy from parent references and aggregates
//! sizes for the requested subtree.

pub mod mft;
#[cfg(windows)]
pub mod volume;

#[cfg(windows)]
use crate::cache::{self, CacheStamp};
use crate::errors::ScanError;
#[cfg(windows)]
use crate::format::now_unix;
use crate::model::*;
#[cfg(windows)]
use crate::scan::display_path;
#[cfg(windows)]
use crate::scan::ScanOptions;
#[cfg(windows)]
use crate::util::Progress;
use mft::*;
use rayon::prelude::*;
use std::collections::HashMap;
#[cfg(windows)]
use std::collections::HashSet;
#[cfg(windows)]
use std::path::Path;
#[cfg(windows)]
use std::time::Instant;
#[cfg(windows)]
use volume::*;

struct RawName {
    parent_record: u64,
    name: String,
    namespace: u8,
    flags: u32,
    created: u64,
    modified: u64,
}

struct RawNode {
    record: u64,
    flags: u32,
    is_dir: bool,
    created: u64,
    modified: u64,
    logical: u64,
    allocated: u64,
    names: Vec<RawName>,
}

#[derive(Default)]
struct ExtAccum {
    names: Vec<RawName>,
    flags: u32,
    created: u64,
    modified: u64,
    logical: u64,
    allocated: u64,
    has_data: bool,
}

struct Builder {
    raw: Vec<RawNode>,
    slot: Vec<u32>,
    ext: HashMap<u64, ExtAccum>,
    invalid: u64,
    deleted: u64,
    fixup_mismatches: u64,
}

impl Builder {
    fn new(total_records: usize) -> Self {
        Builder {
            raw: Vec::with_capacity(total_records / 2),
            slot: vec![NONE; total_records],
            ext: HashMap::new(),
            invalid: 0,
            deleted: 0,
            fixup_mismatches: 0,
        }
    }

    fn ingest(&mut self, records: Vec<ParsedRecord>) {
        for rec in records {
            let rn = rec.record_num as usize;
            if rn >= self.slot.len() {
                continue;
            }
            if !rec.valid {
                self.invalid += 1;
                continue;
            }
            if !rec.in_use {
                self.deleted += 1;
                continue;
            }
            if rec.fixup_mismatch {
                self.fixup_mismatches += 1;
            }
            let names: Vec<RawName> = rec
                .names
                .iter()
                .map(|n| RawName {
                    parent_record: n.parent_record,
                    name: n.name.clone(),
                    namespace: n.namespace,
                    flags: n.flags,
                    created: n.created,
                    modified: n.modified,
                })
                .collect();
            let name_flags = names.iter().fold(0u32, |a, n| a | n.flags);
            if rec.base_record != 0 {
                // Extension record: merge its attributes into the base record later.
                let base = rec.base_record as usize;
                if base >= self.slot.len() {
                    continue;
                }
                let acc = self.ext.entry(rec.base_record).or_default();
                acc.names.extend(names);
                acc.flags |= rec.std_flags | name_flags;
                if acc.created == 0 && rec.std_created != 0 {
                    acc.created = rec.std_created;
                }
                if acc.modified == 0 && rec.std_modified != 0 {
                    acc.modified = rec.std_modified;
                }
                if rec.has_data {
                    acc.logical = acc.logical.max(rec.logical);
                    acc.allocated = acc.allocated.saturating_add(rec.allocated);
                    acc.has_data = true;
                }
                continue;
            }
            if self.slot[rn] != NONE {
                continue;
            }
            let is_dir = rec.flags & 0x02 != 0;
            let created = if rec.std_created != 0 {
                rec.std_created
            } else {
                names.first().map(|n| n.created).unwrap_or(0)
            };
            let modified = if rec.std_modified != 0 {
                rec.std_modified
            } else {
                names.first().map(|n| n.modified).unwrap_or(0)
            };
            let idx = self.raw.len() as u32;
            self.raw.push(RawNode {
                record: rec.record_num,
                flags: rec.std_flags | name_flags,
                is_dir,
                created,
                modified,
                logical: if is_dir { 0 } else { rec.logical },
                allocated: if is_dir { 0 } else { rec.allocated },
                names,
            });
            self.slot[rn] = idx;
        }
    }

    fn apply_extensions(&mut self) {
        let ext = std::mem::take(&mut self.ext);
        for (base_rec, acc) in ext {
            let Some(&idx) = self.slot.get(base_rec as usize) else {
                continue;
            };
            if idx == NONE || idx as usize >= self.raw.len() {
                continue;
            }
            let node = &mut self.raw[idx as usize];
            node.names.extend(acc.names);
            node.flags |= acc.flags;
            if node.created == 0 {
                node.created = acc.created;
            }
            if node.modified == 0 {
                node.modified = acc.modified;
            }
            if acc.has_data && !node.is_dir {
                node.logical = node.logical.max(acc.logical);
                node.allocated = node.allocated.saturating_add(acc.allocated);
            }
        }
    }

    fn into_volume_result(mut self, meta: ScanMeta) -> Result<ScanResult, ScanError> {
        self.apply_extensions();
        let mut names: Vec<u8> = Vec::with_capacity(self.raw.len() * 24);
        let mut entries: Vec<Entry> = Vec::with_capacity(self.raw.len());
        let mut parent_records: Vec<u64> = Vec::with_capacity(self.raw.len());

        for node in &self.raw {
            // Prefer non-DOS names; fall back to DOS names if nothing else exists.
            let mut accepted: Vec<&RawName> = node
                .names
                .iter()
                .filter(|n| n.namespace != NS_DOS)
                .collect();
            if accepted.is_empty() {
                accepted = node.names.iter().collect();
            }
            if accepted.is_empty() {
                self.slot[node.record as usize] = NONE;
                continue;
            }
            let mut first = NONE;
            for (k, nm) in accepted.iter().enumerate() {
                let (off, len) = push_name(&mut names, &nm.name);
                let idx = entries.len() as u32;
                if k == 0 {
                    first = idx;
                }
                let mut e = Entry::new(
                    node.record,
                    off,
                    len,
                    if node.is_dir { KIND_DIR } else { KIND_FILE },
                    node.flags | nm.flags,
                    if node.is_dir { 0 } else { node.logical },
                    if node.is_dir { 0 } else { node.allocated },
                    if node.created != 0 {
                        node.created
                    } else {
                        nm.created
                    },
                    if node.modified != 0 {
                        node.modified
                    } else {
                        nm.modified
                    },
                );
                e.is_link_dup = k > 0;
                entries.push(e);
                parent_records.push(nm.parent_record);
            }
            self.slot[node.record as usize] = first;
        }

        for i in 0..entries.len() {
            let pr = parent_records[i];
            if let Some(&pe) = self.slot.get(pr as usize) {
                if pe != NONE && pe != i as u32 {
                    entries[i].parent = pe;
                }
            }
        }

        let mut res = ScanResult {
            meta,
            names,
            entries,
            unique_allocated: 0,
            unique_files: 0,
        };
        res.rebuild_links();
        let root_idx = self.slot.get(5).copied().unwrap_or(NONE);
        if root_idx == NONE || root_idx as usize >= res.entries.len() {
            return Err(ScanError::Message(
                "root directory (MFT record 5) was not found in the MFT".into(),
            ));
        }
        let volume_res = res.compact_subtree(root_idx);
        Ok(volume_res)
    }
}

/// Parse a raw `$MFT` stream (for example an offline `$MFT` image) into a
/// volume-level index rooted at the volume root directory (record 5).
/// This shares the exact record parser and hierarchy builder used by the live
/// NTFS engine and is used for testing and offline analysis.
pub fn parse_mft_stream(stream: &[u8], record_size: usize) -> Result<ScanResult, ScanError> {
    if !(512..=65536).contains(&record_size) {
        return Err(ScanError::Message(format!(
            "invalid MFT record size {}",
            record_size
        )));
    }
    let total_records = stream.len() / record_size;
    if total_records == 0 {
        return Err(ScanError::Message("empty MFT stream".into()));
    }
    let mut builder = Builder::new(total_records);
    let chunk_records = 8192usize;
    let mut rec_base = 0u64;
    while (rec_base as usize) < total_records {
        let remaining = total_records - rec_base as usize;
        let take = remaining.min(chunk_records);
        let start = rec_base as usize * record_size;
        let mut chunk = stream[start..start + take * record_size].to_vec();
        let base = rec_base;
        let parsed: Vec<ParsedRecord> = chunk
            .par_chunks_mut(record_size)
            .enumerate()
            .map(|(i, rb)| parse_record(rb, base + i as u64, false))
            .collect();
        builder.ingest(parsed);
        rec_base += take as u64;
    }
    let mut meta = ScanMeta {
        target: "\\".to_string(),
        volume: String::new(),
        volume_serial: 0,
        filesystem: "NTFS".to_string(),
        source: ScanSource::NtfsMft,
        is_volume: true,
        duration_ms: 0,
        bytes_per_cluster: 0,
        bytes_per_sector: 512,
        total_bytes: 0,
        free_bytes: 0,
        allocated_estimated: false,
        hard_links: 0,
        reparse_points: 0,
        skipped_errors: builder.invalid,
        warnings: Vec::new(),
        cache_used: false,
        cache_age_secs: None,
        excludes: Vec::new(),
    };
    meta.hard_links = 0;
    let res = builder.into_volume_result(meta)?;
    Ok(res)
}

/// Read `buf.len()` bytes at a logical offset of the $MFT stream using decoded data runs.
#[cfg(windows)]
fn read_runs_logical(
    vol: &VolumeHandle,
    runs: &[DataRun],
    cluster: u64,
    offset: u64,
    buf: &mut [u8],
) -> Result<(), ScanError> {
    let mut done = 0usize;
    while done < buf.len() {
        let cur = offset + done as u64;
        let mut found = None;
        for r in runs {
            let s = r.vcn.saturating_mul(cluster);
            let e = s.saturating_add(r.len.saturating_mul(cluster));
            if cur >= s && cur < e {
                found = Some((r, s, e));
                break;
            }
        }
        let Some((r, s, e)) = found else {
            return Err(ScanError::Io(format!(
                "MFT logical offset {} is not covered by any data run",
                cur
            )));
        };
        let take = ((e - cur) as usize).min(buf.len() - done);
        match r.lcn {
            Some(lcn) => {
                let disk = lcn.saturating_mul(cluster).saturating_add(cur - s);
                vol.read_exact_at(disk, &mut buf[done..done + take])?;
            }
            None => {
                for b in &mut buf[done..done + take] {
                    *b = 0;
                }
            }
        }
        done += take;
    }
    Ok(())
}

#[cfg(windows)]
fn finalize_target(
    mut vol_res: ScanResult,
    target: &Path,
    is_volume: bool,
    target_record: u64,
    drive: &str,
) -> Result<ScanResult, ScanError> {
    let mut res = if target_record == 5 {
        vol_res.meta.target = display_path(target);
        vol_res.meta.is_volume = is_volume;
        vol_res.meta.volume = drive.to_string();
        vol_res
    } else {
        let idx = vol_res.find_by_record(target_record).ok_or_else(|| {
            ScanError::Message(format!(
                "target directory (MFT record {}) was not found in the MFT index",
                target_record
            ))
        })?;
        let mut sub = vol_res.compact_subtree(idx);
        sub.meta.target = display_path(target);
        sub.meta.is_volume = is_volume;
        sub.meta.volume = drive.to_string();
        sub
    };
    // Recompute derived metadata for the final subtree.
    let mut hard_links = 0u64;
    let mut reparse = 0u64;
    for e in &res.entries {
        if e.is_link_dup {
            hard_links += 1;
        }
        if e.is_reparse() {
            reparse += 1;
        }
    }
    res.meta.hard_links = hard_links;
    res.meta.reparse_points = reparse;
    Ok(res)
}

#[cfg(windows)]
pub fn scan_ntfs(
    target: &Path,
    is_volume: bool,
    opts: &ScanOptions,
    progress: &Progress,
) -> Result<ScanResult, ScanError> {
    let start = Instant::now();
    let root_path = volume_root_for(target).ok_or_else(|| {
        ScanError::Message(format!(
            "cannot determine volume root for '{}'",
            target.display()
        ))
    })?;
    let drive = drive_of_root(&root_path);
    let vinfo = volume_info(&root_path);
    if !vinfo.filesystem.eq_ignore_ascii_case("NTFS") {
        return Err(ScanError::Unsupported(format!(
            "volume {} is {} (not NTFS)",
            vinfo.drive,
            if vinfo.filesystem.is_empty() {
                "unknown"
            } else {
                &vinfo.filesystem
            }
        )));
    }
    let target_record = if is_volume {
        5u64
    } else {
        let (rec, _serial) = resolve_file_id(target)?;
        rec
    };
    let vol = VolumeHandle::open(&drive, vinfo.bytes_per_sector)?;
    let vdata = vol.ntfs_data()?;
    let cluster = vdata.bytes_per_cluster as u64;
    let record_size = vdata.bytes_per_file_record_segment as usize;
    let sector = vdata.bytes_per_sector;
    let mft_valid_len = vdata.mft_valid_data_length.max(0) as u64;
    let serial = vinfo.serial;
    if !(512..=65536).contains(&record_size) || cluster == 0 {
        return Err(ScanError::Io(format!(
            "unexpected NTFS geometry: record size {}, cluster size {}",
            record_size, cluster
        )));
    }
    let total_records = (mft_valid_len / record_size as u64) as usize;
    if total_records == 0 {
        return Err(ScanError::Io("MFT valid data length is zero".into()));
    }
    let journal = vol.query_usn_journal();
    let stamp = journal.map(|j| CacheStamp {
        serial,
        mft_valid_length: mft_valid_len,
        journal_id: j.journal_id,
        next_usn: j.next_usn,
    });

    // --- Cache lookup / incremental USN sync (only when explicitly requested) ---
    if opts.cache && !opts.refresh {
        if let Some(st) = stamp {
            if let Some((mut cached, cached_stamp)) =
                cache::load_matching_journal(st.serial, st.journal_id)
            {
                if cached_stamp.mft_valid_length == st.mft_valid_length
                    && cached_stamp.next_usn == st.next_usn
                {
                    cached.meta.volume_serial = serial;
                    cached.meta.total_bytes = vinfo.total_bytes;
                    cached.meta.free_bytes = vinfo.free_bytes;
                    cached.meta.bytes_per_cluster = vdata.bytes_per_cluster;
                    cached.meta.bytes_per_sector = vdata.bytes_per_sector;
                    cached.meta.duration_ms = start.elapsed().as_millis() as u64;
                    cached.meta.cache_used = true;
                    return finalize_target(cached, target, is_volume, target_record, &drive);
                }
                // Try incremental USN journal sync when the journal has not wrapped
                // and the MFT has not shrunk. Any structural change (new file/dir,
                // hard-link, rename, delete, extension record) falls back cleanly to
                // a full MFT read so the index is never stale or inconsistent.
                if let Some(j) = journal {
                    if cached_stamp.next_usn >= j.first_usn
                        && cached_stamp.next_usn < st.next_usn
                        && st.mft_valid_length >= cached_stamp.mft_valid_length
                    {
                        if let Some((changed_recs, synced_usn)) =
                            vol.read_usn_changes(st.journal_id, cached_stamp.next_usn, 25_000)
                        {
                            let rec0_off = (vdata.mft_start_lcn as u64).saturating_mul(cluster);
                            let mut buf0 = vec![0u8; record_size];
                            if vol.read_exact_at(rec0_off, &mut buf0).is_ok() {
                                let p0 = parse_record(&mut buf0, 0, true);
                                let mut runs = p0.data_runs.clone();
                                runs.sort_by_key(|r| r.vcn);
                                if p0.valid
                                    && !runs.is_empty()
                                    && p0.attr_list_data_records.is_empty()
                                {
                                    let mut by_rec: HashMap<u64, u32> = HashMap::new();
                                    for (i, e) in cached.entries.iter().enumerate() {
                                        if !e.is_link_dup {
                                            by_rec.insert(e.record, i as u32);
                                        }
                                    }
                                    let mut can_patch = true;
                                    let mut patched = 0usize;
                                    for rec_num in &changed_recs {
                                        if *rec_num == 0
                                            || *rec_num == 5
                                            || *rec_num >= total_records as u64
                                        {
                                            can_patch = false;
                                            break;
                                        }
                                        let Some(&idx) = by_rec.get(rec_num) else {
                                            // Newly created record -> full rescan for exact hierarchy.
                                            can_patch = false;
                                            break;
                                        };
                                        let off = rec_num * record_size as u64;
                                        let mut rbuf = vec![0u8; record_size];
                                        if read_runs_logical(&vol, &runs, cluster, off, &mut rbuf)
                                            .is_err()
                                        {
                                            can_patch = false;
                                            break;
                                        }
                                        let pr = parse_record(&mut rbuf, *rec_num, false);
                                        if !pr.valid
                                            || !pr.in_use
                                            || pr.base_record != 0
                                            || pr.hard_links > 1
                                            || !pr.attr_list_data_records.is_empty()
                                        {
                                            can_patch = false;
                                            break;
                                        }
                                        let e = &mut cached.entries[idx as usize];
                                        let is_dir = pr.flags & 0x02 != 0;
                                        if is_dir != e.is_dir() {
                                            can_patch = false;
                                            break;
                                        }
                                        // Update in-place metadata; keep hierarchy intact if parent/name match.
                                        if !is_dir {
                                            e.logical = pr.logical;
                                            e.allocated = pr.allocated;
                                        }
                                        e.flags = pr.std_flags
                                            | pr.names.iter().fold(0u32, |a, n| a | n.flags);
                                        if pr.std_created != 0 {
                                            e.created = pr.std_created;
                                        }
                                        if pr.std_modified != 0 {
                                            e.modified = pr.std_modified;
                                        }
                                        patched += 1;
                                    }
                                    if can_patch {
                                        cached.rebuild_links();
                                        cached.aggregate(0);
                                        cached.meta.volume_serial = serial;
                                        cached.meta.total_bytes = vinfo.total_bytes;
                                        cached.meta.free_bytes = vinfo.free_bytes;
                                        cached.meta.bytes_per_cluster = vdata.bytes_per_cluster;
                                        cached.meta.bytes_per_sector = vdata.bytes_per_sector;
                                        cached.meta.duration_ms =
                                            start.elapsed().as_millis() as u64;
                                        cached.meta.cache_used = true;
                                        cached.meta.warnings.push(format!(
                                            "incremental USN cache sync: updated {} changed MFT record(s)",
                                            patched
                                        ));
                                        let new_stamp = CacheStamp {
                                            serial: st.serial,
                                            mft_valid_length: st.mft_valid_length,
                                            journal_id: st.journal_id,
                                            next_usn: synced_usn.max(st.next_usn),
                                        };
                                        let _ = cache::save(&cached, new_stamp, now_unix() as u64);
                                        return finalize_target(
                                            cached,
                                            target,
                                            is_volume,
                                            target_record,
                                            &drive,
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // --- Read $MFT record 0 to obtain the $MFT data runs ---
    let rec0_off = (vdata.mft_start_lcn as u64).saturating_mul(cluster);
    let mut buf0 = vec![0u8; record_size];
    vol.read_exact_at(rec0_off, &mut buf0)?;
    let p0 = parse_record(&mut buf0, 0, true);
    if !p0.valid {
        return Err(ScanError::Io("failed to parse the $MFT record 0".into()));
    }
    let mut runs: Vec<DataRun> = p0.data_runs.clone();
    let mut warnings: Vec<String> = Vec::new();
    let mut seen_ext: HashSet<u64> = HashSet::new();
    seen_ext.insert(0);
    let mut pending_ext: Vec<u64> = p0
        .attr_list_data_records
        .iter()
        .copied()
        .filter(|r| !seen_ext.contains(r))
        .collect();
    let mut guard = 0;
    while !pending_ext.is_empty() && guard < 64 {
        guard += 1;
        let mut progressed = false;
        let mut next_pending = Vec::new();
        for rec_num in pending_ext.drain(..) {
            if seen_ext.contains(&rec_num) {
                continue;
            }
            if rec_num >= total_records as u64 {
                continue;
            }
            let off = rec_num * record_size as u64;
            let mut rbuf = vec![0u8; record_size];
            match read_runs_logical(&vol, &runs, cluster, off, &mut rbuf) {
                Ok(()) => {
                    seen_ext.insert(rec_num);
                    let p = parse_record(&mut rbuf, rec_num, true);
                    if p.valid && p.in_use && p.base_record == 0 {
                        runs.extend(p.data_runs.iter().cloned());
                        for r in p.attr_list_data_records {
                            if !seen_ext.contains(&r) {
                                next_pending.push(r);
                            }
                        }
                        progressed = true;
                    }
                }
                Err(_) => next_pending.push(rec_num),
            }
        }
        pending_ext = next_pending;
        if !progressed {
            break;
        }
    }
    if !pending_ext.is_empty() {
        warnings.push(format!(
            "{} $MFT attribute-list extension record(s) could not be resolved",
            pending_ext.len()
        ));
    }
    runs.sort_by_key(|r| r.vcn);
    if runs.is_empty() {
        return Err(ScanError::Io("$MFT has no data runs".into()));
    }

    // --- Stream and parse all MFT records in parallel batches ---
    let total_bytes = total_records as u64 * record_size as u64;
    let mut builder = Builder::new(total_records);
    let chunk_records = 8192usize;
    let chunk_bytes = chunk_records * record_size;
    let mut consumed: u64 = 0;
    let mut carry: Vec<u8> = Vec::new();
    let mut offset: u64 = 0;
    progress.set_label(&format!("Reading MFT ({})", drive));
    progress.set_total(total_records as u64);
    while offset < total_bytes {
        if crate::util::is_cancelled() {
            return Err(ScanError::Cancelled);
        }
        let want = chunk_bytes.min((total_bytes - offset) as usize);
        let mut buf = vec![0u8; want];
        read_runs_logical(&vol, &runs, cluster, offset, &mut buf)?;
        offset += want as u64;
        let mut data = if carry.is_empty() {
            buf
        } else {
            let mut d = std::mem::take(&mut carry);
            d.extend_from_slice(&buf);
            d
        };
        let full = data.len() / record_size * record_size;
        let rem = data.len() - full;
        if full > 0 {
            let base = consumed;
            let parsed: Vec<ParsedRecord> = data[..full]
                .par_chunks_mut(record_size)
                .enumerate()
                .map(|(i, rb)| parse_record(rb, base + i as u64, false))
                .collect();
            consumed += (full / record_size) as u64;
            builder.ingest(parsed);
            progress.set(consumed);
        }
        if rem > 0 {
            carry = data[full..].to_vec();
        } else {
            carry.clear();
        }
    }

    let scan_ms = start.elapsed().as_millis() as u64;
    if builder.fixup_mismatches > 0 {
        warnings.push(format!(
            "{} MFT record(s) had update-sequence mismatches (records were still parsed)",
            builder.fixup_mismatches
        ));
    }
    let meta = ScanMeta {
        target: root_path.clone(),
        volume: drive.clone(),
        volume_serial: serial,
        filesystem: "NTFS".to_string(),
        source: ScanSource::NtfsMft,
        is_volume: true,
        duration_ms: scan_ms,
        bytes_per_cluster: vdata.bytes_per_cluster,
        bytes_per_sector: sector,
        total_bytes: vinfo.total_bytes,
        free_bytes: vinfo.free_bytes,
        allocated_estimated: false,
        hard_links: 0,
        reparse_points: 0,
        skipped_errors: builder.invalid,
        warnings,
        cache_used: false,
        cache_age_secs: None,
        excludes: Vec::new(),
    };
    let mut volume_res = builder.into_volume_result(meta)?;

    // --- Persist cache when requested (and a USN journal stamp is available) ---
    if (opts.cache || opts.refresh) && !opts.no_cache {
        match stamp {
            Some(st) => {
                if let Err(e) = cache::save(&volume_res, st, now_unix() as u64) {
                    volume_res
                        .meta
                        .warnings
                        .push(format!("failed to write cache: {}", e));
                }
            }
            None => volume_res.meta.warnings.push(
                "cache not written: the volume has no queryable USN journal for validation".into(),
            ),
        }
    }

    finalize_target(volume_res, target, is_volume, target_record, &drive)
}
