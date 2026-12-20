//! Core filesystem index model shared by all scanners and analysis.

use std::path::{Path, PathBuf};

pub const NONE: u32 = u32::MAX;
pub const KIND_FILE: u8 = 0;
pub const KIND_DIR: u8 = 1;
pub const ATTR_REPARSE: u32 = 0x400;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanSource {
    NtfsMft,
    Portable,
    Cache,
}

impl ScanSource {
    pub fn label(&self) -> &'static str {
        match self {
            ScanSource::NtfsMft => "NTFS MFT",
            ScanSource::Portable => "Portable",
            ScanSource::Cache => "NTFS MFT (cache)",
        }
    }
    pub fn json_name(&self) -> &'static str {
        match self {
            ScanSource::NtfsMft => "ntfs-mft",
            ScanSource::Portable => "portable",
            ScanSource::Cache => "ntfs-mft-cache",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ScanMeta {
    pub target: String,
    pub volume: String,
    pub volume_serial: u32,
    pub filesystem: String,
    pub source: ScanSource,
    pub is_volume: bool,
    pub duration_ms: u64,
    pub bytes_per_cluster: u32,
    pub bytes_per_sector: u32,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub allocated_estimated: bool,
    pub hard_links: u64,
    pub reparse_points: u64,
    pub skipped_errors: u64,
    pub warnings: Vec<String>,
    pub cache_used: bool,
    pub cache_age_secs: Option<u64>,
    pub excludes: Vec<String>,
}

impl Default for ScanMeta {
    fn default() -> Self {
        ScanMeta {
            target: String::new(),
            volume: String::new(),
            volume_serial: 0,
            filesystem: String::new(),
            source: ScanSource::Portable,
            is_volume: false,
            duration_ms: 0,
            bytes_per_cluster: 0,
            bytes_per_sector: 0,
            total_bytes: 0,
            free_bytes: 0,
            allocated_estimated: false,
            hard_links: 0,
            reparse_points: 0,
            skipped_errors: 0,
            warnings: Vec::new(),
            cache_used: false,
            cache_age_secs: None,
            excludes: Vec::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Entry {
    /// MFT record number (NTFS) or synthetic id (portable).
    pub record: u64,
    /// Index of parent entry, or NONE for the root.
    pub parent: u32,
    pub first_child: u32,
    pub next_sibling: u32,
    pub name_off: u32,
    pub name_len: u32,
    /// KIND_FILE or KIND_DIR
    pub kind: u8,
    /// Windows file attribute flags.
    pub flags: u32,
    /// Logical size of this entry (0 for directories).
    pub logical: u64,
    /// Allocated size of this entry (0 for directories).
    pub allocated: u64,
    /// FILETIME (100ns ticks since 1601) or 0 when unknown.
    pub created: u64,
    pub modified: u64,
    /// Aggregated subtree values (descendants + self for files).
    pub sub_logical: u64,
    pub sub_allocated: u64,
    pub sub_files: u32,
    pub sub_dirs: u32,
    /// True for secondary hard-link names of an already-counted MFT record.
    pub is_link_dup: bool,
}

impl Entry {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        record: u64,
        name_off: u32,
        name_len: u32,
        kind: u8,
        flags: u32,
        logical: u64,
        allocated: u64,
        created: u64,
        modified: u64,
    ) -> Self {
        Entry {
            record,
            parent: NONE,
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
            sub_logical: 0,
            sub_allocated: 0,
            sub_files: 0,
            sub_dirs: 0,
            is_link_dup: false,
        }
    }

    #[inline]
    pub fn is_dir(&self) -> bool {
        self.kind == KIND_DIR
    }

    #[inline]
    pub fn is_reparse(&self) -> bool {
        self.flags & ATTR_REPARSE != 0
    }

    #[inline]
    pub fn name<'a>(&self, names: &'a [u8]) -> &'a str {
        let start = self.name_off as usize;
        let end = start + self.name_len as usize;
        if end <= names.len() {
            // Names are pushed as valid UTF-8.
            std::str::from_utf8(&names[start..end]).unwrap_or("?")
        } else {
            "?"
        }
    }
}

pub struct ScanResult {
    pub meta: ScanMeta,
    pub names: Vec<u8>,
    pub entries: Vec<Entry>,
    /// Unique physical allocation of files in the root subtree (hard links counted once).
    pub unique_allocated: u64,
    /// Unique file count in the root subtree (hard links counted once).
    pub unique_files: u64,
}

pub fn push_name(names: &mut Vec<u8>, name: &str) -> (u32, u32) {
    let off = names.len() as u32;
    let bytes = name.as_bytes();
    names.extend_from_slice(bytes);
    (off, bytes.len() as u32)
}

impl ScanResult {
    #[inline]
    pub fn name(&self, idx: u32) -> &str {
        self.entries[idx as usize].name(&self.names)
    }

    /// Rebuild first_child/next_sibling adjacency lists from parent pointers.
    pub fn rebuild_links(&mut self) {
        for e in self.entries.iter_mut() {
            e.first_child = NONE;
            e.next_sibling = NONE;
        }
        let n = self.entries.len();
        for i in 0..n {
            let p = self.entries[i].parent;
            if p != NONE && (p as usize) < n && p as usize != i {
                let old = self.entries[p as usize].first_child;
                self.entries[i].next_sibling = old;
                self.entries[p as usize].first_child = i as u32;
            }
        }
    }

    pub fn children(&self, idx: u32) -> Vec<u32> {
        let mut out = Vec::new();
        let mut c = self.entries[idx as usize].first_child;
        while c != NONE {
            out.push(c);
            c = self.entries[c as usize].next_sibling;
        }
        out
    }

    /// Compute subtree aggregates for the tree rooted at `root` using iterative DFS.
    pub fn aggregate(&mut self, root: u32) {
        let mut order: Vec<u32> = Vec::new();
        let mut stack = vec![root];
        while let Some(n) = stack.pop() {
            order.push(n);
            let mut c = self.entries[n as usize].first_child;
            while c != NONE {
                stack.push(c);
                c = self.entries[c as usize].next_sibling;
            }
        }
        for &n in &order {
            let e = &mut self.entries[n as usize];
            if e.kind == KIND_DIR {
                e.sub_logical = 0;
                e.sub_allocated = 0;
                e.sub_files = 0;
                e.sub_dirs = 1;
            } else {
                e.sub_logical = e.logical;
                e.sub_allocated = e.allocated;
                e.sub_files = 1;
                e.sub_dirs = 0;
            }
        }
        let mut uniq_alloc = 0u64;
        let mut uniq_files = 0u64;
        for &n in order.iter().rev() {
            let (parent, is_dir, logical, allocated, files, dirs, is_dup) = {
                let e = &self.entries[n as usize];
                (
                    e.parent,
                    e.kind == KIND_DIR,
                    e.sub_logical,
                    e.sub_allocated,
                    e.sub_files,
                    e.sub_dirs,
                    e.is_link_dup,
                )
            };
            if !is_dir && !is_dup {
                uniq_alloc += self.entries[n as usize].allocated;
                uniq_files += 1;
            }
            if n != root && parent != NONE {
                let p = &mut self.entries[parent as usize];
                p.sub_logical += logical;
                p.sub_allocated += allocated;
                p.sub_files += files;
                p.sub_dirs += dirs;
            }
        }
        self.unique_allocated = uniq_alloc;
        self.unique_files = uniq_files;
    }

    /// Extract the subtree rooted at `root` into a fresh compacted result (new root = 0).
    pub fn compact_subtree(&mut self, root: u32) -> ScanResult {
        let mut map = vec![NONE; self.entries.len()];
        let mut new_entries: Vec<Entry> = Vec::new();
        let mut new_names: Vec<u8> = Vec::new();
        let mut stack = vec![root];
        while let Some(old) = stack.pop() {
            let e = &self.entries[old as usize];
            let new_idx = new_entries.len() as u32;
            map[old as usize] = new_idx;
            let new_parent = if old == root {
                NONE
            } else {
                map[e.parent as usize]
            };
            let name = e.name(&self.names);
            let (off, len) = push_name(&mut new_names, name);
            let mut ne = e.clone();
            ne.parent = new_parent;
            ne.first_child = NONE;
            ne.next_sibling = NONE;
            ne.name_off = off;
            ne.name_len = len;
            new_entries.push(ne);
            let mut c = e.first_child;
            while c != NONE {
                stack.push(c);
                c = self.entries[c as usize].next_sibling;
            }
        }
        let mut res = ScanResult {
            meta: self.meta.clone(),
            names: new_names,
            entries: new_entries,
            unique_allocated: 0,
            unique_files: 0,
        };
        res.rebuild_links();
        res.aggregate(0);
        res
    }

    /// Remove entries whose name matches any exclude glob (directories are pruned
    /// with their whole subtree) and recompute all aggregates.
    pub fn apply_excludes(&mut self, patterns: &[String]) {
        let patterns: Vec<String> = patterns
            .iter()
            .flat_map(|p| p.split(','))
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect();
        if patterns.is_empty() {
            return;
        }
        let mut map = vec![NONE; self.entries.len()];
        let mut new_entries: Vec<Entry> = Vec::with_capacity(self.entries.len());
        let mut new_names: Vec<u8> = Vec::with_capacity(self.names.len());
        let mut stack = vec![0u32];
        while let Some(old) = stack.pop() {
            let e = &self.entries[old as usize];
            let name = e.name(&self.names);
            let excluded = old != 0 && patterns.iter().any(|p| crate::util::glob_match(p, name));
            if excluded {
                continue;
            }
            let new_idx = new_entries.len() as u32;
            map[old as usize] = new_idx;
            let new_parent = if old == 0 {
                NONE
            } else {
                map[e.parent as usize]
            };
            let (off, len) = push_name(&mut new_names, name);
            let mut ne = e.clone();
            ne.parent = new_parent;
            ne.first_child = NONE;
            ne.next_sibling = NONE;
            ne.name_off = off;
            ne.name_len = len;
            new_entries.push(ne);
            let mut c = e.first_child;
            while c != NONE {
                stack.push(c);
                c = self.entries[c as usize].next_sibling;
            }
        }
        self.entries = new_entries;
        self.names = new_names;
        self.rebuild_links();
        self.aggregate(0);
        self.meta.hard_links = self.entries.iter().filter(|e| e.is_link_dup).count() as u64;
        self.meta.reparse_points = self.entries.iter().filter(|e| e.is_reparse()).count() as u64;
        self.meta.excludes = patterns;
    }

    /// Relative path from the result root to entry `idx` (empty for root).
    pub fn rel_path(&self, idx: u32) -> String {
        let mut parts: Vec<&str> = Vec::new();
        let mut cur = idx;
        let mut guard = 0usize;
        while cur != 0 && cur != NONE && guard < 4096 {
            guard += 1;
            let e = &self.entries[cur as usize];
            parts.push(e.name(&self.names));
            cur = e.parent;
        }
        parts.reverse();
        let sep = if cfg!(windows) { "\\" } else { "/" };
        parts.join(sep)
    }

    /// Absolute path for an entry (target path joined with its relative path).
    pub fn abs_path(&self, idx: u32) -> PathBuf {
        let rel = self.rel_path(idx);
        let base = Path::new(&self.meta.target);
        if rel.is_empty() {
            base.to_path_buf()
        } else {
            base.join(rel)
        }
    }

    /// Find the entry index for a given MFT record number, if present.
    pub fn find_by_record(&self, record: u64) -> Option<u32> {
        self.entries
            .iter()
            .position(|e| e.record == record && !e.is_link_dup)
            .map(|i| i as u32)
    }

    pub fn files(&self) -> impl Iterator<Item = (u32, &Entry)> {
        self.entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.kind == KIND_FILE)
            .map(|(i, e)| (i as u32, e))
    }

    pub fn total_logical(&self) -> u64 {
        self.entries[0].sub_logical
    }
    pub fn total_allocated(&self) -> u64 {
        self.entries[0].sub_allocated
    }
    pub fn file_count(&self) -> u64 {
        self.entries[0].sub_files as u64
    }
    pub fn dir_count(&self) -> u64 {
        (self.entries[0].sub_dirs as u64).saturating_sub(1)
    }
}
