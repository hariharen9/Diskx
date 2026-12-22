//! Deep, read-only single-directory forensics (`diskx folder <dir>` / `diskx inspect <dir>`).
//!
//! Computes a semantic profile of a directory directly from DiskX's in-memory
//! `ScanResult` (zero extra `stat()` calls): classification (`kind`), risk level,
//! evidence signals, dormancy, composition by content category, storage anomalies
//! (cloud placeholders / sparse / compressed / hard links), nested repos/caches,
//! and largest children/files.

use crate::analysis::{self, DirRow, ExtRow, FileRow, SortKey};
use crate::format::{self, filetime_to_unix, human_count, human_size, now_unix, pct, Palette};
use crate::model::*;
use crate::util::{extension_of, FileFilter};
use serde_json::{json, Value};

#[derive(Clone, Debug)]
pub struct CategoryShare {
    pub category: &'static str,
    pub files: u64,
    pub logical_bytes: u64,
    pub percent: f64,
}

#[derive(Clone, Debug)]
pub struct ChildSummary {
    pub name: String,
    pub is_dir: bool,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub files: u32,
    pub percent: f64,
}

#[derive(Clone, Debug)]
pub struct FolderProfile {
    pub path: String,
    pub name: String,
    pub engine: String,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub unique_allocated_bytes: u64,
    pub allocated_estimated: bool,
    pub files: u64,
    pub unique_files: u64,
    pub directories: u64,
    pub hard_links: u64,
    pub reparse_points: u64,
    pub skipped_errors: u64,
    pub kind: &'static str,
    pub risk: &'static str,
    pub signals: Vec<String>,
    pub oldest_modified_unix: Option<i64>,
    pub newest_modified_unix: Option<i64>,
    pub dormant_days: Option<i64>,
    pub is_dormant: bool,
    pub cloud_count: u64,
    pub cloud_logical_bytes: u64,
    pub cloud_allocated_bytes: u64,
    pub sparse_count: u64,
    pub sparse_logical_bytes: u64,
    pub sparse_allocated_bytes: u64,
    pub category_mix: Vec<CategoryShare>,
    pub top_extensions: Vec<ExtRow>,
    pub top_children: Vec<ChildSummary>,
    pub largest_files: Vec<FileRow>,
    pub nested_repos: Vec<String>,
    pub nested_caches: Vec<DirRow>,
    pub warnings: Vec<String>,
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

pub fn file_category(name: &str) -> &'static str {
    let ext = extension_of(name).unwrap_or_default();
    match ext.as_str() {
        "rs" | "py" | "js" | "jsx" | "ts" | "tsx" | "go" | "java" | "kt" | "c" | "h" | "cpp"
        | "hpp" | "cc" | "cs" | "rb" | "php" | "swift" | "sh" | "ps1" | "bat" | "cmd" | "lua"
        | "sql" | "html" | "css" | "scss" | "vue" | "svelte" | "toml" | "yaml" | "yml" | "json"
        | "xml" | "ini" | "cfg" | "md" | "txt" | "lock" => "code_text",
        "jpg" | "jpeg" | "png" | "gif" | "webp" | "heic" | "heif" | "bmp" | "tiff" | "tif"
        | "svg" | "raw" | "cr2" | "nef" | "arw" | "dng" | "mp4" | "mkv" | "mov" | "avi" | "wmv"
        | "webm" | "mp3" | "wav" | "flac" | "aac" | "ogg" | "m4a" | "opus" => "media",
        "zip" | "tar" | "gz" | "tgz" | "bz2" | "xz" | "7z" | "rar" | "zst" | "iso" | "dmg"
        | "cab" => "archives",
        "gguf" | "safetensors" | "pt" | "pth" | "ckpt" | "onnx" | "bin" | "pb" | "tflite"
        | "h5" => "models_weights",
        "vhdx" | "vhd" | "vmdk" | "vdi" | "qcow2" | "img" => "vm_images",
        "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "odt" | "ods" | "odp"
        | "epub" | "csv" => "documents",
        "db" | "sqlite" | "sqlite3" | "mdb" | "parquet" | "arrow" | "duckdb" => "databases",
        "exe" | "dll" | "so" | "dylib" | "sys" | "msi" | "msix" | "deb" | "rpm" | "pkg" | "o"
        | "a" | "lib" | "pdb" | "wasm" | "class" | "jar" | "pyc" => "binaries_build",
        "log" | "dmp" | "etl" | "trace" => "logs_dumps",
        _ => "other",
    }
}

pub fn classify_folder(
    res: &ScanResult,
    category_mix: &[CategoryShare],
    has_nested_git: bool,
) -> (&'static str, &'static str, Vec<String>) {
    let mut direct_names: Vec<String> = Vec::new();
    let mut c = res.entries[0].first_child;
    while c != NONE {
        direct_names.push(res.name(c).to_lowercase());
        c = res.entries[c as usize].next_sibling;
    }
    let has = |n: &str| direct_names.iter().any(|d| d == n);
    let root_name = res.name(0).to_lowercase();
    let root_path_l = res.meta.target.to_lowercase().replace('/', "\\");
    let mut signals = Vec::new();

    if has(".git") {
        signals.push("contains .git repository metadata".to_string());
    }
    if has("cargo.toml") {
        signals.push("contains Cargo.toml".to_string());
    }
    if has("package.json") {
        signals.push("contains package.json".to_string());
    }
    if has("pyproject.toml") || has("requirements.txt") || has("setup.py") {
        signals.push("contains Python project manifest".to_string());
    }
    if has("go.mod") {
        signals.push("contains go.mod".to_string());
    }
    if has("pom.xml") || has("build.gradle") || has("build.gradle.kts") {
        signals.push("contains JVM build manifest".to_string());
    }
    if has("pyvenv.cfg") {
        signals.push("contains pyvenv.cfg".to_string());
    }
    if has("target") && has("cargo.toml") {
        signals.push("contains Rust target/ build output".to_string());
    }
    if has("node_modules") {
        signals.push("contains node_modules/".to_string());
    }

    let share_of = |cat: &str| -> f64 {
        category_mix
            .iter()
            .find(|c| c.category == cat)
            .map(|c| c.percent)
            .unwrap_or(0.0)
    };

    // High-confidence structural classification
    if has("pyvenv.cfg") || root_name == ".venv" || root_name == "venv" {
        return ("python_venv", "regenerable", signals);
    }
    if root_name == "node_modules"
        || root_name == ".cargo"
        || root_name == ".npm"
        || root_name == ".nuget"
        || root_name == ".gradle"
        || root_name == ".m2"
        || root_name == "__pycache__"
        || root_name == ".cache"
        || root_name == "caches"
        || root_name == "cache"
    {
        signals.push(format!(
            "directory name '{}' matches package/cache store",
            root_name
        ));
        return ("package_cache", "regenerable", signals);
    }
    if root_name == "target" || root_name == "dist" || root_name == "build" || root_name == ".next"
    {
        signals.push(format!(
            "directory name '{}' matches build output",
            root_name
        ));
        return ("build_artifact", "regenerable", signals);
    }
    if root_name == "temp" || root_name == "tmp" {
        signals.push("directory name matches temporary folder".to_string());
        return ("temp_cache", "regenerable", signals);
    }
    if root_path_l.ends_with("\\windows\\winsxs")
        || root_path_l.ends_with("\\windows\\system32")
        || root_path_l == "\\windows"
        || root_path_l == "\\system"
    {
        signals.push("OS system directory".to_string());
        return ("system", "system_critical", signals);
    }
    if has("cargo.toml") {
        return ("rust_project", "user_data", signals);
    }
    if has("package.json") {
        return ("node_project", "user_data", signals);
    }
    if has("go.mod") {
        return ("go_project", "user_data", signals);
    }
    if has("pyproject.toml") || has("requirements.txt") || has("setup.py") {
        return ("python_project", "user_data", signals);
    }
    if has("pom.xml") || has("build.gradle") || has("build.gradle.kts") {
        return ("jvm_project", "user_data", signals);
    }
    if has(".git") {
        return ("git_repo", "user_data", signals);
    }
    if root_path_l.contains("\\appdata\\local\\temp") || root_path_l.contains("\\windows\\temp") {
        signals.push("path is inside a system temporary directory".to_string());
        return ("temp_cache", "regenerable", signals);
    }
    if share_of("models_weights") >= 50.0 {
        signals.push(format!(
            "{:.0}% AI/ML model weight files",
            share_of("models_weights")
        ));
        return ("ai_models", "review", signals);
    }
    if share_of("vm_images") >= 50.0 {
        signals.push(format!("{:.0}% virtual disk images", share_of("vm_images")));
        return ("vm_images", "review", signals);
    }
    if share_of("logs_dumps") >= 50.0 {
        signals.push(format!(
            "{:.0}% logs or crash dumps",
            share_of("logs_dumps")
        ));
        return ("logs", "review", signals);
    }
    if share_of("media") >= 50.0 {
        signals.push(format!(
            "{:.0}% media files (images/video/audio)",
            share_of("media")
        ));
        return ("media_library", "user_data", signals);
    }
    if share_of("archives") >= 50.0 {
        signals.push(format!("{:.0}% compressed archives", share_of("archives")));
        return ("backup_archive", "review", signals);
    }
    if share_of("documents") >= 50.0 {
        signals.push(format!("{:.0}% document files", share_of("documents")));
        return ("documents", "user_data", signals);
    }
    if has_nested_git {
        signals.push("contains nested Git repositories".to_string());
        return ("workspace", "user_data", signals);
    }
    if signals.is_empty() {
        signals.push("no dominant structural or file-type signature".to_string());
    }
    ("mixed", "review", signals)
}

/// Build a deep read-only profile of the root directory in `res`.
pub fn inspect_folder(res: &ScanResult, top: usize) -> FolderProfile {
    let now = now_unix();
    let total_logical = res.total_logical().max(1);
    let mut oldest: Option<i64> = None;
    let mut newest: Option<i64> = None;
    let mut cat_map: std::collections::HashMap<&'static str, (u64, u64)> =
        std::collections::HashMap::new();

    for (idx, e) in res.files() {
        let unix = filetime_to_unix(e.modified);
        if e.modified != 0 && unix > 0 {
            oldest = Some(oldest.map_or(unix, |o| o.min(unix)));
            newest = Some(newest.map_or(unix, |n| n.max(unix)));
        }
        let cat = file_category(res.name(idx));
        let slot = cat_map.entry(cat).or_insert((0, 0));
        slot.0 += 1;
        slot.1 = slot.1.saturating_add(e.logical);
    }

    let mut category_mix: Vec<CategoryShare> = cat_map
        .into_iter()
        .map(|(category, (files, logical_bytes))| CategoryShare {
            category,
            files,
            logical_bytes,
            percent: round2(pct(logical_bytes, total_logical)),
        })
        .collect();
    category_mix.sort_by_key(|c| std::cmp::Reverse(c.logical_bytes));

    let dormant_days = newest.map(|n| ((now - n) / 86_400).max(0));
    let is_dormant = dormant_days.is_some_and(|d| d >= 365);

    // Find nested .git repos
    let mut nested_repos: Vec<String> = Vec::new();
    for (i, e) in res.entries.iter().enumerate() {
        if i == 0 || !e.is_dir() {
            continue;
        }
        let mut c = e.first_child;
        while c != NONE {
            if res.name(c) == ".git" {
                nested_repos.push(res.rel_path(i as u32));
                break;
            }
            c = res.entries[c as usize].next_sibling;
        }
    }
    nested_repos.sort();
    let has_nested_git = !nested_repos.is_empty();
    nested_repos.truncate(top.max(10));

    let (kind, risk, signals) = classify_folder(res, &category_mix, has_nested_git);

    // Reuse insights for anomaly counts (cloud placeholders, sparse/compressed)
    let ins = analysis::insights(res);

    // Direct children ranked by size
    let mut children = res.children(0);
    children.sort_by(|&a, &b| {
        let ea = &res.entries[a as usize];
        let eb = &res.entries[b as usize];
        let sa = if ea.is_dir() {
            ea.sub_logical
        } else {
            ea.logical
        };
        let sb = if eb.is_dir() {
            eb.sub_logical
        } else {
            eb.logical
        };
        sb.cmp(&sa)
    });
    let top_children: Vec<ChildSummary> = children
        .into_iter()
        .take(top.max(8))
        .map(|idx| {
            let e = &res.entries[idx as usize];
            let logical_bytes = if e.is_dir() { e.sub_logical } else { e.logical };
            let allocated_bytes = if e.is_dir() {
                e.sub_allocated
            } else {
                e.allocated
            };
            let files = if e.is_dir() { e.sub_files } else { 1 };
            ChildSummary {
                name: res.name(idx).to_string(),
                is_dir: e.is_dir(),
                logical_bytes,
                allocated_bytes,
                files,
                percent: round2(pct(logical_bytes, total_logical)),
            }
        })
        .collect();

    let empty_filter = FileFilter::default();
    let mut top_extensions = analysis::extension_stats(res, &empty_filter);
    top_extensions.truncate(top.max(8));
    let largest_files =
        analysis::largest_files(res, top.clamp(5, 10), SortKey::Logical, &empty_filter);

    // Non-overlapping nested caches/build dirs from cleanup report
    let cleanup = analysis::cleanup_candidates(res, &empty_filter, top.max(10));
    let nested_caches: Vec<DirRow> = cleanup
        .categories
        .into_iter()
        .find(|c| c.id == "temp_cache")
        .map(|c| {
            c.entries
                .into_iter()
                .map(|e| DirRow {
                    idx: e.idx,
                    name: e.name,
                    path: e.path,
                    depth: 0,
                    logical: e.logical,
                    allocated: e.allocated,
                    files: res.entries[e.idx as usize].sub_files,
                    dirs: res.entries[e.idx as usize].sub_dirs.saturating_sub(1),
                })
                .collect()
        })
        .unwrap_or_default();

    FolderProfile {
        path: res.meta.target.clone(),
        name: res.name(0).to_string(),
        engine: res.meta.source.json_name().to_string(),
        logical_bytes: res.total_logical(),
        allocated_bytes: res.total_allocated(),
        unique_allocated_bytes: res.unique_allocated,
        allocated_estimated: res.meta.allocated_estimated,
        files: res.file_count(),
        unique_files: res.unique_files,
        directories: res.dir_count(),
        hard_links: res.meta.hard_links,
        reparse_points: res.meta.reparse_points,
        skipped_errors: res.meta.skipped_errors,
        kind,
        risk,
        signals,
        oldest_modified_unix: oldest,
        newest_modified_unix: newest,
        dormant_days,
        is_dormant,
        cloud_count: ins.size_anomalies.cloud_count,
        cloud_logical_bytes: ins.size_anomalies.cloud_logical_bytes,
        cloud_allocated_bytes: ins.size_anomalies.cloud_allocated_bytes,
        sparse_count: ins.size_anomalies.sparse_or_compressed_count,
        sparse_logical_bytes: ins.size_anomalies.sparse_or_compressed_logical_bytes,
        sparse_allocated_bytes: ins.size_anomalies.sparse_or_compressed_allocated_bytes,
        category_mix,
        top_extensions,
        top_children,
        largest_files,
        nested_repos,
        nested_caches,
        warnings: res.meta.warnings.clone(),
    }
}

pub fn folder_profile_json(p: &FolderProfile) -> Value {
    json!({
        "schema": crate::output::SCHEMA,
        "command": "folder",
        "path": p.path,
        "name": p.name,
        "engine": p.engine,
        "classification": {
            "kind": p.kind,
            "risk": p.risk,
            "signals": p.signals,
            "is_dormant": p.is_dormant,
            "dormant_days": p.dormant_days,
        },
        "sizes": {
            "logical_bytes": p.logical_bytes,
            "allocated_bytes": p.allocated_bytes,
            "unique_allocated_bytes": p.unique_allocated_bytes,
            "allocated_estimated": p.allocated_estimated,
        },
        "counts": {
            "files": p.files,
            "unique_files": p.unique_files,
            "directories": p.directories,
            "hard_links": p.hard_links,
            "reparse_points": p.reparse_points,
            "errors": p.skipped_errors,
        },
        "timestamps": {
            "oldest_modified_unix": p.oldest_modified_unix,
            "newest_modified_unix": p.newest_modified_unix,
            "oldest_modified": p.oldest_modified_unix.map(format::format_unix_date),
            "newest_modified": p.newest_modified_unix.map(format::format_unix_date),
        },
        "storage_flags": {
            "cloud_placeholder_count": p.cloud_count,
            "cloud_placeholder_logical_bytes": p.cloud_logical_bytes,
            "cloud_placeholder_allocated_bytes": p.cloud_allocated_bytes,
            "sparse_or_compressed_count": p.sparse_count,
            "sparse_or_compressed_logical_bytes": p.sparse_logical_bytes,
            "sparse_or_compressed_allocated_bytes": p.sparse_allocated_bytes,
        },
        "category_mix": p.category_mix.iter().map(|c| json!({
            "category": c.category,
            "files": c.files,
            "logical_bytes": c.logical_bytes,
            "percent": c.percent,
        })).collect::<Vec<_>>(),
        "top_extensions": p.top_extensions.iter().map(|e| json!({
            "extension": e.ext,
            "files": e.files,
            "logical_bytes": e.logical,
            "allocated_bytes": e.allocated,
        })).collect::<Vec<_>>(),
        "top_children": p.top_children.iter().map(|c| json!({
            "name": c.name,
            "type": if c.is_dir { "dir" } else { "file" },
            "logical_bytes": c.logical_bytes,
            "allocated_bytes": c.allocated_bytes,
            "files": c.files,
            "percent": c.percent,
        })).collect::<Vec<_>>(),
        "largest_files": p.largest_files.iter().map(|f| json!({
            "name": f.name,
            "path": f.path,
            "logical_bytes": f.logical,
            "allocated_bytes": f.allocated,
            "modified": format::format_filetime(f.modified),
        })).collect::<Vec<_>>(),
        "nested_repos": p.nested_repos,
        "nested_caches": p.nested_caches.iter().map(|d| json!({
            "path": d.path,
            "logical_bytes": d.logical,
            "files": d.files,
        })).collect::<Vec<_>>(),
        "warnings": p.warnings,
    })
}

pub fn print_folder_profile(p: &FolderProfile, pal: &Palette) {
    let w = format::term_width().saturating_sub(4);
    println!();
    println!("  {}", pal.header("DiskX  ·  FOLDER FORENSICS"));
    println!("  {}", pal.gray(&"─".repeat(w)));

    let kv = |k: &str, v: String| println!("  {}  {}", pal.gray(&format::pad(k, 16, false)), v);
    kv("Path", pal.bold(&p.path));
    let risk_colored = match p.risk {
        "regenerable" => pal.green(p.risk),
        "system_critical" => pal.yellow(p.risk),
        _ => pal.cyan(p.risk),
    };
    let dormant_tag = if p.is_dormant {
        format!(
            "  {}",
            pal.yellow(&format!("· dormant ({} days)", p.dormant_days.unwrap_or(0)))
        )
    } else {
        String::new()
    };
    kv(
        "Profile",
        format!("{}  [{}]{}", pal.bold(p.kind), risk_colored, dormant_tag),
    );
    if !p.signals.is_empty() {
        kv("Signals", p.signals.join(" · "));
    }
    let est = if p.allocated_estimated { " (est.)" } else { "" };
    kv(
        "Size",
        format!(
            "{} logical  ·  {} unique allocated{}",
            pal.bold(&human_size(p.logical_bytes)),
            human_size(p.unique_allocated_bytes),
            est
        ),
    );
    kv(
        "Counts",
        format!(
            "{} files  ·  {} folders  ·  {} hard links  ·  {} reparse",
            human_count(p.files),
            human_count(p.directories),
            human_count(p.hard_links),
            human_count(p.reparse_points)
        ),
    );
    if let (Some(o), Some(n)) = (p.oldest_modified_unix, p.newest_modified_unix) {
        kv(
            "Activity",
            format!(
                "{}  →  {}",
                format::format_unix_date(o),
                format::format_unix_date(n)
            ),
        );
    }
    if p.cloud_count > 0 {
        kv(
            "Cloud",
            pal.yellow(&format!(
                "{} placeholder(s) · {} logical, {} on disk",
                human_count(p.cloud_count),
                human_size(p.cloud_logical_bytes),
                human_size(p.cloud_allocated_bytes)
            )),
        );
    }
    if p.sparse_count > 0 {
        kv(
            "Sparse/Comp",
            format!(
                "{} file(s) · {} logical, {} on disk",
                human_count(p.sparse_count),
                human_size(p.sparse_logical_bytes),
                human_size(p.sparse_allocated_bytes)
            ),
        );
    }

    if !p.category_mix.is_empty() {
        println!();
        println!("  {}", pal.header("Content mix"));
        for c in p.category_mix.iter().take(6) {
            let bar = format::make_bar(c.logical_bytes, p.logical_bytes.max(1), 16);
            println!(
                "    {}  {}  {}  {:>5.1}%  {}",
                pal.gray(&format::pad(c.category, 15, false)),
                format::pad(&human_size(c.logical_bytes), 10, true),
                bar,
                c.percent,
                pal.gray(&format!("{} files", human_count(c.files)))
            );
        }
    }

    if !p.top_children.is_empty() {
        println!();
        println!("  {}", pal.header("Top entries"));
        for c in p.top_children.iter().take(8) {
            let suffix = if c.is_dir { "/" } else { "" };
            let label = format!("{}{}", c.name, suffix);
            println!(
                "    {}  {}  {:>5.1}%  {}",
                format::pad(&human_size(c.logical_bytes), 10, true),
                pal.cyan(&format::pad(&format::truncate(&label, 38), 38, false)),
                c.percent,
                pal.gray(&format!("{} files", human_count(c.files as u64)))
            );
        }
    }

    if !p.nested_caches.is_empty() {
        println!();
        println!("  {}", pal.header("Nested caches / build outputs"));
        for d in p.nested_caches.iter().take(6) {
            println!(
                "    {}  {}",
                pal.yellow(&format::pad(&human_size(d.logical), 10, true)),
                d.path
            );
        }
    }

    if !p.nested_repos.is_empty() {
        println!();
        println!("  {}", pal.header("Nested Git repositories"));
        for r in p.nested_repos.iter().take(6) {
            println!("    {}", r);
        }
    }

    if !p.largest_files.is_empty() {
        println!();
        println!("  {}", pal.header("Largest files"));
        for f in p.largest_files.iter().take(5) {
            println!(
                "    {}  {}",
                format::pad(&human_size(f.logical), 10, true),
                format::truncate(&f.path, w.saturating_sub(18))
            );
        }
    }

    if !p.warnings.is_empty() {
        println!();
        for warn in &p.warnings {
            println!("  {} {}", pal.yellow("!"), pal.yellow(warn));
        }
    }
    println!();
}
