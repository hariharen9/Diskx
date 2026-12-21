use clap::{CommandFactory, Parser};
use diskx::cli::*;
use diskx::format::{human_size, now_unix, Palette};
use diskx::model::*;
use diskx::{analysis, cache, format, inspect, mcp, output, prompt, report, scan, tui, util};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

fn main() {
    util::install_cancel_handler();
    let raw: Vec<String> = std::env::args().collect();
    let processed = diskx::cli::preprocess_args(raw);
    let cli = match Cli::try_parse_from(&processed) {
        Ok(c) => c,
        Err(e) => {
            let code = if e.use_stderr() { 2 } else { 0 };
            let _ = e.print();
            std::process::exit(code);
        }
    };
    if let Err(e) = run(cli) {
        eprintln!("\n  error: {}", e);
        std::process::exit(if e == "cancelled" { 130 } else { 1 });
    }
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Cmd::Scan(c) => cmd_scan(c),
        Cmd::Largest(c) => cmd_largest(c),
        Cmd::Folders(c) => cmd_folders(c),
        Cmd::Extensions(c) => cmd_extensions(c),
        Cmd::Duplicates(c) => cmd_duplicates(c),
        Cmd::Empty(c) => cmd_empty(c),
        Cmd::Insights(c) => cmd_insights(c),
        Cmd::Tree(c) => cmd_tree(c),
        Cmd::Explore(c) => cmd_explore(c),
        Cmd::Info(c) => cmd_info(c),
        Cmd::File(c) => cmd_file(c),
        Cmd::Cache(c) => cmd_cache(c),
        Cmd::Search(c) => cmd_search(c),
        Cmd::Cleanup(c) => cmd_cleanup(c),
        Cmd::Report(c) => cmd_report(c),
        Cmd::Prompt(c) => cmd_prompt(c),
        Cmd::Mcp(c) => {
            if c.guide {
                mcp::print_guide(false);
                Ok(())
            } else if c.print_config {
                print_json(&mcp::config_snippet_json())
            } else {
                mcp::run_mcp()
            }
        }
        Cmd::Completions(c) => cmd_completions(c),
    }
}

fn scan_opts(s: &ScanArgs) -> scan::ScanOptions {
    scan::ScanOptions {
        engine: s.engine,
        cache: s.cache && !s.no_cache,
        no_cache: s.no_cache,
        refresh: s.refresh,
        show_progress: !s.no_progress,
        excludes: s.exclude.clone(),
    }
}

fn resolve_target(s: &ScanArgs) -> Result<(PathBuf, bool), String> {
    if let Some(v) = &s.volume {
        let p = scan::volume_path(v).map_err(|e| e.to_string())?;
        Ok((p, true))
    } else {
        let p = s.path.clone().unwrap_or_else(|| PathBuf::from("."));
        Ok((scan::normalize_path(&p), false))
    }
}

fn do_scan(s: &ScanArgs) -> Result<ScanResult, String> {
    let (target, is_vol) = resolve_target(s)?;
    let opts = scan_opts(s);
    scan::scan_path(&target, is_vol, &opts).map_err(|e| e.to_string())
}

fn print_json(v: &Value) -> Result<(), String> {
    let s = serde_json::to_string_pretty(v).map_err(|e| e.to_string())?;
    println!("{}", s);
    Ok(())
}

fn emit_structured(v: &Value, out: &OutputArgs) -> Result<(), String> {
    if out.compact {
        let mut c = v.clone();
        output::compact_json(&mut c);
        if out.json {
            print_json(&c)
        } else {
            output::print_yaml(&c)
        }
    } else if out.json {
        print_json(v)
    } else {
        output::print_yaml(v)
    }
}

/// Export CSV if requested. Returns true if entries were written to stdout.
fn export_csv_if(res: &ScanResult, out: &OutputArgs) -> Result<bool, String> {
    if let Some(path) = &out.csv {
        output::write_csv(res, path).map_err(|e| format!("CSV export failed: {}", e))?;
        if path != "-" {
            eprintln!(
                "  CSV exported: {} ({} entries)",
                path,
                format::human_count(res.entries.len() as u64)
            );
        }
        return Ok(path == "-");
    }
    Ok(false)
}

fn cmd_scan(c: ScanCmd) -> Result<(), String> {
    let pal = Palette::new(c.out.color.into());
    // If the user ran `diskx <filename>` (a single file or symlink rather than a directory),
    // automatically run deep single-file inspection instead of failing.
    if c.scan.volume.is_none() {
        if let Some(ref p) = c.scan.path {
            let norm = scan::normalize_path(p);
            if let Ok(meta) = std::fs::symlink_metadata(&norm) {
                if !meta.file_type().is_dir() {
                    let report = inspect::inspect_file(&norm, &inspect::InspectOptions::default())
                        .map_err(|e| e.to_string())?;
                    if c.out.json || c.out.yaml {
                        let v = inspect::file_report_json(&report);
                        return emit_structured(&v, &c.out);
                    }
                    inspect::print_file_report(&report, &pal);
                    return Ok(());
                }
            }
        }
    }
    let res = do_scan(&c.scan)?;
    let csv_stdout = export_csv_if(&res, &c.out)?;
    let filter = c.scan.file_filter();
    let sort: analysis::SortKey = c.scan.sort.into();
    if c.out.json || c.out.yaml {
        if csv_stdout {
            return Err("cannot write both structured output and --csv - to stdout".into());
        }
        let v = output::summary_json(&res, c.scan.top, &filter, sort);
        emit_structured(&v, &c.out)?;
    } else if !csv_stdout {
        output::print_summary(&res, &pal, c.scan.top, &filter, sort);
    }
    Ok(())
}

fn cmd_largest(c: LargestCmd) -> Result<(), String> {
    let pal = Palette::new(c.out.color.into());
    let res = do_scan(&c.scan)?;
    let csv_stdout = export_csv_if(&res, &c.out)?;
    let filter = c.scan.file_filter();
    let sort: analysis::SortKey = c.scan.sort.into();
    let rows = analysis::largest_files(&res, c.scan.top, sort, &filter);
    if c.out.json || c.out.yaml {
        if csv_stdout {
            return Err("cannot write both structured output and --csv - to stdout".into());
        }
        let v = output::largest_json(&res, &rows, sort, &filter);
        emit_structured(&v, &c.out)?;
    } else if !csv_stdout {
        output::print_largest(&res, &pal, &rows, sort);
    }
    Ok(())
}

fn cmd_folders(c: FoldersCmd) -> Result<(), String> {
    let pal = Palette::new(c.out.color.into());
    let res = do_scan(&c.scan)?;
    let csv_stdout = export_csv_if(&res, &c.out)?;
    let sort: analysis::SortKey = c.scan.sort.into();
    let rows = analysis::largest_dirs(&res, c.scan.top, sort, c.depth);
    if c.out.json || c.out.yaml {
        if csv_stdout {
            return Err("cannot write both structured output and --csv - to stdout".into());
        }
        let v = output::folders_json(&res, &rows, c.depth, sort);
        emit_structured(&v, &c.out)?;
    } else if !csv_stdout {
        output::print_folders(&res, &pal, &rows, c.depth, sort);
    }
    Ok(())
}

fn cmd_extensions(c: ExtensionsCmd) -> Result<(), String> {
    let pal = Palette::new(c.out.color.into());
    let res = do_scan(&c.scan)?;
    let csv_stdout = export_csv_if(&res, &c.out)?;
    let filter = c.scan.file_filter();
    let rows = analysis::extension_stats(&res, &filter);
    if c.out.json || c.out.yaml {
        if csv_stdout {
            return Err("cannot write both structured output and --csv - to stdout".into());
        }
        let v = output::extensions_json(&res, &rows, &filter);
        emit_structured(&v, &c.out)?;
    } else if !csv_stdout {
        output::print_extensions(&res, &pal, &rows, &filter);
    }
    Ok(())
}

fn cmd_duplicates(c: DuplicatesCmd) -> Result<(), String> {
    let pal = Palette::new(c.out.color.into());
    let res = do_scan(&c.scan)?;
    let csv_stdout = export_csv_if(&res, &c.out)?;
    let filter = c.scan.file_filter();
    let progress = util::Progress::new(!c.scan.no_progress, "Finding duplicates");
    let rep = analysis::find_duplicates(&res, &filter, Some(&progress));
    drop(progress);
    if util::is_cancelled() {
        return Err("cancelled".into());
    }
    if c.out.json || c.out.yaml {
        if csv_stdout {
            return Err("cannot write both structured output and --csv - to stdout".into());
        }
        let v = output::duplicates_json(&res, &rep, &filter);
        emit_structured(&v, &c.out)?;
    } else if !csv_stdout {
        output::print_duplicates(&res, &pal, &rep, c.scan.top);
    }
    Ok(())
}

fn cmd_empty(c: EmptyCmd) -> Result<(), String> {
    let pal = Palette::new(c.out.color.into());
    let res = do_scan(&c.scan)?;
    let csv_stdout = export_csv_if(&res, &c.out)?;
    let filter = c.scan.file_filter();
    let rep = analysis::find_empty(&res, &filter);
    if c.out.json || c.out.yaml {
        if csv_stdout {
            return Err("cannot write both structured output and --csv - to stdout".into());
        }
        let v = output::empty_json(&res, &rep, &filter);
        emit_structured(&v, &c.out)?;
    } else if !csv_stdout {
        output::print_empty(&res, &pal, &rep, c.scan.top);
    }
    Ok(())
}

fn cmd_insights(c: InsightsCmd) -> Result<(), String> {
    let pal = Palette::new(c.out.color.into());
    let res = do_scan(&c.scan)?;
    let csv_stdout = export_csv_if(&res, &c.out)?;
    let ins = analysis::insights(&res);
    if c.out.json || c.out.yaml {
        if csv_stdout {
            return Err("cannot write both structured output and --csv - to stdout".into());
        }
        let v = output::insights_json(&res, &ins);
        emit_structured(&v, &c.out)?;
    } else if !csv_stdout {
        output::print_insights(&res, &pal, &ins);
    }
    Ok(())
}

fn cmd_tree(c: TreeCmd) -> Result<(), String> {
    let pal = Palette::new(c.out.color.into());
    let res = do_scan(&c.scan)?;
    let csv_stdout = export_csv_if(&res, &c.out)?;
    if c.out.json || c.out.yaml {
        if csv_stdout {
            return Err("cannot write both structured output and --csv - to stdout".into());
        }
        let v = output::tree_json(&res, c.depth, c.scan.top.max(1));
        return emit_structured(&v, &c.out);
    }
    if !csv_stdout {
        output::print_tree(&res, &pal, c.depth, c.scan.top.max(1));
    }
    Ok(())
}

fn cmd_explore(c: ExploreCmd) -> Result<(), String> {
    let (target, is_vol) = resolve_target(&c.scan)?;
    let opts = scan_opts(&c.scan);
    let res = scan::scan_path(&target, is_vol, &opts).map_err(|e| e.to_string())?;
    tui::run(res, target, is_vol, opts).map_err(|e| e.to_string())
}

fn cmd_search(c: SearchCmd) -> Result<(), String> {
    let pal = Palette::new(c.out.color.into());
    let res = do_scan(&c.scan)?;
    let csv_stdout = export_csv_if(&res, &c.out)?;
    let filter = c.scan.file_filter();
    let sort: analysis::SortKey = c.scan.sort.into();
    let st = match c.kind {
        SearchTypeArg::File => analysis::SearchType::File,
        SearchTypeArg::Dir => analysis::SearchType::Dir,
        SearchTypeArg::Any => analysis::SearchType::Any,
    };
    let (rows, total) = analysis::search(&res, &c.pattern, st, &filter, sort, c.scan.top);
    if c.out.json || c.out.yaml {
        if csv_stdout {
            return Err("cannot write both structured output and --csv - to stdout".into());
        }
        let v = output::search_json(&res, &rows, total, &c.pattern, st, &filter, sort);
        emit_structured(&v, &c.out)?;
    } else if !csv_stdout {
        output::print_search(&res, &pal, &rows, total, &c.pattern, &filter);
    }
    Ok(())
}

fn build_cleanup_script(res: &ScanResult, rep: &analysis::CleanupReport) -> String {
    let mut entries: Vec<(String, bool)> = Vec::new();
    for c in &rep.categories {
        if c.id == "large_old_files" {
            continue;
        }
        for e in &c.entries {
            let abs = res.abs_path(e.idx).to_string_lossy().to_string();
            if !entries.iter().any(|(p, _)| p == &abs) {
                entries.push((abs, e.is_dir));
            }
        }
    }
    let mut s = String::new();
    s.push_str(&format!(
        "# DiskX cleanup script — generated {} UTC\n",
        format::format_unix_date(now_unix())
    ));
    s.push_str("# REVIEW CAREFULLY before running. Nothing has been deleted by DiskX.\n");
    if cfg!(windows) {
        s.push_str("# This script moves the listed items to the Windows Recycle Bin.\n");
        s.push_str("Add-Type -AssemblyName Microsoft.VisualBasic\n$paths = @(\n");
        for (p, _) in &entries {
            s.push_str(&format!("    '{}'\n", p.replace('\'', "''")));
        }
        s.push_str(")\nforeach ($p in $paths) {\n    if (Test-Path -LiteralPath $p) {\n        try {\n            $attr = [IO.File]::GetAttributes($p)\n            if (($attr -band [IO.FileAttributes]::Directory) -ne 0) {\n                [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory($p, 'OnlyErrorDialogs', 'SendToRecycleBin')\n            } else {\n                [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile($p, 'OnlyErrorDialogs', 'SendToRecycleBin')\n            }\n            Write-Host \"Recycled: $p\"\n        } catch {\n            Write-Warning \"Failed to recycle $p : $($_.Exception.Message)\"\n        }\n    } else {\n        Write-Warning \"Not found (skipped): $p\"\n    }\n}\n");
    } else {
        s.push_str("#!/bin/sh\n# Moves the listed items to the trash (uses trash-cli, gio or Finder).\nset -eu\nmove_to_trash() {\n    if command -v trash >/dev/null 2>&1; then trash -- \"$1\"\n    elif command -v gio >/dev/null 2>&1; then gio trash -- \"$1\"\n    elif command -v osascript >/dev/null 2>&1; then osascript -e 'tell application \"Finder\" to delete POSIX file (item 1 of argv)' -- \"$1\" >/dev/null\n    else echo \"No trash tool found (install trash-cli); skipping: $1\" >&2; fi\n}\n");
        for (p, _) in &entries {
            s.push_str(&format!("move_to_trash '{}'\n", p.replace('\'', "'\\''")));
        }
    }
    s
}

fn cmd_cleanup(c: CleanupCmd) -> Result<(), String> {
    let pal = Palette::new(c.out.color.into());
    let res = do_scan(&c.scan)?;
    let csv_stdout = export_csv_if(&res, &c.out)?;
    let filter = c.scan.file_filter();
    let rep = analysis::cleanup_candidates(&res, &filter, c.scan.top.max(1));
    if let Some(path) = &c.export_script {
        let script = build_cleanup_script(&res, &rep);
        std::fs::write(path, script)
            .map_err(|e| format!("failed to write cleanup script '{}': {}", path.display(), e))?;
        if !(c.out.json || c.out.yaml) && !csv_stdout {
            eprintln!(
                "  Cleanup script written: {} (review before running; nothing was deleted)",
                path.display()
            );
        }
    }
    if c.out.json || c.out.yaml {
        if csv_stdout {
            return Err("cannot write both structured output and --csv - to stdout".into());
        }
        let v = output::cleanup_json(&res, &rep, &filter);
        emit_structured(&v, &c.out)?;
    } else if !csv_stdout {
        output::print_cleanup(&res, &pal, &rep);
    }
    Ok(())
}

fn open_path(path: &Path) {
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("cmd")
            .args(["/C", "start", "", &path.to_string_lossy()])
            .spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(path).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = std::process::Command::new("xdg-open").arg(path).spawn();
    }
}

fn cmd_report(c: ReportCmd) -> Result<(), String> {
    let res = do_scan(&c.scan)?;
    let filter = c.scan.file_filter();
    let html = report::generate_html(&res, &filter, c.scan.top.max(10));
    std::fs::write(&c.output, &html)
        .map_err(|e| format!("failed to write '{}': {}", c.output.display(), e))?;
    if c.out.json || c.out.yaml {
        let v = json!({
            "schema": output::SCHEMA,
            "command": "report",
            "output": c.output.to_string_lossy(),
            "bytes": html.len(),
            "meta": output::meta_json(&res),
        });
        emit_structured(&v, &c.out)?;
    } else {
        println!(
            "  Report written: {} ({})",
            c.output.display(),
            human_size(html.len() as u64)
        );
        if c.open {
            open_path(&c.output);
        }
    }
    Ok(())
}

fn cmd_prompt(c: PromptCmd) -> Result<(), String> {
    match c.format {
        PromptFormat::Markdown => {
            print!("{}", prompt::AI_PROMPT);
            Ok(())
        }
        PromptFormat::Json => {
            let v = json!({
                "schema": output::SCHEMA,
                "command": "prompt",
                "name": "diskx",
                "version": env!("CARGO_PKG_VERSION"),
                "prompt": prompt::AI_PROMPT,
                "mcp": {"command": "diskx", "args": ["mcp"]},
            });
            print_json(&v)
        }
    }
}

fn cmd_completions(c: CompletionsCmd) -> Result<(), String> {
    let mut cmd = Cli::command();
    clap_complete::generate(c.shell, &mut cmd, "diskx", &mut std::io::stdout());
    Ok(())
}

fn cmd_file(c: FileCmd) -> Result<(), String> {
    let pal = Palette::new(c.out.color.into());
    let hash = if c.hash {
        inspect::HashMode::Always
    } else if c.no_hash {
        inspect::HashMode::Never
    } else {
        inspect::HashMode::Auto
    };
    let opts = inspect::InspectOptions {
        hash,
        use_mft: !c.no_mft,
    };
    let report = inspect::inspect_file(&c.path, &opts).map_err(|e| e.to_string())?;
    if c.out.json || c.out.yaml {
        let v = inspect::file_report_json(&report);
        return emit_structured(&v, &c.out);
    }
    inspect::print_file_report(&report, &pal);
    Ok(())
}

fn cmd_cache(c: CacheCmd) -> Result<(), String> {
    match c.cmd {
        CacheSub::Clear => {
            let n = cache::clear();
            println!("  Removed {} cached snapshot(s).", n);
        }
        CacheSub::Status => match cache::cache_dir() {
            Some(dir) if dir.exists() => {
                println!("  Cache directory: {}", dir.display());
                let mut any = false;
                if let Ok(rd) = std::fs::read_dir(&dir) {
                    for e in rd.flatten() {
                        let p = e.path();
                        if p.extension().and_then(|s| s.to_str()) == Some("dxc") {
                            let len = e.metadata().map(|m| m.len()).unwrap_or(0);
                            println!(
                                "    {}  {}",
                                p.file_name().unwrap_or_default().to_string_lossy(),
                                human_size(len)
                            );
                            any = true;
                        }
                    }
                }
                if !any {
                    println!("    (empty)");
                }
            }
            _ => println!(
                "  No cache directory exists yet ({}).",
                cache::cache_dir()
                    .map(|d| d.display().to_string())
                    .unwrap_or_default()
            ),
        },
    }
    Ok(())
}

struct MftSummary {
    records: u64,
    record_size: u32,
    valid_bytes: u64,
    start_lcn: i64,
}

fn engine_error_message(e: Option<String>) -> String {
    match e {
        Some(s) => s,
        None => "unknown reason".to_string(),
    }
}

fn cmd_info(c: InfoCmd) -> Result<(), String> {
    let pal = Palette::new(c.color.into());
    let raw = c.path.unwrap_or_else(|| PathBuf::from("."));
    let target = scan::normalize_path(&raw);
    if !target.exists() {
        return Err(format!("'{}' does not exist", target.display()));
    }
    let stats = scan::portable::volume_stats(&target);
    #[cfg(windows)]
    let mut file_id: Option<u64> = None;
    #[cfg(not(windows))]
    let file_id: Option<u64> = None;
    #[cfg(windows)]
    let mut mft: Option<MftSummary> = None;
    #[cfg(not(windows))]
    let mft: Option<MftSummary> = None;
    #[cfg(windows)]
    let mut usn: Option<(u64, i64, i64, u64)> = None;
    #[cfg(not(windows))]
    let usn: Option<(u64, i64, i64, u64)> = None;
    #[cfg(windows)]
    let mut engine_error: Option<String> = None;
    #[cfg(not(windows))]
    let engine_error: Option<String> = Some(
        "NTFS MFT engine is Windows-only; the portable recursive scanner will be used".to_string(),
    );

    #[cfg(windows)]
    {
        use diskx::scan::ntfs::volume::{resolve_file_id, volume_root_for, VolumeHandle};
        if let Ok((id, _serial)) = resolve_file_id(&target) {
            file_id = Some(id);
        }
        let root = volume_root_for(&target).unwrap_or_default();
        if !stats.name.is_empty() && stats.filesystem.eq_ignore_ascii_case("NTFS") {
            match VolumeHandle::open(&stats.name, stats.bytes_per_sector) {
                Ok(vol) => match vol.ntfs_data() {
                    Ok(d) => {
                        mft = Some(MftSummary {
                            records: if d.bytes_per_file_record_segment > 0 {
                                d.mft_valid_data_length.max(0) as u64
                                    / d.bytes_per_file_record_segment as u64
                            } else {
                                0
                            },
                            record_size: d.bytes_per_file_record_segment,
                            valid_bytes: d.mft_valid_data_length.max(0) as u64,
                            start_lcn: d.mft_start_lcn,
                        });
                        if let Some(u) = vol.query_usn_journal() {
                            usn = Some((u.journal_id, u.first_usn, u.next_usn, u.maximum_size));
                        }
                    }
                    Err(e) => engine_error = Some(e.to_string()),
                },
                Err(e) => engine_error = Some(e.to_string()),
            }
        } else if !stats.filesystem.is_empty() {
            engine_error = Some(format!("volume filesystem is {}", stats.filesystem));
        } else if root.is_empty() {
            engine_error = Some("cannot determine volume root".into());
        }
    }
    let mft_available = mft.is_some();
    if c.json || c.yaml {
        let v = json!({
            "schema": output::SCHEMA,
            "command": "info",
            "path": scan::display_path(&target),
            "is_directory": target.is_dir(),
            "file_id": file_id,
            "volume": {
                "root": stats.name,
                "name": stats.name,
                "filesystem": stats.filesystem,
                "serial": stats.serial,
                "total_bytes": stats.total_bytes,
                "free_bytes": stats.free_bytes,
                "bytes_per_cluster": stats.bytes_per_cluster,
                "bytes_per_sector": stats.bytes_per_sector,
            },
            "ntfs": mft.as_ref().map(|m| json!({
                "mft_valid_data_length": m.valid_bytes,
                "mft_start_lcn": m.start_lcn,
                "bytes_per_file_record_segment": m.record_size,
                "mft_record_count": m.records,
            })),
            "usn_journal": usn.map(|(id, first, next, max)| json!({
                "journal_id": id,
                "first_usn": first,
                "next_usn": next,
                "maximum_size": max,
            })),
            "mft_engine_available": mft_available,
            "mft_engine_error": engine_error,
            "timestamp_unix": now_unix(),
        });
        return if c.json {
            print_json(&v)
        } else {
            output::print_yaml(&v)
        };
    }
    println!();
    println!("  {}", pal.header("DISKX  ·  VOLUME / FILESYSTEM INFO"));
    println!(
        "  {}",
        pal.gray(&"─".repeat(format::term_width().saturating_sub(4)))
    );
    let kv = |k: &str, v: String| println!("  {}  {}", pal.gray(&format::pad(k, 20, false)), v);
    kv("Path", pal.bold(&scan::display_path(&target)));
    kv(
        "Type",
        if target.is_dir() {
            "directory".into()
        } else {
            "file".into()
        },
    );
    if let Some(id) = file_id {
        kv("File ID (MFT record)", format!("{}", id));
    }
    if !stats.name.is_empty() || !stats.filesystem.is_empty() {
        kv(
            "Volume",
            format!("{}  {}", pal.bold(&stats.name), stats.filesystem),
        );
        if stats.serial != 0 {
            kv("Serial", format!("{:08X}", stats.serial));
        }
        if stats.total_bytes > 0 {
            kv(
                "Capacity",
                format!(
                    "{} total  ·  {} used  ·  {} free",
                    human_size(stats.total_bytes),
                    human_size(stats.total_bytes.saturating_sub(stats.free_bytes)),
                    human_size(stats.free_bytes)
                ),
            );
        }
        kv(
            "Geometry",
            format!(
                "{} bytes/cluster  ·  {} bytes/sector",
                stats.bytes_per_cluster, stats.bytes_per_sector
            ),
        );
    }
    if let Some(m) = &mft {
        kv(
            "MFT",
            format!(
                "{} records ({} bytes each)  ·  valid data {}  ·  start LCN {}",
                format::human_count(m.records),
                m.record_size,
                human_size(m.valid_bytes),
                m.start_lcn
            ),
        );
    }
    if let Some((id, _, next, _)) = usn {
        kv(
            "USN journal",
            format!("id {:016X}  ·  next USN {}", id, next),
        );
    } else if mft_available {
        kv("USN journal", "not available".to_string());
    }
    if mft_available {
        kv(
            "MFT engine",
            pal.green(
                "available (running with volume access) — `diskx` will use direct $MFT scanning",
            ),
        );
    } else {
        kv(
            "MFT engine",
            pal.yellow(&format!(
                "unavailable — {}",
                engine_error_message(engine_error)
            )),
        );
        #[cfg(windows)]
        println!(
            "  {}",
            pal.gray("  The portable recursive scanner will be used as a fallback. Run elevated for MFT speed.")
        );
        #[cfg(not(windows))]
        println!(
            "  {}",
            pal.gray("  The portable recursive scanner is used on this platform.")
        );
    }
    println!();
    Ok(())
}
