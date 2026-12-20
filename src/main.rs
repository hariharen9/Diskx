use clap::Parser;
use diskx::cli::*;
use diskx::format::{human_size, now_unix, Palette};
use diskx::model::*;
use diskx::{analysis, cache, format, output, scan, tui, util};
use serde_json::json;
use std::path::PathBuf;
use std::time::Instant;

fn main() {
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
        std::process::exit(1);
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
        Cmd::Cache(c) => cmd_cache(c),
    }
}

fn scan_opts(s: &ScanArgs) -> scan::ScanOptions {
    scan::ScanOptions {
        engine: s.engine,
        cache: s.cache && !s.no_cache,
        no_cache: s.no_cache,
        refresh: s.refresh,
        show_progress: !s.no_progress,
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

fn print_json(v: &serde_json::Value) -> Result<(), String> {
    let s = serde_json::to_string_pretty(v).map_err(|e| e.to_string())?;
    println!("{}", s);
    Ok(())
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
    let start = Instant::now();
    let res = do_scan(&c.scan)?;
    let csv_stdout = export_csv_if(&res, &c.out)?;
    if c.out.json {
        if csv_stdout {
            return Err("cannot write both --json and --csv - to stdout".into());
        }
        let v = output::summary_json(
            &res,
            c.scan.top,
            c.scan.filter.as_deref(),
            c.scan.sort.into(),
        );
        print_json(&v)?;
    } else if !csv_stdout {
        output::print_summary(
            &res,
            &pal,
            c.scan.top,
            c.scan.filter.as_deref(),
            c.scan.sort.into(),
        );
        let _ = start;
    }
    Ok(())
}

fn cmd_largest(c: LargestCmd) -> Result<(), String> {
    let pal = Palette::new(c.out.color.into());
    let res = do_scan(&c.scan)?;
    let csv_stdout = export_csv_if(&res, &c.out)?;
    let sort: analysis::SortKey = c.scan.sort.into();
    let rows = analysis::largest_files(&res, c.scan.top, sort, c.scan.filter.as_deref());
    if c.out.json {
        if csv_stdout {
            return Err("cannot write both --json and --csv - to stdout".into());
        }
        print_json(&output::largest_json(
            &res,
            &rows,
            sort,
            c.scan.filter.as_deref(),
        ))?;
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
    if c.out.json {
        if csv_stdout {
            return Err("cannot write both --json and --csv - to stdout".into());
        }
        print_json(&output::folders_json(&res, &rows, c.depth, sort))?;
    } else if !csv_stdout {
        output::print_folders(&res, &pal, &rows, c.depth, sort);
    }
    Ok(())
}

fn cmd_extensions(c: ExtensionsCmd) -> Result<(), String> {
    let pal = Palette::new(c.out.color.into());
    let res = do_scan(&c.scan)?;
    let csv_stdout = export_csv_if(&res, &c.out)?;
    let rows = analysis::extension_stats(&res, c.scan.filter.as_deref());
    if c.out.json {
        if csv_stdout {
            return Err("cannot write both --json and --csv - to stdout".into());
        }
        print_json(&output::extensions_json(
            &res,
            &rows,
            c.scan.filter.as_deref(),
        ))?;
    } else if !csv_stdout {
        output::print_extensions(&res, &pal, &rows, c.scan.filter.as_deref());
    }
    Ok(())
}

fn cmd_duplicates(c: DuplicatesCmd) -> Result<(), String> {
    let pal = Palette::new(c.out.color.into());
    let res = do_scan(&c.scan)?;
    let csv_stdout = export_csv_if(&res, &c.out)?;
    let progress = util::Progress::new(!c.scan.no_progress, "Finding duplicates");
    let rep =
        analysis::find_duplicates(&res, c.min_size, c.scan.filter.as_deref(), Some(&progress));
    drop(progress);
    if c.out.json {
        if csv_stdout {
            return Err("cannot write both --json and --csv - to stdout".into());
        }
        print_json(&output::duplicates_json(
            &res,
            &rep,
            c.min_size,
            c.scan.filter.as_deref(),
        ))?;
    } else if !csv_stdout {
        output::print_duplicates(&res, &pal, &rep, c.scan.top);
    }
    Ok(())
}

fn cmd_empty(c: EmptyCmd) -> Result<(), String> {
    let pal = Palette::new(c.out.color.into());
    let res = do_scan(&c.scan)?;
    let csv_stdout = export_csv_if(&res, &c.out)?;
    let rep = analysis::find_empty(&res, c.scan.filter.as_deref());
    if c.out.json {
        if csv_stdout {
            return Err("cannot write both --json and --csv - to stdout".into());
        }
        print_json(&output::empty_json(&res, &rep))?;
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
    if c.out.json {
        if csv_stdout {
            return Err("cannot write both --json and --csv - to stdout".into());
        }
        print_json(&output::insights_json(&res, &ins))?;
    } else if !csv_stdout {
        output::print_insights(&res, &pal, &ins);
    }
    Ok(())
}

fn cmd_tree(c: TreeCmd) -> Result<(), String> {
    let pal = Palette::new(c.out.color.into());
    let res = do_scan(&c.scan)?;
    let csv_stdout = export_csv_if(&res, &c.out)?;
    if c.out.json {
        return Err(
            "tree does not support --json; use `diskx folders --json` or `diskx --json`".into(),
        );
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

fn cmd_info(c: InfoCmd) -> Result<(), String> {
    let pal = Palette::new(c.color.into());
    let raw = c.path.unwrap_or_else(|| PathBuf::from("."));
    let target = scan::normalize_path(&raw);
    if !target.exists() {
        return Err(format!("'{}' does not exist", target.display()));
    }
    let root: String;
    let mut vinfo = scan::ntfs::volume::VolumeInfo::default();
    #[cfg(windows)]
    {
        root = scan::ntfs::volume::volume_root_for(&target).unwrap_or_default();
        if !root.is_empty() {
            vinfo = scan::ntfs::volume::volume_info(&root);
        }
    }
    #[cfg(not(windows))]
    {
        root = String::new();
    }
    let mut ntfs_data: Option<scan::ntfs::volume::NtfsVolumeData> = None;
    let mut usn: Option<scan::ntfs::volume::UsnJournalData> = None;
    let mut engine_error: Option<String> = None;
    let mut file_id: Option<u64> = None;
    #[cfg(windows)]
    {
        if let Ok((id, _serial)) = scan::ntfs::volume::resolve_file_id(&target) {
            file_id = Some(id);
        }
        if !vinfo.drive.is_empty() && vinfo.filesystem.eq_ignore_ascii_case("NTFS") {
            match scan::ntfs::volume::VolumeHandle::open(&vinfo.drive, vinfo.bytes_per_sector) {
                Ok(vol) => {
                    match vol.ntfs_data() {
                        Ok(d) => ntfs_data = Some(d),
                        Err(e) => engine_error = Some(e.to_string()),
                    }
                    usn = vol.query_usn_journal();
                }
                Err(e) => engine_error = Some(e.to_string()),
            }
        } else if !vinfo.filesystem.is_empty() {
            engine_error = Some(format!("volume filesystem is {}", vinfo.filesystem));
        }
    }
    let mft_available = ntfs_data.is_some();
    if c.json {
        let v = json!({
            "schema": output::SCHEMA,
            "command": "info",
            "path": scan::display_path(&target),
            "is_directory": target.is_dir(),
            "file_id": file_id,
            "volume": {
                "root": root,
                "name": vinfo.drive,
                "filesystem": vinfo.filesystem,
                "serial": vinfo.serial,
                "total_bytes": vinfo.total_bytes,
                "free_bytes": vinfo.free_bytes,
                "bytes_per_cluster": vinfo.bytes_per_cluster,
                "bytes_per_sector": vinfo.bytes_per_sector,
            },
            "ntfs": ntfs_data.map(|d| json!({
                "volume_serial": d.volume_serial_number,
                "total_clusters": d.total_clusters,
                "free_clusters": d.free_clusters,
                "mft_valid_data_length": d.mft_valid_data_length,
                "mft_start_lcn": d.mft_start_lcn,
                "bytes_per_file_record_segment": d.bytes_per_file_record_segment,
                "mft_record_count": if d.bytes_per_file_record_segment > 0 { d.mft_valid_data_length / d.bytes_per_file_record_segment as i64 } else { 0 },
            })),
            "usn_journal": usn.map(|u| json!({
                "journal_id": u.journal_id,
                "first_usn": u.first_usn,
                "next_usn": u.next_usn,
                "maximum_size": u.maximum_size,
            })),
            "mft_engine_available": mft_available,
            "mft_engine_error": engine_error,
            "timestamp_unix": now_unix(),
        });
        return print_json(&v);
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
    if !vinfo.drive.is_empty() {
        kv(
            "Volume",
            format!("{}  {}", pal.bold(&vinfo.drive), vinfo.filesystem),
        );
        kv("Serial", format!("{:08X}", vinfo.serial));
        if vinfo.total_bytes > 0 {
            kv(
                "Capacity",
                format!(
                    "{} total  ·  {} used  ·  {} free",
                    human_size(vinfo.total_bytes),
                    human_size(vinfo.total_bytes.saturating_sub(vinfo.free_bytes)),
                    human_size(vinfo.free_bytes)
                ),
            );
        }
        kv(
            "Geometry",
            format!(
                "{} bytes/cluster  ·  {} bytes/sector",
                vinfo.bytes_per_cluster, vinfo.bytes_per_sector
            ),
        );
    }
    if let Some(d) = ntfs_data {
        kv(
            "MFT",
            format!(
                "{} records ({} bytes each)  ·  valid data {}  ·  start LCN {}",
                format::human_count(
                    (d.mft_valid_data_length / d.bytes_per_file_record_segment.max(1) as i64)
                        as u64
                ),
                d.bytes_per_file_record_segment,
                human_size(d.mft_valid_data_length.max(0) as u64),
                d.mft_start_lcn
            ),
        );
    }
    match (&usn, mft_available) {
        (Some(u), _) => kv(
            "USN journal",
            format!("id {:016X}  ·  next USN {}", u.journal_id, u.next_usn),
        ),
        (None, true) => kv("USN journal", "not available".to_string()),
        _ => {}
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
                engine_error.unwrap_or_else(|| "unknown reason".into())
            )),
        );
        println!(
            "  {}",
            pal.gray("  The portable recursive scanner will be used as a fallback. Run elevated for MFT speed.")
        );
    }
    println!();
    Ok(())
}
