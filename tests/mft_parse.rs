use diskx::scan::ntfs::parse_mft_stream;
use std::path::PathBuf;

#[test]
fn parses_small_real_mft_sample() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/ntfs1-gen2.MFT");
    let data = std::fs::read(&path).expect("sample");
    let res = parse_mft_stream(&data, 1024).expect("parse");
    assert!(res.entries.len() > 20);
    let names: Vec<String> = res
        .children(0)
        .iter()
        .map(|&i| res.name(i).to_string())
        .collect();
    for expected in ["$MFT", "$Extend", "RAW", "Compressed", "Encrypted"] {
        assert!(
            names.iter().any(|n| n == expected),
            "missing {} in {:?}",
            expected,
            names
        );
    }
    // Directory hierarchy must be reconstructed from parent references.
    let raw_dir = res
        .children(0)
        .into_iter()
        .find(|&i| res.name(i) == "RAW")
        .expect("RAW dir");
    let raw_files: Vec<String> = res
        .children(raw_dir)
        .iter()
        .map(|&i| res.name(i).to_string())
        .collect();
    assert!(raw_files.contains(&"NIST_logo.jpg".to_string()));
    assert!(raw_files.contains(&"logfile1.txt".to_string()));
    // Logical and allocated sizes must be distinguished for compressed files.
    let compressed = res
        .children(0)
        .into_iter()
        .find(|&i| res.name(i) == "Compressed")
        .expect("Compressed dir");
    let logo = res
        .children(compressed)
        .into_iter()
        .find(|&i| res.name(i) == "NIST_logo.jpg")
        .expect("compressed logo");
    let e = &res.entries[logo as usize];
    assert_eq!(e.logical, 2205);
    assert_eq!(
        e.allocated, 2560,
        "compressed size should be used for allocated"
    );
    // Resident tiny file has logical size and zero cluster allocation.
    let resident = res
        .children(0)
        .into_iter()
        .find(|&i| res.name(i) == "EFS-key-info.txt")
        .expect("resident file");
    let re = &res.entries[resident as usize];
    assert_eq!(re.logical, 57);
    assert_eq!(re.allocated, 0);
    // Totals should be internally consistent.
    assert_eq!(res.total_logical(), res.entries[0].sub_logical);
    assert!(res.total_logical() > 70_000_000);
    assert!(res.unique_allocated <= res.total_allocated());
}

#[test]
fn parses_large_real_mft_sample_if_available() {
    let p = std::env::var("DISKX_BIG_MFT").unwrap_or_else(|_| {
        r"C:\Users\Admin\AppData\Local\Temp\opencode\mft-samples\MFT".to_string()
    });
    let path = PathBuf::from(p);
    if !path.exists() {
        eprintln!("skipping: big MFT sample not present at {}", path.display());
        return;
    }
    let data = std::fs::read(&path).expect("sample");
    let t = std::time::Instant::now();
    let res = parse_mft_stream(&data, 1024).expect("parse");
    let elapsed = t.elapsed();
    println!(
        "big sample: {} bytes, {} entries, {} files, {} dirs, logical={}, allocated={}, time={:?}",
        data.len(),
        res.entries.len(),
        res.file_count(),
        res.dir_count(),
        res.total_logical(),
        res.total_allocated(),
        elapsed
    );
    assert!(res.entries.len() > 1000);
    assert!(res.dir_count() > 10);
    assert!(res.file_count() > 1000);
    assert!(res.total_logical() > 1_000_000);
}
