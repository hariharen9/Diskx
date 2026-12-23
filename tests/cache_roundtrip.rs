use diskx::cache::{self, CacheStamp};
use diskx::scan::ntfs::parse_mft_stream;

#[test]
fn cache_save_load_roundtrip_and_validation() {
    let dir = std::env::temp_dir().join(format!("diskx-cache-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // SAFETY: this test binary runs a single test, so no other thread reads the environment.
    unsafe { std::env::set_var("LOCALAPPDATA", &dir) };

    let data = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/ntfs1-gen2.MFT"
    ))
    .expect("sample mft");
    let res = parse_mft_stream(&data, 1024).expect("parse");
    let stamp = CacheStamp {
        serial: 0x1234_ABCD,
        mft_valid_length: data.len() as u64,
        journal_id: 42,
        next_usn: 1000,
    };
    let p = cache::save(&res, stamp, 1_700_000_000).expect("save cache");
    assert!(p.exists());

    let loaded = cache::load(stamp).expect("cache hit");
    assert_eq!(loaded.entries.len(), res.entries.len());
    assert_eq!(loaded.names, res.names);
    assert_eq!(loaded.total_logical(), res.total_logical());
    assert_eq!(loaded.total_allocated(), res.total_allocated());
    assert_eq!(loaded.unique_allocated, res.unique_allocated);
    assert!(loaded.meta.cache_used);
    assert_eq!(loaded.meta.volume_serial, 0x1234_ABCD);
    // Hierarchy must survive the roundtrip.
    let kids: Vec<String> = loaded
        .children(0)
        .iter()
        .map(|&i| loaded.name(i).to_string())
        .collect();
    assert!(kids.iter().any(|n| n == "RAW"));
    assert!(kids.iter().any(|n| n == "$MFT"));

    // Any change in the validation stamp invalidates the cache.
    assert!(
        cache::load(CacheStamp {
            next_usn: 1001,
            ..stamp
        })
        .is_none()
    );
    assert!(
        cache::load(CacheStamp {
            journal_id: 43,
            ..stamp
        })
        .is_none()
    );
    assert!(cache::load(CacheStamp { serial: 1, ..stamp }).is_none());
    assert!(
        cache::load(CacheStamp {
            mft_valid_length: 1,
            ..stamp
        })
        .is_none()
    );

    // Corrupting the payload must invalidate the cache too.
    let mut bytes = std::fs::read(&p).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xFF;
    std::fs::write(&p, &bytes).unwrap();
    assert!(
        cache::load(stamp).is_none(),
        "corrupted cache must be rejected"
    );

    // Re-save, then clear.
    cache::save(&res, stamp, 1_700_000_000).unwrap();
    assert!(cache::load(stamp).is_some());
    assert_eq!(cache::clear(), 1);
    assert!(cache::load(stamp).is_none());
    let _ = std::fs::remove_dir_all(&dir);
}
