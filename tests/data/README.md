# Test data

`ntfs1-gen2.MFT` is a small raw `$MFT` sample from the
[omerbenamram/mft](https://github.com/omerbenamram/mft) project (Apache-2.0 License).

It is used by `tests/mft_parse.rs` and `tests/cache_roundtrip.rs` to validate
the real-world NTFS record parser, hierarchy reconstruction, compressed and
resident file size handling, and cache serialization.
