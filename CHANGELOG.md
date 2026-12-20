# Changelog

All notable changes to DiskX are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-20

### Added

- **NTFS MFT engine** (`--engine ntfs` / default `auto` when elevated): opens the raw volume, reads `$MFT` through its data runs in 8 MB batches, parses `FILE` records in parallel with Rayon, and reconstructs the directory hierarchy from parent references.
  - Logical vs. allocated sizes, compressed files (`CompressedSize`), sparse files, resident data, and alternate data stream allocation.
  - Hard-link accounting with unique vs. apparent allocation, DOS short-name filtering, `$ATTRIBUTE_LIST` extension record merging, fixup validation, and deleted/invalid record handling.
- **Portable engine**: parallel recursive scanner that requires no elevation and never follows reparse points; allocated sizes are cluster-rounded estimates and clearly marked.
- **Automatic fallback** with a clear warning when MFT access is unavailable, plus `--engine ntfs` to require the MFT engine and fail otherwise.
- **Commands**: `scan` (default), `largest`, `folders`, `extensions`, `duplicates`, `empty`, `insights`, `tree`, `explore` (TUI), `info`, `cache status|clear`.
- **Shortcut forms**: `diskx .`, `diskx --json`, `diskx --largest 20`, `diskx --folders`, `diskx --ext`, `diskx --duplicates`, `diskx --empty`, `diskx --insights`, `diskx --tree`, `diskx --tui`.
- **Analysis**: staged duplicate detection (size → 64 KB prefix hash → full BLAKE3), empty files and nested empty directories, large/old files, temp/cache/build directory detection, size and age distributions.
- **Output**: pretty terminal tables with colour and proportional bars, stable `diskx/v1` JSON for every command, full entry-level CSV export (`--csv FILE` / `-`), glob filtering (`--filter`).
- **Interactive TUI** (`diskx explore`): explorer with sorting, live search, extension filter, metadata popup, open in Explorer, rescan, largest-files and extensions views, and a proportional terminal treemap.
- **Validated cache** (opt-in): `--cache`, `--no-cache`, `--refresh`, validated against volume serial, MFT valid data length, USN journal ID and next USN, with BLAKE3 checksum protection.
- **Installer**: `install.ps1` with local-build and GitHub Releases download modes; one-line PowerShell (`irm | iex`) and `curl` install instructions.
- **Project docs & automation**: README, MIT license, contributing guide, code of conduct, security policy, changelog, issue/PR templates, GitHub Actions CI and release workflows, Dependabot.
- **Tests**: real `$MFT` sample parsing, synthetic MFT edge cases, cache roundtrip/corruption tests, end-to-end CLI tests, TUI render/navigation tests via `TestBackend`.

### Known limitations

- The live NTFS MFT engine requires an elevated process; non-elevated runs use the portable scanner.
- Mounted folder volumes (non-drive-letter mount points) fall back to the portable scanner.
- `$MFT` attribute-list extension resolution for record 0 is best-effort.
- Named alternate data streams contribute to allocated size but not logical size.
- The portable scanner cannot detect hard links or distinguish compressed/sparse files.
- `diskx tree` does not support `--json`.
