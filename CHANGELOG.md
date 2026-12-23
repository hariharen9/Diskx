# Changelog

All notable changes to DiskX are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.1.0] - 2026-12-23

### Added

- **Inline CLI treemap** (`src/treemap.rs`, `--no-treemap`): base `diskx` / `diskx scan` now renders a WizTree-style proportional treemap directly in the terminal with truecolor ANSI tiles, a color-coded detail legend, and Unicode box-drawing fallback when `--color never` or piped.
- **Interactive TUI treemap tooltips & mouse support** (`diskx explore`): hover any tile for a floating detail card (logical/allocated size, share %, file/dir counts, modified time), click to select, click an already-selected folder to drill in.
- **HTML report floating treemap tooltip & smart default filename** (`diskx report`): replaces the native browser tooltip with an instant cursor-following detail card (`#tm-tip`), and defaults the output filename to `diskx-<dir-path>-report.html` when `-o` is omitted.
- **Opt-in Windows `--elevate` flag**: relaunches interactive DiskX commands in a UAC-elevated window via `ShellExecuteW("runas")` to unlock direct NTFS `$MFT` scanning (cleanly rejects `--json`, `--yaml`, and `mcp`).
- **Cross-platform download-origin forensics** (`diskx origins`, MCP `origins` tool): now reads macOS `com.apple.metadata:kMDItemWhereFroms` xattrs (binary and XML plists) and Linux `user.xdg.origin.url` / `user.xdg.referrer.url` xattrs in addition to Windows NTFS `:Zone.Identifier` ADS, ranking download domains and source URLs on all three platforms.
- **macOS file forensics** (`diskx file` / MCP `file` tool): reports BSD flags (`st_flags` incl. `UF_COMPRESSED` and dataless `SF_DATALESS` iCloud/file-provider placeholders, with no-download handling), `com.apple.quarantine` (flags, timestamp, agent, UUID), WhereFroms provenance, Finder tags/comment/FinderInfo, and an opt-in `--codesign` / MCP `codesign: true` read-only `codesign` + `spctl` summary (signed, identifier, team ID, hardened runtime, ad-hoc, authorities, Gatekeeper/notarization).
- **macOS ecosystem fingerprinting** (`diskx apps`, MCP `apps` tool): detects Homebrew caches/downloads, Xcode DerivedData/Archives/DeviceSupport/CoreSimulator/caches, CocoaPods, SwiftPM, JetBrains IDE caches, Docker Desktop data + `Docker.raw` VM disks, Trash (`.Trash`/`.Trashes`), and UTM/Parallels/VMware/VirtualBox VM bundles regardless of scan root, each with risk tags and safe native commands.
- **Shared plist & xattr modules** (`src/plist.rs`, `src/xattr.rs`): zero-dependency binary/XML plist string parser and read-only macOS/Linux extended-attribute helpers shared by origins and file forensics.

## [1.0.0] - 2026-12-22

### Added

- **Download-origin forensics** (`diskx origins`, MCP `origins` tool): reads Windows NTFS `:Zone.Identifier` ADS to rank download domains by bytes and list `HostUrl`/`ReferrerUrl`; gracefully reports `supported: false` on Unix.
- **Zero-dep binary, AI model, archive & DB header peeks** (`src/peek.rs` inside `diskx file`):
  - Shannon entropy (`0.00–8.00` bits/byte) on every inspected file from the existing 64 KB sample.
  - PE32/PE32+, ELF32/ELF64, and Mach-O/Universal Fat headers (arch, subsystem, sections, compile timestamp, high-entropy packed warning).
  - Content-detected `.gguf` and `.safetensors` AI model headers (architecture, model name, tensor count, dtypes, estimated parameter count, context length).
  - Zero-extraction ZIP central-directory peek (file count, compression ratio, top 5 entries, `zip_bomb_warning`, ZIP64 EOCD aware).
  - SQLite 3 100-byte header peek (page size, total pages, freelist pages, exact wasted bytes & %, encoding, schema/user version).
- **Instant recent-activity triage** (`diskx recent [WINDOW] [PATH]`, MCP `recent` tool): files created/modified in `30m`, `1h`, `24h`, `7d`, etc., ranked by size or recency.
- **Structural diagnostics** (`diskx health [PATH]`, MCP `health` tool): tiny-file hotspots, hard-link groups, case-collision traps, and `MAX_PATH` landmines (`>= 240` / `>= 260` chars).
- MCP server now exposes **21** read-only tools.
- **Local SHA-256 & VirusTotal link** (`src/sha256.rs`, `diskx file --vt`): zero-dependency FIPS 180-4 SHA-256 computed in the same streaming read pass as BLAKE3 (zero extra I/O, zero network requests, zero uploads). Adds `content.sha256` and `content.virustotal_url` to JSON/YAML/MCP and prints both in human output.
- **Upgraded HTML report** (`diskx report`): now includes an **Executive brief** (volume health, optional snapshot growth/runway, classified drivers, Git summary, next actions), **Deduplicated reclaim breakdown** (with `double_count_avoided_bytes` and review-only separation), and **Apps & ecosystems panel** (with risk badges and safe native commands).
- **Enhanced `diskx -h` / `--help`**: compact one-screen Quick Start on `-h` and full reference manual (shortcuts, flags, output formats, 18 MCP tools, recommended AI workflow, safety model) on `--help`.
- **Ecosystem & AI-model fingerprinting** (`diskx apps` / `diskx caches`, MCP `apps` tool): detects HuggingFace, Ollama, LM Studio, PyTorch, pip/uv, loose `.gguf`/`.safetensors`/`.ckpt`/`.onnx`/`.pth` weights, Cargo/`target`, npm/pnpm/yarn/`node_modules`, Python venv/caches, Go, Gradle, Maven, NuGet, Xcode, Android AVDs, Docker, WSL2/VM disks, browser caches, Steam, and Windows system files — with `risk` tags and safe native reclaim commands (advisory only).
- **Deduplicated reclaimable math + risk tags** (`src/reclaim.rs`): unified non-overlapping accounting shared by `brief` (including `double_count_avoided_bytes` and `top_items`), plus explicit `risk` tags (`regenerable` / `review`) across `cleanup`, `apps`, `brief`, and `folder`.
- **Mounted drives overview** (`diskx drives`, MCP `drives` tool): cross-platform enumeration of mounted drives/volumes with capacity, used/free bytes, filesystem type, cluster geometry, and NTFS `$MFT` engine availability.
- **One-shot executive brief** (`diskx brief [--with-duplicates]`, MCP `brief` tool): single round-trip digest combining volume health/status, optional snapshot-based growth rate & runway, classified top drivers, Git repo summary, deduplicated reclaimable breakdown, and read-only next actions.
- **Folder forensics** (`diskx folder <dir>`, `diskx inspect <dir>`, MCP `folder` tool): semantic classification (`kind`), `risk` tag, evidence signals, dormancy detection, content category mix, cloud/sparse/compressed anomalies, nested Git repos, and nested caches.
- MCP server now exposes **18** read-only tools.

## [0.5.1] - 2026-12-21

### Changed

- Removed WinGet manifests and references (`packaging/winget/`, README, `index.html`, release workflow, and `scripts/update_manifests.py`) in favor of zero-PR automated publishing (GitHub Releases, `install.ps1`/`install.sh`, Scoop, and crates.io).

## [0.5.0] - 2026-12-21

### Added

- **Deep single-file inspection** (`diskx <file>`, `diskx file <file>`, `diskx inspect <file>`, MCP `file` tool):
  - Windows: exact on-disk size (`GetCompressedFileSizeW`), File ID & attributes, canonical path, hard-link enumeration, NTFS alternate data streams (with `:Zone.Identifier` preview), cloud placeholder flags, and optional elevated raw `$MFT` record internals (resident vs extents/fragmentation).
  - macOS / Linux: inode, device, permissions, uid/gid, sparse block allocation, `ctime`, special file types, symlink target & broken-link detection, and extended attributes (`xattrs`).
  - Cross-platform: magic-byte detection (incl. GGUF, Safetensors, VHDX), extension mismatch warnings, UTF-8/BOM text & line-ending detection, and BLAKE3 hashing (`--hash` / `--no-hash`, auto ≤ 64 MiB, skipped for cloud placeholders).
- **Automatic time & change intelligence** (`diskx diff`, `diskx snapshot`, MCP `diff` / `snapshot` tools):
  - Zero-setup `diskx diff` falls back to recent-activity (mtime) forensics (`--since`, default `7d`) on first run and auto-saves a rolling baseline (`.dxsnap`, rotating newest 10 per target). Subsequent runs perform exact before/after diffs with non-overlapping `culprits` deduplication. Default `diskx` / `diskx scan` remains untouched.
  - Manual `diskx snapshot save|list|delete` and explicit `-o FILE` support.
- **Git repository storage intelligence** (`diskx git`, MCP `git` tool):
  - Auto-detects Git repositories (single repo or multi-repo workspace) from the in-memory index and classifies `tracked`, `ignored`, `untracked`, and `.git` sizes using read-only `git ls-files -z` with zero extra `stat()` calls.
- **MCP v2** (`diskx mcp`):
  - In-memory `SessionCache` keyed by `(target, is_volume, engine, sorted_excludes)` with `refresh: true` and `session` (`status` / `clear`) tool.
  - Beginner-friendly setup guide banner on stderr when launched in an interactive terminal (stdout stays pure JSON-RPC), plus `diskx mcp --guide` and `diskx mcp --print-config`.
  - Read-only `annotations` across all 14 tools.
- **Token-efficient `--compact` mode** shared across CLI JSON/YAML and MCP.
- **`diskx tree --json` / `--yaml`** support.
- **Interactive HTML report treemap** (`src/report.rs`): self-contained proportional treemap with hover tooltips, click-to-filter tables, Clear button, and status badges.
- **`diskx prompt --copy`**: cross-platform clipboard copy (`clip` / `pbcopy` / `wl-copy` / `xclip` / `xsel`).
- **Cloud placeholder / sparse / compression visibility** in `diskx insights` (human & JSON/YAML) flagging `logical >> allocated` files without extra `stat()` calls.
- **Incremental NTFS USN cache sync** (`FSCTL_READ_USN_JOURNAL`) on Windows: patches in-place changed MFT records without discarding the cache; falls back cleanly to a full `$MFT` read on structural changes.
- **Unix accuracy polish**: path separator normalization in `analysis.rs` and real mount-point resolution via `/proc/mounts` on Linux.
- Marketing landing page (`index.html`) published at <https://diskx.netlify.app/>, updated alongside `README.md` and `AGENTS.md` for all v0.5.0 features.

## [0.4.0] - 2026-12-20

### Added — the AI-era release

- **MCP server** (`diskx mcp`): stdio Model Context Protocol server (newline-delimited JSON-RPC 2.0) exposing nine read-only tools — `scan`, `search`, `largest`, `folders`, `extensions`, `duplicates`, `empty`, `insights`, `cleanup`. Supports `initialize`, `ping`, `tools/list`, `tools/call` and returns `diskx/v1` JSON text.
- **AI agent prompt** (`diskx prompt [--format markdown|json]`) and **`AGENTS.md`** with usage rules, commands, JSON fields and safety guidance for AI assistants.
- **`diskx search <pattern>`**: case-insensitive substring or glob search over names and relative paths, with `--type file|dir|any` and all file filters; JSON/YAML/human output.
- **Smarter filters & targeting** across commands: `--exclude <GLOB>` (prunes entries/subtrees from the index; portable scans skip them during traversal), `--extension`, `--min-size`, `--max-size`, `--older-than`, `--newer-than` (ages like `90d`, `6m`, `2y`). Summary JSON includes `filters` and `filtered` totals.
- **Cleanup intelligence** (`diskx cleanup`): read-only report grouping cleanup candidates by category (`temp_cache`, `old_logs`, `old_installers`, `crash_dumps`, `large_old_files`) with reasons and sizes, plus opt-in `--export-script FILE` that writes a reviewable Recycle Bin / trash script (DiskX never deletes anything).
- **HTML report** (`diskx report [PATH] -o report.html [--open]`): self-contained dark-themed report with summary cards, bar tables, insights, cleanup candidates and a live table filter.
- **YAML output** (`--yaml`) for all structured commands.
- **Shell completions** (`diskx completions <shell>` via `clap_complete`).
- **Deeper insights**: cold files (> 2 years) added to `insights` output.
- New test suite `tests/ai_features.rs` covering search, excludes/filters, cleanup + script export, YAML, HTML report, prompt, completions and the MCP protocol.

### Added (release automation)

- **Release automation** in `.github/workflows/release.yml`:
  - `publish-crates` job verifies the Cargo.toml version matches the tag, skips if that version is already on crates.io, and otherwise runs `cargo publish --locked` using the `CARGO_REGISTRY_TOKEN` repository secret (warns and skips when the secret is not configured).
  - `update-manifests` job downloads the release `SHA256SUMS`, runs `scripts/update_manifests.py` to update `bucket/diskx.json` and create the WinGet manifest directory for the new version, and commits the changes to `main`.
- Published `diskx` **0.3.0** on crates.io (`cargo install diskx` verified).
- Submitted the WinGet manifest to the community repository: [microsoft/winget-pkgs#512278](https://github.com/microsoft/winget-pkgs/pull/512278) (pending CLA signature).

## [0.3.0] - 2026-12-20

### Added

- **Strengthened installers** (`install.ps1`, `install.sh`):
  - SHA-256 verification of downloaded binaries against the release's `SHA256SUMS` asset (when available; a warning is printed for older releases without it).
  - Download retries with backoff, temp-file cleanup, atomic replacement of the installed binary, and a post-install `diskx --version` smoke test.
  - Windows: PowerShell 5.1-compatible TLS setup, PE header validation, architecture check (x64, ARM64 via emulation), `-Version`, `-InstallDir`, `-FromRelease`, `-Repo`, `-Uninstall`, `-Purge` options, session + user PATH handling.
  - macOS/Linux: POSIX `sh` with `--version`, `--dir`, `--repo`, `--uninstall`, `--purge`, `--help` flags (also via `curl | sh -s -- ...`), `curl`/`wget` fallback, `sha256sum`/`shasum`/`openssl` checksum support, shell-specific PATH hints, architecture/OS validation.
- **Scoop manifest** at `bucket/diskx.json` (repo usable as a Scoop bucket; `checkver` + `autoupdate`).
- **WinGet manifests** under `packaging/winget/manifests/h/hariharen9/Diskx/<version>/` (version, installer and en-US locale YAML; portable installer schema).
- Release workflow now generates and publishes a `SHA256SUMS` asset alongside the five platform binaries.
- crates.io packaging metadata validated (`cargo publish --dry-run` passes; `diskx` name available on crates.io).

## [0.2.1] - 2026-12-20

### Added

- **Cooperative Ctrl+C cancellation**: scans (MFT and portable) and duplicate hashing check a cancellation flag and stop cleanly with exit code 130 instead of being killed mid-operation.
- **Live NTFS MFT engine tests** (`tests/mft_live.rs`): exercised on elevated Windows CI runners; verify MFT-vs-portable parity on a real fixture, hard-link accounting, duplicate detection through MFT-reconstructed paths, `info` MFT availability, and cache `--refresh` / `--cache` / `status` / `clear` behavior with an isolated cache directory. Tests skip cleanly when not elevated.
- **Unix portable engine tests** (`tests/unix_portable.rs`): hard links, symlinks, sparse files, path separators, `--volume` with an absolute path, `info`, explicit `--engine ntfs` failure, and cache-flag warning.
- **Long path test** (`tests/long_paths.rs`): scanning paths longer than the legacy 260-character Windows limit.

## [0.2.0] - 2026-12-20

### Added

- **macOS and Linux support** via the portable engine (Windows remains the primary platform with the NTFS MFT engine):
  - Unix allocated sizes from `statvfs`/`stat` block counts (sparse-aware, no longer estimated).
  - Hard-link detection on Unix by `(device, inode)` with unique vs. apparent allocation accounting.
  - Unix volume/filesystem detection (`statvfs`, filesystem type from common magic values / `statfs` on macOS).
  - `--volume` accepts absolute mount paths (e.g. `/`) on Unix.
  - TUI `o` key reveals items in Explorer (Windows), Finder (macOS), or `xdg-open` (Linux).
  - `install.sh` one-line installer (`curl | sh`) for Linux x86_64/aarch64 and macOS x86_64/arm64.
  - Release workflow now builds and publishes Windows, Linux (x86_64/aarch64) and macOS (x86_64/arm64) binaries; CI runs on Windows, Linux and macOS.
  - Cache directory uses `$XDG_CACHE_HOME/diskx` / `~/.cache/diskx` on Unix.
  - MFT parser and cache tests now run on all platforms (the parser is pure Rust; only raw volume access is Windows-only).

### Changed

- Removed unused direct `serde` dependency (only `serde_json` is used).
- Windows-only dependencies (`windows-sys`) are target-gated; Unix adds `libc` for `statvfs`/`statfs`/`stat` metadata.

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
