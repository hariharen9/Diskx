# DiskX

[![CI](https://github.com/hariharen9/Diskx/actions/workflows/ci.yml/badge.svg)](https://github.com/hariharen9/Diskx/actions/workflows/ci.yml)
[![GitHub release](https://img.shields.io/github/v/release/hariharen9/Diskx?include_prereleases&sort=semver)](https://github.com/hariharen9/Diskx/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-lightgrey.svg)](#engines-and-elevation)
[![Rust](https://img.shields.io/badge/rust-2021-orange.svg)](Cargo.toml)

**High-performance filesystem intelligence CLI for Windows.**

DiskX tells you what is consuming storage — fast. On NTFS volumes it reads the Master File Table (`$MFT`) directly (the technique behind WizTree) instead of walking directories, reconstructs the full directory hierarchy, and reports logical vs. allocated sizes. When raw volume access is unavailable (not elevated, non-NTFS, other platforms) it falls back to a fast parallel portable scanner and tells you exactly which engine was used.

```powershell
diskx
diskx C:\Users\Me\Downloads
diskx explore
```

---

## Highlights

- **NTFS MFT engine** — opens `\\.\C:` with `CreateFileW`, queries `FSCTL_GET_NTFS_VOLUME_DATA`, reads the raw `$MFT` stream through its data runs, applies update-sequence fixups, parses `FILE` records in parallel with Rayon, decodes `$DATA` runs, and builds the hierarchy from parent file references.
  - Logical and allocated sizes are kept separate.
  - Handles hard links (multiple `$FILE_NAME` attributes), extension records via `$ATTRIBUTE_LIST`, resident data, sparse files, compressed files (`CompressedSize`), and alternate data streams (allocated clusters counted toward physical usage).
  - DOS 8.3 short names are filtered in favour of long names; deleted/invalid records are skipped safely; fixup mismatches are reported.
  - Streams the MFT in 8 MB batches; parsing is parallelised per record.
- **Portable engine** — parallel recursive scan with `std::fs`/`read_dir`, no elevation needed, works on any filesystem. Reparse points / symlinks are recorded but never followed; allocated sizes are cluster-rounded estimates and clearly marked as estimated.
- **Optional validated cache** — `--cache` stores a volume snapshot in `%LOCALAPPDATA%\DiskX\cache`. A cache hit is only accepted when the volume serial, MFT valid data length, USN journal ID and next USN all match the live volume, so stale data is never returned silently. `--refresh` forces a new scan and rewrites the cache; `diskx cache status|clear` manages snapshots.
- **Rich analysis** — largest files, ranked directories, extension breakdown, staged duplicate detection (size → 64 KB prefix hash → full BLAKE3), empty files/directories (including nested empty directories), storage insights (large files, old files, temp/cache/build dirs, size and age distributions), directory tree.
- **Scriptable output** — stable `diskx/v1` JSON for every command, full entry-level CSV export (`--csv FILE` or `-` for stdout), glob filtering (`--filter "*.zip"`).
- **Interactive TUI** (`diskx explore`) — directory explorer with sorting, live search, extension filter, metadata popup, open in Explorer, rescan, largest-files view, extension view and a proportional terminal **treemap**.
- **Read-only by design** — DiskX never deletes or modifies files.

---

## Build & install

Requires a recent Rust toolchain (tested with 1.97 on Windows 10/11) only if you build from source.

### One-line install (Windows)

```powershell
# PowerShell: download and run the installer (installs the latest release to %USERPROFILE%\.local\bin)
irm https://raw.githubusercontent.com/hariharen9/Diskx/main/install.ps1 | iex

# curl: download the installer script, then run it
curl.exe -fsSL https://raw.githubusercontent.com/hariharen9/Diskx/main/install.ps1 -o install.ps1
.\install.ps1

# Pin a specific release tag
$env:DISKX_VERSION = "v0.1.0"; irm https://raw.githubusercontent.com/hariharen9/Diskx/main/install.ps1 | iex

# curl: grab the exe directly (creates the install dir first)
New-Item -ItemType Directory -Force "$env:USERPROFILE\.local\bin" | Out-Null
curl.exe -fL https://github.com/hariharen9/Diskx/releases/latest/download/diskx.exe -o "$env:USERPROFILE\.local\bin\diskx.exe"

# Uninstall
Remove-Item "$env:USERPROFILE\.local\bin\diskx.exe"
```

The installer downloads `https://github.com/hariharen9/Diskx/releases/latest/download/diskx.exe` (or `/releases/download/<version>/diskx.exe`), verifies it is a Windows executable (`MZ` header), installs it to `%USERPROFILE%\.local\bin`, and adds that folder to your user `PATH` if needed. If a local checkout build exists (`target\release\diskx.exe`), the script uses that instead of downloading. To install from a fork, set `$env:DISKX_REPO = "owner/repo"` or pass `-Repo owner/repo`.

### From source / local checkout

```powershell
# Option A: one-step installer (copies the local release build to %USERPROFILE%\.local\bin, adds it to PATH)
.\install.ps1

# Option B: install via Cargo (puts diskx.exe in %USERPROFILE%\.cargo\bin)
cargo install --path .

# Option C: just build the portable exe
cargo build --release
# binary: target\release\diskx.exe
```

After installing, `diskx` works from any directory in any new terminal. Uninstall with `.\install.ps1 -Uninstall` or `cargo uninstall diskx`.

DiskX is a single native Windows executable, so `pip install`, `uv tool install` and `npm install -g` do not apply directly — those install Python/Node packages. Only use them if someone publishes a wrapper package that downloads this exe; the native installers above (or a Scoop/WinGet manifest) are the right fit.

---

## Engines and elevation

| Engine | When used | Elevation | Notes |
|---|---|---|---|
| **NTFS MFT** (`ntfs-mft`) | Default (`--engine auto` or `--engine ntfs`) on an NTFS volume when the volume can be opened | **Administrator required** | Direct `$MFT` parse; exact logical + allocated sizes, hard links, compression, sparse, ADS |
| **Portable** (`portable`) | `--engine portable`, non-NTFS volumes, non-Windows, or as automatic fallback when MFT access is denied | Not required | Recursive parallel scan; allocated sizes are cluster-rounded estimates; hard links are not distinguished |

Run DiskX from an **elevated terminal** (PowerShell/Terminal "Run as administrator") to unlock the MFT engine. Without elevation `diskx` prints a clear warning and uses the portable scanner automatically. Use `--engine ntfs` to require the MFT engine and fail instead of falling back. `diskx info` shows whether the MFT engine is available for the current volume.

```powershell
diskx info C:\Users\Me
diskx scan C:\Users\Me --cache          # scan and write validated cache
diskx scan C:\Users\Me --cache          # instant cache hit if nothing changed
diskx scan C:\Users\Me --refresh        # force fresh scan + update cache
diskx scan --volume C: --engine ntfs    # whole-volume analysis
```

---

## Commands

```text
diskx [PATH]                     Summary report for a directory (default)
diskx scan [PATH]                Same as above; supports --volume C:
diskx largest [N] [PATH]         Largest files (N is a shortcut for --top N)
diskx folders [PATH]             Directories ranked by descendant size
diskx extensions [PATH]          Storage breakdown by extension
diskx duplicates [PATH]          Duplicate files (staged hashing)
diskx empty [PATH]               Empty files and empty directories
diskx insights [PATH]            Large/old files, temp dirs, size & age distribution
diskx tree [PATH]                ASCII directory tree with sizes
diskx explore [PATH]             Interactive TUI
diskx info [PATH]                Volume/filesystem info and engine availability
diskx cache status | clear       Manage cached volume snapshots
```

### Common options

| Option | Applies to | Description |
|---|---|---|
| `--volume <DRIVE>` | all scan-based commands | Analyse a whole volume, e.g. `C:` |
| `--engine <auto\|ntfs\|portable>` | scan-based commands | Scanner selection (default `auto`) |
| `--cache` / `--no-cache` / `--refresh` | scan-based commands | Cache control (cache is opt-in) |
| `--filter <GLOB>` | scan, largest, extensions, duplicates, empty | Case-insensitive glob on file names; comma-separated patterns allowed (`"*.zip,*.iso"`) |
| `--top, -n <N>` | all | Rows/groups to show (default 20) |
| `--sort <logical\|allocated\|name\|modified>` | scan, largest, folders | Sort key (default `logical`) |
| `--depth <N>` | folders, tree | Depth limit (`tree` default 3) |
| `--min-size <SIZE>` | duplicates | Minimum size, e.g. `1MB`, `500KB` (default 1 byte) |
| `--json` | all except tree | Print `diskx/v1` JSON to stdout |
| `--csv <FILE>` | scan-based commands | Export every entry as CSV (`-` for stdout) |
| `--color <auto\|always\|never>` | all except explore | ANSI colour control (also honours `NO_COLOR`) |
| `--no-progress` | all scan-based commands | Disable the stderr progress line |

Shortcut forms are normalised automatically: `diskx .`, `diskx --json`, `diskx --largest 20`, `diskx --folders`, `diskx --ext`, `diskx --duplicates`, `diskx --empty`, `diskx --insights`, `diskx --tree`, `diskx --tui`, `diskx largest 50 --sort allocated`, `diskx ext .`.

### Examples

```powershell
# Default summary
diskx

# Summary as JSON
diskx C:\Games --json --top 10

# Largest 30 files by allocated size
diskx largest 30 C:\Games --sort allocated

# Folders two levels deep
diskx folders C:\Games --depth 2

# Only archive files
diskx largest 20 . --filter "*.zip,*.7z,*.iso"

# Duplicates larger than 10 MB, JSON output
diskx duplicates D:\ --min-size 10MB --json

# Export the full entry list
diskx scan C:\Users\Me --csv entries.csv
```

---

## Output formats

### JSON (`diskx/v1`)

Every JSON document contains `"schema": "diskx/v1"` and `"command"`. The `scan` document includes:

- `meta`: target, engine, duration, volume info (serial, filesystem, total/free bytes, geometry), cache info, warnings
- `sizes`: `logical_bytes`, `allocated_bytes`, `unique_allocated_bytes`, `allocated_estimated`
- `counts`: `files`, `unique_files`, `directories`, `hard_links`, `reparse_points`, `errors`
- `largest_directories`, `largest_files`, `extensions`
- `filtered` when `--filter` is used

Other commands provide `files` (`largest`), `directories` (`folders`), `extensions` (`extensions`), `groups` + `totals` (`duplicates`), `empty_files` / `empty_directories` / `leaf_empty_directories` (`empty`), and insight sections (`insights`). JSON is pretty-printed with deterministic key order.

### CSV

`--csv FILE` writes one row per entry:

```text
path,name,type,logical_bytes,allocated_bytes,modified_utc,created_utc,attributes,record,hardlink_duplicate
```

---

## Interactive TUI (`diskx explore`)

| Key | Action |
|---|---|
| `↑`/`↓`, `j`/`k`, `PgUp`/`PgDn`, `g`/`G` | Move selection |
| `Enter` / `→` / `l` | Open directory (in Largest view: jump to the file's folder) |
| `Backspace` / `←` / `h` | Parent directory |
| `s` | Cycle sort: size → allocated → name → modified |
| `/` | Live search filter on the current directory |
| `f` | Filter current directory by extension (e.g. `zip`) |
| `c` / `Esc` | Clear filters / close popup |
| `Tab` or `1` `2` `3` `4` | Switch views: Explorer, Treemap, Largest, Extensions |
| `m` | Metadata popup for the selected entry |
| `o` | Open selected item in Windows Explorer |
| `r` | Rescan the target |
| `?` | Help overlay |
| `q` / `Ctrl+C` | Quit |

The treemap uses proportional slice-and-dice blocks coloured by directory/extension; select with arrows and press `Enter` to open a directory.

---

## Accounting rules

- **Logical size** — content length of the file's unnamed main data stream.
- **Allocated size** — storage attributed by the filesystem:
  - NTFS: from non-resident `$DATA` attributes. Compressed files use `CompressedSize` (the real on-disk footprint); sparse files use the allocated cluster count; resident files (data inside the MFT record) allocate 0 clusters; non-resident alternate data streams add to physical allocation.
  - Portable: `ceil(logical / cluster) * cluster`, marked `allocated_estimated: true`.
- **Hard links** — each directory entry is listed and contributes its logical size to the directory that contains it. Physical allocation is reported once: the summary shows both **unique** allocated bytes and **apparent** allocated bytes; JSON exposes `unique_allocated_bytes`, `unique_files` and `hard_links`.
- **Reparse points / junctions / symlinks** — never traversed recursively. The entry itself is counted; its target is not.
- **Directories** — own logical/allocated size is 0; totals are the sum of descendants.
- **Directory counts** — exclude the analysed root itself.
- **Duplicates** — zero-byte files are ignored; secondary hard-link names are skipped (and counted as `hardlinks_skipped`).

---

## Performance

Measured in this repository's environment (release build, warm filesystem cache, 12 logical cores):

| Workload | Result |
|---|---|
| Portable scan of `C:\Windows\System32` (18,440 files, 1,445 dirs) | **~95 ms** (~194k files/s) |
| Portable scan of `C:\Program Files` (112,926 files, 10,470 dirs) | **~1.0 s** (~113k files/s) |
| Offline parse of a real 13.4 MB `$MFT` sample (13,088 records → 11,833 entries, 978 dirs) | **~19 ms** (~680k records/s) including hierarchy build and aggregation |

The MFT engine reads the raw volume in 8 MB chunks and parses records in parallel; the portable engine parallelises directory traversal with Rayon. Actual scan time depends heavily on storage device, cache state and volume size — always benchmark on your own hardware.

---

## Tests

```powershell
cargo test
```

The suite covers:

- Real `$MFT` sample parsing (`tests/data/ntfs1-gen2.MFT`, from the `omerbenamram/mft` project, Apache-2.0) — hierarchy, compressed sizes, resident files.
- Optional large real `$MFT` sample (set `DISKX_BIG_MFT` to a `$MFT` image path).
- Synthetic MFT records: hard links, DOS-name filtering, deleted records, `$ATTRIBUTE_LIST` extension records, compressed/sparse/resident data, alternate data streams, fixups, data-run decoding with negative offsets and sparse runs.
- Cache save/load roundtrip, stamp validation and corruption rejection.
- End-to-end portable CLI tests (JSON schema, filters, CSV, duplicates, empty, insights, tree, info, cache commands, shortcut preprocessing).
- TUI render/navigation test through Ratatui's `TestBackend`.

---

## Limitations

- The MFT engine requires Windows and an elevated process; without it the portable scanner is used and reported clearly.
- Mounted folder volumes (non-drive-letter mount points) are not supported by the MFT engine and fall back to portable scanning.
- `$MFT` attribute-list extension resolution is best-effort; if an extension record cannot be located from the current runs, DiskX reports a warning and the live MFT read may fail over to the portable engine.
- Named alternate data streams add to allocated size but not to logical size.
- Duplicate detection hashes candidate file contents at scan time; files that change during hashing can be skipped (reported as read errors).
- The portable scanner cannot detect hard links or distinguish compressed/sparse files.
- `diskx tree` does not support `--json` (use `folders --json` or `--json`).

---

## Project layout

```text
src/
├── main.rs          CLI dispatch and command implementations
├── cli.rs           Clap definitions, argument preprocessing/shortcuts
├── lib.rs           Library exports (used by tests and main)
├── model.rs         Entry / ScanResult index, tree links, aggregation, subtree compaction
├── format.rs        Size/time/count formatting, ANSI palette
├── util.rs          Glob matching, extension parsing, progress reporter
├── analysis.rs      Largest files/dirs, extensions, duplicates, empty, insights
├── output.rs        Human tables, JSON documents, CSV writer
├── cache.rs         Validated binary volume-snapshot cache
├── tui.rs           Ratatui explorer, treemap, largest/extensions views
└── scan/
    ├── mod.rs       Engine selection, path normalisation, fallback
    ├── portable.rs  Parallel recursive scanner
    └── ntfs/
        ├── volume.rs  CreateFileW/DeviceIoControl/ReadFile wrappers, volume info
        ├── mft.rs     FILE record parser (fixups, attributes, data runs)
        └── mod.rs     MFT streaming, hierarchy builder, target subtree, cache

.github/
├── workflows/ci.yml       CI: fmt, clippy (-D warnings), tests, release build
├── workflows/release.yml  Tag-triggered release: builds and uploads diskx.exe
├── ISSUE_TEMPLATE/        Bug report / feature request forms
├── PULL_REQUEST_TEMPLATE.md
└── dependabot.yml         Weekly Cargo + GitHub Actions updates
```

---

## License

DiskX is open source under the [MIT License](LICENSE). You are free to use, modify and distribute it, including commercially, with attribution.

## Contributing

Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, coding guidelines and PR checks.

- [Code of Conduct](CODE_OF_CONDUCT.md) (Contributor Covenant 2.1)
- [Security Policy](SECURITY.md) — report vulnerabilities privately via GitHub Security Advisories
- [Changelog](CHANGELOG.md) — release history (Keep a Changelog / SemVer)
- [Issue templates](https://github.com/hariharen9/Diskx/issues/new/choose) — bug reports and feature requests

## Credits

- Test sample `tests/data/ntfs1-gen2.MFT` from the [omerbenamram/mft](https://github.com/omerbenamram/mft) project (Apache-2.0).
