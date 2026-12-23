# DiskX

[![CI](https://github.com/hariharen9/Diskx/actions/workflows/ci.yml/badge.svg)](https://github.com/hariharen9/Diskx/actions/workflows/ci.yml)
[![GitHub release](https://img.shields.io/github/v/release/hariharen9/Diskx?include_prereleases&sort=semver)](https://github.com/hariharen9/Diskx/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey.svg)](#engines-and-elevation)
[![Rust](https://img.shields.io/badge/rust-2021-orange.svg)](Cargo.toml)
[![MCP](https://img.shields.io/badge/MCP-stdio%20server-8A2BE2.svg)](#ai--agents)
[![Website](https://img.shields.io/badge/website-diskx.netlify.app-38bdf8.svg)](https://diskx.netlify.app/)

**The disk analyzer for the AI era. High-performance filesystem intelligence CLI, Windows-first, also runs on macOS and Linux.**

**Website & landing page:** [diskx.netlify.app](https://diskx.netlify.app/)

DiskX tells you what is consuming storage fast, and makes that knowledge usable by both humans and AI agents. On Windows NTFS volumes it reads the Master File Table (`$MFT`) directly (the technique behind WizTree) instead of walking directories, reconstructs the full directory hierarchy, and reports logical vs. allocated sizes. When raw volume access is unavailable (not elevated, non-NTFS), or on **macOS and Linux**, it uses a fast parallel portable scanner and tells you exactly which engine was used. The portable engine on Unix reads allocated sizes from filesystem block counts (sparse-aware), detects hard links via device+inode, and never follows symlinks.

```powershell
diskx drives                           # all mounted drives, free space & MFT status
diskx apps                             # AI models, dev caches, VMs & safe native commands
diskx brief                            # one-shot executive brief (deduplicated reclaim)
diskx folder .                         # deep folder forensics (kind, risk, mix, caches)
diskx                                  # storage summary
diskx Cargo.toml                       # deep single-file inspection
diskx diff                             # what changed? (auto-saves rolling baseline)
diskx git                              # tracked vs gitignored vs .git storage
diskx search "*.zip"                   # find files fast
diskx cleanup                          # read-only cleanup candidates
diskx report -o report.html            # shareable HTML report with interactive treemap
diskx origins ~/Downloads               # download domains & URLs (ADS / xattrs)
diskx recent 24h                       # instant triage: files written in last 24h
diskx health .                         # tiny hotspots, hard links, case traps, MAX_PATH
diskx mcp                              # MCP server for AI agents (21 tools, session cache)
diskx explore                          # interactive TUI with treemap
```

**Why "for the AI era"?** DiskX ships machine-readable **JSON, YAML and CSV** (plus token-efficient **`--compact`**), a built-in **MCP server** (`diskx mcp`) exposing 21 tools with an **in-memory session cache** and beginner setup guide (`--guide` / `--print-config`), a **one-shot executive brief** (`diskx brief`), **mounted drives overview** (`diskx drives`), **folder forensics** (`diskx folder` / `diskx inspect <dir>`), **deep single-file inspection** (`diskx <file>`), **automatic diff history** (`diskx diff`), **Git repo storage breakdown** (`diskx git`), self-contained **HTML reports** with an interactive treemap, and a strict non-destructive safety model so agents can investigate storage without risking user data.

---

## Highlights

- **NTFS MFT engine**: opens `\\.\C:` with `CreateFileW`, queries `FSCTL_GET_NTFS_VOLUME_DATA`, reads the raw `$MFT` stream through its data runs, applies update-sequence fixups, parses `FILE` records in parallel with Rayon, decodes `$DATA` runs, and builds the hierarchy from parent file references.
  - Logical and allocated sizes are kept separate.
  - Handles hard links (multiple `$FILE_NAME` attributes), extension records via `$ATTRIBUTE_LIST`, resident data, sparse files, compressed files (`CompressedSize`), and alternate data streams (allocated clusters counted toward physical usage).
  - DOS 8.3 short names are filtered in favour of long names; deleted/invalid records are skipped safely; fixup mismatches are reported.
  - Streams the MFT in 8 MB batches; parsing is parallelised per record.
- **Portable engine (Windows, macOS, Linux)**: parallel recursive scan with `std::fs`/`read_dir`, no elevation needed, works on any filesystem. Reparse points / symlinks are recorded but never followed. On Windows allocated sizes are cluster-rounded estimates (clearly marked); on Unix they come from filesystem block counts (`st_blocks`, sparse-aware) and hard links are detected via device+inode.
- **Optional validated cache**: `--cache` stores a volume snapshot in `%LOCALAPPDATA%\DiskX\cache` on Windows (`$XDG_CACHE_HOME/diskx` or `~/.cache/diskx` on Unix). A cache hit is only accepted when the volume serial, MFT valid data length, USN journal ID and next USN all match the live volume, so stale data is never returned silently. `--refresh` forces a new scan and rewrites the cache; `diskx cache status|clear` manages snapshots. Caching applies to NTFS MFT snapshots (Windows).
- **Rich analysis**: largest files, ranked directories, extension breakdown, staged duplicate detection (size → 64 KB prefix hash → full BLAKE3), empty files/directories (including nested empty directories), storage insights (large, old and cold files, temp/cache/build dirs, size and age distributions), directory tree.
- **Search & targeting**: `diskx search <pattern>` (substring or glob over names and paths), plus `--exclude`, `--filter`, `--extension`, `--min-size`, `--max-size`, `--older-than`, `--newer-than` across commands.
- **Cleanup intelligence (read-only)**: `diskx cleanup` groups cleanup candidates (temp/cache/build dirs, large/old logs, old installers, crash dumps, large old files) with reasons and sizes. Nothing is ever deleted; an opt-in `--export-script` writes a reviewable script that moves chosen items to the Recycle Bin / trash.
- **Mounted drives overview** (`diskx drives`): cross-platform table of all mounted drives/volumes with capacity, used/free bytes, filesystem type, cluster geometry, and NTFS `$MFT` engine availability.
- **Ecosystem & AI-model fingerprinting** (`diskx apps` / `diskx caches`): detects HuggingFace, Ollama, LM Studio, PyTorch, pip/uv, loose `.gguf`/`.safetensors` weights, Cargo/`target`, npm/pnpm/yarn/node_modules, Python venv/caches, Go, Gradle, Maven, NuGet, Xcode (DerivedData, Archives, DeviceSupport, CoreSimulator), Homebrew caches, CocoaPods, SwiftPM, JetBrains IDEs, Android AVDs, Docker Desktop (`Docker.raw`), UTM/Parallels/VMware/VirtualBox VMs, WSL2 VM disks, Trash, browser caches, Steam, and Windows system files — with `risk` tags and safe native reclaim commands (advisory only).
- **Deduplicated reclaimable math + risk tags**: unified non-overlapping engine shared by `brief` and `apps` (`truly_reclaimable_bytes`, `double_count_avoided_bytes`, `risk: regenerable|review|user_data|system_critical`) so agents never double-count duplicates or caches inside `target/` / `node_modules/`.
- **One-shot executive brief** (`diskx brief [--with-duplicates]`): single round-trip digest combining volume health/status, optional snapshot growth rate & runway, classified top drivers, Git repo summary, **deduplicated** reclaimable breakdown (keeping `review_only` large old files separate), and concrete read-only next actions.
- **Folder forensics** (`diskx folder <dir>` / `diskx inspect <dir>`): semantic classification (`kind`), `risk` tag (`regenerable`, `review`, `user_data`, `system_critical`), evidence signals, dormancy detection, content category mix, storage anomalies (cloud/sparse/compressed), nested Git repos, and nested caches.
- **Download-origin forensics** (`diskx origins`): reads OS/browser download provenance across a folder to rank which websites/domains downloaded the most bytes, with exact source URLs (`HostUrl` / `ReferrerUrl`): Windows NTFS `:Zone.Identifier` ADS (Mark of the Web), macOS `com.apple.metadata:kMDItemWhereFroms` xattr (binary/XML plist), and Linux `user.xdg.origin.url` / `user.xdg.referrer.url` xattrs.
- **Instant recent-activity triage** (`diskx recent [WINDOW]`): pure `ScanResult` pass listing files created or modified within `30m`, `1h`, `24h`, `7d`, etc., ranked by size or recency.
- **Structural diagnostics** (`diskx health`): finds tiny-file hotspots (`>= 100` files, avg `<= 16 KB`) with slack bytes, hard-link groups, cross-platform case-collision traps (`Readme.md` vs `readme.md`), and `MAX_PATH` landmines (`>= 240` / `>= 260` chars).
- **Deep single-file inspection** (`diskx <file>` / `diskx file` / `diskx inspect <file>`): exact on-disk allocated/compressed size (`GetCompressedFileSizeW` on Windows, `st_blocks` on Unix), hard-link paths, NTFS alternate data streams (incl. `:Zone.Identifier` preview) / Unix `xattrs`, elevated NTFS `$MFT` record internals, **Shannon entropy (`0.00–8.00`)**, **PE / ELF / Mach-O executable headers** (arch, subsystem, timestamp, packed warning), **GGUF & Safetensors AI model headers** (architecture, name, tensors, dtypes, estimated params), **zero-extraction ZIP central directory peek** (compression ratio, top 5 entries, zip-bomb warning), **SQLite free-page bloat peek**, magic-byte sniffing, extension mismatch warnings, text encoding/line endings, **BLAKE3 + local SHA-256**, and an offline **VirusTotal link** (`--vt`, zero network / zero uploads). On macOS it also reports BSD flags (`st_flags` incl. `UF_COMPRESSED` and `SF_DATALESS`), quarantine (`com.apple.quarantine`), download provenance (`kMDItemWhereFroms`), Finder tags/comment/FinderInfo, and — with `--codesign` — an optional read-only `codesign`/`spctl` summary (signed, hardened runtime, team ID, authorities, Gatekeeper/notarization).
- **Automatic time & change intelligence** (`diskx diff` / `diskx snapshot`): run `diskx diff` with zero setup: first run shows recent-activity (mtime) forensics and auto-saves a rolling baseline; later runs diff against the latest snapshot, pinpoint non-overlapping growing **culprits**, and rotate the newest 10 auto-snapshots per target. Manual `snapshot save|list|delete` is also available.
- **Git repository storage breakdown** (`diskx git`): auto-detects Git repositories (single repo or multi-repo workspace) from the in-memory index and classifies `tracked`, `ignored`, `untracked`, and `.git` sizes with top ignored directories and zero extra `stat()` calls.
- **Scriptable output**: stable `diskx/v1` JSON and YAML for every command (including **`diskx tree --json/--yaml`**), token-efficient **`--compact`** mode, self-contained **HTML reports** (`diskx report`) with Executive Brief, deduplicated reclaim breakdown, Apps & Ecosystems panel, and an interactive proportional treemap, full entry-level CSV export (`--csv FILE` or `-` for stdout), shell completions.
- **AI & agent ready**: built-in **MCP stdio server** (`diskx mcp`) with 21 tools, an **in-memory session cache** (`scan` once, query many), read-only `annotations`, `compact: true` / `refresh: true`, and `--guide` / `--print-config`; `diskx prompt` prints a ready-to-use agent guide; `AGENTS.md` documents usage for coding agents.
- **Inline CLI treemap** (`diskx` / `diskx scan`): renders a WizTree-style proportional treemap directly in the terminal with truecolor ANSI tiles, a color-coded legend for tiny slivers, and Unicode box-drawing fallback (`--no-treemap` to hide).
- **Interactive TUI** (`diskx explore`): directory explorer with sorting, live search, extension filter, metadata popup, open in file manager, rescan, largest-files view, extension view, and a proportional terminal **treemap** with **mouse-hover tooltips** and click-to-select/open.
- **Read-only by design**: DiskX never deletes or modifies files.

---

## Build & install

Prebuilt release binaries are published for Windows (x86_64), Linux (x86_64 / aarch64) and macOS (x86_64 / Apple Silicon). A recent Rust toolchain (tested with 1.97) is only required if you build from source.

### One-line install (Windows)

```powershell
# PowerShell: download and run the installer (installs the latest release to %USERPROFILE%\.local\bin)
irm https://raw.githubusercontent.com/hariharen9/Diskx/main/install.ps1 | iex

# curl: download the installer script, then run it
curl.exe -fsSL https://raw.githubusercontent.com/hariharen9/Diskx/main/install.ps1 -o install.ps1
.\install.ps1

# Pin a release, choose a directory, or force a fresh download from GitHub Releases
.\install.ps1 -Version v0.4.0
.\install.ps1 -InstallDir "D:\Tools\bin"
.\install.ps1 -FromRelease

# Uninstall (optionally remove the metadata cache too)
.\install.ps1 -Uninstall
.\install.ps1 -Uninstall -Purge
```

When run via `irm ... | iex`, the same options are read from environment variables: `$env:DISKX_VERSION`, `$env:DISKX_INSTALL_DIR`, `$env:DISKX_REPO`.

The installer:
- downloads `diskx.exe` from the release (or uses `target\release\diskx.exe` when run inside a local checkout with `-Version latest`),
- verifies the **SHA-256 checksum** against the release's `SHA256SUMS` asset (when published),
- validates the PE executable header, installs atomically, and smoke-tests `diskx --version`,
- adds `%USERPROFILE%\.local\bin` to your user `PATH` if needed.

### One-line install (macOS / Linux)

```sh
# curl | sh: detects OS/arch, downloads the matching release binary to ~/.local/bin/diskx
curl -fsSL https://raw.githubusercontent.com/hariharen9/Diskx/main/install.sh | sh

# Pin a version, choose a directory, or pass options after `sh -s --`
curl -fsSL https://raw.githubusercontent.com/hariharen9/Diskx/main/install.sh | sh -s -- --version v0.4.0
curl -fsSL https://raw.githubusercontent.com/hariharen9/Diskx/main/install.sh | sh -s -- --dir "$HOME/bin"
DISKX_VERSION=v0.4.0 curl -fsSL https://raw.githubusercontent.com/hariharen9/Diskx/main/install.sh | sh

# Uninstall (optionally remove the cache directory too)
curl -fsSL https://raw.githubusercontent.com/hariharen9/Diskx/main/install.sh | sh -s -- --uninstall
curl -fsSL https://raw.githubusercontent.com/hariharen9/Diskx/main/install.sh | sh -s -- --uninstall --purge
```

The script selects the right release asset (`diskx-linux-x86_64`, `diskx-linux-aarch64`, `diskx-macos-x86_64` or `diskx-macos-aarch64`), verifies the **SHA-256 checksum** against `SHA256SUMS` (using `sha256sum`, `shasum` or `openssl`), installs atomically, smoke-tests `diskx --version`, and prints shell-specific `PATH` instructions if `~/.local/bin` is not on your `PATH`. Run `sh install.sh --help` for all options.

### Scoop (Windows)

The Scoop manifest lives in `bucket/diskx.json`, so this repository doubles as a Scoop bucket:

```powershell
scoop bucket add diskx https://github.com/hariharen9/Diskx
scoop install diskx
```

Updates are picked up from GitHub Releases via `checkver` / `autoupdate`.

### Cargo (crates.io / from source)

```sh
cargo install diskx          # from crates.io (published: diskx 0.4.0)
cargo install --path .       # from a local checkout
cargo build --release        # build only: target/release/diskx(.exe)
```

Windows local checkout: `.\install.ps1` copies `target\release\diskx.exe` to `%USERPROFILE%\.local\bin`. macOS/Linux local checkout: `sh ./install.sh` (or `cargo install --path .`).

After installing, `diskx` works from any directory in any new terminal. Uninstall with `.\install.ps1 -Uninstall`, `install.sh --uninstall`, `scoop uninstall diskx`, or `cargo uninstall diskx`.

DiskX ships as a single native executable per platform, so `pip install`, `uv tool install` and `npm install -g` do not apply directly (those install Python/Node packages). Only use them if someone publishes a wrapper package that downloads these binaries; the native installers above are the right fit.

---

## Engines and elevation

| Engine | Platforms | When used | Elevation | Notes |
|---|---|---|---|---|
| **NTFS MFT** (`ntfs-mft`) | **Windows only** | Default (`--engine auto` or `--engine ntfs`) on an NTFS volume when the volume can be opened | **Administrator required** | Direct `$MFT` parse; exact logical + allocated sizes, hard links, compression, sparse, ADS |
| **Portable** (`portable`) | Windows, macOS, Linux | Default on macOS/Linux; on Windows when MFT is unavailable/denied, on non-NTFS volumes, or with `--engine portable` | Not required | Parallel recursive scan. Windows: allocated sizes are cluster-rounded estimates, hard links not distinguished. Unix: allocated sizes come from filesystem block counts (`st_blocks`), hard links are detected by device+inode, symlinks are never followed |

Run DiskX from an **elevated terminal** (PowerShell/Terminal "Run as administrator"), use `sudo diskx ...` (Windows 11), or pass **`--elevate`** (opens a UAC-elevated window for interactive commands) on Windows to unlock the MFT engine. Without elevation `diskx` prints a clear warning and uses the portable scanner automatically. Use `--engine ntfs` to require the MFT engine and fail instead of falling back. `diskx info` shows whether the MFT engine is available for the current volume. On macOS and Linux the MFT engine is not available and the portable engine is used automatically (this is reported clearly in the output).

```powershell
# Windows
diskx info C:\Users\Me
diskx scan C:\Users\Me --cache          # scan and write validated cache
diskx scan C:\Users\Me --cache          # instant cache hit if nothing changed
diskx scan C:\Users\Me --refresh        # force fresh scan + update cache
diskx scan --volume C: --engine ntfs    # whole-volume analysis

# macOS / Linux
diskx info /home/me
diskx scan /home/me
diskx scan --volume /                   # analyse the root filesystem
diskx explore ~/Downloads
```

---

## Commands

```text
diskx [PATH]                     Summary report for a directory, or deep inspection if PATH is a file
diskx scan [PATH]                Same as above; supports --volume C: (Windows) or --volume / (Unix)
diskx drives                     List mounted drives/volumes with free space, FS, and MFT status
diskx apps [PATH]                AI/ML models, macOS dev caches, VM disks, Trash & native commands (alias: caches)
diskx brief [PATH]               One-shot executive brief (health, drivers, git, deduplicated reclaim)
diskx folder [PATH]              Deep folder forensics (kind, risk, dormancy, mix, nested repos/caches)
diskx file <FILE>                Deep single-file inspection (alias: inspect; --hash / --vt / --no-hash / --no-mft / --codesign)
diskx largest [N] [PATH]         Largest files (N is a shortcut for --top N)
diskx folders [PATH]             Directories ranked by descendant size
diskx extensions [PATH]          Storage breakdown by extension
diskx duplicates [PATH]          Duplicate files (staged hashing)
diskx empty [PATH]               Empty files and empty directories
diskx insights [PATH]            Large/old files, temp dirs, size & age distribution
diskx tree [PATH]                ASCII directory tree with sizes (also --json / --yaml)
diskx origins [PATH]             Download-origin domains & URLs (Windows ADS, macOS WhereFroms, Linux xattrs)
diskx recent [WINDOW] [PATH]     Instant triage of files created/modified in a window (e.g. 1h, 24h)
diskx health [PATH]              Tiny-file hotspots, hard links, case collisions, MAX_PATH risks
diskx git [PATH]                 Auto-detect Git repos: tracked, gitignored, untracked, and .git sizes
diskx diff [BEFORE] [AFTER]      Automatic storage diff (recent-activity fallback + rolling baseline)
diskx snapshot save|list|delete  Manage saved `.dxsnap` storage snapshots
diskx explore [PATH]             Interactive TUI
diskx info [PATH]                Volume/filesystem info and engine availability
diskx cache status | clear       Manage cached volume snapshots
diskx search <pattern> [PATH]    Search files/dirs by substring or glob (*, ?)
diskx cleanup [PATH]             Read-only cleanup candidates + optional --export-script FILE
diskx report [PATH] -o FILE      Self-contained HTML report with interactive treemap (--open to launch)
diskx prompt [--format json]     Print a ready-to-use prompt/guide for AI agents
diskx mcp [--guide|--print-config] Run a stdio MCP server for AI agents (21 tools, session cache)
diskx completions <shell>        Generate shell completions (bash, zsh, fish, powershell, elvish)
```

### Common options

| Option | Applies to | Description |
|---|---|---|
| `--volume <VOLUME>` | all scan-based commands | Analyse a whole volume: a drive like `C:` on Windows, or a mount path like `/` on Unix |
| `--engine <auto\|ntfs\|portable>` | scan-based commands | Scanner selection (default `auto`) |
| `--cache` / `--no-cache` / `--refresh` | scan-based commands | Cache control (cache is opt-in) |
| `--exclude <GLOB>` | all scan-based commands | Prune entries whose name matches (comma separated, e.g. `"node_modules,*.log"`); directories are pruned with their subtree |
| `--filter <GLOB>` | all analysis commands | Case-insensitive glob on file names; comma-separated patterns allowed (`"*.zip,*.iso"`) |
| `--extension <EXT>` | all analysis commands | Only include files with these extensions (comma separated, e.g. `"zip,iso"`) |
| `--min-size` / `--max-size <SIZE>` | all analysis commands | File size range, e.g. `100MB`, `1GB` |
| `--older-than` / `--newer-than <AGE>` | all analysis commands | Modification age, e.g. `90d`, `6m`, `2y`, `7d` |
| `--type <file\|dir\|any>` | search | Entry type to match |
| `--export-script <FILE>` | cleanup | Write an opt-in, reviewable cleanup script (Recycle Bin / trash); nothing is deleted by DiskX |
| `--top, -n <N>` | all | Rows/groups to show (default 20) |
| `--sort <logical\|allocated\|name\|modified>` | scan, largest, folders, search | Sort key (default `logical`) |
| `--depth <N>` | folders, tree | Depth limit (`tree` default 3) |
| `--json` | all except explore/report | Print `diskx/v1` JSON to stdout |
| `--yaml` | all except explore/report | Print YAML to stdout |
| `--compact` | all structured commands | Omit verbose/redundant fields from JSON/YAML to save tokens |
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

# Find files by pattern, only large old ones
diskx search "*.zip" C:\Games --min-size 100MB --older-than 1y --json

# Exclude noisy folders from every total
diskx scan C:\Projects --exclude "node_modules,target,.git"

# Read-only cleanup candidates + opt-in reviewable script
diskx cleanup C:\Users\Me --json
diskx cleanup C:\Users\Me --export-script cleanup.ps1

# HTML report and YAML output
diskx report C:\Users\Me -o report.html --open
diskx scan C:\Users\Me --yaml --top 5

# AI agent prompt and MCP server
diskx prompt
diskx mcp --guide            # beginner setup guide & JSON snippet
diskx mcp --print-config     # just the mcpServers JSON
diskx mcp

# Deep single-file inspection
diskx Cargo.toml
diskx file report.pdf --json --no-hash

# macOS forensics & ecosystems
diskx apps ~/Library --json --compact
diskx file ~/Downloads/app.dmg --codesign --json --compact

# Automatic storage diff & Git repo breakdown
diskx diff                   # recent-activity fallback on first run, exact diff after
diskx diff ./my-project --json --compact
diskx git E:\Projects        # tracked vs gitignored vs .git across all repos
diskx tree . --depth 2 --json --compact
```

---

## Output formats

### JSON (`diskx/v1`)

Every JSON document contains `"schema": "diskx/v1"` and `"command"`. The `scan` document includes:

- `meta`: target, engine, duration, volume info (serial, filesystem, total/free bytes, geometry), cache info, `excludes`, warnings
- `sizes`: `logical_bytes`, `allocated_bytes`, `unique_allocated_bytes`, `allocated_estimated`
- `counts`: `files`, `unique_files`, `directories`, `hard_links`, `reparse_points`, `errors`
- `largest_directories`, `largest_files`, `extensions`
- `filters` (active file-level filters) and `filtered` totals when filters are used

Other commands provide `files` (`largest`), `directories` (`folders`), `extensions` (`extensions`), `groups` + `totals` (`duplicates`), `empty_files` / `empty_directories` / `leaf_empty_directories` (`empty`), insight sections (`insights`), `matches` (`search`), and `categories` (`cleanup`). JSON is pretty-printed with deterministic key order.

### YAML

`--yaml` prints the same document as JSON in YAML (mutually exclusive with `--json`):

```powershell
diskx scan C:\Games --yaml --top 5
```

### CSV

`--csv FILE` writes one row per entry:

```text
path,name,type,logical_bytes,allocated_bytes,modified_utc,created_utc,attributes,record,hardlink_duplicate
```

### HTML report

`diskx report [PATH] -o report.html [--open]` writes a self-contained, dark-themed HTML report (inline CSS/JS, no external requests): summary cards, an **interactive proportional treemap** (hover for details, click any tile to filter tables, Clear button), status badges, largest directories/files with bars, extensions, insights and cleanup candidates, plus a live table filter box.

---

## AI & agents

DiskX is built to be used by AI assistants and coding agents as well as humans, safely, read-only, and with structured output.

### MCP server (`diskx mcp`)

DiskX includes a **stdio Model Context Protocol server** (newline-delimited JSON-RPC 2.0). Add it to your MCP client (Claude Desktop, Cursor, OpenCode, VS Code, ...):

```json
{
  "mcpServers": {
    "diskx": {
      "command": "diskx",
      "args": ["mcp"]
    }
  }
}
```

Exposed tools (all accept `path`/`volume`, `top`, `sort`, `exclude`, `filter`, `extension`, `min_size`, `max_size`, `older_than`, `newer_than`, `refresh`, `compact` as applicable, and return `diskx/v1` JSON text). An **in-memory session cache** keeps the last scan keyed by `(target, is_volume, engine, excludes)` so follow-up calls are instant. Running `diskx mcp` directly in a terminal prints a beginner setup guide to **stderr** (stdout stays pure JSON-RPC):

| Tool | What it returns |
|---|---|
| `drives` | Mounted drives/volumes with capacity, free space, filesystem, and NTFS MFT status |
| `apps` | AI/ML models, macOS dev caches (Homebrew/Xcode/CocoaPods/SwiftPM/JetBrains), Docker/UTM/Parallels/VMware/VirtualBox disks, Trash, browser/Steam caches, risk tags & safe native commands |
| `brief` | One-shot digest: health, growth rate, classified drivers, Git summary, deduplicated reclaim & next actions |
| `folder` | Folder forensics: kind, risk, evidence signals, dormancy, category mix, nested repos/caches |
| `scan` | Summary: totals, counts, largest dirs/files, extensions, warnings |
| `search` | Files/directories matching a substring or glob (`pattern` required, `type`: file/dir/any) |
| `largest` | Largest files by logical/allocated size |
| `folders` | Directories ranked by descendant size (optional `depth`) |
| `extensions` | Storage breakdown by extension |
| `duplicates` | Duplicate groups confirmed by BLAKE3 (`min_size` defaults to 1MB in MCP) |
| `empty` | Empty files and directories |
| `insights` | Large/old/cold files, temp/cache dirs, size & age distribution |
| `cleanup` | Read-only cleanup candidates grouped by category |
| `file` | Deep single-file inspection (ADS/xattrs, macOS BSD flags/quarantine/WhereFroms/Finder tags, optional `codesign`/Gatekeeper, MFT internals, magic bytes, BLAKE3) |
| `git` | Auto-detected Git repos: tracked, gitignored, untracked, and `.git` sizes |
| `diff` | Automatic storage diff (recent-activity fallback + rolling baseline) |
| `snapshot` | Save, list, or delete snapshots under DiskX's own cache directory |
| `origins` | Download-origin domains & URLs (Windows `:Zone.Identifier`, macOS WhereFroms, Linux xdg xattrs) |
| `recent` | Files created/modified in a window (`30m`, `1h`, `24h`, `7d`) |
| `health` | Tiny-file hotspots, hard links, case collisions, MAX_PATH risks |
| `session` | Inspect or clear the in-memory MCP session scan cache |

MCP clients should discover tools via `initialize` → `tools/list` → `tools/call`. Every tool sets `destructiveHint: false` and all tools except `snapshot` set `readOnlyHint: true`. No tool deletes or modifies user files.

### Agent prompt (`diskx prompt`)

Print a ready-to-paste system prompt describing DiskX commands, JSON fields, workflows and safety rules:

```powershell
diskx prompt                 # Markdown
diskx prompt --format json   # JSON with prompt text + MCP config hint
```

The same guidance lives in [AGENTS.md](AGENTS.md) for coding agents that read repository instructions.

### Why agents like DiskX

- **Structured by default**: `--json`, `--yaml`, CSV, HTML.
- **Safe**: strictly read-only; cleanup is advisory and script export is opt-in and never executed by DiskX.
- **Fast**: NTFS MFT engine on Windows, parallel portable scanner elsewhere.
- **Honest**: reports engine, warnings and estimated vs. real allocation.
- **Discoverable**: `diskx --help` documents every command; shell completions available via `diskx completions <shell>`.

---

## Search, filters & targeting

```powershell
diskx search "*.log" C:\Projects --type file --min-size 10MB --older-than 90d --json
diskx search node_modules --type dir
diskx largest D:\ --extension zip,iso --max-size 5GB
diskx folders C:\Projects --exclude "node_modules,target,.git" --depth 2
diskx scan C:\Users\Me --newer-than 7d --json
```

- **`--exclude <GLOB>`** prunes matching entries (and whole subtrees for directories) from the index, so every total and analysis reflects the exclusion. Portable scans skip excluded entries during traversal.
- **`--filter`, `--extension`, `--min-size`, `--max-size`, `--older-than`, `--newer-than`** filter files for listings and file-based analyses; the summary prints filtered totals and the JSON exposes them under `filtered`.
- **`search`** matches case-insensitively against both the name and relative path; patterns containing `*` or `?` are globs, otherwise substrings. Files also respect the active file filters; directories match by pattern/type.

---

## Cleanup candidates (read-only)

`diskx cleanup [PATH]` inspects the index and groups potential cleanup candidates with sizes, paths and reasons:

| Category | What it flags |
|---|---|
| `temp_cache` | Temp/cache/log/build directories (`Temp`, `tmp`, `cache`, `node_modules`, `target`, `dist`, `build`, `.venv`, `.next`, `__pycache__`, `CrashDumps`, `GPUCache`, `Code Cache`, `Windows.old`, `SoftwareDistribution\Download`, ...). Shallowest match wins; nested matches are not double-counted. |
| `old_logs` | `.log` files ≥ 50 MB, or ≥ 10 MB and older than 90 days |
| `old_installers` | `.msi`, `.msix`, `.msp`, `.dmg`, `.pkg`, `.deb`, `.rpm` older than 90 days |
| `crash_dumps` | `.dmp` files |
| `large_old_files` | Informational: files ≥ 500 MB not modified for over a year |

Nothing is ever deleted. For an opt-in, reviewable action, export a script:

```powershell
diskx cleanup C:\Users\Me --export-script cleanup.ps1   # Windows: moves listed items to the Recycle Bin
diskx cleanup /home/me --export-script cleanup.sh       # Unix: uses trash-cli / gio trash / Finder
```

The script lists the selected candidate paths and uses the OS recycle/trash mechanism. **Review it before running**: DiskX never executes it for you.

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
| `o` | Open selected item in the system file manager (Explorer / Finder / `xdg-open`) |
| `r` | Rescan the target |
| `?` | Help overlay |
| `q` / `Ctrl+C` | Quit |

The treemap uses proportional slice-and-dice blocks coloured by directory/extension; hover any tile for a floating detail tooltip, click to select (click an already-selected folder to open), or select with arrows and press `Enter` to open a directory.

---

## Accounting rules

- **Logical size**: content length of the file's unnamed main data stream.
- **Allocated size**: storage attributed by the filesystem:
  - NTFS: from non-resident `$DATA` attributes. Compressed files use `CompressedSize` (the real on-disk footprint); sparse files use the allocated cluster count; resident files (data inside the MFT record) allocate 0 clusters; non-resident alternate data streams add to physical allocation.
  - Portable on Windows: `ceil(logical / cluster) * cluster`, marked `allocated_estimated: true`.
  - Portable on Unix (macOS/Linux): `st_blocks * 512` from `lstat`: actual allocated blocks, so sparse files are accurate and `allocated_estimated` is `false`.
- **Hard links**: each directory entry is listed and contributes its logical size to the directory that contains it. Physical allocation is reported once: the summary shows both **unique** allocated bytes and **apparent** allocated bytes; JSON exposes `unique_allocated_bytes`, `unique_files` and `hard_links`. On Unix the portable engine detects hard links by `(device, inode)`; on Windows the portable engine cannot detect them (the NTFS MFT engine can).
- **Reparse points / junctions / symlinks**: never traversed recursively. The entry itself is counted; its target is not.
- **Directories**: own logical/allocated size is 0; totals are the sum of descendants.
- **Directory counts**: exclude the analysed root itself.
- **Duplicates**: zero-byte files are ignored; secondary hard-link names are skipped (and counted as `hardlinks_skipped`).

---

## Performance

Measured in this repository's environment (release build, warm filesystem cache, 12 logical cores):

| Workload | Result |
|---|---|
| Portable scan of `C:\Windows\System32` (18,440 files, 1,445 dirs) | **~95 ms** (~194k files/s) |
| Portable scan of `C:\Program Files` (112,926 files, 10,470 dirs) | **~1.0 s** (~113k files/s) |
| Offline parse of a real 13.4 MB `$MFT` sample (13,088 records → 11,833 entries, 978 dirs) | **~19 ms** (~680k records/s) including hierarchy build and aggregation |

The MFT engine reads the raw volume in 8 MB chunks and parses records in parallel; the portable engine parallelises directory traversal with Rayon. Actual scan time depends heavily on storage device, cache state and volume size, so always benchmark on your own hardware.

---

## Tests

```powershell
cargo test
```

The suite covers:

- Real `$MFT` sample parsing (`tests/data/ntfs1-gen2.MFT`, from the `omerbenamram/mft` project, Apache-2.0): hierarchy, compressed sizes, resident files.
- Optional large real `$MFT` sample (set `DISKX_BIG_MFT` to a `$MFT` image path).
- Synthetic MFT records: hard links, DOS-name filtering, deleted records, `$ATTRIBUTE_LIST` extension records, compressed/sparse/resident data, alternate data streams, fixups, data-run decoding with negative offsets and sparse runs.
- Cache save/load roundtrip, stamp validation and corruption rejection.
- End-to-end portable CLI tests (JSON schema, filters, CSV, duplicates, empty, insights, tree, info, cache commands, shortcut preprocessing).
- **Live NTFS MFT engine tests** (elevated Windows CI runners): MFT vs. portable parity on a real fixture, hard-link accounting, duplicates through MFT paths, `info` availability, and cache refresh/validation/clear with an isolated cache directory. They skip cleanly when the process is not elevated.
- **Unix portable tests** (Linux/macOS): hard links, symlinks, sparse files, path separators, `--volume`, `info`, engine errors and cache-flag warnings.
- **Long path test**: scanning paths longer than the legacy 260-character Windows limit.
- AI-era features (`tests/ai_features.rs`): search, excludes, extension/size/age filters, cleanup report + opt-in script export (verifies nothing is deleted), YAML output, HTML report, prompt, shell completions, and the MCP stdio protocol (`initialize`, `tools/list`, `tools/call`, error handling).
- TUI render/navigation test through Ratatui's `TestBackend`.

---

## Limitations

- The NTFS MFT engine requires Windows and an elevated process; without it (and on macOS/Linux) the portable scanner is used and reported clearly.
- Mounted folder volumes (non-drive-letter mount points) are not supported by the MFT engine and fall back to portable scanning.
- `$MFT` attribute-list extension resolution is best-effort; if an extension record cannot be located from the current runs, DiskX reports a warning and the live MFT read may fail over to the portable engine.
- The optional metadata cache stores NTFS MFT snapshots only (Windows); portable scans on any platform are not cached.
- Named alternate data streams add to allocated size but not to logical size.
- Duplicate detection hashes candidate file contents at scan time; files that change during hashing can be skipped (reported as read errors).
- The portable scanner on Windows cannot detect hard links or distinguish compressed/sparse files (Unix uses block counts and inode detection instead).
- On Unix, `volume` reports `/` as the volume name and filesystem type is detected from common Linux/macOS filesystem magic values (falling back to `unix`).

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
├── analysis.rs      Largest files/dirs, extensions, duplicates, empty, insights, search, cleanup
├── output.rs        Human tables, JSON/YAML documents, CSV writer
├── report.rs        Self-contained HTML report generator
├── prompt.rs        Ready-to-use AI agent prompt/guide
├── mcp.rs           Stdio MCP server (21 tools, in-memory session cache, --guide)
├── drives.rs        Cross-platform mounted drives/volumes overview & NTFS MFT status
├── apps.rs          Ecosystem & AI-model fingerprinting with risk tags & native commands
├── reclaim.rs       Non-overlapping deduplicated reclaimable space engine
├── brief.rs         One-shot executive brief (health, drivers, git, deduplicated reclaim)
├── folder_inspect.rs Deep single-directory forensics (kind, risk, dormancy, mix, caches)
├── origins.rs       Download-origin forensics (Windows ADS, macOS WhereFroms, Linux xdg xattrs)
├── plist.rs         Zero-dep binary/XML plist string parser (WhereFroms, Finder tags/comments)
├── xattr.rs         Read-only macOS/Linux xattr helpers shared by origins & file forensics
├── recent.rs        Instant recent-activity triage (e.g. 30m, 1h, 24h, 7d)
├── health.rs        Structural diagnostics (tiny hotspots, hard links, case traps, MAX_PATH)
├── peek.rs          Zero-dep entropy, PE/ELF/Mach-O, GGUF/Safetensors, ZIP & SQLite peeks
├── sha256.rs        Zero-dependency FIPS 180-4 SHA-256 hasher & VirusTotal link helper
├── inspect.rs       Deep single-file forensics (ADS/xattrs, macOS flags/quarantine/Finder/codesign, MFT, magic bytes, BLAKE3, SHA-256/VT)
├── snapshot.rs      Automatic `.dxsnap` snapshots, diff engine, recent-activity fallback
├── git_info.rs      Git repository storage breakdown (tracked/ignored/untracked/.git)
├── cache.rs         Validated binary volume-snapshot cache
├── treemap.rs       Inline WizTree-style proportional CLI treemap + detail legend
├── tui.rs           Ratatui explorer, treemap (mouse hover tooltips), largest/extensions views
└── scan/
    ├── mod.rs       Engine selection, path normalisation, fallback
    ├── portable.rs  Parallel recursive scanner (Windows FindFirstFile metadata; Unix lstat/statvfs)
    └── ntfs/
        ├── volume.rs  [Windows] CreateFileW/DeviceIoControl/ReadFile wrappers, volume info
        ├── mft.rs     [all platforms] FILE record parser (fixups, attributes, data runs)
        └── mod.rs     [Windows live] MFT streaming, hierarchy builder, target subtree, cache

install.ps1          Windows installer (local build or GitHub Releases, SHA-256 verified)
install.sh           macOS / Linux installer (GitHub Releases, SHA-256 verified)
AGENTS.md            Instructions for AI coding agents using DiskX
bucket/diskx.json    Scoop bucket manifest
scripts/update_manifests.py  Release automation: updates Scoop manifest from SHA256SUMS

.github/
├── workflows/ci.yml       CI: fmt, clippy (-D warnings) + tests/build on Windows, Linux, macOS
├── workflows/release.yml  Tag-triggered release: builds Windows, Linux (x64/arm64), macOS (x64/arm64)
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
- [Security Policy](SECURITY.md): report vulnerabilities privately via GitHub Security Advisories
- [Changelog](CHANGELOG.md): release history (Keep a Changelog / SemVer)
- [Issue templates](https://github.com/hariharen9/Diskx/issues/new/choose): bug reports and feature requests

## Credits

- Test sample `tests/data/ntfs1-gen2.MFT` from the [omerbenamram/mft](https://github.com/omerbenamram/mft) project (Apache-2.0).
