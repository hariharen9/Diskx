# AGENTS.md — DiskX filesystem intelligence guide for AI agents

DiskX (`diskx`) is a fast, cross-platform, **non-destructive** filesystem intelligence CLI
(Windows-first with direct NTFS `$MFT` parsing when elevated; sparse- and hard-link-aware portable
scanner on macOS, Linux, and non-elevated Windows).

Use DiskX whenever a user asks:
- What is using disk space or why a drive is full
- What changed / what ate their disk recently (`diskx diff`)
- Deep facts about a specific file (`diskx <file>` / `diskx file <file>`)
- How much space Git repositories waste in gitignored/build folders vs tracked code (`diskx git`)
- Where large, old, cold, empty, or duplicate files live
- For read-only cleanup recommendations or a shareable HTML storage report

---

## Safety rules

- **DiskX never deletes or modifies user files.** Keep it that way — never run destructive commands.
- `diskx cleanup --export-script FILE` only writes a reviewable script that moves candidates to the
  Recycle Bin / trash. **Never execute that script without explicit user confirmation.**
- `diskx snapshot` / automatic `diskx diff` baselines only write `.dxsnap` files inside DiskX's
  own cache directory (`%LOCALAPPDATA%\DiskX\snapshots` or `$XDG_CACHE_HOME/diskx/snapshots`).
  Pass `--no-save` on `diff` if you must not write a baseline.
- Always prefer **`--json --compact --no-progress --color never`** (or `--yaml`) for clean,
  token-efficient machine-readable output.
- Report the engine (`meta.engine`), allocation accuracy (`sizes.allocated_estimated`), and any
  warnings (`meta.warnings`) honestly. Never claim a file is safe to delete just because it is
  large, old, gitignored, or in a temp folder.

---

## Prefer the MCP server when available

Run `diskx mcp` (stdio JSON-RPC 2.0). It maintains an **in-memory session cache** keyed by
`(target, is_volume, engine, sorted_excludes)` so follow-up queries are instant. Pass
`refresh: true` to rescan or `compact: true` to trim verbose fields.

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

Helpful setup commands for humans:
- `diskx mcp --guide` — beginner-friendly setup instructions
- `diskx mcp --print-config` — print only the JSON snippet above

### Exposed MCP tools (21)

| Tool | Purpose | Annotations |
|---|---|---|
| `drives` | Mounted drives/volumes with capacity, free space, filesystem, and NTFS MFT status | `readOnlyHint: true` |
| `apps` | AI/ML models, dev caches (incl. Homebrew/Xcode/CocoaPods/SwiftPM/JetBrains), Docker/UTM/Parallels/VMware/VirtualBox disks, Trash, browser caches, risk tags & safe native commands | `readOnlyHint: true` |
| `brief` | One-shot executive digest: health, growth rate, classified drivers, git, deduplicated reclaim | `readOnlyHint: true` |
| `folder` | Deep folder forensics: kind, risk, evidence signals, dormancy, mix, nested repos/caches | `readOnlyHint: true` |
| `origins` | Download-origin domains & URLs (Windows `:Zone.Identifier`, macOS WhereFroms, Linux xdg xattrs) | `readOnlyHint: true` |
| `recent` | Instant triage of files created/modified in a window (`30m`, `1h`, `24h`, `7d`) | `readOnlyHint: true` |
| `health` | Structural diagnostics: tiny hotspots, hard-link map, case collisions, MAX_PATH risks | `readOnlyHint: true` |
| `scan` | Summary totals, counts, largest dirs/files, extensions (caches index in memory) | `readOnlyHint: true` |
| `search` | Substring or glob search over names/paths (`pattern` required, `type: file\|dir\|any`) | `readOnlyHint: true` |
| `largest` | Top files by logical or allocated size | `readOnlyHint: true` |
| `folders` | Ranked directories by descendant size (optional `depth`) | `readOnlyHint: true` |
| `extensions` | Storage breakdown by file extension | `readOnlyHint: true` |
| `duplicates` | Staged BLAKE3 duplicate detection (`min_size` defaults to `1MB`) | `readOnlyHint: true` |
| `empty` | Empty files and empty/leaf-empty directories | `readOnlyHint: true` |
| `insights` | Large/old/cold files, temp/cache dirs, size & age distributions | `readOnlyHint: true` |
| `cleanup` | Categorized read-only cleanup candidates with reasons and sizes | `readOnlyHint: true` |
| `file` | Deep single-file forensics (ADS/xattrs, macOS BSD flags/quarantine/WhereFroms/Finder tags, optional `codesign`/Gatekeeper, MFT, cloud/sparse, magic bytes, BLAKE3) | `readOnlyHint: true` |
| `git` | Auto-detected Git repos: tracked, gitignored, untracked, and `.git` sizes | `readOnlyHint: true` |
| `diff` | Automatic storage diff (recent-activity fallback + rolling baseline) | `readOnlyHint: true` |
| `snapshot` | Save, list, or delete `.dxsnap` snapshots in DiskX's cache directory | `destructiveHint: false` |
| `session` | Inspect or clear the in-memory MCP session scan cache | `readOnlyHint: true` |

---

## Quick CLI commands

```powershell
# Summary & discovery
diskx drives --json --compact                  # all mounted drives & MFT status
diskx apps [path] --json --compact             # AI models, macOS dev caches (Xcode/Homebrew/etc.), VMs, Trash & commands
diskx brief [path] --json --compact [--with-duplicates]  # one-shot executive digest
diskx folder <dir> --json --compact            # deep folder forensics (or `diskx inspect <dir>`)
diskx scan <path> --json --compact --top 10 --no-progress --color never
diskx folders <path> --json --compact --depth 2 --top 15
diskx largest <path> --json --compact --top 20 [--min-size 100MB]
diskx extensions <path> --json --compact
diskx tree <path> --depth 2 --json --compact
diskx search "*.zip" <path> --json --compact --top 20

# Forensics (single file, change tracking, Git repos)
diskx <file> --json --compact                  # auto-detects files & symlinks
diskx file <file> --json [--hash | --no-hash | --no-mft] [--codesign]   # macOS: BSD flags, quarantine, Finder tags, optional signature/notarization
diskx diff [path] --json --compact             # recent-activity fallback on first run, exact diff after
diskx diff [path] --since 30d --no-save        # read-only first-run check
diskx snapshot save [path] --name before
diskx snapshot list --json
diskx origins [path] --json --compact          # download domains & URLs (Windows ADS, macOS/Linux xattrs)
diskx recent 24h [path] --json --compact       # files touched in last 24h
diskx health [path] --json --compact           # tiny hotspots, hard links, case traps, MAX_PATH
diskx git [path] --json --compact              # single repo or multi-repo workspace

# Waste & cleanup intelligence
diskx duplicates <path> --json --compact --min-size 1MB
diskx empty <path> --json --compact
diskx insights <path> --json --compact
diskx cleanup <path> --json --compact
diskx cleanup <path> --export-script cleanup.ps1  # write reviewable Recycle Bin / trash script

# Reports & metadata
diskx report <path> -o report.html             # self-contained HTML report (default: diskx-<dir>-report.html)
diskx info [path] --json                       # volume geometry & NTFS MFT availability
diskx prompt [--format json] [--copy]          # print or copy this AI agent guide
```

---

## Filters & targeting flags (all scan-based commands)

- `--exclude "node_modules,target,*.log"` — prune matching entries/subtrees from the index.
- `--filter "*.zip,*.iso"` — file-name glob filter.
- `--extension zip,iso` — include only these extensions.
- `--min-size 100MB` / `--max-size 1GB` — file size range.
- `--older-than 90d` / `--newer-than 7d` — modification age (`30d`, `6m`, `2y`).
- `--top N`, `--sort logical|allocated|name|modified`, `--depth N`.
- `--volume C:` (Windows) / `--volume /` (Unix); `--engine auto|ntfs|portable`.
- `--cache` / `--refresh` (Windows NTFS): validated USN-stamped metadata cache.
- `--compact` — omit redundant/empty fields (`absolute_path`, `magic_hex`, `engine_label`, empty
  `filters`/`warnings`) to save context tokens.

---

## Recommended agent workflow

1. **Orient:** Call `drives` (to pick a target volume & check MFT availability) and `brief`
   (with `compact: true`) for a one-shot executive digest — or `scan` (`top: 10`) for raw totals.
2. **Investigate:**
   - *"What is this folder?"* → `folder` (semantic `kind`, `risk`, dormancy, category mix, nested
     repos/caches, cloud/sparse anomalies).
   - *"What ate my disk?"* → `diff` (pinpoints non-overlapping `culprits`, or falls back to recent
     mtime activity if no baseline exists yet).
   - *"Why is my dev folder huge?"* → `git` (separates `tracked` code from `ignored` build bloat
     and `.git` history).
   - *"What is this file?"* → `file` (exact on-disk size, hard links, ADS/xattrs, cloud placeholder
     warning, MFT extents, magic bytes, extension mismatch, BLAKE3, local SHA-256 + VirusTotal link;
     on macOS also BSD flags, quarantine, WhereFroms, Finder tags/comment, and optional `--codesign`).
   - *"Find reclaimable space"* → `cleanup`, `duplicates` (`min_size: "1MB"`), `insights`, `empty`.
3. **Report clearly:** Quote concrete paths, logical vs. allocated bytes (noting hard links and
   cloud placeholders), explain **why** items are large, and offer safe next steps.

---

## JSON shape (`schema: "diskx/v1"`)

- `scan`: `meta` (target, engine, duration_ms, volume, cache, excludes, warnings), `sizes`
  (`logical_bytes`, `allocated_bytes`, `unique_allocated_bytes`, `allocated_estimated`), `counts`
  (`files`, `unique_files`, `directories`, `hard_links`, `reparse_points`, `errors`),
  `largest_directories`, `largest_files`, `extensions`, optional `filters` / `filtered`.
- `file`: `path`, `type`, `symlink`, `sizes` (incl. `cluster_waste_bytes`, `streams_extra_bytes`),
  `links`, `timestamps`, `content` (`detected_type`, `category`, `is_text`, `encoding`,
  `line_endings`, `extension_mismatch`, `blake3`, `sha256`, `virustotal_url`, `entropy`, `entropy_label`, `binary`, `ai_model`, `archive`, `sqlite`), `streams` (Windows ADS), `xattrs` (Unix),
  `windows`, `unix`, `macos` (BSD flags, compressed/dataless, WhereFroms, quarantine, Finder
  tags/comment/FinderInfo, optional codesign/Gatekeeper), `mft` (when elevated on NTFS),
  `storage_flags`, `notes`, `warnings`.
- `diff`: either real diff (`before`, `after`, `elapsed_seconds`, `totals`, `culprits`,
  `directories`, `files`) or first-run fallback (`mode: "recent_activity_fallback"`, `since_days`,
  `totals`, `directories`, `files`, `baseline_saved`).
- `git`: `git_available`, `repo_count`, `totals`, `repositories[]` (`tracked`, `ignored`,
  `untracked`, `git_dir`, `ignored_percent`, `top_ignored_dirs`, `largest_ignored_files`).
- `search`: `pattern`, `type`, `total_matches`, `matches[]`.
- `cleanup`: `totals`, `categories[]` with `items[]` (`path`, `logical_bytes`, `reason`).
- `tree`: `depth`, `top_per_dir`, `root` (nested `children[]` with `omitted_children`).
- Other commands: `largest` (`files`), `folders` (`directories`), `extensions`, `duplicates`
  (`groups`, `totals`), `empty`, `insights`, `snapshot_list`, `session`.
