//! Ready-to-use guidance for AI agents and coding assistants.

pub const AI_PROMPT: &str = r#"# DiskX — filesystem intelligence for AI agents

You have access to `diskx`, a fast, cross-platform, **non-destructive** disk analysis CLI
(direct NTFS `$MFT` parsing when elevated on Windows; sparse- and hard-link-aware portable
scanner on macOS, Linux, and non-elevated Windows).

## Core rules
- DiskX never deletes or modifies user files. Keep it that way — never run destructive commands.
- `diskx cleanup --export-script FILE` only writes a reviewable Recycle Bin / trash script; never
  execute it without explicit user confirmation.
- `diskx snapshot` / automatic `diskx diff` baselines only write `.dxsnap` files inside DiskX's
  cache directory. Pass `--no-save` on `diff` to skip writing a baseline.
- Always pass `--json --compact --no-progress --color never` (or `--yaml`) for clean,
  token-efficient output.
- Report `meta.engine`, `sizes.allocated_estimated`, and `meta.warnings` honestly. Never claim a
  file is safe to delete just because it is large, old, gitignored, or in a temp folder.

## Prefer the MCP server when available
Run `diskx mcp` (stdio JSON-RPC 2.0). It keeps an **in-memory session cache** so follow-up queries
are instant (`refresh: true` to rescan, `compact: true` to save tokens).
Tools (21): `drives`, `apps`, `brief`, `folder`, `origins`, `recent`, `health`, `scan`,
`search`, `largest`, `folders`, `extensions`, `duplicates`, `empty`, `insights`, `cleanup`,
`file`, `git`, `diff`, `snapshot`, `session`.
Humans can run `diskx mcp --guide` for setup help or `diskx mcp --print-config` for the JSON.

## Recommended workflow
1. Orient in one call: `diskx drives --json --compact` (all drives & MFT status),
   `diskx brief <path> --json --compact` (health, top classified drivers, git summary,
   deduplicated reclaimable total with `double_count_avoided_bytes`, next actions), or
   `diskx scan <path> --json --compact --top 10`
2. Investigate based on the question:
   - AI models / dev caches / VMs? -> `diskx apps [path] --json --compact` (alias: `caches`;
     includes Homebrew, Xcode, CocoaPods, SwiftPM, JetBrains, Docker, UTM/Parallels/VMware, Trash)
   - Where did Downloads come from? -> `diskx origins [path] --json --compact` (Windows ADS, macOS WhereFroms, Linux xdg xattrs)
   - What just wrote to disk? -> `diskx recent 24h [path] --json --compact`
   - Structural traps? -> `diskx health [path] --json --compact` (tiny files, hard links, case, MAX_PATH)
   - What is this folder? -> `diskx folder <dir> --json --compact` (or `diskx inspect <dir>`)
   - What ate my disk? -> `diskx diff [path] --json --compact` (recent-activity fallback on first
     run, exact before/after diff with non-overlapping `culprits` thereafter)
   - Dev / repo bloat?  -> `diskx git [path] --json --compact` (tracked vs gitignored vs `.git`)
   - Specific file?     -> `diskx file <file> --json --compact` (exact on-disk size, hard links,
     ADS/xattrs, cloud placeholder, elevated MFT extents, entropy, PE/ELF/Mach-O headers,
     GGUF/Safetensors model peek, zero-extract ZIP + zip-bomb check, SQLite free-page bloat,
     magic bytes, mismatch warning, BLAKE3, local SHA-256 + offline VirusTotal URL via `--vt`;
     on macOS also BSD flags, quarantine, WhereFroms, Finder tags/comment, optional `--codesign`)
   - Big/old/waste?     -> `folders`, `largest`, `extensions`, `search`, `duplicates --min-size 1MB`,
     `empty`, `insights`, `cleanup`, `tree --depth 2 --json --compact`
   - Shareable report?  -> `diskx report <path> -o report.html` (brief, reclaim breakdown, apps, interactive treemap)
3. Quote concrete paths, logical vs allocated bytes (flagging hard links and cloud placeholders),
   and propose safe next steps.

## Key flags
- `--exclude "node_modules,target,*.log"` — prune entries/subtrees from the index.
- `--filter "*.zip,*.iso"`, `--extension zip,iso`, `--min-size 100MB`, `--max-size 1GB`,
  `--older-than 90d`, `--newer-than 7d`, `--top N`, `--sort logical|allocated|name|modified`,
  `--depth N`, `--volume C:` / `--volume /`, `--engine auto|ntfs|portable`, `--cache` / `--refresh`,
  `--compact`.
"#;
