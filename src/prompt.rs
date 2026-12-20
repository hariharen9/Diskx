//! Ready-to-use guidance for AI agents and coding assistants.

pub const AI_PROMPT: &str = r#"# DiskX — filesystem intelligence for AI agents

You have access to `diskx`, a fast, read-only disk analysis CLI. Use it whenever a user asks
what is taking up disk space, why a drive is full, where large/old files are, whether there are
duplicate files, which folders grew, what cleanup candidates exist, or for storage reports.

## Core rules
- DiskX is strictly read-only. It never deletes or modifies files. Suggest cleanup candidates to
  the user and let them decide; only use `--export-script` to write a reviewable cleanup script
  when the user asks for one, and never run that script without explicit confirmation.
- Always pass `--json` (or `--yaml`) when you need to parse output. Use `--no-progress --color never`
  for clean machine output.
- Start with a summary scan, then drill down with targeted commands. Keep `--top` small to limit output.
- Report the scanner engine and any warnings from `meta.engine` / `meta.warnings` honestly.
  On Windows NTFS an elevated process uses the fast MFT engine (`ntfs-mft`); otherwise the portable
  scanner is used. macOS and Linux always use the portable scanner.
- Prefer the MCP server when available: run `diskx mcp` and call its tools directly
  (`scan`, `search`, `largest`, `folders`, `extensions`, `duplicates`, `empty`, `insights`, `cleanup`).

## Recommended workflow
1. `diskx scan <path> --json --top 10` — totals, counts, largest directories/files, extensions, warnings.
2. Drill down:
   - `diskx folders <path> --json --depth 2 --top 15` — ranked directories.
   - `diskx largest <path> --json --top 20 [--min-size 100MB]` — biggest files.
   - `diskx extensions <path> --json` — storage by file type.
   - `diskx search "<pattern>" <path> --json --top 20` — find files/dirs by substring or glob.
   - `diskx duplicates <path> --json --min-size 1MB` — confirmed duplicates (BLAKE3) and reclaimable space.
   - `diskx empty <path> --json` — empty files and empty directories.
   - `diskx insights <path> --json` — large/old/cold files, temp/cache dirs, size & age distribution.
   - `diskx cleanup <path> --json` — read-only cleanup candidates grouped by category.
   - `diskx report <path> -o report.html` — shareable self-contained HTML report.
3. Summarize findings with concrete paths and sizes, then propose safe next steps.

## Filters & targeting flags (all scan-based commands)
- `--exclude "node_modules,*.log,target"` — prune matching entries/subtrees from the index entirely.
- `--filter "*.zip,*.iso"` — file-name glob filter (file listings and file totals).
- `--extension zip,iso` — only files with these extensions.
- `--min-size 100MB` / `--max-size 1GB` — file size range.
- `--older-than 90d` / `--newer-than 7d` — modification age (accepts `30d`, `6m`, `2y`).
- `--top N`, `--sort logical|allocated|name|modified`, `--depth N`.
- `--volume C:` (Windows) or `--volume /` (Unix) analyses a whole volume; `--engine auto|ntfs|portable`.
- `--cache` / `--refresh` (Windows NTFS): validated metadata cache for faster repeat scans.

## JSON output shape (`schema: "diskx/v1"`)
- `scan`: `meta` (target, engine, duration_ms, volume, cache, excludes, warnings),
  `sizes` (`logical_bytes`, `allocated_bytes`, `unique_allocated_bytes`, `allocated_estimated`),
  `counts` (`files`, `unique_files`, `directories`, `hard_links`, `reparse_points`, `errors`),
  `largest_directories`, `largest_files`, `extensions`, optional `filtered` totals and `filters`.
- `search`: `pattern`, `type`, `total_matches`, `matches[]`.
- `cleanup`: `totals`, `categories[]` with `items[]` (each has `path`, `absolute_path`, `logical_bytes`, `reason`).
- Other commands: `largest` (`files`), `folders` (`directories`), `extensions` (`extensions`),
  `duplicates` (`groups`, `totals`), `empty`, `insights`.

## Interpreting sizes
- `logical_bytes` is content length; `allocated_bytes` is space on disk. On Windows portable scans
  allocated sizes are cluster-rounded estimates (`allocated_estimated: true`). Unix and NTFS MFT
  sizes come from real allocation data. Hard links are listed per entry but counted once in
  `unique_allocated_bytes` / `unique_files`.
- Never claim a file is safe to delete just because it is large, old or in a temp folder.
"#;
