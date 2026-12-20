# AGENTS.md — using DiskX from AI coding agents

DiskX is a fast, **read-only** filesystem intelligence CLI. Use it whenever a user asks what is
using disk space, why a drive is full, where large/old files live, whether duplicates exist, what
changed in a folder, or wants a storage report.

## Safety rules

- DiskX never deletes or modifies files. Keep it that way: do not run destructive commands.
- `diskx cleanup --export-script FILE` only writes a reviewable script that moves candidates to the
  Recycle Bin / trash. Never execute that script without explicit user confirmation.
- Prefer `--json` (or `--yaml`) plus `--no-progress --color never` for parseable output.
- Report the engine (`meta.engine`) and warnings (`meta.warnings`) honestly. Windows NTFS uses the
  fast MFT engine when elevated (`ntfs-mft`); otherwise the portable scanner runs. macOS/Linux always
  use the portable scanner.

## Quick commands

```powershell
diskx scan <path> --json --top 10            # summary: totals, counts, largest dirs/files, extensions
diskx search "*.zip" <path> --json           # substring or glob search over names/paths
diskx largest <path> --json --top 20         # largest files
diskx folders <path> --json --depth 2        # ranked directories
diskx extensions <path> --json               # storage by file type
diskx duplicates <path> --json --min-size 1MB
diskx empty <path> --json
diskx insights <path> --json                 # large/old/cold files, temp dirs, size & age distribution
diskx cleanup <path> --json                  # read-only cleanup candidates by category
diskx report <path> -o report.html           # self-contained HTML report
```

## Filters (all scan-based commands)

- `--exclude "node_modules,target,*.log"` — prune matching entries/subtrees from the index.
- `--filter "*.zip,*.iso"` — file-name glob.
- `--extension zip,iso` — extensions only.
- `--min-size 100MB` / `--max-size 1GB` — size range.
- `--older-than 90d` / `--newer-than 7d` — modification age (`30d`, `6m`, `2y`).
- `--top N`, `--sort logical|allocated|name|modified`, `--depth N`.
- `--volume C:` (Windows) / `--volume /` (Unix); `--engine auto|ntfs|portable`; `--cache` / `--refresh`.

## MCP server (preferred for MCP-capable clients)

`diskx mcp` runs a stdio MCP server exposing the read-only tools `scan`, `search`, `largest`,
`folders`, `extensions`, `duplicates`, `empty`, `insights`, `cleanup`.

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

## JSON shape (`schema: "diskx/v1"`)

- `scan`: `meta` (target, engine, duration_ms, volume, cache, excludes, warnings), `sizes`
  (`logical_bytes`, `allocated_bytes`, `unique_allocated_bytes`, `allocated_estimated`), `counts`
  (`files`, `unique_files`, `directories`, `hard_links`, `reparse_points`, `errors`),
  `largest_directories`, `largest_files`, `extensions`, optional `filters` / `filtered`.
- `search`: `pattern`, `type`, `total_matches`, `matches[]`.
- `cleanup`: `totals`, `categories[]` with `items[]` (`path`, `absolute_path`, `logical_bytes`, `reason`).
- Other commands: `largest` (`files`), `folders` (`directories`), `extensions`, `duplicates`
  (`groups`, `totals`), `empty`, `insights`.

## Workflow

1. `diskx scan <path> --json --top 10` to orient.
2. Drill down with `folders`, `largest`, `extensions`, `search`, `duplicates`, `insights`, `cleanup`.
3. Summarize concrete paths and sizes, then suggest safe next steps; never claim a file is safe to
   delete just because it is large, old, or in a temp folder.

For the full agent prompt run `diskx prompt` (or `diskx prompt --format json`).
