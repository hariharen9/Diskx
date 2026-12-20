# Contributing to DiskX

Thanks for your interest in improving DiskX! Bug reports, feature ideas, documentation fixes and pull requests are all welcome.

## Getting started

1. Install a recent Rust toolchain (stable) on Windows 10/11.
2. Fork and clone the repository:
   ```powershell
   git clone https://github.com/hariharen9/Diskx.git
   cd Diskx
   ```
3. Build and run the test suite:
   ```powershell
   cargo build --release
   cargo test
   ```

The release binary is at `target\release\diskx.exe`. Run it from an **elevated** terminal if you want to exercise the live NTFS MFT engine; otherwise the portable fallback is used automatically.

## Development workflow

Before opening a pull request, please make sure these pass:

```powershell
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
```

- Format code with `cargo fmt`.
- Keep dependencies minimal and well-maintained; prefer the standard library and existing crates.
- Add or update tests for behaviour changes, especially filesystem edge cases (hard links, sparse/compressed files, reparse points, empty directories, Unicode names, permission errors).
- Use `cargo test --release --test mft_parse -- --nocapture` with `DISKX_BIG_MFT=<path-to-$MFT>` to test against a larger real MFT image.

## Project principles

1. **Correctness first, performance second, features third.**
2. **Never silently fall back** — always report which scanner engine was used and why.
3. **Read-only by default** — DiskX must never delete or modify user files.
4. **Keep the analysis engine independent of the CLI and TUI.**
5. **Report limitations honestly** instead of presenting misleading numbers.
6. **Do not make hardcoded performance claims** without reproducible measurements.
7. **Never follow reparse points / symlinks recursively** by default.

## Project layout

| Path | Purpose |
|---|---|
| `src/main.rs` | CLI dispatch and command implementations |
| `src/cli.rs` | Clap definitions and shortcut preprocessing |
| `src/model.rs` | Index model, tree links, aggregation, subtree compaction |
| `src/analysis.rs` | Largest files/dirs, extensions, duplicates, empty, insights |
| `src/output.rs` | Human tables, JSON (`diskx/v1`), CSV export |
| `src/scan/portable.rs` | Parallel recursive fallback scanner |
| `src/scan/ntfs/` | Raw `$MFT` volume access, record parser, hierarchy builder, cache integration |
| `src/cache.rs` | Validated binary volume-snapshot cache |
| `src/tui.rs` | Ratatui interactive explorer and treemap |
| `tests/` | Integration and synthetic MFT tests (`tests/data/` holds the small real MFT sample) |

## Submitting changes

- Keep pull requests focused; one feature or fix per PR is easiest to review.
- Write clear commit messages describing **what** changed and **why**.
- Update `README.md` and `CHANGELOG.md` when user-facing behaviour changes.
- For new CLI flags or output fields, keep the `diskx/v1` JSON schema backwards compatible where possible and document additions.
- If you add a new analysis feature, include both human-readable and `--json` output plus tests.

## Releasing

1. Bump `version` in `Cargo.toml` (and update `Cargo.lock` with `cargo check`) and move the `CHANGELOG.md` entries under the new version.
2. Commit, tag, and push:
   ```sh
   git tag vX.Y.Z
   git push origin main vX.Y.Z
   ```
3. The **Release** workflow then:
   - builds and tests Windows, Linux (x86_64/aarch64) and macOS (x86_64/aarch64) binaries,
   - publishes the GitHub Release with all binaries plus `SHA256SUMS`,
   - publishes the crate to crates.io (if the `CARGO_REGISTRY_TOKEN` repository secret is set and the version is not already published),
   - updates `bucket/diskx.json` (Scoop) and creates `packaging/winget/manifests/h/hariharen9/Diskx/<version>/` from the release checksums and commits them to `main` via `scripts/update_manifests.py`.
4. For WinGet, submit the new manifest directory to the community repository (once the CLA is signed):
   ```powershell
   wingetcreate submit --prtitle "New package: hariharen9.Diskx version X.Y.Z" --no-open packaging\winget\manifests\h\hariharen9\Diskx\X.Y.Z
   ```

Repository secret needed for automatic crates.io publishing:

```powershell
gh secret set CARGO_REGISTRY_TOKEN -R hariharen9/Diskx
```

## Reporting bugs

Use the GitHub issue templates. Please include:

- `diskx --version` output
- Windows version
- The exact command you ran
- Output with `--no-progress --color never` (and `--json` if relevant)
- Whether you ran elevated or not, and which engine was reported

## Security issues

Please do not report security vulnerabilities in public issues. See [SECURITY.md](SECURITY.md).

## Code of conduct

By participating in this project you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).
