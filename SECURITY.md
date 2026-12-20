# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 0.2.x   | :white_check_mark: |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities in public GitHub issues.

Use GitHub's private vulnerability reporting for this repository:

**https://github.com/hariharen9/Diskx/security/advisories/new**

Please include:

- A description of the vulnerability and its potential impact
- Steps to reproduce or a proof of concept
- The DiskX version (`diskx --version`), Windows version, and whether you ran elevated
- Any relevant logs or command output

You can expect an acknowledgement within a few days. Confirmed issues will be fixed as soon as practical and credited in the release notes unless you prefer to remain anonymous.

## Scope and security design notes

- **Read-only tool** — DiskX never deletes, modifies, or writes to analysed files or directories. The only files it writes are optional cache snapshots under `%LOCALAPPDATA%\DiskX\cache` and CSV files explicitly requested with `--csv`.
- **Raw volume access** — the NTFS MFT engine opens `\\.\X:` with read access and requires administrator privileges. It only reads volume metadata; it does not write to the volume.
- **No automatic elevation** — DiskX never attempts to elevate itself. Without elevation it falls back to the portable scanner and reports this clearly.
- **Reparse points** — junctions and symbolic links are never followed recursively by default.
- **Cache integrity** — cached snapshots are validated with a BLAKE3 checksum and must match the volume serial, MFT valid data length, USN journal ID and next USN. Corrupted or stale caches are rejected.
- **Installer** — `install.ps1` downloads `diskx.exe` from the project's GitHub Releases over HTTPS, verifies the Windows executable header, and installs it to `%USERPROFILE%\.local\bin`. Review the script before running it.

## Dependencies

DiskX aims to keep its dependency tree small and uses well-maintained crates. Dependabot is enabled for Cargo dependency updates.
