#!/usr/bin/env python3
"""Update Scoop and WinGet manifests for a DiskX release.

Usage:
    python3 scripts/update_manifests.py --tag v0.3.0 --sums SHA256SUMS [--repo hariharen9/Diskx]

Reads the release's SHA256SUMS file, updates `bucket/diskx.json` and writes
WinGet manifests under `packaging/winget/manifests/h/hariharen9/Diskx/<version>/`.
Uses only the Python standard library.
"""

import argparse
import datetime
import json
import re
import sys
from pathlib import Path

PACKAGE_IDENTIFIER = "hariharen9.Diskx"
PUBLISHER = "hariharen9"
AUTHOR = "Hariharen S S"
MANIFEST_VERSION = "1.6.0"
DESCRIPTION = (
    "High-performance filesystem intelligence CLI with NTFS MFT scanning and a portable fallback."
)
SHORT_DESCRIPTION = DESCRIPTION
LONG_DESCRIPTION = """DiskX is a high-performance filesystem intelligence CLI. On Windows NTFS volumes (elevated) it reads the Master File Table ($MFT) directly for fast, accurate logical and allocated size analysis; elsewhere it uses a parallel portable scanner.
Features a summary report, largest files, folder ranking, extension breakdown, duplicate detection, empty file/folder discovery, storage insights, directory tree, JSON/CSV output and an interactive TUI with a treemap."""


def parse_sums(path: Path) -> dict:
    sums = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        digest, name = parts[0].lower(), parts[1].strip().lstrip("*")
        sums[name] = digest
    return sums


def write_if_changed(path: Path, content: str) -> bool:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and path.read_text(encoding="utf-8") == content:
        return False
    path.write_text(content, encoding="utf-8", newline="\n")
    return True


def update_scoop(root: Path, version: str, tag: str, repo: str, sha: str) -> bool:
    path = root / "bucket" / "diskx.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["version"] = version
    data["description"] = DESCRIPTION
    data["homepage"] = f"https://github.com/{repo}"
    data["architecture"]["64bit"]["url"] = (
        f"https://github.com/{repo}/releases/download/{tag}/diskx.exe"
    )
    data["architecture"]["64bit"]["hash"] = sha
    data["checkver"] = {"github": f"https://github.com/{repo}"}
    data["autoupdate"]["architecture"]["64bit"]["url"] = (
        f"https://github.com/{repo}/releases/download/v$version/diskx.exe"
    )
    data["autoupdate"]["architecture"]["64bit"]["hash"] = {
        "url": f"https://github.com/{repo}/releases/download/v$version/SHA256SUMS"
    }
    content = json.dumps(data, indent=4, ensure_ascii=False) + "\n"
    return write_if_changed(path, content)


def update_winget(root: Path, version: str, tag: str, repo: str, sha: str, date: str) -> bool:
    base = root / "packaging" / "winget" / "manifests" / "h" / "hariharen9" / "Diskx" / version
    changed = False

    version_yaml = f"""# yaml-language-server: $schema=https://aka.ms/winget-manifest.version.{MANIFEST_VERSION}.schema.json
PackageIdentifier: {PACKAGE_IDENTIFIER}
PackageVersion: {version}
DefaultLocale: en-US
ManifestType: version
ManifestVersion: {MANIFEST_VERSION}
"""
    installer_yaml = f"""# yaml-language-server: $schema=https://aka.ms/winget-manifest.installer.{MANIFEST_VERSION}.schema.json
PackageIdentifier: {PACKAGE_IDENTIFIER}
PackageVersion: {version}
InstallerType: portable
Commands:
  - diskx
ReleaseDate: {date}
Installers:
  - Architecture: x64
    InstallerUrl: https://github.com/{repo}/releases/download/{tag}/diskx.exe
    InstallerSha256: {sha.upper()}
ManifestType: installer
ManifestVersion: {MANIFEST_VERSION}
"""
    locale_yaml = f"""# yaml-language-server: $schema=https://aka.ms/winget-manifest.defaultLocale.{MANIFEST_VERSION}.schema.json
PackageIdentifier: {PACKAGE_IDENTIFIER}
PackageVersion: {version}
PackageLocale: en-US
Publisher: {PUBLISHER}
PublisherUrl: https://github.com/{PUBLISHER}
PublisherSupportUrl: https://github.com/{repo}/issues
Author: {AUTHOR}
PackageName: DiskX
PackageUrl: https://github.com/{repo}
License: MIT
LicenseUrl: https://github.com/{repo}/blob/main/LICENSE
Copyright: Copyright (c) 2026 {PUBLISHER}
ShortDescription: {SHORT_DESCRIPTION}
Description: |-
"""
    for line in LONG_DESCRIPTION.splitlines():
        locale_yaml += f"  {line}\n"
    locale_yaml += f"""Moniker: diskx
Tags:
  - disk-analyzer
  - disk-usage
  - ntfs
  - mft
  - cli
  - tui
ReleaseNotesUrl: https://github.com/{repo}/releases/tag/{tag}
ManifestType: defaultLocale
ManifestVersion: {MANIFEST_VERSION}
"""

    changed |= write_if_changed(base / f"{PACKAGE_IDENTIFIER}.yaml", version_yaml)
    changed |= write_if_changed(base / f"{PACKAGE_IDENTIFIER}.installer.yaml", installer_yaml)
    changed |= write_if_changed(
        base / f"{PACKAGE_IDENTIFIER}.locale.en-US.yaml", locale_yaml
    )
    return changed


def main() -> int:
    parser = argparse.ArgumentParser(description="Update DiskX Scoop/WinGet manifests")
    parser.add_argument("--tag", required=True, help="Release tag, e.g. v0.3.0")
    parser.add_argument("--sums", required=True, help="Path to the release SHA256SUMS file")
    parser.add_argument("--repo", default="hariharen9/Diskx", help="GitHub repo (owner/name)")
    parser.add_argument(
        "--date",
        default=datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d"),
        help="Release date (YYYY-MM-DD), defaults to today's UTC date",
    )
    parser.add_argument("--root", default=".", help="Repository root directory")
    args = parser.parse_args()

    version = args.tag[1:] if args.tag.startswith("v") else args.tag
    if not re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?", version):
        print(f"error: invalid release tag '{args.tag}'", file=sys.stderr)
        return 1
    sums = parse_sums(Path(args.sums))
    sha = sums.get("diskx.exe")
    if not sha or not re.fullmatch(r"[0-9a-f]{64}", sha):
        print("error: SHA256SUMS does not contain a valid diskx.exe hash", file=sys.stderr)
        return 1
    root = Path(args.root).resolve()
    changed_scoop = update_scoop(root, version, args.tag, args.repo, sha)
    changed_winget = update_winget(root, version, args.tag, args.repo, sha, args.date)
    print(
        f"manifests for {args.tag}: scoop={'updated' if changed_scoop else 'unchanged'}, "
        f"winget={'updated' if changed_winget else 'unchanged'}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
