#!/usr/bin/env python3
"""Update the Scoop manifest for a DiskX release.

Usage:
    python3 scripts/update_manifests.py --tag v0.5.0 --sums SHA256SUMS [--repo hariharen9/Diskx]

Reads the release's SHA256SUMS file and updates `bucket/diskx.json`.
Uses only the Python standard library.
"""

import argparse
import json
import re
import sys
from pathlib import Path

DESCRIPTION = (
    "High-performance filesystem intelligence CLI with NTFS MFT scanning and a portable fallback."
)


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


def main() -> int:
    parser = argparse.ArgumentParser(description="Update DiskX Scoop manifest")
    parser.add_argument("--tag", required=True, help="Release tag, e.g. v0.5.0")
    parser.add_argument("--sums", required=True, help="Path to the release SHA256SUMS file")
    parser.add_argument("--repo", default="hariharen9/Diskx", help="GitHub repo (owner/name)")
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
    print(f"manifest for {args.tag}: scoop={'updated' if changed_scoop else 'unchanged'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
