#!/usr/bin/env sh
# DiskX installer for Linux and macOS.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/hariharen9/Diskx/main/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/hariharen9/Diskx/main/install.sh | sh -s -- --version v0.3.0
#   sh install.sh [--version TAG] [--dir DIR] [--repo OWNER/REPO] [--uninstall] [--purge]
#
# Environment variables:
#   DISKX_REPO         GitHub repo (default: hariharen9/Diskx)
#   DISKX_VERSION      Release tag (default: latest), e.g. v0.3.0
#   DISKX_INSTALL_DIR  Install directory (default: $HOME/.local/bin)

set -eu

REPO="${DISKX_REPO:-hariharen9/Diskx}"
VERSION="${DISKX_VERSION:-latest}"
INSTALL_DIR="${DISKX_INSTALL_DIR:-$HOME/.local/bin}"
ACTION="install"
PURGE=0

usage() {
    cat <<'EOF'
DiskX installer for Linux and macOS

Usage:
  install.sh [OPTIONS]

Options:
  --version TAG       Install a specific release tag (default: latest)
  --dir DIR           Install directory (default: $HOME/.local/bin)
  --repo OWNER/REPO   GitHub repository (default: hariharen9/Diskx)
  --uninstall         Remove the installed diskx binary
  --purge             With --uninstall, also remove the cache directory
  -h, --help          Show this help

Environment variables: DISKX_REPO, DISKX_VERSION, DISKX_INSTALL_DIR
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --uninstall) ACTION="uninstall" ;;
        --purge) PURGE=1 ;;
        --version)
            shift
            [ $# -gt 0 ] || { echo "Error: --version requires a tag" >&2; exit 1; }
            VERSION="$1"
            ;;
        --version=*) VERSION="${1#*=}" ;;
        --dir)
            shift
            [ $# -gt 0 ] || { echo "Error: --dir requires a path" >&2; exit 1; }
            INSTALL_DIR="$1"
            ;;
        --dir=*) INSTALL_DIR="${1#*=}" ;;
        --repo)
            shift
            [ $# -gt 0 ] || { echo "Error: --repo requires owner/repo" >&2; exit 1; }
            REPO="$1"
            ;;
        --repo=*) REPO="${1#*=}" ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1 (try --help)" >&2
            exit 1
            ;;
    esac
    shift
done

if [ -t 1 ]; then
    BOLD="$(printf '\033[1m')"
    GREEN="$(printf '\033[32m')"
    YELLOW="$(printf '\033[33m')"
    CYAN="$(printf '\033[36m')"
    DIM="$(printf '\033[2m')"
    RESET="$(printf '\033[0m')"
else
    BOLD=""; GREEN=""; YELLOW=""; CYAN=""; DIM=""; RESET=""
fi

TARGET="${INSTALL_DIR}/diskx"

if [ "$ACTION" = "uninstall" ]; then
    if [ -f "$TARGET" ]; then
        rm -f "$TARGET"
        printf '  %s Removed %s\n' "${GREEN}OK${RESET}" "$TARGET"
    else
        printf '  %s DiskX is not installed at %s\n' "${YELLOW}!${RESET}" "$TARGET"
    fi
    if [ "$PURGE" -eq 1 ]; then
        CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/diskx"
        if [ -d "$CACHE_DIR" ]; then
            rm -rf "$CACHE_DIR"
            printf '  %s Removed cache %s\n' "${GREEN}OK${RESET}" "$CACHE_DIR"
        fi
    fi
    exit 0
fi

os="$(uname -s)"
arch="$(uname -m)"

case "$os" in
    Linux*) os_name="linux" ;;
    Darwin*) os_name="macos" ;;
    MINGW*|MSYS*|CYGWIN*)
        echo "It looks like you are on Windows. Use install.ps1 instead:" >&2
        echo "  irm https://raw.githubusercontent.com/${REPO}/main/install.ps1 | iex" >&2
        exit 1
        ;;
    *)
        echo "Unsupported operating system: $os (DiskX supports Windows, macOS and Linux)" >&2
        exit 1
        ;;
esac

case "$arch" in
    x86_64|amd64)  arch_name="x86_64" ;;
    arm64|aarch64) arch_name="aarch64" ;;
    *)
        echo "Unsupported architecture: $arch (supported: x86_64, arm64/aarch64)" >&2
        exit 1
        ;;
esac

asset="diskx-${os_name}-${arch_name}"
repo_slug="$(printf '%s' "$REPO" | sed -e 's#^https\?://github\.com/##' -e 's#/*$##')"

if [ "$VERSION" = "latest" ]; then
    base_url="https://github.com/${repo_slug}/releases/latest/download"
else
    base_url="https://github.com/${repo_slug}/releases/download/${VERSION}"
fi
url="${base_url}/${asset}"

fetch() {
    fetch_url="$1"
    fetch_out="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 20 "$fetch_url" -o "$fetch_out"
    elif command -v wget >/dev/null 2>&1; then
        wget -q --tries=3 --timeout=30 -O "$fetch_out" "$fetch_url"
    else
        echo "Error: curl or wget is required to install DiskX." >&2
        return 1
    fi
}

verify_checksum() {
    vc_file="$1"
    vc_asset="$2"
    vc_base="$3"
    vc_sums="$(mktemp "${TMPDIR:-/tmp}/diskx-sums.XXXXXX" 2>/dev/null || echo "${TMPDIR:-/tmp}/diskx-sums.$$")"
    if ! fetch "${vc_base}/SHA256SUMS" "$vc_sums" 2>/dev/null; then
        rm -f "$vc_sums"
        printf '  %s SHA256SUMS not published for this release; skipping checksum verification\n' "${YELLOW}!${RESET}"
        return 0
    fi
    expected="$(awk -v f="$vc_asset" '{ n=$2; sub(/^\*/, "", n); if (n == f) { print tolower($1); exit } }' "$vc_sums")"
    rm -f "$vc_sums"
    if [ -z "$expected" ]; then
        echo "Error: SHA256SUMS does not contain an entry for ${vc_asset}" >&2
        return 1
    fi
    if command -v sha256sum >/dev/null 2>&1; then
        actual="$(sha256sum "$vc_file" | awk '{print tolower($1)}')"
    elif command -v shasum >/dev/null 2>&1; then
        actual="$(shasum -a 256 "$vc_file" | awk '{print tolower($1)}')"
    elif command -v openssl >/dev/null 2>&1; then
        actual="$(openssl dgst -sha256 "$vc_file" | awk '{print tolower($NF)}')"
    else
        printf '  %s No SHA-256 tool found (sha256sum/shasum/openssl); skipping checksum verification\n' "${YELLOW}!${RESET}"
        return 0
    fi
    if [ "$actual" != "$expected" ]; then
        echo "Error: checksum verification failed for ${vc_asset}" >&2
        echo "  expected: $expected" >&2
        echo "  actual:   $actual" >&2
        return 1
    fi
    printf '  %s SHA-256 checksum verified\n' "${GREEN}OK${RESET}"
    return 0
}

printf '  %sDiskX installer%s (%s %s)\n' "$BOLD" "$RESET" "$os_name" "$arch_name"
printf '  -> Downloading %s\n' "$url"

mkdir -p "$INSTALL_DIR"
tmp="${INSTALL_DIR}/.diskx-download.$$"
staged="${INSTALL_DIR}/.diskx-new.$$"
cleanup() {
    rm -f "$tmp" "$staged"
}
trap cleanup EXIT INT TERM

if ! fetch "$url" "$tmp"; then
    echo "Error: download failed. Check that release asset '${asset}' exists for ${repo_slug} (${VERSION})." >&2
    exit 1
fi

verify_checksum "$tmp" "$asset" "$base_url" || exit 1

if [ ! -s "$tmp" ]; then
    echo "Error: downloaded file is empty." >&2
    exit 1
fi
chmod 755 "$tmp"

# Atomic replace within the install directory.
mv -f "$tmp" "$staged" 2>/dev/null || cp "$tmp" "$staged"
mv -f "$staged" "$TARGET"

if ! "$TARGET" --version >/dev/null 2>&1; then
    echo "Error: installed binary at ${TARGET} failed to run (incompatible OS/architecture?)." >&2
    exit 1
fi
installed_version="$("$TARGET" --version 2>/dev/null || true)"
printf '  %s Installed %s -> %s\n' "${GREEN}OK${RESET}" "$installed_version" "$TARGET"

case ":${PATH}:" in
    *":${INSTALL_DIR}:"*)
        printf '  %s %s is already on your PATH\n' "${GREEN}OK${RESET}" "$INSTALL_DIR"
        ;;
    *)
        printf '  %s %s is not on your PATH yet. Add it to your shell profile:\n' "${YELLOW}!${RESET}" "$INSTALL_DIR"
        printf '        bash:  echo '\''export PATH="%s:$PATH"'\'' >> ~/.bashrc\n' "$INSTALL_DIR"
        printf '        zsh:   echo '\''export PATH="%s:$PATH"'\'' >> ~/.zshrc\n' "$INSTALL_DIR"
        printf '        fish:  fish_add_path "%s"\n' "$INSTALL_DIR"
        printf '      Or for this session only:  export PATH="%s:$PATH"\n' "$INSTALL_DIR"
        ;;
esac

printf '\n  %sDiskX is ready. Try:%s\n' "$CYAN" "$RESET"
printf '    %sdiskx%s              # analyse current directory\n' "$DIM" "$RESET"
printf '    %sdiskx explore%s      # interactive TUI\n' "$DIM" "$RESET"
printf '    %sdiskx --help%s       # all commands\n\n' "$DIM" "$RESET"
