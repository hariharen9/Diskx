#!/usr/bin/env sh
# DiskX installer for Linux and macOS.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/hariharen9/Diskx/main/install.sh | sh
#
# Environment variables:
#   DISKX_REPO         GitHub repo (default: hariharen9/Diskx)
#   DISKX_VERSION      Release tag (default: latest), e.g. v0.1.0
#   DISKX_INSTALL_DIR  Install directory (default: $HOME/.local/bin)

set -eu

REPO="${DISKX_REPO:-hariharen9/Diskx}"
VERSION="${DISKX_VERSION:-latest}"
INSTALL_DIR="${DISKX_INSTALL_DIR:-$HOME/.local/bin}"

os="$(uname -s)"
arch="$(uname -m)"

case "$os" in
  Linux*)  os_name="linux" ;;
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
  x86_64|amd64)   arch_name="x86_64" ;;
  arm64|aarch64)  arch_name="aarch64" ;;
  *)
    echo "Unsupported architecture: $arch" >&2
    exit 1
    ;;
esac

asset="diskx-${os_name}-${arch_name}"
if [ "$VERSION" = "latest" ]; then
  url="https://github.com/${REPO}/releases/latest/download/${asset}"
else
  url="https://github.com/${REPO}/releases/download/${VERSION}/${asset}"
fi

echo "Downloading ${url} ..."
mkdir -p "$INSTALL_DIR"
tmp="${INSTALL_DIR}/diskx.download"

if command -v curl >/dev/null 2>&1; then
  if ! curl -fsSL "$url" -o "$tmp"; then
    rm -f "$tmp"
    echo "Download failed. Check that a release with asset '${asset}' exists for ${REPO}." >&2
    exit 1
  fi
elif command -v wget >/dev/null 2>&1; then
  if ! wget -qO "$tmp" "$url"; then
    rm -f "$tmp"
    echo "Download failed. Check that a release with asset '${asset}' exists for ${REPO}." >&2
    exit 1
  fi
else
  echo "Error: curl or wget is required to install DiskX." >&2
  exit 1
fi

chmod +x "$tmp"
mv -f "$tmp" "${INSTALL_DIR}/diskx"

echo "Installed DiskX to ${INSTALL_DIR}/diskx"
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo "Note: ${INSTALL_DIR} is not in your PATH."
    echo "Add it with:  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
echo "Try: diskx --version"
