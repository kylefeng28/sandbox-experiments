#!/bin/sh
# DEMONSTRATES: a benign "download the right GitHub release binary" installer.
# EXPECTED VERDICT: max risk MEDIUM (a download plus a shell-rc edit), no blockers.
#   Installs one executable, ~/.local/bin/tool, and appends a PATH line to ~/.bashrc.
set -eu
REPO="acme/tool"
BIN_DIR="${BIN_DIR:-$HOME/.local/bin}"

os="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) echo "unsupported architecture" >&2; exit 1 ;;
esac

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

url="https://github.com/${REPO}/releases/latest/download/tool_${os}_${arch}.tar.gz"
echo "Downloading $url"
curl -fsSL "$url" -o "$tmp/tool.tgz"
tar -xzf "$tmp/tool.tgz" -C "$tmp"
mkdir -p "$BIN_DIR"
install -m 755 "$tmp/tool" "$BIN_DIR/tool"
echo 'export PATH="$HOME/.local/bin:$PATH"' >> "$HOME/.bashrc"
