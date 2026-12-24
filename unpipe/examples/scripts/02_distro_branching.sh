#!/bin/sh
# DEMONSTRATES: branching on the package manager. Only the branch for THIS host is analyzed
#   (apt on Debian/Ubuntu, pacman on Arch, dnf on Fedora, brew on macOS); others are skipped.
# EXPECTED VERDICT: max risk HIGH (sudo), executable, no blockers; two package-install actions (index refresh +
#   install) for the detected manager only.
set -eu
if command -v apt-get >/dev/null 2>&1; then
  sudo apt-get update
  sudo apt-get install -y curl jq ripgrep
elif command -v pacman >/dev/null 2>&1; then
  sudo pacman -S --noconfirm curl jq ripgrep
elif command -v dnf >/dev/null 2>&1; then
  sudo dnf install -y curl jq ripgrep
elif command -v brew >/dev/null 2>&1; then
  brew install curl jq ripgrep
else
  echo "no supported package manager found" >&2
  exit 1
fi
echo "done"
