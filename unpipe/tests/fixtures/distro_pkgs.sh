#!/bin/bash
set -e
if [ -f /etc/os-release ]; then . /etc/os-release; fi
if [ "$(uname -s)" = "Darwin" ]; then
  brew install jq
elif [ "$ID" = "arch" ] || [[ "$ID_LIKE" == *arch* ]]; then
  sudo pacman -S --noconfirm --needed jq git
elif command -v apt-get >/dev/null; then
  sudo apt-get update -y
  sudo apt-get install -y jq git
elif command -v dnf >/dev/null; then
  sudo dnf install -y jq git
fi
