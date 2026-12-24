#!/bin/sh
# DEMONSTRATES: text tools (fold, column, sort, uniq, wc, base64, tr) evaluated on KNOWN text. A value
#   computed with them is resolved statically and selects the download URL, so the plan shows the exact URL.
# EXPECTED VERDICT: max risk MEDIUM, no blockers; the URL is fully resolved (https://example.com/dl/linux-2.tgz).
set -eu
names="linux
darwin
linux
windows
darwin
linux"
uniq_count=$(printf '%s\n' "$names" | sort | uniq | wc -l | tr -d ' ')      # 3
top=$(printf '%s\n' "$names" | sort | uniq -c | sort -rn | head -n 1 | awk '{print $2}')   # linux
suffix=$(echo "Mg==" | base64 -d)                                                  # 2
label=$(printf '%s-%s' "$top" "$suffix")
url="https://example.com/dl/${label}.tgz"
echo "picked $url out of $uniq_count platforms"
tmp="$(mktemp -d)"
curl -fsSL "$url" -o "$tmp/pkg.tgz"
mkdir -p "$HOME/.local/opt"
tar -xzf "$tmp/pkg.tgz" -C "$HOME/.local/opt"
