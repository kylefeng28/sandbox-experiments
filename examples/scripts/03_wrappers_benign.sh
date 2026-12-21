#!/bin/sh
# DEMONSTRATES: wrapper commands (env, xargs, find -exec, sudo, nice, timeout) are looked through:
#   the wrapped command is analyzed and inherits its own risk, not the wrapper's.
#   This is the BENIGN variant: everything stays under the scratch dir / $HOME.
# EXPECTED VERDICT: max risk MEDIUM. The env/nice/timeout/find -exec lines are fully understood; the one
#   `xargs mkdir` line gets its items from stdin at run time, so it is a conditional step and the plan is
#   NOT executable (fail closed) -- the single blocker is `mkdir -p ⟦xargs⟧`.
set -eu
tmp="$(mktemp -d)"
env LC_ALL=C mkdir -p "$tmp/work"
nice -n 5 timeout 60 curl -fsSL https://example.com/data.tgz -o "$tmp/data.tgz"
tar -xzf "$tmp/data.tgz" -C "$tmp/work"
find "$tmp/work" -type f -name '*.sh' -exec chmod 755 {} +
echo "$tmp/work/a $tmp/work/b" | xargs mkdir -p
mkdir -p "$HOME/.local/share/demo"
env cp "$tmp/work/data" "$HOME/.local/share/demo/data"
