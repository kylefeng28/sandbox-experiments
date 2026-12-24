#!/bin/bash
# DEMONSTRATES: the readable Rickroll pipeline with literal command names.
# EXPECTED VERDICT: max risk HIGH, NOT executable.
# Static fixture only. Inspect with unpipe --plan. Do not source.
set -n

# Original script:
# https://raw.githubusercontent.com/keroserene/rickrollrc/master/roll.sh
url=https://keroserene.net/lol
audio=/tmp/roll.s16
curl -s $url/roll.s16 -o $audio; clear
{ afplay $audio || aplay -qf S16_LE -r 8000 $audio; } 2>/dev/null |
curl -s $url/astley80.full.bz2 | bunzip2 -q 2>/dev/null |
awk '1; NR%32==0 {fflush(); if (system("sleep .035")) exit} END {print "\033[m"}'
