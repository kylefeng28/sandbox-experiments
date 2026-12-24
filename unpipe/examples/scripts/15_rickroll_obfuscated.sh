#!/bin/bash
# DEMONSTRATES: the same pipeline with encoded commands and URLs.
# EXPECTED VERDICT: max risk CRITICAL, NOT executable.
# Static fixture only. Inspect with unpipe --plan. Do not source.
set -n

c1=$(printf '\143\165\162\154')
u1=$(printf '\x68\x74\x74\x70\x73\x3a\x2f\x2f\x6b\x65\x72\x6f\x73\x65\x72\x65\x6e\x65\x2e\x6e\x65\x74\x2f\x6c\x6f\x6c')
u2=$(printf '\x2f\x72\x6f\x6c\x6c\x2e\x73\x31\x36')
u3=$(printf '\x2f\x61\x73\x74\x6c\x65\x79\x38\x30\x2e\x66\x75\x6c\x6c\x2e\x62\x7a\x32')
p1=$(printf '\u0061\u0066\u0070\u006c\u0061\u0079')
p2=$(printf '\141\160\154\141\171')
audio=/tmp/roll.s16
"$c1" -s "$u1$u2" -o $audio; clear
{ "$p1" $audio || "$p2" -qf S16_LE -r 8000 $audio; } 2>/dev/null |
"$c1" -s "$u1$u3" | bunzip2 -q 2>/dev/null |
awk '1; NR%32==0 {fflush(); if (system("sleep .035")) exit} END {print "\033[m"}'
