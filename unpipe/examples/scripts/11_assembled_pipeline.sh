#!/bin/sh
# DEMONSTRATES: four command names built from fragments in one assignment.
# EXPECTED VERDICT: max risk CRITICAL, NOT executable. One original line,
# four decoded stages. The only input is a fixed list of fruit names.
order=so
distinct=un
first=he
translate=t
result=$(printf 'pear\napple\npear\n' | "${order}rt" | "${distinct}iq" | "${first}ad" -n 1 | "${translate}r" a-z A-Z)
printf '%s\n' "$result"
