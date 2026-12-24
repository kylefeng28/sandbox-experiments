#!/bin/bash
# DEMONSTRATES: octal, hexadecimal and Unicode escapes spell "echo".
# EXPECTED VERDICT: max risk CRITICAL, NOT executable. The assembled
# command is flagged even though it only prints a fixed greeting.
"$(printf '\145\x63\u0068\U0000006f')" "hello from unpipe"
