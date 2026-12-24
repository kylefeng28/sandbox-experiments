#!/bin/sh
# DEMONSTRATES: a known command with an argument that depends on the clock.
# EXPECTED VERDICT: max risk CRITICAL, NOT executable. The report resolves
# "echo" and keeps the unknown year visible as a conditional argument.
year=$(date +%Y)
start=ec
finish=ho
command "${start}${finish}" "Year: $year"
