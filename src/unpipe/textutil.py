"""Pure text filters (head / tail / cut / tr) evaluated on text we already know.

Each returns the filtered text, or None when the arguments aren't a form we model --
callers then treat the value as unresolved rather than guessing.
"""

from __future__ import annotations

import re

from .state import parse_args


def _int(s) -> int | None:
    try:
        return int(s)
    except (TypeError, ValueError):
        return None


def _count_args(argv: list) -> tuple[str, int, bool] | None:
    """-> (unit 'n'|'c', count, plus) for head/tail forms: -n N, -nN, -N, -c N, -n +N."""
    fixed = []
    for i, a in enumerate(argv):                      # head -5 == head -n 5 (but not the value in `-n -5`)
        after_opt = i > 0 and argv[i - 1] in ("-n", "-c", "--lines", "--bytes")
        fixed += ["-n", a[1:]] if re.fullmatch(r"-\d+", a) and not after_opt else [a]
    argv = fixed
    flags, pos = parse_args(argv, {"-n", "-c", "--lines", "--bytes"})
    if pos:
        return None  # file operands: contents unknown
    unit, val = "n", "10"
    for f, v in flags:
        if f in ("-n", "--lines"):
            unit, val = "n", v
        elif f in ("-c", "--bytes"):
            unit, val = "c", v
        elif f not in ("-q", "-v", "--quiet"):
            return None
    if val is None:
        return None
    plus = val.startswith("+")
    n = _int(val.lstrip("+"))
    return None if n is None else (unit, n, plus)


def head(text: str, argv: list) -> str | None:
    spec = _count_args(argv)
    if spec is None:
        return None
    unit, n, plus = spec
    if unit == "c":
        return text[:n]                       # negative n: all but the last |n|, same as Python slicing
    return "".join(text.splitlines(keepends=True)[:n])


def tail(text: str, argv: list) -> str | None:
    spec = _count_args(argv)
    if spec is None:
        return None
    unit, n, plus = spec
    if unit == "c":
        return text[-n:] if n else ""
    lines = text.splitlines(keepends=True)
    if plus:                       # tail -n +N: from line N onward
        return "".join(lines[max(n - 1, 0):])
    return "".join(lines[-n:]) if n else ""


def _ranges(spec: str) -> list | None:
    out = []
    for part in spec.split(","):
        m = re.fullmatch(r"(\d*)-(\d*)|(\d+)", part)
        if not m or part in ("", "-"):
            return None
        if m[3]:
            out.append((int(m[3]), int(m[3])))
        else:
            out.append((int(m[1] or 1), int(m[2]) if m[2] else None))
    return out


def _pick(items: list, ranges: list) -> list:
    keep = []
    for i, it in enumerate(items, 1):
        if any(a <= i and (b is None or i <= b) for a, b in ranges):
            keep.append(it)
    return keep


def cut(text: str, argv: list) -> str | None:
    flags, pos = parse_args(argv, {"-d", "-f", "-c", "-b", "--delimiter", "--fields", "--characters"})
    if pos:
        return None
    d = {f: v for f, v in flags}
    if "--complement" in d:
        return None
    delim = d.get("-d", d.get("--delimiter", "\t"))
    if delim is None or len(delim) != 1:
        return None
    fields = d.get("-f", d.get("--fields"))
    chars = d.get("-c", d.get("-b", d.get("--characters")))
    only_delimited = "-s" in d or "--only-delimited" in d
    out = []
    if fields is not None:
        rng = _ranges(fields)
        if rng is None:
            return None
        for line in text.splitlines():
            if delim not in line:
                if not only_delimited:
                    out.append(line)
                continue
            out.append(delim.join(_pick(line.split(delim), rng)))
    elif chars is not None:
        rng = _ranges(chars)
        if rng is None:
            return None
        out = ["".join(_pick(list(line), rng)) for line in text.splitlines()]
    else:
        return None
    return "".join(l + "\n" for l in out)


_CLASSES = {"[:space:]": " \t\n\r\f\v", "[:digit:]": "0123456789", "[:upper:]": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            "[:lower:]": "abcdefghijklmnopqrstuvwxyz", "[:alpha:]": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            "[:blank:]": " \t"}


def _expand_set(s: str) -> str | None:
    for k, v in _CLASSES.items():
        s = s.replace(k, v)
    s = s.replace("\\n", "\n").replace("\\t", "\t").replace("\\r", "\r").replace("\\\\", "\\")
    out, i = [], 0
    while i < len(s):
        if i + 2 < len(s) and s[i + 1] == "-":
            out.append("".join(chr(c) for c in range(ord(s[i]), ord(s[i + 2]) + 1)))
            i += 3
        else:
            out.append(s[i])
            i += 1
    return "".join(out)


def tr(text: str, argv: list) -> str | None:
    flags, pos = parse_args(argv, set())
    fl = {f for f, _ in flags}
    if fl - {"-d", "-s"} or not pos:
        return None
    sets = [_expand_set(p) for p in pos]
    if None in sets:
        return None
    if "-d" in fl and len(sets) == 1:
        return "".join(ch for ch in text if ch not in sets[0])
    if "-s" in fl and len(sets) == 1:
        return re.sub("(" + "|".join(re.escape(c) for c in sets[0]) + ")+", lambda m: m[0][0], text)
    if len(sets) == 2 and not fl:
        a, b = sets
        b = b + b[-1] * (len(a) - len(b)) if b else b
        return text.translate({ord(x): y for x, y in zip(a, b)})
    return None
