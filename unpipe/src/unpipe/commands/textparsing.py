"""Text filters evaluated on text we already know: head, tail, cut, tr, grep, sed, awk.

The pure functions (`head`, `tail`, `cut`, `tr`) take (text, argv) and return the filtered text, or None
when the arguments aren't a form we model, so callers treat the value as unresolved rather than guessing.
`sed` and `awk` run on unpipe's own engines (sedlib / awklib); they never spawn a process.
`sed -i FILE` becomes an `EditFile` action the executor applies natively.
"""

from __future__ import annotations

import re

from .. import actions as A
from .. import awklib, sedlib
from ..state import Cmd, Res, State, flag_val, has_flag, parse_args
from .common import unknown


def _int(s) -> int | None:
    try:
        return int(s)
    except (TypeError, ValueError):
        return None


# ---- head / tail ------------------------------------------------------------------------

def _count_args(argv: list) -> tuple[str, int, bool] | None:
    """-> (unit 'n'|'c', count, plus) for head/tail forms: -n N, -nN, -N, -c N, -n +N."""
    fixed = []
    for i, a in enumerate(argv):                      # head -5 == head -n 5 (but not the value in `-n -5`)
        after_opt = i > 0 and argv[i - 1] in ("-n", "-c", "--lines", "--bytes")
        fixed += ["-n", a[1:]] if re.fullmatch(r"-\d+", a) and not after_opt else [a]
    flags, pos = parse_args(fixed, {"-n", "-c", "--lines", "--bytes"})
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
    n = _int(val.lstrip("+"))
    return None if n is None else (unit, n, val.startswith("+"))


def head(text: str, argv: list) -> str | None:
    spec = _count_args(argv)
    if spec is None:
        return None
    unit, n, _ = spec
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


# ---- cut --------------------------------------------------------------------------------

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
    return [it for i, it in enumerate(items, 1) if any(a <= i and (b is None or i <= b) for a, b in ranges)]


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


# ---- tr ---------------------------------------------------------------------------------

_CLASSES = {"[:space:]": " \t\n\r\f\v", "[:digit:]": "0123456789", "[:upper:]": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            "[:lower:]": "abcdefghijklmnopqrstuvwxyz", "[:alpha:]": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            "[:blank:]": " \t"}


def _expand_set(s: str) -> str:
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
    if "-d" in fl and len(sets) == 1:
        return "".join(ch for ch in text if ch not in sets[0])
    if "-s" in fl and len(sets) == 1:
        return re.sub("(" + "|".join(re.escape(ch) for ch in sets[0]) + ")+", lambda m: m[0][0], text)
    if len(sets) == 2 and not fl:
        a, b = sets
        b = b + b[-1] * (len(a) - len(b)) if b else b
        return text.translate({ord(x): y for x, y in zip(a, b)})
    return None


def _filter(c: Cmd, fn) -> Res:
    out = fn(c.stdin_text, c.argv[1:]) if c.stdin_text is not None else None
    return Res(out, 0 if out is not None else None)


def h_head(st: State, c: Cmd) -> Res: return _filter(c, head)
def h_tail(st: State, c: Cmd) -> Res: return _filter(c, tail)
def h_cut(st: State, c: Cmd) -> Res: return _filter(c, cut)
def h_tr(st: State, c: Cmd) -> Res: return _filter(c, tr)


# ---- grep -------------------------------------------------------------------------------

def h_grep(st: State, c: Cmd) -> Res:
    flags, pos = parse_args(c.argv[1:], {"-e", "-m", "-A", "-B", "-C"})
    text = c.stdin_text
    if text is None or len(pos) != 1 or any(f in ("-r", "-R", "-f", "--file") for f, _ in flags):
        return Res(None, None)      # reads a file or unknown input: result unknown
    fl = {f for f, _ in flags}
    pat = re.escape(pos[0]) if ("-F" in fl or c.argv[0] == "fgrep") else pos[0]
    try:
        rx = re.compile(pat, re.I if "-i" in fl else 0)
    except re.error:
        return Res(None, None)
    lines = [l for l in text.splitlines() if bool(rx.search(l)) != ("-v" in fl)]
    return Res("" if "-q" in fl else "".join(l + "\n" for l in lines), 0 if lines else 1)


# ---- sed --------------------------------------------------------------------------------

class _Unsupported(Exception):
    pass


def _parse_sed_args(args: list) -> dict:
    o = {"quiet": False, "ext": False, "inplace": None, "scripts": [], "files": []}
    i = 0
    while i < len(args):
        a = args[i]
        i += 1
        if a == "--":
            o["files"] += args[i:]
            break
        if a in ("-n", "--quiet", "--silent"):
            o["quiet"] = True
        elif a in ("-E", "-r", "--regexp-extended"):
            o["ext"] = True
        elif a in ("-s", "-u", "--unbuffered", "--posix", "--follow-symlinks", "--separate", "--debug", "--sandbox"):
            pass
        elif a in ("-e", "--expression"):
            if i >= len(args):
                raise _Unsupported("-e without a script")
            o["scripts"].append(args[i])
            i += 1
        elif a.startswith("--expression="):
            o["scripts"].append(a.split("=", 1)[1])
        elif a in ("-f", "--file") or a.startswith("--file=") or a in ("-z", "--null-data"):
            raise _Unsupported("sed reads its script from a file / null-data mode")
        elif a == "--in-place" or a.startswith("--in-place="):
            o["inplace"] = a.partition("=")[2]
        elif a.startswith("-") and not a.startswith("--") and len(a) > 1:
            j = 1                                       # clusters: -ne, -nE, -i.bak, -Ei
            while j < len(a):
                ch = a[j]
                if ch == "n":
                    o["quiet"] = True
                elif ch in "Er":
                    o["ext"] = True
                elif ch in "su":
                    pass
                elif ch == "i":
                    o["inplace"] = a[j + 1:]
                    if not a[j + 1:] and i < len(args) and args[i] == "":
                        i += 1                          # BSD/macOS `sed -i '' ...`
                    break
                elif ch == "e":
                    rest = a[j + 1:]
                    if rest:
                        o["scripts"].append(rest)
                    elif i < len(args):
                        o["scripts"].append(args[i])
                        i += 1
                    break
                else:
                    raise _Unsupported(f"unsupported sed option -{ch}")
                j += 1
        elif not o["scripts"]:
            o["scripts"].append(a)
        else:
            o["files"].append(a)
    if not o["scripts"]:
        raise _Unsupported("no sed script")
    return o


def h_sed(st: State, c: Cmd) -> Res:
    try:
        o = _parse_sed_args(c.argv[1:])
    except _Unsupported as e:
        return unknown(st, c, str(e))
    script = "\n".join(o["scripts"])
    try:
        sedlib.parse(script, o["ext"])
    except sedlib.SedDangerous as e:
        return unknown(st, c, f"sed program can run commands or write files ({e})")
    except sedlib.SedError as e:
        if o["inplace"] is not None:
            return unknown(st, c, f"sed -i script not understood: {e}")
        return Res(None, 0 if not o["files"] else None)         # filter whose output we can't compute
    if o["inplace"] is not None:
        if not o["files"]:
            return unknown(st, c, "sed -i without a file")
        for f in o["files"]:
            st.add(A.EditFile(path=st.abspath(f), script=script, extended=o["ext"], quiet=o["quiet"],
                              backup_suffix=o["inplace"] or None))
        return Res("", 0)
    if o["files"] or c.stdin_text is None:
        return Res(None, 0 if not o["files"] else None)
    return Res(sedlib.apply(script, c.stdin_text, extended=o["ext"], quiet=o["quiet"]), 0)


# ---- awk --------------------------------------------------------------------------------

def h_awk(st: State, c: Cmd) -> Res:
    args = c.argv[1:]
    fs, variables, prog, files, i = None, {}, None, [], 0
    while i < len(args):
        a = args[i]
        i += 1
        if a in ("--version", "--help", "-version"):
            return Res(None, None)
        if a == "--":
            files += args[i:]
            break
        if a == "-F" and i < len(args):
            fs, i = args[i], i + 1
        elif a.startswith("-F") and len(a) > 2:
            fs = a[2:]
        elif a == "-v" and i < len(args):
            k, _, v = args[i].partition("=")
            variables[k], i = v, i + 1
        elif a.startswith("-v") and "=" in a:
            k, _, v = a[2:].partition("=")
            variables[k] = v
        elif a in ("-f", "--file") or a.startswith("-i") or a.startswith("--include") or a in ("-E", "--exec"):
            return unknown(st, c, "awk reads its program from a file or loads extensions")
        elif a.startswith("-") and len(a) > 1 and prog is None:
            continue                                    # harmless flags (-b, -n, --posix ...)
        elif prog is None:
            prog = a
        else:
            files.append(a)
    if prog is None:
        return unknown(st, c, "awk without a program")
    if awklib.dangerous(prog):
        return unknown(st, c, "awk program can run commands or write files")
    if fs == "t":
        fs = "\t"
    if files or c.stdin_text is None:
        return Res(None, 0 if not files else None)       # reads files / unknown input: output unknown
    try:
        return Res(awklib.run(prog, c.stdin_text, fs, variables), 0)
    except awklib.AwkError:
        return Res(None, 0)                              # a program we don't evaluate; known to be read-only


HANDLERS = {"head": h_head, "tail": h_tail, "cut": h_cut, "tr": h_tr, "grep": h_grep, "egrep": h_grep,
            "fgrep": h_grep, "sed": h_sed, "awk": h_awk, "gawk": h_awk, "mawk": h_awk}
CONSUMES_REDIRECT: set = set()
