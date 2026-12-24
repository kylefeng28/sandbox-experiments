"""Pure POSIX/coreutils text filters, evaluated on text we already know.

Every function takes the input text (plus its own argv, without the command name) and returns the output
text, or None when the arguments are a form we don't model or the result would depend on something we can't
know (locale collation, terminal width, a file's contents). Callers then treat the value as unresolved:
we never guess. No function here spawns a process or touches the filesystem.
"""

from __future__ import annotations

import base64
import binascii
import functools
import hashlib
import re
from fractions import Fraction

from ..state import parse_args


def _lines(text: str) -> list:
    return text.splitlines()


def _out(lines) -> str:
    return "".join(l + "\n" for l in lines)


def _int(s) -> int | None:
    try:
        return int(s)
    except (TypeError, ValueError):
        return None


def _only(flags, allowed) -> bool:
    return all(f in allowed for f, _ in flags)


# ---- fold -------------------------------------------------------------------------------

def fold(text: str, argv: list) -> str | None:
    argv = [("-w" + a[1:]) if re.fullmatch(r"-\d+", a) else a for a in argv]    # fold -80
    flags, pos = parse_args(argv, {"-w", "--width"})
    if pos or not _only(flags, {"-w", "--width", "-s", "--spaces", "-b", "--bytes"}):
        return None
    d = dict(flags)
    width = _int(d.get("-w", d.get("--width", "80")))
    if width is None or width < 1:
        return None
    spaces = "-s" in d or "--spaces" in d
    if "\t" in text or "\b" in text or "\r" in text:
        return None                                  # column arithmetic for control chars: not modelled
    out = []
    for line in text.splitlines(keepends=True):
        body, nl = (line[:-1], "\n") if line.endswith("\n") else (line, "")
        rows = []
        while len(body) > width:
            cut = width
            if spaces:
                k = body[:width].rfind(" ")
                if k >= 0:
                    cut = k + 1
            rows.append(body[:cut])
            body = body[cut:]
        rows.append(body)
        out.append("\n".join(rows) + nl)
    return "".join(out)


# ---- column -----------------------------------------------------------------------------

def column(text: str, argv: list) -> str | None:
    flags, pos = parse_args(argv, {"-s", "-o", "--separator", "--output-separator"})
    d = dict(flags)
    if pos or not _only(flags, {"-t", "--table", "-s", "-o", "--separator", "--output-separator"}):
        return None
    if "-t" not in d and "--table" not in d:
        return None                                  # fill mode depends on the terminal width
    seps = d.get("-s", d.get("--separator"))
    osep = d.get("-o", d.get("--output-separator", "  "))
    rows = []
    for line in _lines(text):
        if not line.strip():
            continue                                 # empty lines are dropped by column -t
        if seps is None:
            cells = line.split()
        else:
            cells = re.split("[" + re.escape(seps) + "]", line)
            if any(c == "" for c in cells):
                return None                          # empty fields: util-linux and BSD column disagree
        rows.append(cells)
    ncols = max((len(r) for r in rows), default=0)
    widths = [max((len(r[i]) for r in rows if i < len(r)), default=0) for i in range(ncols)]
    out = []
    for r in rows:
        cells = [c.ljust(widths[i]) if i < len(r) - 1 else c for i, c in enumerate(r)]
        out.append(osep.join(cells))
    return _out(out)


# ---- fmt --------------------------------------------------------------------------------

def fmt(text: str, argv: list) -> str | None:
    """Only the trivially predictable case: unindented paragraphs that fit on one line."""
    argv = [("-w" + a[1:]) if re.fullmatch(r"-\d+", a) else a for a in argv]
    flags, pos = parse_args(argv, {"-w", "--width"})
    if pos or not _only(flags, {"-w", "--width"}):
        return None
    width = _int(dict(flags).get("-w", dict(flags).get("--width", "75")))
    if width is None or width < 2:
        return None
    goal = width * 93 // 100
    paras = re.split(r"\n[ \t]*\n", text.strip("\n"))
    if "\n\n\n" in text:
        return None
    out = []
    for p in paras:
        ls = p.split("\n")
        if any(l[:1] in (" ", "\t") for l in ls) or re.search(r"[.?!:][\"')\]]*(\n|\s{2}|$)", p) or "\t" in p:
            return None                              # indentation / sentence ends change the spacing rules
        joined = " ".join(w for l in ls for w in l.split())
        if len(joined) > goal or not joined:
            return None                              # needs real line breaking (cost-based in GNU fmt)
        out.append(joined)
    return "\n\n".join(out) + "\n"


# ---- expand / unexpand ------------------------------------------------------------------

def _tabstop(argv: list, extra: set) -> tuple | None:
    argv = [("-t" + a[1:]) if re.fullmatch(r"-\d+", a) else a for a in argv]
    flags, pos = parse_args(argv, {"-t", "--tabs"})
    if pos or not _only(flags, {"-t", "--tabs"} | extra):
        return None
    d = dict(flags)
    n = _int(d.get("-t", d.get("--tabs", "8")))
    if n is None or n < 1:
        return None
    return n, d


def expand(text: str, argv: list) -> str | None:
    spec = _tabstop(argv, set())
    if spec is None:
        return None
    n = spec[0]
    out = []
    for line in text.split("\n"):
        col, buf = 0, []
        for ch in line:
            if ch == "\t":
                k = n - col % n
                buf.append(" " * k)
                col += k
            elif ch in "\b\r":
                return None
            else:
                buf.append(ch)
                col += 1
        out.append("".join(buf))
    return "\n".join(out)


def unexpand(text: str, argv: list) -> str | None:
    spec = _tabstop(argv, {"-a", "--all", "--first-only"})
    if spec is None:
        return None
    n, d = spec
    allblanks = ("-a" in d or "--all" in d or "-t" in d or "--tabs" in d) and "--first-only" not in d
    out = []
    for line in text.split("\n"):
        if "\t" in line or "\b" in line or "\r" in line:
            return None
        res, col, i, leading = [], 0, 0, True
        while i < len(line):
            if line[i] == " ":
                j = i
                while j < len(line) and line[j] == " ":
                    j += 1
                end = col + (j - i)
                if allblanks or leading:
                    pos, seg = col, ""
                    while (pos // n + 1) * n <= end:
                        pos = (pos // n + 1) * n
                        seg += "\t"
                    seg += " " * (end - pos)
                    res.append(" " if (j - i == 1 and seg == "\t") else seg)   # GNU keeps a lone blank
                else:
                    res.append(" " * (j - i))
                col, i = end, j
            else:
                leading = False
                res.append(line[i])
                col += 1
                i += 1
        out.append("".join(res))
    return "\n".join(out)


# ---- rev / tac / nl ---------------------------------------------------------------------

def rev(text: str, argv: list) -> str | None:
    if argv:
        return None
    return "".join(l[::-1] + "\n" if nl else l[::-1]
                   for l, nl in ((x.rstrip("\n"), x.endswith("\n")) for x in text.splitlines(keepends=True)))


def tac(text: str, argv: list) -> str | None:
    if argv or (text and not text.endswith("\n")):
        return None
    return _out(reversed(_lines(text)))


def nl(text: str, argv: list) -> str | None:
    flags, pos = parse_args(argv, {"-b", "-n", "-w", "-s", "-v", "-i"})
    d = dict(flags)
    if pos or not _only(flags, {"-b", "-n", "-w", "-s", "-v", "-i"}):
        return None
    style, fmt_, width = d.get("-b", "t"), d.get("-n", "rn"), _int(d.get("-w", "6"))
    sep, start, inc = d.get("-s", "\t"), _int(d.get("-v", "1")), _int(d.get("-i", "1"))
    if style not in ("a", "t") or fmt_ not in ("rn", "ln", "rz") or None in (width, start, inc) or width < 1:
        return None
    lines = _lines(text)
    if style == "t" and any(not l for l in lines):
        return None                                  # how unnumbered blank lines are padded varies
    out, n = [], start
    for l in lines:
        num = str(n)
        s = num.ljust(width) if fmt_ == "ln" else (num.rjust(width, "0") if fmt_ == "rz" else num.rjust(width))
        out.append(s + sep + l)
        n += inc
    return _out(out)


# ---- sort -------------------------------------------------------------------------------

_NUM = re.compile(r"\s*([-+]?)(\d*)(?:\.(\d*))?")
_VER = re.compile(r"v?\d+(\.\d+)*")


def _num_key(s: str) -> Fraction:
    m = _NUM.match(s)
    if not m or not (m[2] or m[3]):
        return Fraction(0)
    v = Fraction(int(m[2] or 0)) + (Fraction(int(m[3]), 10 ** len(m[3])) if m[3] else 0)
    return -v if m[1] == "-" else v


def _lex_safe(items) -> bool:
    """C-locale and en_US collation agree only on digits plus letters of a single case."""
    s = "".join(items)
    return bool(re.fullmatch(r"[0-9a-z]*", s) or re.fullmatch(r"[0-9A-Z]*", s))


def _ver_key(s: str):
    return tuple(int(x) for x in s.lstrip("v").split("."))


def _fields(line: str, sep: str | None) -> list:
    if sep is None:
        return [m.group(0) for m in re.finditer(r"[ \t]*[^ \t]+", line)] or [""]
    return line.split(sep)


def _parse_key(spec: str):
    m = re.fullmatch(r"(\d+)(?:,(\d+))?([bnrfV]*)(?:,(\d+)([bnrfV]*))?", spec)
    if not m or m[1] == "0" or (m[4] and m[2]):
        return None
    start = int(m[1])
    end = int(m[2]) if m[2] else (int(m[4]) if m[4] else None)
    mods = (m[3] or "") + (m[5] or "")
    return start, end, mods


class _Unsure(Exception):
    pass


def sort(text: str, argv: list) -> str | None:
    argv = list(argv)
    flags, pos = parse_args(argv, {"-k", "-t", "--key", "--field-separator"})
    if pos or not _only(flags, {"-u", "-n", "-r", "-V", "-f", "-b", "-s", "-k", "-t", "--unique", "--numeric-sort",
                                "--reverse", "--version-sort", "--ignore-case", "--stable", "--key",
                                "--field-separator"}):
        return None
    names = {"--unique": "-u", "--numeric-sort": "-n", "--reverse": "-r", "--version-sort": "-V",
             "--ignore-case": "-f", "--stable": "-s", "--key": "-k", "--field-separator": "-t"}
    d = {}
    keys = []
    for f, v in flags:
        f = names.get(f, f)
        if f == "-k":
            k = _parse_key(v or "")
            if k is None:
                return None
            keys.append(k)
        else:
            d[f] = v
    sep = d.get("-t")
    if sep is not None and len(sep) != 1:
        return None
    lines = _lines(text)
    g_mods = "".join(m for m in "nrfVb" if "-" + m in d)
    if not keys:
        keys = [(1, None, "")]
        whole = True
    else:
        whole = False

    def key_text(line: str, k) -> str:
        start, end, _ = k
        if whole:
            return line
        fs = _fields(line, sep)
        seg = fs[start - 1:end if end else None]
        return (sep or "").join(seg) if sep else "".join(seg)

    mods_of = [(k[2] or g_mods) for k in keys]
    for line in lines:
        if "\x00" in line:
            return None
    for line in lines:
        for k, m in zip(keys, mods_of):
            if "V" in m and "n" not in m and not _VER.fullmatch(key_text(line, k).strip()):
                return None

    # key-local `r` flips only that key; the global -r flips the final result including the fallback
    def cmp(a: str, b: str) -> int:
        for k, m in zip(keys, mods_of):
            ta, tb = key_text(a, k), key_text(b, k)
            kmods = k[2] if k[2] else g_mods
            if "n" in kmods:
                x, y = _num_key(ta), _num_key(tb)
            elif "V" in kmods:
                x, y = _ver_key(ta.strip()), _ver_key(tb.strip())
            else:
                if "b" in kmods or sep is None:
                    ta, tb = ta.lstrip(), tb.lstrip()
                if "f" in kmods:
                    ta, tb = ta.lower(), tb.lower()
                x, y = ta, tb
                if x != y and not _lex_safe([x, y]):
                    raise _Unsure
            c = (x > y) - (x < y)
            if c:
                if "r" in kmods and k[2]:
                    c = -c
                return c
        if "-u" in d or "-s" in d:
            return 0
        if a != b and not _lex_safe([a, b]):
            raise _Unsure
        return (a > b) - (a < b)

    glob_rev = "-r" in d
    try:
        ordered = sorted(lines, key=functools.cmp_to_key(lambda a, b: -cmp(a, b) if glob_rev else cmp(a, b)))
    except _Unsure:
        return None
    if "-u" in d:
        res = []
        try:
            for l in ordered:
                if not res or cmp(res[-1], l) != 0:
                    res.append(l)
        except _Unsure:
            return None
        ordered = res
    return _out(ordered)


# ---- uniq / wc --------------------------------------------------------------------------

def uniq(text: str, argv: list) -> str | None:
    flags, pos = parse_args(argv, set())
    if pos or not _only(flags, {"-c", "-d", "-u", "-i"}):
        return None
    d = {f for f, _ in flags}
    if "-d" in d and "-u" in d:
        return "" if text is not None else None
    groups = []
    for l in _lines(text):
        k = l.lower() if "-i" in d else l
        if groups and groups[-1][0] == k:
            groups[-1][2] += 1
        else:
            groups.append([k, l, 1])
    out = []
    for _, l, n in groups:
        if "-d" in d and n < 2 or "-u" in d and n != 1:
            continue
        out.append(f"{n:7d} {l}" if "-c" in d else l)
    return _out(out)


def wc(text: str, argv: list, width: int = 7) -> str | None:
    flags, pos = parse_args(argv, set())
    if pos or not _only(flags, {"-l", "-w", "-c", "-m", "--lines", "--words", "--bytes", "--chars"}):
        return None
    alias = {"--lines": "-l", "--words": "-w", "--bytes": "-c", "--chars": "-m"}
    sel = {alias.get(f, f) for f, _ in flags}
    vals = {"-l": text.count("\n"), "-w": len(text.split()), "-m": len(text), "-c": len(text.encode())}
    order = [f for f in ("-l", "-w", "-m", "-c") if f in sel] or ["-l", "-w", "-c"]
    if len(order) == 1 and width == 7:
        return f"{vals[order[0]]}\n"                 # GNU: a single count from stdin is unpadded
    if width == 7:                                   # GNU: fields of width 7 separated by a blank
        return " ".join(str(vals[f]).rjust(7) for f in order) + "\n"
    return "".join(str(vals[f]).rjust(width) for f in order) + "\n"   # BSD/macOS: width 8


# ---- paste / join -----------------------------------------------------------------------

def _delims(s: str) -> list | None:
    out, i = [], 0
    while i < len(s):
        if s[i] == "\\" and i + 1 < len(s):
            m = {"t": "\t", "n": "\n", "\\": "\\", "0": ""}.get(s[i + 1])
            if m is None:
                return None
            out.append(m)
            i += 2
        else:
            out.append(s[i])
            i += 1
    return out or None


def paste(text: str, argv: list) -> str | None:
    flags, pos = parse_args(argv, {"-d", "--delimiters"})
    if not _only(flags, {"-d", "--delimiters", "-s", "--serial"}) or any(p != "-" for p in pos):
        return None
    d = dict(flags)
    delims = _delims(d.get("-d", d.get("--delimiters", "\t")))
    if delims is None:
        return None
    lines = _lines(text)
    if "-s" in d or "--serial" in d:
        if not lines:
            return ""
        s = lines[0]
        for i, l in enumerate(lines[1:]):
            s += delims[i % len(delims)] + l
        return s + "\n"
    n = max(len(pos), 1)
    out = []
    for i in range(0, len(lines), n):
        grp = lines[i:i + n]
        s = grp[0]
        for j, l in enumerate(grp[1:]):
            s += delims[j % len(delims)] + l
        s += delims[(len(grp) - 1) % len(delims)] * (n - len(grp)) if len(grp) < n else ""
        out.append(s)
    return _out(out)


def join(a: str, b: str, argv: list) -> str | None:
    """join of two known, already key-sorted texts (inner join on one field each)."""
    flags, pos = parse_args(argv, {"-1", "-2", "-t", "-j"})
    if pos or not _only(flags, {"-1", "-2", "-t", "-j"}):
        return None
    d = dict(flags)
    f1 = _int(d.get("-1", d.get("-j", "1")))
    f2 = _int(d.get("-2", d.get("-j", "1")))
    sep = d.get("-t")
    if None in (f1, f2) or min(f1, f2) < 1 or (sep is not None and len(sep) != 1):
        return None

    def parse(t, f):
        rows = []
        for l in _lines(t):
            cells = l.split(sep) if sep else l.split()
            if len(cells) < f:
                return None
            rows.append((cells[f - 1], cells[:f - 1] + cells[f:]))
        keys = [r[0] for r in rows]
        if keys != sorted(keys) or not _lex_safe(keys):
            return None
        return rows
    ra, rb = parse(a, f1), parse(b, f2)
    if ra is None or rb is None:
        return None
    joiner = sep if sep else " "
    out = []
    for k, rest in ra:
        for k2, rest2 in rb:
            if k == k2:
                out.append(joiner.join([k] + rest + rest2))
    return _out(out)


# ---- encoders / hashes ------------------------------------------------------------------

def base64_(text: str, argv: list) -> str | None:
    flags, pos = parse_args(argv, {"-w", "--wrap"})
    if pos or not _only(flags, {"-d", "-D", "--decode", "-w", "--wrap"}):
        return None
    d = dict(flags)
    if any(k in d for k in ("-d", "-D", "--decode")):
        try:
            raw = base64.b64decode("".join(text.split()), validate=True)
            return raw.decode()
        except (binascii.Error, UnicodeDecodeError, ValueError):
            return None
    wrap = _int(d.get("-w", d.get("--wrap", "76")))
    if wrap is None or wrap < 0:
        return None
    enc = base64.b64encode(text.encode()).decode()
    if wrap == 0 or not enc:
        return enc                                   # -w0: no trailing newline
    return _out(enc[i:i + wrap] for i in range(0, len(enc), wrap))


_HASHES = {"md5sum": "md5", "sha1sum": "sha1", "sha224sum": "sha224", "sha256sum": "sha256",
           "sha384sum": "sha384", "sha512sum": "sha512", "b2sum": "blake2b"}


def hashsum(name: str, text: str, argv: list) -> str | None:
    flags, pos = parse_args(argv, set())
    if (pos and pos != ["-"]) or not _only(flags, {"-b", "-t", "--binary", "--text", "--tag"}):
        return None
    if any(f == "--tag" for f, _ in flags):
        return None
    return f"{hashlib.new(_HASHES[name], text.encode()).hexdigest()}  -\n"


# ---- hexdumps (only the plain, predictable forms) ---------------------------------------

def xxd(text: str, argv: list) -> str | None:
    flags, pos = parse_args(argv, set())
    d = {f for f, _ in flags}
    if pos or not d <= {"-p", "-ps", "-plain", "-r", "-u"}:
        return None
    if "-p" not in d and "-ps" not in d and "-plain" not in d:
        return None
    if "-r" in d:
        try:
            return bytes.fromhex("".join(text.split())).decode()
        except (ValueError, UnicodeDecodeError):
            return None
    h = text.encode().hex()
    if "-u" in d:
        h = h.upper()
    return _out(h[i:i + 60] for i in range(0, len(h), 60))


def od(text: str, argv: list) -> str | None:
    """Only `od -An -tx1` (optionally -v): offset-less hex bytes, 16 per line."""
    toks = []
    for a in argv:
        toks += [a] if not a.startswith("-t") or len(a) == 2 else ["-t", a[2:]]
    if sorted(t for t in toks if t != "-v") not in (sorted(["-An", "-t", "x1"]), sorted(["-A", "n", "-t", "x1"])):
        return None
    raw = text.encode()
    return _out(" " + " ".join(f"{b:02x}" for b in raw[i:i + 16]) for i in range(0, len(raw), 16))


# ---- printf -----------------------------------------------------------------------------

_PF = re.compile(r"%([-+ 0#]*)(\d*)(?:\.(\d+))?([sdibxXocu%])")
_ESC = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", "a": "\a", "b": "\b", "f": "\f", "v": "\v", '"': '"', "'": "'"}


def unescape(s: str, *, percent_b: bool = False) -> str | None:
    out, i = [], 0
    while i < len(s):
        c = s[i]
        if c != "\\" or i + 1 >= len(s):
            out.append(c)
            i += 1
            continue
        n = s[i + 1]
        if n in _ESC:
            out.append(_ESC[n])
            i += 2
        elif n in "01234567":
            # %b accepts a leading zero followed by up to three octal digits.
            if percent_b and n == "0" and i + 2 < len(s) and s[i + 2] in "01234567":
                i += 1
            m = re.match(r"[0-7]{1,3}", s[i + 1:i + 4])
            out.append(chr(int(m[0], 8)))
            i += 1 + len(m[0])
        elif n in "xuU":
            digits = {"x": 2, "u": 4, "U": 8}[n]
            m = re.match(r"[0-9a-fA-F]+", s[i + 2:i + 2 + digits])
            if not m:
                return None
            cp = int(m[0], 16)
            if cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF:
                return None
            out.append(chr(cp))
            i += 2 + len(m[0])
        elif n == "c":
            return "".join(out) + "\0STOP"
        else:
            return None
    return "".join(out)


def printf(fmt_: str, vals: list) -> str | None:
    """POSIX printf: %s %b %d %i %u %x %X %o %c %% with flags/width/precision; format reused for extra args."""
    specs = [m for m in _PF.finditer(fmt_) if m[4] != "%"]
    stray = _PF.sub("", fmt_)
    if "%" in stray:
        return None                                  # unsupported conversion (%f, %*d, ...)
    out, idx = [], 0
    while True:
        pos = 0
        for m in _PF.finditer(fmt_):
            out.append(_unesc_fmt(fmt_[pos:m.start()]))
            pos = m.end()
            if out[-1] is None:
                return None
            if m[4] == "%":
                out.append("%")
                continue
            arg = vals[idx] if idx < len(vals) else None
            idx += 1
            s = _conv(m, arg)
            if s is None:
                return None
            out.append(s)
        tail = _unesc_fmt(fmt_[pos:])
        if tail is None:
            return None
        out.append(tail)
        if not specs or idx >= len(vals):
            break
    res = "".join(out)
    return res.split("\0STOP")[0] if "\0STOP" in res else res


def _unesc_fmt(s: str) -> str | None:
    return unescape(s)


def _conv(m, arg) -> str | None:
    flags, width, prec, conv = m[1], m[2], m[3], m[4]
    if conv == "s":
        s = arg if arg is not None else ""
        s = s[:int(prec)] if prec else s
    elif conv == "b":
        s = unescape(arg or "", percent_b=True)
        if s is None:
            return None
    elif conv == "c":
        s = (arg or "")[:1]
    else:
        if arg is None:
            n = 0
        else:
            try:
                n = int(arg, 0) if re.fullmatch(r"[-+]?(0[xX][0-9a-fA-F]+|\d+)", arg) else None
                if n is None and arg[:1] in "'\"" and len(arg) == 2:
                    n = ord(arg[1])
                if n is None:
                    return None
            except ValueError:
                return None
        if conv in "di":
            s = f"{n:+d}" if "+" in flags else (f" {n}" if " " in flags and n >= 0 else str(n))
        elif conv == "u":
            s = str(n & (2 ** 64 - 1))
        else:
            n &= 2 ** 64 - 1
            s = format(n, {"x": "x", "X": "X", "o": "o"}[conv])
            if "#" in flags and n:
                s = {"x": "0x", "X": "0X", "o": "0"}[conv] + s
    if width:
        if len(width) > 7 or int(width) > 1_048_576:
            return None  # don't allocate an arbitrary field width from untrusted text
        w = int(width)
        if "-" in flags:
            s = s.ljust(w)
        elif "0" in flags and conv in "diuxXo":
            sign = s[0] if s[:1] in "+- " else ""
            s = sign + s[len(sign):].rjust(w - len(sign), "0")
        else:
            s = s.rjust(w)
    return s


# ---- seq / expr -------------------------------------------------------------------------

def seq(argv: list) -> str | None:
    sep, equal, pos, i = "\n", False, [], 0
    while i < len(argv):                              # by hand: `-1` is an operand here, not a flag
        a = argv[i]
        i += 1
        if a in ("-s", "--separator") and i < len(argv):
            sep, i = argv[i], i + 1
        elif a.startswith("-s") and len(a) > 2:
            sep = a[2:]
        elif a.startswith("--separator="):
            sep = a.split("=", 1)[1]
        elif a in ("-w", "--equal-width"):
            equal = True
        elif re.fullmatch(r"[-+]?\d+", a):
            pos.append(a)
        else:
            return None
    nums = [_int(p) for p in pos]
    if not 1 <= len(nums) <= 3 or None in nums:
        return None
    first, inc, last = (1, 1, nums[0]) if len(nums) == 1 else ((nums[0], 1, nums[1]) if len(nums) == 2 else tuple(nums))
    if inc == 0 or abs(last - first) // abs(inc) > 10000:
        return None
    vals = list(range(first, last + (1 if inc > 0 else -1), inc))
    strs = [str(v) for v in vals]
    if equal:
        w = max((len(s) for s in strs), default=0)
        strs = [s.zfill(w) if not s.startswith("-") else "-" + s[1:].zfill(w - 1) for s in strs]
    return sep.join(strs) + "\n" if strs else ""


def expr(argv: list) -> tuple | None:
    """-> (stdout, exit status) for the arithmetic / comparison / length / substr forms; else None."""
    toks = list(argv)
    pos = [0]

    class Bad(Exception):
        pass

    def peek():
        return toks[pos[0]] if pos[0] < len(toks) else None

    def take():
        t = peek()
        pos[0] += 1
        return t

    def is_int(v):
        return isinstance(v, str) and re.fullmatch(r"-?\d+", v) is not None

    def cmpv(a, b, op):
        x, y = (int(a), int(b)) if is_int(a) and is_int(b) else (a, b)
        return {"=": x == y, "==": x == y, "!=": x != y, "<": x < y, ">": x > y, "<=": x <= y, ">=": x >= y}[op]

    def truthy(v):
        return v not in ("", "0")

    def p_or():
        v = p_and()
        while peek() == "|":
            take()
            w = p_and()
            v = v if truthy(v) else (w if truthy(w) else "0")
        return v

    def p_and():
        v = p_cmp()
        while peek() == "&":
            take()
            w = p_cmp()
            v = v if truthy(v) and truthy(w) else "0"
        return v

    def p_cmp():
        v = p_add()
        while peek() in ("=", "==", "!=", "<", ">", "<=", ">="):
            op = take()
            v = "1" if cmpv(v, p_add(), op) else "0"
        return v

    def p_add():
        v = p_mul()
        while peek() in ("+", "-"):
            op = take()
            w = p_mul()
            if not (is_int(v) and is_int(w)):
                raise Bad
            v = str(int(v) + int(w) if op == "+" else int(v) - int(w))
        return v

    def p_mul():
        v = p_atom()
        while peek() in ("*", "/", "%"):
            op = take()
            w = p_atom()
            if not (is_int(v) and is_int(w)):
                raise Bad
            a, b = int(v), int(w)
            if op != "*" and b == 0:
                raise Bad
            q = abs(a) // abs(b) * (1 if (a < 0) == (b < 0) else -1) if op != "*" else 0
            v = str(a * b if op == "*" else (q if op == "/" else a - q * b))
        return v

    def p_atom():
        t = take()
        if t is None:
            raise Bad
        if t == "(":
            v = p_or()
            if take() != ")":
                raise Bad
            return v
        if t == "length":
            return str(len(take() or ""))
        if t == "substr":
            s, p, n = take(), take(), take()
            if s is None or not (is_int(p) and is_int(n)):
                raise Bad
            p, n = int(p), int(n)
            return "" if p < 1 or n < 1 else s[p - 1:p - 1 + n]
        if t in (":", "match", "index", "+") or peek() == ":":
            raise Bad                                # regex match / quoted tokens: not modelled
        return t

    try:
        v = p_or()
        if pos[0] != len(toks):
            return None
    except Bad:
        return None
    return v + "\n", (0 if truthy(v) else 1)
