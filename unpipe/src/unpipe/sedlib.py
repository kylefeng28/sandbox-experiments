"""A small, pure sed engine (no files, no processes) used two ways:

* to evaluate `... | sed 's/a/b/'` on text the analyzer already knows, and
* by the executor to apply `sed -i` edits natively (`EditFile` action).

Supported: -n -E/-r -e, addresses (N, $, /re/, N,M, /re/,/re/, !), and the commands
s (flags g p i I N), y, d, p, q, =. Commands that can run programs or touch other
files (w W r R e F, s///w, s///e) raise SedDangerous; everything else we don't model
(hold space, a/i/c, blocks, N/D/P...) raises SedError.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field


class SedError(Exception):
    """Valid sed we don't model."""


class SedDangerous(SedError):
    """sed that can execute commands or write other files."""


@dataclass
class Addr:
    kind: str                   # line | last | re
    n: int = 0
    rx: re.Pattern | None = None


@dataclass
class SCmd:
    name: str
    a1: Addr | None = None
    a2: Addr | None = None
    neg: bool = False
    rx: re.Pattern | None = None
    repl: list = field(default_factory=list)    # parts: str | int (group number, 0 = whole match)
    g: bool = False
    p: bool = False
    nth: int = 1
    ysrc: str = ""
    ydst: str = ""


_CLASSES = {"alpha": "a-zA-Z", "digit": "0-9", "alnum": "a-zA-Z0-9", "upper": "A-Z", "lower": "a-z",
            "space": r"\s", "blank": r" \t", "punct": r"!-/:-@\[-`{-~", "xdigit": "0-9a-fA-F"}


def translate(rx: str, ext: bool) -> str:
    """POSIX BRE/ERE -> Python regex."""
    out: list[str] = []
    i, n = 0, len(rx)
    while i < n:
        c = rx[i]
        if c == "\\" and i + 1 < n:
            d = rx[i + 1]
            i += 2
            if d in "(){}|+?":
                out.append("\\" + d if ext else d)          # BRE: \( is a group, ERE: \( is a literal
            elif d in "<>":
                out.append(r"\b")
            elif d == "n":
                out.append("\n")
            elif d == "t":
                out.append("\t")
            elif d.isdigit() or d in "wWsSbB":
                out.append("\\" + d)
            else:
                out.append(re.escape(d))
            continue
        if c == "[":
            j = i + 1
            if j < n and rx[j] == "^":
                j += 1
            if j < n and rx[j] == "]":
                j += 1
            while j < n and rx[j] != "]":
                if rx[j] == "[" and j + 1 < n and rx[j + 1] == ":":
                    k = rx.find(":]", j + 2)
                    j = k + 2 if k > 0 else j + 1
                else:
                    j += 1
            if j >= n:
                raise SedError("unterminated [ in regex")
            body = rx[i + 1:j]
            neg = body.startswith("^")
            body = body[1:] if neg else body
            body = re.sub(r"\[:(\w+):\]", lambda m: _CLASSES.get(m[1], ""), body)
            body = body.replace("\\", "\\\\").replace("[", r"\[")
            if body.startswith("]"):
                body = "\\" + body
            out.append("[" + ("^" if neg else "") + body + "]")
            i = j + 1
            continue
        if c in "(){}|+?":
            out.append(c if ext else "\\" + c)
        elif c == "*" and not ext and (not out or out[-1] in ("(", "|", "^")):
            out.append("\\*")
        elif c == "^":
            out.append("^" if (ext or not out or out[-1] in ("(", "|")) else "\\^")
        elif c == "$":
            out.append("$" if (ext or i == n - 1 or rx[i + 1:i + 3] in ("\\)", "\\|")) else "\\$")
        else:
            out.append(c)
        i += 1
    return "".join(out)


def _compile(rx: str, ext: bool, icase: bool = False) -> re.Pattern:
    try:
        return re.compile(translate(rx, ext), re.I if icase else 0)
    except re.error as e:
        raise SedError(f"bad regex {rx!r}: {e}") from None


def _replacement(raw: str) -> list:
    parts: list = []
    buf: list[str] = []
    i = 0
    while i < len(raw):
        c = raw[i]
        if c == "\\" and i + 1 < len(raw):
            d = raw[i + 1]
            i += 2
            if d.isdigit():
                if buf:
                    parts.append("".join(buf)); buf = []
                parts.append(int(d))
            elif d == "n":
                buf.append("\n")
            elif d == "t":
                buf.append("\t")
            elif d in "ULulE":
                raise SedError("case-conversion escapes in replacement are not modelled")
            else:
                buf.append(d)               # \& \\ \/ ...
            continue
        if c == "&":
            if buf:
                parts.append("".join(buf)); buf = []
            parts.append(0)
        else:
            buf.append(c)
        i += 1
    if buf:
        parts.append("".join(buf))
    return parts


def _read_delimited(s: str, i: int, delim: str, regex: bool) -> tuple[str, int]:
    out, n = [], len(s)
    while i < n:
        c = s[i]
        if c == "\\" and i + 1 < n:
            if s[i + 1] == delim:
                out.append(delim if not (regex and delim in "|+?(){}.*^$[]") else "\\" + delim)
            else:
                out.append(c + s[i + 1])
            i += 2
            continue
        if regex and c == "[":                      # delimiter inside [...] doesn't terminate
            j = i + 1
            if j < n and s[j] == "^":
                j += 1
            if j < n and s[j] == "]":
                j += 1
            while j < n and s[j] != "]":
                j += 1
            out.append(s[i:j + 1])
            i = j + 1
            continue
        if c == delim:
            return "".join(out), i + 1
        out.append(c)
        i += 1
    raise SedError("unterminated s/y expression")


def parse(script: str, ext: bool = False) -> list[SCmd]:
    s, n, i = script, len(script), 0
    cmds: list[SCmd] = []

    def ws():
        nonlocal i
        while i < n and s[i] in " \t":
            i += 1

    def addr() -> Addr | None:
        nonlocal i
        ws()
        if i >= n:
            return None
        if s[i].isdigit():
            j = i
            while j < n and s[j].isdigit():
                j += 1
            a = Addr("line", int(s[i:j]))
            i = j
            return a
        if s[i] == "$":
            i += 1
            return Addr("last")
        if s[i] == "/" or (s[i] == "\\" and i + 1 < n):
            d = "/"
            if s[i] == "\\":
                d = s[i + 1]
                i += 1
            body, i = _read_delimited(s, i + 1, d, True)
            icase = i < n and s[i] == "I"
            i += 1 if icase else 0
            return Addr("re", rx=_compile(body, ext, icase))
        return None

    while True:
        while i < n and s[i] in " \t\n;":
            i += 1
        if i >= n:
            break
        a1 = addr()
        a2 = None
        if a1 is not None:
            ws()
            if i < n and s[i] == ",":
                i += 1
                a2 = addr()
                if a2 is None:
                    raise SedError("unsupported address form")
        ws()
        neg = False
        while i < n and s[i] == "!":
            neg, i = True, i + 1
            ws()
        if i >= n:
            raise SedError("missing command")
        c, i = s[i], i + 1
        cmd = SCmd(c, a1, a2, neg)
        if c == "s":
            if i >= n:
                raise SedError("bad s command")
            d = s[i]
            body, i = _read_delimited(s, i + 1, d, True)
            repl, i = _read_delimited(s, i, d, False)
            flags = ""
            while i < n and s[i] not in " \t\n;}":
                flags += s[i]
                i += 1
            icase = False
            num = ""
            for f in flags:
                if f == "g":
                    cmd.g = True
                elif f == "p":
                    cmd.p = True
                elif f in "iI":
                    icase = True
                elif f.isdigit():
                    num += f
                elif f in "we":
                    raise SedDangerous("s///w and s///e write files / run commands")
                else:
                    raise SedError(f"unsupported s flag {f!r}")
            cmd.nth = int(num) if num else 1
            cmd.rx = _compile(body, ext, icase)
            cmd.repl = _replacement(repl)
        elif c == "y":
            d = s[i]
            src, i = _read_delimited(s, i + 1, d, False)
            dst, i = _read_delimited(s, i, d, False)
            src, dst = src.replace("\\n", "\n").replace("\\\\", "\\"), dst.replace("\\n", "\n").replace("\\\\", "\\")
            if len(src) != len(dst):
                raise SedError("y strings differ in length")
            cmd.ysrc, cmd.ydst = src, dst
        elif c in "dpq=":
            if c == "q":
                while i < n and s[i] in " \t0123456789":
                    i += 1                      # optional exit code
        elif c in "wWreRF":
            raise SedDangerous(f"sed command {c!r} writes files or runs commands")
        else:
            raise SedError(f"sed command {c!r} is not modelled")
        ws()
        if i < n and s[i] not in ";\n":
            raise SedError(f"unexpected {s[i]!r} after command")
        cmds.append(cmd)
    return cmds


def _matches(addr: Addr, ln: int, total: int, line: str) -> bool:
    if addr.kind == "line":
        return ln == addr.n
    if addr.kind == "last":
        return ln == total
    return addr.rx.search(line) is not None


def _expand(parts: list, m: re.Match) -> str:
    return "".join(p if isinstance(p, str) else (m.group(p) or "") if p <= (m.re.groups) else "" for p in parts)


def _subst(cmd: SCmd, ps: str) -> tuple[str, bool]:
    res, pos, count, did = [], 0, 0, False
    for m in cmd.rx.finditer(ps):
        count += 1
        if count < cmd.nth:
            continue
        if count > cmd.nth and not cmd.g:
            break
        res.append(ps[pos:m.start()])
        res.append(_expand(cmd.repl, m))
        pos, did = m.end(), True
        if not cmd.g:
            break
    res.append(ps[pos:])
    return "".join(res), did


def run(cmds: list[SCmd], text: str, quiet: bool = False) -> str:
    if text == "":
        return ""
    ends_nl = text.endswith("\n")
    lines = text.split("\n")
    if ends_nl:
        lines.pop()
    total, out, active = len(lines), [], {}
    stop = False
    for ln, line in enumerate(lines, 1):
        ps, deleted = line, False
        for idx, cmd in enumerate(cmds):
            if cmd.a1 is None:
                sel = True
            elif cmd.a2 is None:
                sel = _matches(cmd.a1, ln, total, ps)
            elif active.get(idx):
                a2 = cmd.a2
                if a2.kind == "line":
                    ends = ln >= a2.n
                elif a2.kind == "last":
                    ends = ln == total
                else:
                    ends = a2.rx.search(ps) is not None
                if ends:
                    active[idx] = False
                sel = True
            elif _matches(cmd.a1, ln, total, ps):
                sel = True
                active[idx] = (cmd.a2.n > ln) if cmd.a2.kind == "line" else (ln < total if cmd.a2.kind == "last" else True)
            else:
                sel = False
            if sel == cmd.neg:
                continue
            if cmd.name == "s":
                ps, did = _subst(cmd, ps)
                if did and cmd.p:
                    out.append(ps)
            elif cmd.name == "y":
                ps = ps.translate({ord(a): b for a, b in zip(cmd.ysrc, cmd.ydst)})
            elif cmd.name == "d":
                deleted = True
                break
            elif cmd.name == "p":
                out.append(ps)
            elif cmd.name == "=":
                out.append(str(ln))
            elif cmd.name == "q":
                stop = True
                break
        if not deleted and not quiet:
            out.append(ps)
        if stop:
            break
    return "\n".join(out) + ("\n" if out and (ends_nl or stop) else "")


def apply(script: str, text: str, *, extended: bool = False, quiet: bool = False) -> str:
    return run(parse(script, extended), text, quiet)
