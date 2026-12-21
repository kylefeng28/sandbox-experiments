"""Scan the *raw* script text for characters that make what you read differ from what runs ("Trojan Source",
CVE-2021-42574, and its invisible/lookalike cousins). Pure function, no parsing, so it also works on scripts that
don't parse.

Severity:
    critical  BIDI controls, zero-width / other format (Cf) characters, line/paragraph separators, C0/C1 control
              characters (NUL, ESC = ANSI sequences, ...), unassigned/private/surrogate code points. Anywhere,
              including comments and string literals.
    high      printable non-ASCII in a command name, URL, path or variable name (homoglyph territory), non-ASCII
              spaces in code, a bare carriage return.
    medium    non-ASCII spaces in prose; a quoted word mixing ASCII letters with Cyrillic/Greek/... letters;
              a byte order mark at the very start of the file.
    low       visible printable non-ASCII (accents, emoji, ...) in a comment or in string text.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

CRITICAL, HIGH, MEDIUM, LOW = "critical", "high", "medium", "low"
ORDER = {LOW: 0, MEDIUM: 1, HIGH: 2, CRITICAL: 3}

_SHORT = {  # abbreviations used in the escaped rendering
    0x202A: "LRE", 0x202B: "RLE", 0x202C: "PDF", 0x202D: "LRO", 0x202E: "RLO",
    0x2066: "LRI", 0x2067: "RLI", 0x2068: "FSI", 0x2069: "PDI",
    0x200E: "LRM", 0x200F: "RLM", 0x061C: "ALM",
    0x200B: "ZWSP", 0x200C: "ZWNJ", 0x200D: "ZWJ", 0x2060: "WJ", 0xFEFF: "BOM/ZWNBSP",
    0x00AD: "SHY", 0x00A0: "NBSP", 0x2028: "LS", 0x2029: "PS", 0x1B: "ESC", 0x00: "NUL", 0x7F: "DEL",
    0x0D: "CR",
}
_EXTRA_NAMES = {0x1B: "ESCAPE", 0x7F: "DELETE", 0x00: "NULL"}


def codepoint_name(ch: str) -> str:
    return unicodedata.name(ch, "") or _EXTRA_NAMES.get(ord(ch)) or f"<{unicodedata.category(ch)}>"


def escape_char(ch: str) -> str:
    cp = ord(ch)
    return f"<U+{cp:04X}{' ' + _SHORT[cp] if cp in _SHORT else ''}>"


def escape_text(s: str) -> str:
    """Visible rendering: everything that isn't printable ASCII (or tab) becomes <U+XXXX NAME>."""
    return "".join(c if (0x20 <= ord(c) < 0x7F or c == "\t") else escape_char(c) for c in s)


@dataclass
class Finding:
    line: int
    col: int                 # 1-based, in characters
    char: str
    severity: str
    context: str             # comment | string | code | heredoc | file-start | whitespace
    reason: str
    excerpt: str             # the surrounding line, escaped

    @property
    def codepoint(self) -> str:
        return f"U+{ord(self.char):04X}"

    @property
    def name(self) -> str:
        return codepoint_name(self.char)

    def describe(self) -> str:
        return (f"{self.line}:{self.col} {self.codepoint} {self.name} ({self.reason}; in {self.context})"
                f"  | {self.excerpt}")

    def to_dict(self) -> dict:
        return {"line": self.line, "col": self.col, "codepoint": self.codepoint, "name": self.name,
                "severity": self.severity, "context": self.context, "reason": self.reason, "excerpt": self.excerpt}


_HEREDOC = re.compile(r"<<(-?)\s*(?:'([^']*)'|\"([^\"]*)\"|\\?([A-Za-z_][\w]*))")


def _script_of(ch: str) -> str:
    n = unicodedata.name(ch, "")
    return n.split(" ", 1)[0] if n else "?"


def _excerpt(line: str, col0: int, width: int = 60) -> str:
    lo, hi = max(0, col0 - width), min(len(line), col0 + width)
    return ("..." if lo else "") + escape_text(line[lo:hi]) + ("..." if hi < len(line) else "")


def _word_at(line: str, i: int) -> str:
    a = i
    while a > 0 and not line[a - 1].isspace():
        a -= 1
    b = i
    while b < len(line) and not line[b].isspace():
        b += 1
    return line[a:b]


def _classify(ch: str, line: str, i: int, context: str, lineno: int) -> tuple[str, str] | None:
    """(severity, reason) for one non-ASCII/control character, or None if harmless."""
    cp, cat = ord(ch), unicodedata.category(ch)
    if ch in "\t\n":
        return None
    if cp < 0x80 and cp >= 0x20 and cp != 0x7F:
        return None
    if ch == "\r":
        return HIGH, "bare carriage return can overwrite what the terminal shows"
    if cat == "Cf" or cp in (0x2028, 0x2029):
        if cp in (0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069, 0x200E, 0x200F, 0x061C):
            return CRITICAL, "bidirectional control: reorders how the text is displayed (Trojan Source)"
        if cp in (0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF):
            return CRITICAL, "zero-width character: invisible"
        return CRITICAL, "invisible format character"
    if cat in ("Cc", "Co", "Cn", "Cs"):
        why = "ANSI/terminal escape" if cp == 0x1B else "control character" if cat == "Cc" else "unassigned/private code point"
        return CRITICAL, why
    if cat in ("Zs",):
        return (HIGH, "non-ASCII space in code") if context == "code" else (MEDIUM, "non-ASCII space")
    if cat in ("Zl", "Zp"):
        return CRITICAL, "line/paragraph separator"
    # visible printable non-ASCII
    if context in ("comment", "heredoc"):
        return LOW, "non-ASCII text"
    word = _word_at(line, i)
    if context == "code":
        return HIGH, "non-ASCII in a command, path, URL or variable name (possible homoglyph)"
    # inside a quoted string
    if "://" in word or word.startswith(("/", "~", "$", "./")) or "/" in word:
        return HIGH, "non-ASCII inside a URL or path (possible homoglyph)"
    letters = [c for c in word if c.isalpha()]
    if any(c.isascii() for c in letters) and any(_script_of(c) in ("CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE") for c in letters):
        return MEDIUM, "word mixes Latin letters with Cyrillic/Greek lookalikes"
    return LOW, "non-ASCII text"


def scan(text: str, max_findings: int = 500) -> list[Finding]:
    """All suspicious characters in `text`, in order. A leading BOM is only a note; anywhere else it is critical."""
    out: list[Finding] = []
    quote: str | None = None          # carried across lines: ' or "
    heredoc: tuple[str, bool] | None = None   # (delimiter, indent-tabs-stripped)
    pending: list[tuple[str, bool]] = []
    lines = text.split("\n")
    for ln, raw in enumerate(lines, 1):
        line = raw[:-1] if raw.endswith("\r") and ln < len(lines) else raw     # CRLF line endings are not suspicious
        if heredoc:
            body = line.lstrip("\t") if heredoc[1] else line
            if body == heredoc[0]:
                heredoc = pending.pop(0) if pending else None
            ctxs = ["heredoc"] * len(line)
        else:
            ctxs = []
            in_comment = False
            prev = " "
            for i, c in enumerate(line):
                if in_comment:
                    ctxs.append("comment")
                elif quote:
                    ctxs.append("string")
                    if c == "\\" and quote == '"':
                        prev = c
                        continue
                    if c == quote and prev != "\\":
                        quote = None
                else:
                    if c == "#" and (prev.isspace() or prev in ";&|(" or i == 0):
                        in_comment = True
                        ctxs.append("comment")
                    elif c in "'\"" and prev != "\\":
                        quote = c
                        ctxs.append("string")
                    else:
                        ctxs.append("code")
                prev = c
            if not in_comment:
                for m in _HEREDOC.finditer(line):
                    if not m.group(0).startswith("<<<"):
                        d = (m.group(2) or m.group(3) or m.group(4), m.group(1) == "-")
                        if heredoc is None:
                            heredoc = d
                        else:
                            pending.append(d)
        for i, c in enumerate(raw):
            if ord(c) < 0x80 and c not in "\r\x00" and not (ord(c) < 0x20 and c not in "\t\n") and ord(c) != 0x7F:
                continue
            if c == "\r" and i == len(raw) - 1 and ln < len(lines):
                continue              # CRLF
            ctx = ctxs[i] if i < len(ctxs) else "code"
            if ln == 1 and i == 0 and c == "\ufeff":
                v = (MEDIUM, "byte order mark at the start of the file (breaks the #! line)")
                ctx = "file-start"
            else:
                v = _classify(c, line, i, ctx, ln)
            if v:
                out.append(Finding(ln, i + 1, c, v[0], ctx, v[1], _excerpt(raw, i)))
                if len(out) >= max_findings:
                    return out
    return out


def worst(findings: list[Finding]) -> str | None:
    return max((f.severity for f in findings), key=ORDER.get, default=None)
