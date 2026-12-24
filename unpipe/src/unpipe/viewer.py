"""Show a diff or a script in a pager (like `yay`/`yaourt` do for PKGBUILDs), with ANSI colors."""

from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
import sys

from .textscan import escape_text

RESET = "\033[0m"
BOLD, DIM = "\033[1m", "\033[2m"
RED, GREEN, YELLOW, BLUE, MAGENTA, CYAN = ("\033[31m", "\033[32m", "\033[33m", "\033[34m", "\033[35m", "\033[36m")


def safe_text(text: str) -> str:
    """Make script/diff text safe to put on a terminal: every hidden, BIDI, control (ESC, CR, ...) or non-ASCII
    character becomes a visible <U+XXXX NAME>; newlines and tabs are kept. Run this BEFORE adding our own colors."""
    return "\n".join(escape_text(line) for line in text.split("\n"))


def use_color(stream=None) -> bool:
    stream = stream or sys.stdout
    return stream.isatty() and "NO_COLOR" not in os.environ and os.environ.get("TERM") != "dumb"


def color_diff(diff: str) -> str:
    out = []
    for line in diff.splitlines():
        if line.startswith(("--- ", "+++ ")):
            out.append(f"{BOLD}{line}{RESET}")
        elif line.startswith("@@"):
            out.append(f"{CYAN}{line}{RESET}")
        elif line.startswith("+"):
            out.append(f"{GREEN}{line}{RESET}")
        elif line.startswith("-"):
            out.append(f"{RED}{line}{RESET}")
        else:
            out.append(line)
    return "\n".join(out) + "\n"


_TOKEN = re.compile(r"""
    (?P<comment>(?:^|(?<=[\s;|&(]))\#[^\n]*)
  | (?P<sq>'[^']*')
  | (?P<dq>"(?:\\.|[^"\\])*")
  | (?P<var>\$(?:\{[^}\n]*\}|\([^()\n]*\)|[A-Za-z_]\w*|[0-9@\#?$!*-]))
  | (?P<kw>\b(?:if|then|else|elif|fi|for|while|until|do|done|case|esac|in|function|return|exit|local|export|readonly|set|unset|shift|trap)\b)
""", re.VERBOSE | re.MULTILINE)
_STYLE = {"comment": DIM + CYAN, "sq": GREEN, "dq": GREEN, "var": YELLOW, "kw": BOLD + MAGENTA}


def highlight_script(text: str) -> str:
    """Small shell highlighter: comments, quoted strings, variables, keywords. Stripping the escapes gives `text` back."""
    out, pos = [], 0
    for m in _TOKEN.finditer(text):
        out.append(text[pos:m.start()])
        out.append(f"{_STYLE[m.lastgroup]}{m.group()}{RESET}")
        pos = m.end()
    out.append(text[pos:])
    s = "".join(out)
    return s if s.endswith("\n") else s + "\n"


def pager_command() -> list[str]:
    spec = os.environ.get("UNPIPE_PAGER") or os.environ.get("PAGER")
    if spec:
        try:
            argv = shlex.split(spec)
        except ValueError:
            argv = []
        if argv:
            return argv
    return ["less"]


def page(text: str) -> None:
    """Send `text` (already colored) to the pager; print it directly if there is no pager. Never raises."""
    argv = pager_command()
    if shutil.which(argv[0]) is None:
        sys.stdout.write(text)
        sys.stdout.flush()
        return
    env = dict(os.environ)
    if os.path.basename(argv[0]) == "less":
        env.setdefault("LESS", "FRX")       # colors, quit if it fits on one screen, leave the text on screen
    try:
        p = subprocess.Popen(argv, stdin=subprocess.PIPE, env=env)
        try:
            p.communicate(text.encode("utf-8", "replace"))
        except BrokenPipeError:             # the user quit the pager early
            pass
        except KeyboardInterrupt:
            p.terminate()
            p.wait()
    except OSError:
        sys.stdout.write(text)
        sys.stdout.flush()


def show(text: str, kind: str) -> None:
    """Display a 'diff' or 'script': colored and paged on a terminal, plain otherwise."""
    text = safe_text(text)
    if not sys.stdout.isatty():
        sys.stdout.write(text if text.endswith("\n") else text + "\n")
        return
    if use_color():
        text = color_diff(text) if kind == "diff" else highlight_script(text)
    page(text)
