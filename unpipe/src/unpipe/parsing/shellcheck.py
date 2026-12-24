"""shellcheck as a *linter*, not a parser (it has no AST output).

Used as an independent opinion on syntax: if shellcheck reports a parse error (SC1xxx at error level) for a script our
parser accepted -- or accepts one ours rejected -- the two disagree about what the script even is.

The binary is run with a fixed argv and the script on stdin (data only; nothing is executed or sourced).
"""

from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass


@dataclass
class Finding:
    line: int
    level: str          # error | warning | info | style
    code: int           # SC number
    message: str

    @property
    def is_syntax_error(self) -> bool:
        # SC1xxx = the script could not be parsed (some SC1xxx are style/portability notes; only errors count)
        return 1000 <= self.code < 2000 and self.level == "error"


def binary() -> str | None:
    return shutil.which("shellcheck")


def available() -> bool:
    return binary() is not None


def lint(src: str, shell: str = "bash", timeout: float = 30) -> list[Finding]:
    exe = binary()
    if exe is None:
        raise RuntimeError("shellcheck is not installed")
    p = subprocess.run([exe, "--format=json", f"--shell={shell}", "--norc", "-"], input=src, capture_output=True,
                       text=True, timeout=timeout)
    if p.returncode not in (0, 1) and not p.stdout.strip():
        raise RuntimeError(f"shellcheck failed: {p.stderr.strip()[:200]}")
    data = json.loads(p.stdout or "[]")
    return [Finding(d.get("line", 0), d.get("level", ""), int(d.get("code", 0)), d.get("message", "")) for d in data]
