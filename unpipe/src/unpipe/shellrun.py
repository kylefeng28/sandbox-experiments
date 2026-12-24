"""Last-resort, user-confirmed fallback: run the original script in a real shell, outside unpipe's guardrails.

Only reached when the plan has blockers (steps unpipe can't perform safely) and the user explicitly says yes."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile

SHELLS = {"sh", "bash", "dash", "zsh", "ksh"}


def pick_shell(text: str) -> str:
    """The interpreter named by the shebang if it's a known shell, else bash."""
    first = text.split("\n", 1)[0]
    m = re.match(r"#!\s*(?:/usr/bin/env\s+(?:-S\s+)?)?(\S+)", first)
    if m:
        name = os.path.basename(m.group(1))
        if name in SHELLS and shutil.which(name):
            return name
    return "bash" if shutil.which("bash") else "sh"


def run(text: str, args: list[str]) -> int:
    """Write the script to a private temp file and run it with the user's terminal attached (so prompts still work)."""
    shell = pick_shell(text)
    with tempfile.TemporaryDirectory(prefix="unpipe-shell-") as d:
        path = os.path.join(d, "script.sh")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(text)
        return subprocess.run([shell, path, *args]).returncode
