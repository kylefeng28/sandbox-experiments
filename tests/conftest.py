"""Shared fixtures.

Generated scripts are executed for real, but with a PATH that contains only
fake system commands plus a few harmless coreutils, and a throwaway HOME.
"""

import atexit
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from shellgen import _core

# Importing shellgen registers an atexit hook that would print a script after the run.
atexit.unregister(_core._emit)

_REAL_TOOLS = [
    "awk", "bash", "cat", "chmod", "cut", "dirname", "find", "grep", "head", "mkdir", "mktemp", "mv", "rm", "sed", "tail", "tee",
]

_FAKE_KREADCONFIG = """
while (($#)); do
  case "$1" in --file) f="$2" ;; --group) g="$2" ;; --key) k="$2" ;; esac
  shift 2
done
cat "$HOME/kde_${f}_${g}_${k}" 2>/dev/null
"""

_FAKE_KWRITECONFIG = """
while (($#)); do
  case "$1" in
    --file) f="$2"; shift 2 ;;
    --group) g="$2"; shift 2 ;;
    --key) k="$2"; shift 2 ;;
    --notify) shift ;;
    *) v="$1"; shift ;;
  esac
done
printf '%s' "$v" > "$HOME/kde_${f}_${g}_${k}"
"""


@pytest.fixture(autouse=True)
def fresh_state():
    """Reset the global accumulator in place (modules hold a reference to it)."""
    state = _core._state
    for container in (state.meta, state.variables, state.steps, state._stack):
        container.clear()
    yield


@pytest.fixture
def compile_script():
    return lambda: _core._Compiler(_core._state).compile()


class Sandbox:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.home = root / "home"
        self.bin = root / "bin"
        self.log = root / "calls.log"
        self.home.mkdir()
        self.bin.mkdir()
        for tool in _REAL_TOOLS:
            (self.bin / tool).symlink_to(shutil.which(tool))
        self.fake("sudo", 'exec "$@"')
        self.fake("pacman")
        self.fake("systemctl")
        self.fake("kreadconfig6", _FAKE_KREADCONFIG)
        self.fake("kwriteconfig6", _FAKE_KWRITECONFIG)

    def fake(self, name: str, body: str = "") -> None:
        """Create a fake command that logs its arguments, then runs body."""
        path = self.bin / name
        path.write_text(
            f'#!{shutil.which("bash")}\n'
            f'echo "{name} $*" >> "{self.log}"\n'
            f"{body}\n"
            + ("" if body else "exit 0\n")
        )
        path.chmod(0o755)

    def calls(self, name: str | None = None) -> list[str]:
        if not self.log.exists():
            return []
        lines = self.log.read_text().splitlines()
        return [c for c in lines if name is None or c.split()[0] == name]

    def run(self, script: str, *args: str) -> subprocess.CompletedProcess:
        path = self.root / "script.sh"
        path.write_text(script)
        return subprocess.run(
            [str(self.bin / "bash"), str(path), *args],
            capture_output=True,
            text=True,
            cwd=self.root,
            env={"PATH": str(self.bin), "HOME": str(self.home)},
            timeout=30,
        )


@pytest.fixture
def sandbox(tmp_path):
    return Sandbox(tmp_path)


@pytest.fixture
def assert_valid_bash(tmp_path):
    def check(script: str) -> None:
        path = tmp_path / "syntax.sh"
        path.write_text(script)
        result = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True)
        assert result.returncode == 0, result.stderr

    return check


@pytest.fixture
def run_python(tmp_path):
    """Run a DSL source string in a separate interpreter."""

    def run(source: str, *args: str, env: dict | None = None):
        import sys

        path = tmp_path / "dsl.py"
        path.write_text(source)
        return subprocess.run(
            [sys.executable, str(path), *args],
            capture_output=True,
            text=True,
            env={**os.environ, **(env or {})},
            timeout=30,
        )

    return run
