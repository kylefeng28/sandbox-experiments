"""shellgen.text pipeline module: level-1 command blocks.

Each block builds one command; ``|`` chains them and ``into()`` captures the
output in a bash variable.
"""

import re
import shlex
from dataclasses import dataclass, replace

from shellgen._core import _state, register


def ere(text: str) -> str:
    """Escape literal text for a sed -E / grep -E pattern."""
    return re.sub(r"([][\\.*^$+?(){}|/])", r"\\\1", text)


# ── Blocks ────────────────────────────────────────────────────────────────────
#
# Paths are double-quoted so $HOME expands. Patterns, programs and values are
# single-quoted and never expand.

def _path(file: str) -> list[str]:
    return [f'"{file}"'] if file else []


class _Block:
    """Anything that can be piped: subclasses provide parts()."""

    def parts(self) -> list["_Block"]:
        return [self]

    def word(self) -> str:
        raise NotImplementedError

    def __or__(self, other: "_Block") -> "Pipeline":
        return Pipeline(*self.parts(), *other.parts())

    def render(self) -> str:
        return " | ".join(c.word() for c in self.parts())

    def into(self, var: str) -> None:
        """Capture the output in a bash variable; the script dies on failure."""
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", var):
            raise ValueError(f"invalid variable name: {var!r}")
        _state.add({"type": "capture", "var": var, "pipeline": self.render()})


class Pipeline(_Block):
    def __init__(self, *commands: _Block) -> None:
        self.commands = list(commands)

    def parts(self) -> list[_Block]:
        return self.commands


class Cmd(_Block):
    """One command. Words are emitted as given, so quote them before passing."""

    def __init__(self, *words: str) -> None:
        self.words = words

    def word(self) -> str:
        return " ".join(self.words)


@dataclass(frozen=True)
class Sed(_Block):
    """Immutable ``sed -E`` builder. Patterns are regexes; escape literals with ere()."""

    address: str = ""
    edits: tuple[str, ...] = ()
    silent: bool = False
    file: str = ""

    def between(self, start: str, end: str) -> "Sed":
        return replace(self, address=f"/{start}/,/{end}/")

    def quiet(self) -> "Sed":
        return replace(self, silent=True)

    def sub(self, pattern: str, repl: str, flags: str = "") -> "Sed":
        return replace(self, edits=(*self.edits, f"s/{pattern}/{repl}/{flags}"))

    def delete(self, pattern: str) -> "Sed":
        return replace(self, edits=(*self.edits, f"/{pattern}/d"))

    def on(self, file: str) -> "Sed":
        return replace(self, file=file)

    def script(self) -> str:
        if not self.edits:
            raise ValueError("sed needs at least one sub() or delete()")
        body = ";".join(self.edits)
        return f"{self.address}{{{body};}}" if self.address else body

    def word(self) -> str:
        flags = "-n -E" if self.silent else "-E"
        return " ".join(["sed", flags, shlex.quote(self.script()), *_path(self.file)])


def sed(file: str = "") -> Sed:
    return Sed(file=file)


def cat(file: str) -> Cmd:
    return Cmd("cat", *_path(file))


def grep(pattern: str, file: str = "") -> Cmd:
    """Lines matching an extended regex."""
    return Cmd("grep", "-E", "-e", shlex.quote(pattern), *_path(file))


def cut(*, delim: str, fields: str, file: str = "") -> Cmd:
    return Cmd("cut", "-d", shlex.quote(delim), "-f", shlex.quote(fields), *_path(file))


def awk(program: str, *, vars: dict[str, str] | None = None, file: str = "") -> Cmd:
    """Run an awk program. vars arrive as literal awk variables."""
    words = ["awk"]
    for name, value in (vars or {}).items():
        # awk interprets backslash escapes in -v values
        escaped = value.replace("\\", "\\\\")
        words += ["-v", shlex.quote(f"{name}={escaped}")]
    return Cmd(*words, shlex.quote(program), *_path(file))


def head(n: int) -> Cmd:
    """The first n lines.

    head stops reading early, so under pipefail a command still writing a lot of
    output into it fails the pipeline.
    """
    return Cmd("head", "-n", str(int(n)))


def tail(n: int) -> Cmd:
    return Cmd("tail", "-n", str(int(n)))


def non_empty() -> Cmd:
    """Fail when there is no input at all (an empty line still passes)."""
    return Cmd("grep", "''")


# ── Registration ──────────────────────────────────────────────────────────────

def _compile(s: dict, compiler) -> list[str] | None:
    if s["type"] != "capture":
        return None
    return [f'{s["var"]}="$({s["pipeline"]})" \\', f'  || die "could not read {s["var"]}"']


register(
    step_helper_needs={"capture": ["die"]},
    step_compiler=_compile,
)
