"""Shared interpreter state and small helper types."""

from __future__ import annotations

import posixpath
from dataclasses import dataclass, field

from .actions import Action, Plan
from .hostinfo import HostInfo

# Values only known at execution time stay symbolic in the plan.
LATE_VARS = {"HOME", "USER", "LOGNAME", "PATH", "SHELL", "PWD", "TMPDIR", "UNPIPE_TMP",
             "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_BIN_HOME", "TERM"}
MISSING = object()
UNRES = "\u27e6"    # marks text that depends on an unresolved value


@dataclass
class Stream:
    path: str
    src: str | None = None


@dataclass
class Res:
    out: str | None = ""
    rc: int | None = 0
    stream: Stream | None = None


@dataclass
class Cmd:
    argv: list
    stdin: Stream | None = None
    stdin_text: str | None = None
    piped_out: bool = False
    capture: bool = False
    out_mode: str | None = None
    out_path: str | None = None
    heredoc: str | None = None
    raw: str = ""


@dataclass
class State:
    host: HostInfo
    plan: Plan
    env: dict = field(default_factory=dict)
    funcs: dict = field(default_factory=dict)
    args: list = field(default_factory=list)
    cwd: str = "$PWD"
    cond: int = 0
    dirty: bool = False
    priv: bool = False
    tmp_n: int = 0
    stream_n: int = 0
    steps: int = 0
    depth: int = 0
    exit_trap: object | None = None
    last_rc: int | None = 0
    produced: set = field(default_factory=set)

    def add(self, action: Action) -> Action:
        action.conditional = action.conditional or self.cond > 0 or self.dirty
        action.privileged = action.privileged or self.priv
        self.plan.actions.append(action)
        return action

    def warn(self, msg: str):
        if msg not in self.plan.warnings:
            self.plan.warnings.append(msg)

    def abspath(self, p: str) -> str:
        if not p or p.startswith(("/", "~", "$", UNRES)):
            return posixpath.normpath(p) if p.startswith("/") else p
        return posixpath.normpath(posixpath.join(self.cwd, p))

    def new_tmp(self) -> str:
        self.tmp_n += 1
        return f"$UNPIPE_TMP/tmp{self.tmp_n}"

    def new_stream(self) -> str:
        self.stream_n += 1
        return f"$UNPIPE_TMP/stream{self.stream_n}"


def parse_args(args: list, takes_value: set) -> tuple[list, list]:
    """Tiny getopt returning (flags with values, positionals). Handles -abc, -ofile, --k=v, --."""
    flags, pos, i = [], [], 0
    while i < len(args):
        a = args[i]
        i += 1
        if a == "--":
            pos.extend(args[i:])
            break
        if a.startswith("--") and len(a) > 2:
            name, eq, val = a.partition("=")
            if eq:
                flags.append((name, val))
            elif name in takes_value and i < len(args):
                flags.append((name, args[i]))
                i += 1
            else:
                flags.append((name, None))
        elif a.startswith("-") and len(a) > 1:
            j = 1
            while j < len(a):
                f = "-" + a[j]
                if f in takes_value:
                    val = a[j + 1:] or (args[i] if i < len(args) else None)
                    if not a[j + 1:] and i < len(args):
                        i += 1
                    flags.append((f, val))
                    break
                flags.append((f, None))
                j += 1
        else:
            pos.append(a)
    return flags, pos


def has_flag(flags: list, *names: str) -> bool:
    return any(f in names for f, _ in flags)


def flag_val(flags: list, *names: str):
    for f, v in reversed(flags):
        if f in names:
            return v
    return None
