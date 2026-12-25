"""Shared interpreter state and small helper types."""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field

from .actions import Action, Plan, VerifyChecksum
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


@dataclass(frozen=True)
class Construction:
    """How the first token was built, independent of whether its value is known."""
    depth: int = 0
    disguised: bool = False

    def merge(self, other):
        return Construction(max(self.depth, other.depth), self.disguised or other.disguised)

    @property
    def critical(self):
        return self.disguised or self.depth >= 3


@dataclass
class Res:
    out: str | None = ""
    rc: int | None = 0
    stream: Stream | None = None
    preview: str | None = None  # partial text for display only, never input to filters
    assembled_source: str = ""  # report only if this output becomes shell input
    construction: Construction = Construction()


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
    pipe: Res | None = None  # present even when the upstream output is unknown
    source: str = ""
    arg_words: list = field(default_factory=list)  # original word for each expanded argument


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
    sources: dict = field(default_factory=dict)      # file path -> where its content came from (URL / "script literal")
    contents: dict = field(default_factory=dict)     # file path -> text the script wrote there (literals only)
    origins: dict = field(default_factory=dict)      # variable name -> where its unresolved value comes from
    reads: list = field(default_factory=list)        # paths read by read-only tools (ls, stat, wc FILE, ...)
    hash_refs: list = field(default_factory=list)    # paths whose sha256 appears symbolically as ⟦sha256:N⟧
    dispatch: object | None = None                   # Interp.dispatch(Cmd) -> Res; wrappers use it to run their inner command
    last_capture_url: str | None = None              # URL of the last response a $(...) capture would consume

    def add(self, action: Action) -> Action:
        action.conditional = action.conditional or self.cond > 0 or self.dirty
        action.privileged = action.privileged or self.priv
        self.plan.actions.append(action)
        self._track_sources(action)
        return action

    def _track_sources(self, a: Action):
        k = a.kind
        if k == "download" and a.dest != "<captured>":
            self.sources[a.dest] = a.url
        elif k == "write-file":
            self.sources[a.path] = "literal in the script"
            if not a.append:
                self.contents[a.path] = a.content
        elif k == "file-op" and a.op in ("copy", "move", "install") and not a.dest.endswith("/"):
            if a.src in self.sources:
                self.sources[a.dest] = self.sources[a.src]
            if a.src in self.contents:
                self.contents[a.dest] = self.contents[a.src]
        elif k in ("dearmor-key", "decompress") and a.src in self.sources:
            self.sources[a.dest] = self.sources[a.src]

    def hash_ref(self, path: str) -> str:
        """Symbolic stand-in for sha256(path): a marker that survives cut/awk/word-splitting."""
        if path not in self.hash_refs:      # same file -> same marker, so if/else branches that hash it still merge
            self.hash_refs.append(path)
        return f"{UNRES}sha256:{self.hash_refs.index(path)}\u27e7"

    def verify_checksum(self, path: str, expected: str) -> Action:
        """Record `sha256(path) == expected`, with provenance for whichever side we can trace."""
        if UNRES not in expected and not re.fullmatch(r"[0-9a-fA-F]{64}", expected):
            self.warn(f"checksum for {path} is not a sha256 hex digest: {expected!r}")
        return self.add(VerifyChecksum(path=path, expected=expected, expected_from=self.expected_source(expected),
                                       path_from=self.sources.get(path)))

    def expected_source(self, expected: str | None) -> str | None:
        """Where does an unresolved expected-hash value come from? (variable name and its origin)"""
        if not expected or UNRES not in expected:
            return None
        parts = []
        for m in re.finditer(UNRES + r"([^\u27e6\u27e7]*)\u27e7", expected):
            name = m.group(1)
            origin = self.origins.get(name)
            parts.append(f"${name}" + (f", derived from {origin}" if origin else " (origin not determined)"))
        return "; ".join(parts) or None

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
