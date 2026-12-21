"""Basic shell/filesystem utilities: mkdir, rm, touch, mktemp, find."""

from __future__ import annotations

import re

from .. import actions as A
from ..state import Cmd, Res, State, flag_val, has_flag, parse_args
from .common import path_risk, unknown
from .fileops import MODE_RE


def h_mkdir(st: State, c: Cmd) -> Res:
    flags, pos = parse_args(c.argv[1:], {"-m", "--mode"})
    mode = flag_val(flags, "-m", "--mode")
    for p in pos:
        if p:
            st.add(A.MakeDir(path=st.abspath(p), mode=mode))
            st.produced.add(st.abspath(p))
    return Res("", 0)


def _rm_risk(path: str) -> str:
    if path in ("/", "~", "$HOME", "") or path.endswith(("/*", "/.", "/..")):
        return A.HIGH
    return A.LOW if path.startswith("$UNPIPE_TMP") else A.MEDIUM


def h_rm(st: State, c: Cmd) -> Res:
    flags, pos = parse_args(c.argv[1:], set())
    rec = has_flag(flags, "-r", "-R", "--recursive")
    for p in pos:
        ap = st.abspath(p)
        a = A.Remove(path=ap, recursive=rec)
        a.risk = _rm_risk(ap)
        st.add(a)
    return Res("", 0)


def h_touch(st: State, c: Cmd) -> Res:
    _, pos = parse_args(c.argv[1:], {"-d", "-t", "-r"})
    for p in pos:
        a = st.add(A.WriteFile(path=st.abspath(p), content="", append=True))
        a.risk = path_risk(a.path)
    return Res("", 0)


def h_mktemp(st: State, c: Cmd) -> Res:
    parse_args(c.argv[1:], {"-p", "--tmpdir", "-t"})
    path = st.new_tmp()
    st.add(A.MakeTemp(path=path))  # executor creates it as a dir; files are created on first write
    return Res(path + "\n", 0)


# ---- find --------------------------------------------------------------------------------

_VALUE_PREDICATES = {"-name", "-iname", "-type", "-mindepth", "-maxdepth", "-mtime", "-mmin", "-path", "-ipath",
                     "-regex", "-perm", "-user", "-group", "-size", "-newer", "-maxdepth"}
_NOOP_PREDICATES = {"-print", "-print0", "-a", "-and", "-true", "-depth", "-xdev", "-mount", "-follow"}
_WRITERS = ("-fprint", "-fprint0", "-fprintf", "-fls")
_EXECS = ("-exec", "-execdir", "-ok", "-okdir")


def _parse_exec(expr: list, j: int):
    """-exec CMD ARGS {} (;|+)  ->  (op, mode, next_index) or None when unsupported."""
    k = j + 1
    while k < len(expr) and expr[k] not in (";", "+", "\\;"):
        k += 1
    if k >= len(expr):
        return None
    cmd = expr[j + 1:k]
    if not cmd or cmd[-1] != "{}" or "{}" in cmd[:-1]:
        return None
    head, rest = cmd[0], cmd[1:-1]
    if head == "rm" and rest and all(re.fullmatch(r"-[rRf]+", x) for x in rest):
        return ("remove-tree" if any("r" in x or "R" in x for x in rest) else "remove"), None, k + 1
    if head == "chmod" and len(rest) == 1 and MODE_RE.match(rest[0]):
        return "chmod", rest[0], k + 1
    return None


def _exec_inner(expr: list, j: int):
    """-exec CMD ARGS ... (;|+)  ->  (cmd, next_index) or None when unterminated/empty."""
    k = j + 1
    while k < len(expr) and expr[k] not in (";", "+", "\\;"):
        k += 1
    if k >= len(expr) or k == j + 1:
        return None
    return expr[j + 1:k], k + 1


def _run_exec(st: State, c: Cmd, cmd: list) -> None:
    """Analyze the command `find -exec` runs, with {} standing for the (unknown at plan time) matched files.
    It runs zero or more times, so whatever it records is conditional."""
    from ..state import UNRES
    from .wrappers import run_inner
    marker = f"{UNRES}find\u27e7"
    run_inner(st, c, [a.replace("{}", marker) for a in cmd], dirty=True)


def h_find(st: State, c: Cmd) -> Res:
    args = c.argv[1:]
    i = 0
    roots = []
    while i < len(args) and not args[i].startswith(("-", "!", "(")):
        roots.append(args[i])
        i += 1
    roots = roots or ["."]
    expr = args[i:]
    spec: dict = {}
    op = mode = None
    generic = False
    supported, j = True, 0
    while j < len(expr):
        t = expr[j]
        if t in _WRITERS:
            return unknown(st, c, f"find {t} writes files or runs commands")
        if t == "-delete":
            op = "remove"
        elif t in _EXECS:
            parsed = _parse_exec(expr, j) if t in ("-exec", "-execdir") and op is None else None
            if parsed is not None:
                op, mode, j = parsed        # modelled natively as FindApply
                continue
            inner = _exec_inner(expr, j)
            if inner is None:
                return unknown(st, c, f"find {t} without a terminating ; or +")
            _run_exec(st, c, inner[0])      # any other command: analyzed through the normal dispatch
            generic = True
            j = inner[1]
            continue
        elif t in _NOOP_PREDICATES:
            pass
        elif t in ("-name", "-iname", "-type", "-mindepth", "-maxdepth", "-mtime") and j + 1 < len(expr):
            val = expr[j + 1]
            key = t[1:]
            if key in ("mindepth", "maxdepth"):
                if not val.isdigit():
                    supported = False
                else:
                    spec[key] = int(val)
            elif key == "mtime":
                if re.fullmatch(r"\+\d+", val):
                    spec["older_days"] = int(val[1:])
                else:
                    supported = False
            elif key == "type" and val not in ("f", "d", "l"):
                supported = False
            else:
                spec[key] = val
            j += 2
            continue
        elif t in _VALUE_PREDICATES and j + 1 < len(expr):
            supported = False
            j += 2
            continue
        else:
            supported = False       # -o, !, ( ), -prune, ...
        j += 1
    if op is None:
        return Res(None, 0)         # a plain search/listing, or only -exec of other commands: output unknown
    if not supported:
        return unknown(st, c, "find combines a destructive action with predicates unpipe can't evaluate")
    for r in roots:
        root = st.abspath(r)
        a = A.FindApply(op=op, root=root, mode=mode, **spec)
        a.risk = A.HIGH if root in ("/", "~", "$HOME") else (A.MEDIUM if op != "chmod" or not root.startswith("$UNPIPE_TMP") else A.LOW)
        if op in ("remove", "remove-tree") and root.startswith("$UNPIPE_TMP"):
            a.risk = A.LOW
        st.add(a)
    return Res("", 0)


HANDLERS = {"mkdir": h_mkdir, "rm": h_rm, "touch": h_touch, "mktemp": h_mktemp, "find": h_find}
CONSUMES_REDIRECT: set = set()
