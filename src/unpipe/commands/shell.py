from __future__ import annotations

from .. import actions as A
from ..state import Cmd, Res, State, flag_val, has_flag, parse_args


def h_mkdir(st: State, c: Cmd) -> Res:
    _, pos = parse_args(c.argv[1:], {"-m", "--mode"})
    for p in pos:
        if p:
            st.add(A.MakeDir(path=st.abspath(p)))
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
        st.add(A.WriteFile(path=st.abspath(p), content="", append=True))
    return Res("", 0)


def h_mktemp(st: State, c: Cmd) -> Res:
    parse_args(c.argv[1:], {"-p", "--tmpdir", "-t"})
    path = st.new_tmp()
    st.add(A.MakeTemp(path=path))
    return Res(path + "\n", 0)


HANDLERS = {"mkdir": h_mkdir, "rm": h_rm, "touch": h_touch, "mktemp": h_mktemp}
CONSUMES_REDIRECT: set = set()
