from __future__ import annotations

import posixpath
import re

from .. import actions as A
from ..state import Cmd, Res, State, flag_val, has_flag, parse_args
from .common import srcs_dest, unknown

_MODE = re.compile(r"^([0-7]{3,4}|[ugoa]*[-+=][rwxXst]+(,[ugoa]*[-+=][rwxXst]+)*)$")


def h_chmod(st: State, c: Cmd) -> Res:
    flags, pos = parse_args(c.argv[1:], set())
    if has_flag(flags, "-R", "--recursive"):
        return unknown(st, c, "recursive chmod")
    if len(pos) < 2 or not _MODE.match(pos[0]):
        return unknown(st, c, "unsupported chmod mode")
    for p in pos[1:]:
        st.add(A.Chmod(path=st.abspath(p), mode=pos[0]))
    return Res("", 0)


def h_cp_mv(st: State, c: Cmd) -> Res:
    flags, pos = parse_args(c.argv[1:], {"-t", "--target-directory", "-S", "--suffix"})
    if len(pos) < 2 and not flag_val(flags, "-t", "--target-directory"):
        return unknown(st, c, "unsupported cp/mv form")
    srcs, dest = srcs_dest(pos, flags)
    op = "move" if c.argv[0] == "mv" else "copy"
    for s in srcs:
        st.add(A.FileOp(op=op, src=st.abspath(s), dest=st.abspath(dest) + ("/" if dest.endswith("/") else "")))
    st.produced.add(st.abspath(dest))
    return Res("", 0)


def h_ln(st: State, c: Cmd) -> Res:
    flags, pos = parse_args(c.argv[1:], {"-t", "--target-directory"})
    if not has_flag(flags, "-s", "--symbolic") or len(pos) != 2:
        return unknown(st, c, "unsupported ln form")
    st.add(A.FileOp(op="symlink", src=pos[0], dest=st.abspath(pos[1])))
    st.produced.add(st.abspath(pos[1]))
    return Res("", 0)


def h_install(st: State, c: Cmd) -> Res:
    flags, pos = parse_args(c.argv[1:], {"-m", "--mode", "-o", "--owner", "-g", "--group", "-t", "--target-directory"})
    mode = flag_val(flags, "-m", "--mode")
    if has_flag(flags, "-d", "--directory"):
        for p in pos:
            st.add(A.MakeDir(path=st.abspath(p)))
        return Res("", 0)
    if len(pos) < 2 and not flag_val(flags, "-t", "--target-directory"):
        return unknown(st, c, "unsupported install form")
    srcs, dest = srcs_dest(pos, flags)
    if has_flag(flags, "-D"):
        st.add(A.MakeDir(path=st.abspath(posixpath.dirname(dest.rstrip("/")) if len(srcs) == 1 and not dest.endswith("/") else dest)))
    for s in srcs:
        st.add(A.FileOp(op="copy", src=st.abspath(s), dest=st.abspath(dest) + ("/" if dest.endswith("/") else ""), mode=mode or "755"))
    st.produced.add(st.abspath(dest))
    return Res("", 0)


HANDLERS = {"chmod": h_chmod, "cp": h_cp_mv, "mv": h_cp_mv, "ln": h_ln, "install": h_install}
CONSUMES_REDIRECT: set = set()
