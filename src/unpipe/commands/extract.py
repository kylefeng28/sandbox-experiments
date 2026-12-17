from __future__ import annotations

from .. import actions as A
from ..state import Cmd, Res, State, flag_val, has_flag, parse_args
from .common import unknown


def h_tar(st: State, c: Cmd) -> Res:
    args = c.argv[1:]
    if args in (["--version"], ["--help"]):
        return Res(None, None)
    if args and not args[0].startswith("-"):
        args = ["-" + args[0], *args[1:]]
    flags, pos = parse_args(args, {"-f", "--file", "-C", "--directory", "--strip-components", "--strip", "-I", "--use-compress-program"})
    if has_flag(flags, "-I", "--use-compress-program"):
        return unknown(st, c, "tar runs an external compression program")
    letters = {f for f, _ in flags}
    if "-x" not in letters and "--extract" not in letters and "--get" not in letters:
        return unknown(st, c, "tar in a mode other than extract")
    if has_flag(flags, "-O", "--to-stdout"):
        return unknown(st, c, "tar extracting to stdout")
    archive = flag_val(flags, "-f", "--file")
    if archive in (None, "-"):
        if not c.stdin:
            return unknown(st, c, "tar reads an archive from an unknown stdin")
        archive = c.stdin.path
    dest = flag_val(flags, "-C", "--directory") or "."
    strip = flag_val(flags, "--strip-components", "--strip")
    try:
        strip_n = int(strip or 0)
    except ValueError:
        return unknown(st, c, "non-numeric --strip-components")
    dest = st.abspath(dest)
    st.add(A.Extract(archive=st.abspath(archive), dest=dest, format="tar", strip_components=strip_n, members=pos))
    st.produced.add(dest)
    return Res("", 0)


def h_unzip(st: State, c: Cmd) -> Res:
    flags, pos = parse_args(c.argv[1:], {"-d", "-x"})
    if has_flag(flags, "-p", "-c", "-x") or not pos:
        return unknown(st, c, "unsupported unzip form")
    dest = st.abspath(flag_val(flags, "-d") or ".")
    st.add(A.Extract(archive=st.abspath(pos[0]), dest=dest, format="zip", members=pos[1:]))
    st.produced.add(dest)
    return Res("", 0)


HANDLERS = {"tar": h_tar, "unzip": h_unzip}
CONSUMES_REDIRECT: set = set()
