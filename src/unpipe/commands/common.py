from __future__ import annotations

import re

from .. import actions as A
from ..state import UNRES, Cmd, Res, State, flag_val

RC_FILES = re.compile(r"(\.bashrc|\.bash_profile|\.profile|\.zshrc|\.zprofile|\.zshenv|config\.fish)$")


_LOW_ROOTS = ("$UNPIPE_TMP", "/tmp", "/var/tmp", "/dev/null")
_HOME_ROOTS = ("$HOME", "~", "${HOME}")


def _under(path: str, roots) -> bool:
    return any(path == r or path.startswith(r + "/") for r in roots)


def path_risk(path: str) -> str:
    """How dangerous is writing to `path`? Decided from the statically known prefix:
    scratch/tmp -> LOW, under $HOME -> MEDIUM, anything else or unknown -> HIGH.
    A partly unknown path (`$HOME/.local/share/<unknown>`) is judged by its known directory prefix."""
    if not path:
        return A.HIGH
    if UNRES in path:
        known = path.split(UNRES, 1)[0]
        if "/" not in known:
            return A.HIGH                   # even the top directory is unknown
        path = known[: known.rfind("/")]    # the known directory; the unknown part is (inside) a name below it
        if not path:
            return A.HIGH
    if ".." in path.split("/"):
        return A.HIGH                       # could climb out of the prefix
    if _under(path, _LOW_ROOTS):
        return A.LOW
    if _under(path, _HOME_ROOTS):
        return A.MEDIUM
    return A.HIGH


def unknown(st: State, c: Cmd, reason: str = "") -> Res:
    st.add(A.Unknown(command=c.raw or " ".join(c.argv), reason=reason))
    return Res(None, None)


def write_via_redirect(st: State, c: Cmd, content: str):
    path = st.abspath(c.out_path or "")
    append = c.out_mode == "append"
    if RC_FILES.search(path):
        st.add(A.ShellRcEdit(path=path, line=content))
    else:
        a = st.add(A.WriteFile(path=path, content=content, append=append))
        a.risk = path_risk(path)
        st.produced.add(path)


def unknown_redirect(st: State, c: Cmd, reason: str) -> Res:
    """A command whose output goes to a file we can't reproduce natively: still a blocker,
    but its risk reflects where the file lives."""
    path = st.abspath(c.out_path or "")
    a = st.add(A.Unknown(command=c.raw or " ".join(c.argv), reason=f"{reason}: {path}"))
    a.risk = path_risk(path)
    return Res(None, None)


def dir_path(st: State, p: str) -> str:
    """Absolute path with exactly one trailing slash (marks 'copy into this directory')."""
    return st.abspath(p).rstrip("/") + "/"


def srcs_dest(pos: list, flags: list):
    tdir = flag_val(flags, "-t", "--target-directory")
    if tdir:
        return pos, tdir
    return pos[:-1], pos[-1]
