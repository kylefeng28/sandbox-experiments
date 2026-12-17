from __future__ import annotations

import re

from .. import actions as A
from ..state import Cmd, Res, State, flag_val

RC_FILES = re.compile(r"(\.bashrc|\.bash_profile|\.profile|\.zshrc|\.zprofile|\.zshenv|config\.fish)$")


def unknown(st: State, c: Cmd, reason: str = "") -> Res:
    st.add(A.Unknown(command=c.raw or " ".join(c.argv), reason=reason))
    return Res(None, None)


def write_via_redirect(st: State, c: Cmd, content: str):
    path = st.abspath(c.out_path or "")
    append = c.out_mode == "append"
    if RC_FILES.search(path):
        st.add(A.ShellRcEdit(path=path, line=content))
    else:
        st.add(A.WriteFile(path=path, content=content, append=append))
        st.produced.add(path)


def srcs_dest(pos: list, flags: list):
    tdir = flag_val(flags, "-t", "--target-directory")
    if tdir:
        return pos, tdir
    return pos[:-1], pos[-1]
