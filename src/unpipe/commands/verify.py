from __future__ import annotations

from .. import actions as A
from ..state import Cmd, Res, State, flag_val, has_flag, parse_args
from .common import unknown


def h_sha256(st: State, c: Cmd) -> Res:
    flags, pos = parse_args(c.argv[1:], {"-a", "--algorithm"})
    algo = flag_val(flags, "-a", "--algorithm")
    if c.argv[0] == "shasum" and algo not in (None, "256"):
        return unknown(st, c, "non-sha256 checksum")
    if has_flag(flags, "-c", "--check") and pos:
        st.add(A.VerifyChecksum(path=st.cwd, checksum_file=st.abspath(pos[0])))
        return Res("", 0)
    return Res(None, None)


HANDLERS = {"sha256sum": h_sha256, "shasum": h_sha256}
CONSUMES_REDIRECT: set = set()
