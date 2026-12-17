"""Intent handlers: map a concrete tool invocation to Actions.

Each handler is `fn(state, cmd) -> Res`. Anything a handler can't map cleanly becomes an
`Unknown` action rather than being guessed at. One module per family of tools:

    network       curl, wget
    extract       tar, unzip, zstd / gzip / xz / bzip2 (+ un* / *cat aliases)
    textparsing   head, tail, cut, tr, grep, sed, awk
    shell         mkdir, rm, touch, mktemp, find
    fileops       cp, mv, ln, install, chmod
    packages      apt, pacman, dnf / yum, zypper, apk, brew
    verify        gpg, apt-key, sha256sum / shasum

To add a command: write `h_foo(st, c)` in the right module and list it in that module's HANDLERS.
"""

from __future__ import annotations

from . import extract, fileops, network, packages, shell, textparsing, verify
from .common import RC_FILES, dir_path, path_risk, unknown, unknown_redirect, write_via_redirect

_MODULES = (network, extract, textparsing, shell, fileops, packages, verify)

HANDLERS: dict = {}
# handlers that interpret `> file` themselves (the interpreter must not flag the redirection);
# echo/printf/cat/tee/: /true are builtins of the interpreter and always do.
CONSUMES_REDIRECT = {"echo", "printf", "cat", "tee", ":", "true"}
for _m in _MODULES:
    clash = HANDLERS.keys() & _m.HANDLERS.keys()
    assert not clash, f"command registered twice: {clash}"
    HANDLERS.update(_m.HANDLERS)
    CONSUMES_REDIRECT |= _m.CONSUMES_REDIRECT

from .common import srcs_dest

__all__ = ["HANDLERS", "CONSUMES_REDIRECT", "unknown", "write_via_redirect", "srcs_dest", "dir_path", "RC_FILES", "path_risk", "unknown_redirect"]
