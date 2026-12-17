"""Command intent handlers, one module per tool family."""

from __future__ import annotations

from . import extract, fileops, network, packages, shell, verify
from .common import RC_FILES, dir_path, srcs_dest, unknown, write_via_redirect

_MODULES = (network, extract, shell, fileops, packages, verify)

HANDLERS: dict = {}
CONSUMES_REDIRECT = {"echo", "printf", "cat", "tee", ":", "true"}
for _m in _MODULES:
    clash = HANDLERS.keys() & _m.HANDLERS.keys()
    assert not clash, f"command registered twice: {clash}"
    HANDLERS.update(_m.HANDLERS)
    CONSUMES_REDIRECT |= _m.CONSUMES_REDIRECT

__all__ = ["HANDLERS", "CONSUMES_REDIRECT", "unknown", "write_via_redirect", "dir_path", "srcs_dest", "RC_FILES"]
