"""The built-in parser (see shparse)."""

from __future__ import annotations

from .. import shparse


class BuiltinBackend:
    name = "builtin"

    def parse(self, src: str) -> shparse.Seq:
        return shparse.parse(src)
