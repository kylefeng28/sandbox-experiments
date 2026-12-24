"""Pluggable shell parsers.

A *backend* turns script text into the AST defined in `shparse` (Seq / Simple / Pipeline / If / ...), which is what
the interpreter consumes. Backends:

    builtin    our own parser (shparse). Zero dependencies; the default; understands the bash subset installers use.
    bashlex    adapter over the `bashlex` package (optional). Structure comes from bashlex; each word is re-lexed
               by our own word lexer so quoting/expansion semantics are identical across backends.

shellcheck cannot be a backend (it emits diagnostics, not a syntax tree). It is a `linter` instead, used by
`cross_check` as an independent opinion on whether the script is syntactically valid.

Select one with `use("bashlex")` (or `unpipe --parser bashlex`). `parse()` always dispatches to the selected backend,
including for nested `$(...)` bodies the interpreter re-parses.
"""

from __future__ import annotations

from typing import Callable, Protocol

from ..shparse import ParseError, Seq


class Backend(Protocol):
    name: str

    def parse(self, src: str) -> Seq: ...


def _builtin() -> Backend:
    from .builtin import BuiltinBackend
    return BuiltinBackend()


def _bashlex() -> Backend:
    from .bashlex_backend import BashlexBackend
    return BashlexBackend()


FACTORIES: dict[str, Callable[[], Backend]] = {"builtin": _builtin, "bashlex": _bashlex}
HINTS = {"bashlex": "install it with `uv run --extra bashlex unpipe ...`, `uv sync --extra bashlex`, or `pip install bashlex`"}
_instances: dict[str, Backend] = {}
_current = "builtin"


def get(name: str) -> Backend:
    if name not in FACTORIES:
        raise ValueError(f"unknown parser {name!r} (choose from: {', '.join(FACTORIES)})")
    if name not in _instances:
        try:
            _instances[name] = FACTORIES[name]()
        except ImportError as e:
            hint = f" ({HINTS[name]})" if name in HINTS else ""
            raise ValueError(f"parser {name!r} is not available: {e}{hint}") from None
    return _instances[name]


def available() -> list[str]:
    out = []
    for n in FACTORIES:
        try:
            get(n)
            out.append(n)
        except ValueError:
            pass
    return out


def use(name: str) -> None:
    global _current
    get(name)
    _current = name


def current() -> str:
    return _current


def parse(src: str, backend: str | None = None) -> Seq:
    return get(backend or _current).parse(src)


__all__ = ["Backend", "ParseError", "available", "current", "get", "parse", "use"]
