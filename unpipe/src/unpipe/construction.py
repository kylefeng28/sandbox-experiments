"""Track command construction on values so scopes and reassignment follow the interpreter."""

import re

from .state import Construction, parse_args

_PLAIN = Construction()
_ESCAPE = re.compile(r"\\[0-7xuU]")


class _Text(str):
    """An expanded string carrying the origin of its first token."""


def origin(value):
    return getattr(value, "construction", _PLAIN)


def tracked(text, construction):
    if not construction.depth and not construction.disguised:
        return text
    value = _Text(text)
    value.construction = construction
    return value


def assigned(text, *, source=None):
    info = origin(text if source is None else source)
    return tracked(text, Construction(info.depth + 1, info.disguised))


def joined(parts):
    """Only joins inside the executable basename count. Ignore flags and directory prefixes."""
    if len(parts) == 1:
        return parts[0]
    text = "".join(parts)
    # Declaration builtins receive the whole name=value as one argument.
    prefix = re.match(r"(?:[a-zA-Z_]\w*=)?\s*", text).end()
    first = re.match(r"\S+", text[prefix:])
    if first is None:
        return text
    end = prefix + first.end()
    start = max(prefix, text.rfind("/", prefix, end) + 1)
    info = _PLAIN
    position = pieces = 0
    for part in parts:
        if part and position < end and position + len(part) > start:
            pieces += 1
            info = info.merge(origin(part))
        position += len(part)
    return tracked(text, Construction(info.depth, info.disguised or pieces > 1))


def output_origin(argv, pipe):
    """Follow transformations of a captured value, never scan unrelated script text."""
    name, args = argv[0], argv[1:]
    info = pipe.construction if pipe else _PLAIN
    if name in ("base64", "xxd"):
        flags, _ = parse_args(args, {"-w", "--wrap"} if name == "base64" else set())
        decode = ("-d", "-D", "--decode") if name == "base64" else ("-r",)
        if any(flag in decode for flag, _ in flags):
            return Construction(disguised=True)
    if name not in ("printf", "echo"):
        return info
    if not args:
        return _PLAIN
    if name == "echo":
        escapes = False
        while args and re.fullmatch(r"-[neE]+", args[0]):
            escapes = "e" in args[0] or (escapes and "E" not in args[0])
            args = args[1:]
        if escapes and args and _ESCAPE.search(args[0]):
            return Construction(disguised=True)
        return origin(args[0]) if args else _PLAIN
    fmt = args[0]
    first = fmt.split(None, 1)[0] if fmt.strip() else ""
    if _ESCAPE.search(first) or re.search(r"%[sb]%[sb]", first):
        return Construction(disguised=True)
    if len(args) > 1 and fmt.startswith(("%s", "%b")):
        if fmt.startswith("%b") and _ESCAPE.search(args[1]):
            return Construction(disguised=True)
        if fmt in ("%s", "%b") and len(args) > 2:
            return Construction(disguised=True)
        return origin(args[1])
    return origin(fmt)
