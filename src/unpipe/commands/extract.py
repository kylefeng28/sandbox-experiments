from __future__ import annotations

import posixpath

from .. import actions as A
from ..state import Cmd, Res, State, Stream, flag_val, has_flag, parse_args
from .common import unknown

COMPRESSORS = {"zstd", "unzstd", "xz", "unxz", "gzip", "gunzip", "pigz", "bzip2", "bunzip2", "pbzip2"}
# program -> (format, decompresses by default, always writes to stdout)
DECOMP = {"zstd": ("zstd", False, False), "unzstd": ("zstd", True, False), "zstdcat": ("zstd", True, True),
          "gzip": ("gzip", False, False), "gunzip": ("gzip", True, False), "zcat": ("gzip", True, True),
          "xz": ("xz", False, False), "unxz": ("xz", True, False), "xzcat": ("xz", True, True),
          "bzip2": ("bz2", False, False), "bunzip2": ("bz2", True, False), "bzcat": ("bz2", True, True)}
_SUFFIX = {".zst": "", ".zstd": "", ".tzst": ".tar", ".gz": "", ".tgz": ".tar", ".xz": "", ".txz": ".tar",
           ".bz2": "", ".tbz2": ".tar", ".tbz": ".tar"}


def h_tar(st: State, c: Cmd) -> Res:
    args = c.argv[1:]
    if args in (["--version"], ["--help"]):
        return Res(None, None)
    if args and not args[0].startswith("-"):
        args = ["-" + args[0], *args[1:]]
    flags, pos = parse_args(args, {"-f", "--file", "-C", "--directory", "--strip-components", "--strip", "-I", "--use-compress-program"})
    prog = flag_val(flags, "-I", "--use-compress-program")
    if prog is not None and posixpath.basename((prog.split() or [""])[0]) not in COMPRESSORS:
        return unknown(st, c, f"tar runs an unrecognized compression program ({prog})")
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


def h_decompress(st: State, c: Cmd) -> Res:
    name = posixpath.basename(c.argv[0])
    fmt, by_default, always_cat = DECOMP[name]
    flags, pos = parse_args(c.argv[1:], {"-o", "--output", "-T", "--threads", "-D", "-M", "-S", "--suffix"})
    if not (by_default or has_flag(flags, "-d", "--decompress", "--uncompress")):
        return unknown(st, c, f"{name} used to compress, not decompress")
    to_stdout = always_cat or has_flag(flags, "-c", "--stdout", "--to-stdout")
    keep = to_stdout or has_flag(flags, "-k", "--keep") or (fmt == "zstd" and not has_flag(flags, "--rm"))
    out = flag_val(flags, "-o", "--output")
    sources = [p for p in pos if p != "-"] if pos and pos != ["-"] else None
    if sources is None:
        if not c.stdin:
            return unknown(st, c, f"{name} reads from an unknown stdin")
        sources, to_stdout = [c.stdin.path], True      # no file operand: stdin -> stdout
    res = Res("", 0)
    for src in sources:
        src = st.abspath(src)
        origin = c.stdin.src if c.stdin else None
        if out is not None:
            dest = st.abspath(out)
        elif to_stdout and c.out_mode in ("write", "append"):
            if c.out_mode == "append":
                return unknown(st, c, "decompressed output appended to a file")
            dest = st.abspath(c.out_path or "")
        elif to_stdout and c.piped_out and not c.capture:
            dest = st.new_stream()
            res = Res("", 0, Stream(dest, origin))
        elif to_stdout:
            return Res(None, None)          # shown on screen or captured as text: nothing is written
        else:
            ext = posixpath.splitext(src)[1]
            if ext not in _SUFFIX:
                return unknown(st, c, f"{name}: cannot infer output name for {src}")
            dest = src[: -len(ext)] + _SUFFIX[ext]
        st.add(A.Decompress(src=src, dest=dest, format=fmt))
        st.produced.add(dest)
        if not keep and not to_stdout and out is None:
            st.add(A.Remove(path=src))
    return res


HANDLERS = {"tar": h_tar, "unzip": h_unzip, **{name: h_decompress for name in DECOMP}}
CONSUMES_REDIRECT = set(DECOMP)
