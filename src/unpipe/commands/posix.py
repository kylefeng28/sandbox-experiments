"""Standard POSIX / coreutils tools.

Three groups:
  * text filters on KNOWN stdin (fold, column, sort, wc, base64, md5sum, ...): the pure logic lives in
    `posixtext`; a filter given file operands, unknown or tainted (⟦…⟧) input, or a flag we don't model
    yields an unresolved value, never a guess;
  * pure path / host helpers (basename, dirname, realpath -m, seq, expr);
  * read-only inspectors (ls, stat, du, df, file, readlink, ...) that record which paths they read, and the few
    side-effecting extras (rmdir, chown, chgrp, date -s, hostname NAME) that are either harmless no-ops or blockers.
"""

from __future__ import annotations

import posixpath

from .. import actions as A
from ..state import UNRES, Cmd, Res, State, parse_args
from . import posixtext as T
from .common import unknown

# Utilities the interpreter used to treat as "read-only, output unknown" (interp.SAFE_UNRESOLVED); handlers
# registered here take precedence over that fallback.


def _filter(fn, *, needs_host_width: bool = False):
    """Wrap a pure (text, argv) filter: operate only on known, untainted stdin text."""
    def h(st: State, c: Cmd) -> Res:
        text = c.stdin_text
        if text is None or UNRES in text or st.dirty or any(UNRES in a for a in c.argv[1:]):
            _note_reads(st, c)
            return Res(None, None)
        out = fn(text, c.argv[1:])
        return Res(out, 0 if out is not None else None)
    return h


def _note_reads(st: State, c: Cmd, flag_args: set = frozenset()):
    """Record the files an invocation reads (operands that are neither flags nor `-`)."""
    skip = False
    for a in c.argv[1:]:
        if skip:
            skip = False
        elif a in flag_args:
            skip = True
        elif a and not a.startswith("-"):
            st.reads.append(st.abspath(a))


def h_wc(st: State, c: Cmd) -> Res:
    text = c.stdin_text
    if text is None or UNRES in text or any(UNRES in a for a in c.argv[1:]):
        _note_reads(st, c)
        return Res(None, None)
    out = T.wc(text, c.argv[1:], width=8 if st.host.kernel == "Darwin" else 7)
    return Res(out, 0 if out is not None else None)


def h_hash(st: State, c: Cmd) -> Res:
    from ..state import has_flag
    flags, pos = parse_args(c.argv[1:], set())
    if has_flag(flags, "-c", "--check"):
        return unknown(st, c, f"{c.argv[0]} -c: checksum verification is only modelled for sha256sum")
    text = c.stdin_text
    if text is None or UNRES in text or any(UNRES in a for a in c.argv[1:]):
        _note_reads(st, c)
        return Res(None, None)
    out = T.hashsum(c.argv[0], text, c.argv[1:])
    return Res(out, 0 if out is not None else None)


def h_join(st: State, c: Cmd) -> Res:
    # two inputs are needed and file contents are never known: unresolved (reads recorded)
    _note_reads(st, c, {"-1", "-2", "-t", "-j"})
    return Res(None, None)


def h_od(st: State, c: Cmd) -> Res:
    return _filter(T.od)(st, c)


# ---- pure path helpers ------------------------------------------------------------------

def _plain(args: list) -> bool:
    return not any(UNRES in a for a in args)


def h_basename(st: State, c: Cmd) -> Res:
    flags, pos = parse_args(c.argv[1:], {"-s", "--suffix"})
    sfx = next((v for f, v in flags if f in ("-s", "--suffix")), None)
    multi = any(f in ("-a", "--multiple") for f, _ in flags) or sfx is not None
    if {f for f, _ in flags} - {"-a", "--multiple", "-s", "--suffix"} or not pos or not _plain(pos) or st.dirty:
        return Res(None, None)
    if not multi:
        if len(pos) > 2:
            return Res(None, None)
        pos, sfx = pos[:1], (pos[1] if len(pos) == 2 else None)
    out = []
    for p in pos:
        b = posixpath.basename(p.rstrip("/")) or ("/" if p.startswith("/") else "")
        if sfx and b != sfx and b.endswith(sfx):
            b = b[: -len(sfx)]
        out.append(b)
    return Res("".join(b + "\n" for b in out), 0)


def h_dirname(st: State, c: Cmd) -> Res:
    flags, pos = parse_args(c.argv[1:], set())
    if not pos or flags or not _plain(pos) or st.dirty:
        return Res(None, None)
    out = []
    for p in pos:
        q = p.rstrip("/") if p.strip("/") else p[:1]
        out.append(posixpath.dirname(q).rstrip("/") or ("/" if q.startswith("/") else "."))
    return Res("".join(d + "\n" for d in out), 0)


def h_realpath(st: State, c: Cmd) -> Res:
    flags, pos = parse_args(c.argv[1:], {"--relative-to", "--relative-base"})
    names = {f for f, _ in flags}
    _note_reads(st, c, {"--relative-to", "--relative-base"})
    # only -s (no symlink resolution, nothing need exist) is computable without the filesystem
    if not (names & {"-s", "--strip", "--no-symlinks"}) or names - {"-s", "--strip", "--no-symlinks", "-m", "-q", "--quiet"} \
            or not pos or not _plain(pos) or st.dirty:
        return Res(None, None)
    out = [posixpath.normpath(st.abspath(p)) for p in pos]
    if any(UNRES in o for o in out):
        return Res(None, None)
    return Res("".join(o + "\n" for o in out), 0)


def h_readlink(st: State, c: Cmd) -> Res:
    _, pos = parse_args(c.argv[1:], set())
    for p in pos:
        st.reads.append(st.abspath(p))
    return Res(None, None)          # resolving links needs the real filesystem


# ---- seq / expr -------------------------------------------------------------------------

def h_seq(st: State, c: Cmd) -> Res:
    if not _plain(c.argv) or st.dirty:
        return Res(None, None)
    out = T.seq(c.argv[1:])
    return Res(out, 0 if out is not None else None)


def h_expr(st: State, c: Cmd) -> Res:
    if not _plain(c.argv) or st.dirty:
        return Res(None, None)
    r = T.expr(c.argv[1:])
    return Res(None, None) if r is None else Res(r[0], r[1])


# ---- read-only inspectors ---------------------------------------------------------------

_VALUE_FLAGS = {"stat": {"-c", "--format", "--printf", "-f"}, "ls": {"-I", "--ignore", "-w", "--width"},
                "du": {"-d", "--max-depth", "-B", "--block-size", "-t", "--threshold"},
                "df": {"-t", "--type", "-x", "--exclude-type", "-B", "--block-size"},
                "file": {"-m", "-F", "--separator", "-e", "-P"}}


def h_inspect(st: State, c: Cmd) -> Res:
    """ls / stat / du / df / file: read-only; the output depends on the real filesystem."""
    _note_reads(st, c, _VALUE_FLAGS.get(c.argv[0], set()))
    return Res(None, None)


def h_date(st: State, c: Cmd) -> Res:
    flags, pos = parse_args(c.argv[1:], {"-d", "--date", "-r", "--reference", "-f", "--file"})
    if any(f in ("-s", "--set") for f, _ in flags) or any(not p.startswith("+") for p in pos):
        return unknown(st, c, "date sets the system clock")
    return Res(None, 0)          # reading the clock is harmless; the value is only known at run time


def h_hostname(st: State, c: Cmd) -> Res:
    flags, pos = parse_args(c.argv[1:], {"-F", "--file", "-b"})
    if pos or any(f in ("-F", "--file", "-b") for f, _ in flags):
        return unknown(st, c, "hostname sets the system host name")
    return Res(None, 0)


# ---- filesystem extras ------------------------------------------------------------------

def h_rmdir(st: State, c: Cmd) -> Res:
    _, pos = parse_args(c.argv[1:], set())
    for p in pos:
        if not p.startswith("$UNPIPE_TMP"):
            return unknown(st, c, "rmdir outside the scratch directory (the executor cannot remove directories)")
    return Res("", 0)            # scratch directories are deleted when the run ends


def h_chown(st: State, c: Cmd) -> Res:
    return unknown(st, c, f"{c.argv[0]} changes file ownership (not performed natively)")


def h_xxd(st: State, c: Cmd) -> Res:
    return _filter(T.xxd)(st, c)


HANDLERS = {
    "fold": _filter(T.fold), "column": _filter(T.column), "fmt": _filter(T.fmt),
    "expand": _filter(T.expand), "unexpand": _filter(T.unexpand),
    "rev": _filter(T.rev), "tac": _filter(T.tac), "nl": _filter(T.nl),
    "sort": _filter(T.sort), "uniq": _filter(T.uniq), "wc": h_wc,
    "paste": _filter(T.paste), "join": h_join,
    "base64": _filter(T.base64_),
    **{n: h_hash for n in T._HASHES if n != "sha256sum"},
    "xxd": h_xxd, "od": h_od,
    "basename": h_basename, "dirname": h_dirname, "realpath": h_realpath, "readlink": h_readlink,
    "seq": h_seq, "expr": h_expr,
    "ls": h_inspect, "stat": h_inspect, "du": h_inspect, "df": h_inspect, "file": h_inspect,
    "date": h_date, "hostname": h_hostname,
    "rmdir": h_rmdir, "chown": h_chown, "chgrp": h_chown,
}
CONSUMES_REDIRECT: set = set()
