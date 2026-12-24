"""Wrapper commands: they run another command (`env X=1 cmd`, `timeout 10 cmd`, `sudo cmd`, `xargs cmd`, ...).

The wrapped command goes through the normal dispatch (functions, builtins, handlers) via `State.dispatch`, so it is
analyzed exactly as if it had been written alone, and the actions it records keep their own risk (the outer command
inherits the max). `sudo`/`doas` additionally mark everything the inner command does as privileged and raise it to HIGH.
A wrapper option we don't understand makes the whole command an Unknown (fail closed).
"""

from __future__ import annotations

import re
import shlex

from .. import actions as A
from ..state import UNRES, Cmd, Res, State
from .common import unknown, unknown_redirect

_ASSIGN = re.compile(r"^[A-Za-z_]\w*=")


def _bad(st: State, c: Cmd, why: str) -> Res:
    return unknown(st, c, f"{c.argv[0]}: {why}")


def _benign(st: State, c: Cmd) -> Res:
    """A wrapper with no command to run just prints something harmless."""
    if c.out_mode in ("write", "append"):
        unknown_redirect(st, c, f"redirects `{c.argv[0]}` output we cannot compute to a file")
    return Res(None, 0)


def run_inner(st: State, c: Cmd, argv: list, *, priv: bool = False, dirty: bool = False, env: dict | None = None,
              cwd: str | None = None) -> Res:
    """Analyze `argv` as a command of its own. The wrapper's stdin/stdout plumbing is passed on to it."""
    inner = Cmd(argv=list(argv), stdin=c.stdin, stdin_text=c.stdin_text, piped_out=c.piped_out, capture=c.capture,
                pipe=c.pipe,
                out_mode=c.out_mode, out_path=c.out_path, heredoc=c.heredoc, raw=" ".join(argv))
    if argv and c.arg_words and c.argv[-len(argv):] == argv:
        inner.source = c.source
        inner.arg_words = c.arg_words[-len(argv):]
    n0 = len(st.plan.actions)
    saved = (st.priv, st.dirty, dict(st.env), st.cwd)
    st.priv = st.priv or priv
    st.dirty = st.dirty or dirty
    if env:
        st.env.update(env)
    if cwd:
        st.cwd = st.abspath(cwd)
    try:
        res = st.dispatch(inner)
    finally:
        st.priv, st.dirty, st.env, st.cwd = saved
    if priv:
        for a in st.plan.actions[n0:]:
            if a.risk != A.CRITICAL:
                a.risk = A.HIGH
            a.privileged = True
    return res


def _skip_opts(args: list, spec: dict) -> tuple[list | None, str]:
    """Strip leading options. spec: option -> takes_value (bool). Supports -x VAL, -xVAL, --long=VAL, --long VAL.
    Returns (rest, "") or (None, offending-option)."""
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            return args[i + 1:], ""
        if not a.startswith("-") or a == "-":
            break
        name = a.split("=", 1)[0] if a.startswith("--") else a
        if name in spec:
            i += 2 if (spec[name] and "=" not in a) else 1
            continue
        if not a.startswith("--") and len(a) > 2 and a[:2] in spec and spec[a[:2]]:
            i += 1                                  # -n5
            continue
        if re.fullmatch(r"-\d+", a) and "-N" in spec:
            i += 1                                  # nice -5
            continue
        return None, a
    return args[i:], ""


def _simple(name: str, spec: dict, *, need_cmd: bool = False):
    """Handler for `name [options] cmd args...`."""
    def h(st: State, c: Cmd) -> Res:
        rest, bad = _skip_opts(c.argv[1:], spec)
        if rest is None:
            return _bad(st, c, f"unsupported option {bad}")
        if not rest:
            return _bad(st, c, "no command to run") if need_cmd else _benign(st, c)
        return run_inner(st, c, rest)
    return h


# ---- env ---------------------------------------------------------------------------------

def h_env(st: State, c: Cmd) -> Res:
    args = c.argv[1:]
    envset: dict = {}
    cwd = None
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            i += 1
            break
        if a in ("-i", "--ignore-environment", "-", "-0", "--null", "-v", "--debug"):
            i += 1
        elif a in ("-u", "--unset", "-C", "--chdir", "-S", "--split-string"):
            if i + 1 >= len(args):
                return _bad(st, c, f"{a} needs a value")
            val = args[i + 1]
            if a in ("-C", "--chdir"):
                cwd = val
            elif a in ("-S", "--split-string"):
                if UNRES in val:
                    return _bad(st, c, "-S string is not known")
                try:
                    args = args[:i] + shlex.split(val) + args[i + 2:]
                except ValueError:
                    return _bad(st, c, "cannot split -S string")
                continue
            i += 2
        elif re.match(r"^(--unset|--chdir)=", a) or (a.startswith(("-u", "-C")) and len(a) > 2 and not a.startswith("--")):
            if a.startswith(("-C", "--chdir")):
                cwd = a.split("=", 1)[1] if "=" in a else a[2:]
            i += 1
        elif a.startswith("-"):
            return _bad(st, c, f"unsupported option {a}")
        else:
            break
    while i < len(args) and _ASSIGN.match(args[i]):
        k, _, v = args[i].partition("=")
        envset[k] = v
        i += 1
    rest = args[i:]
    if not rest:
        return _benign(st, c)           # `env` / `env A=b`: just prints the environment
    return run_inner(st, c, rest, env=envset, cwd=cwd)


# ---- timeout / time / command / exec / builtin --------------------------------------------

def h_timeout(st: State, c: Cmd) -> Res:
    rest, bad = _skip_opts(c.argv[1:], {"-k": True, "--kill-after": True, "-s": True, "--signal": True,
                                        "--foreground": False, "--preserve-status": False, "-v": False, "--verbose": False})
    if rest is None:
        return _bad(st, c, f"unsupported option {bad}")
    if len(rest) < 2:
        return _bad(st, c, "needs DURATION and a command")
    if not re.fullmatch(r"\d+(\.\d+)?[smhd]?", rest[0]) and UNRES not in rest[0]:
        return _bad(st, c, f"bad duration {rest[0]!r}")
    return run_inner(st, c, rest[1:])


def h_time(st: State, c: Cmd) -> Res:
    rest, bad = _skip_opts(c.argv[1:], {"-p": False, "-v": False, "--portability": False, "--verbose": False})
    if rest is None:
        return _bad(st, c, f"unsupported option {bad}")       # -o/-f/-a write or format output
    return run_inner(st, c, rest) if rest else Res("", 0)


def h_command(st: State, c: Cmd) -> Res:
    rest, bad = _skip_opts(c.argv[1:], {"-p": False})
    if rest is None:
        return _bad(st, c, f"unsupported option {bad}")
    return run_inner(st, c, rest) if rest else Res("", 0)


def h_exec(st: State, c: Cmd) -> Res:
    rest, bad = _skip_opts(c.argv[1:], {"-c": False, "-l": False, "-a": True})
    if rest is None:
        return _bad(st, c, f"unsupported option {bad}")
    if not rest:
        if c.out_mode:
            return _bad(st, c, "redirects the script's own file descriptors")
        return Res("", 0)
    return run_inner(st, c, rest)


# ---- sudo / doas -------------------------------------------------------------------------

_SUDO = {"-u": True, "-g": True, "-h": True, "-p": True, "-C": True, "-U": True, "-r": True, "-t": True, "-D": True,
         "-R": True, "-T": True, "-E": False, "-H": False, "-n": False, "-S": False, "-b": False, "-A": False,
         "-P": False, "--preserve-env": False, "--non-interactive": False, "--user": True, "--group": True}
_DOAS = {"-u": True, "-C": True, "-n": False}
_SUDO_NOCMD = {"-l", "-v", "-k", "-K", "-V", "-h", "--list", "--validate", "--reset-timestamp", "--remove-timestamp",
               "--version", "--help"}


def _sudo(st: State, c: Cmd, spec: dict) -> Res:
    args = c.argv[1:]
    if any(a in _SUDO_NOCMD for a in args[:3]) and c.argv[0] == "sudo":
        return _benign(st, c)           # list privileges / refresh the timestamp: runs nothing
    rest, bad = _skip_opts(args, spec)
    if rest is None:
        return _bad(st, c, f"unsupported option {bad} (shell, edit or other mode)")
    env = {}
    while rest and _ASSIGN.match(rest[0]):
        k, _, v = rest[0].partition("=")
        env[k] = v
        rest = rest[1:]
    if not rest:
        return _bad(st, c, "no command (would start a shell)")
    return run_inner(st, c, rest, priv=True, env=env)


def h_sudo(st: State, c: Cmd) -> Res:
    return _sudo(st, c, _SUDO)


def h_doas(st: State, c: Cmd) -> Res:
    return _sudo(st, c, _DOAS)


# ---- xargs -------------------------------------------------------------------------------

_XARGS = {"-0": False, "--null": False, "-r": False, "--no-run-if-empty": False, "-t": False, "--verbose": False,
          "-x": False, "--exit": False, "-n": True, "--max-args": True, "-L": True, "--max-lines": True,
          "-P": True, "--max-procs": True, "-s": True, "--max-chars": True, "-d": True, "--delimiter": True,
          "-E": True, "-I": True, "-i": False, "--replace": False}


def h_xargs(st: State, c: Cmd) -> Res:
    args = c.argv[1:]
    repl = None
    for k, a in enumerate(args):            # find -I REPL before options are consumed
        if not a.startswith("-"):
            break
        if a == "-I" and k + 1 < len(args):
            repl = args[k + 1]
        elif a.startswith("-I") and len(a) > 2:
            repl = a[2:]
        elif a in ("-i", "--replace"):
            repl = "{}"
        elif a.startswith("--replace="):
            repl = a.split("=", 1)[1]
    rest, bad = _skip_opts(args, _XARGS)
    if rest is None:
        return _bad(st, c, f"unsupported option {bad}")      # -a FILE, -p (interactive), ...
    marker = f"{UNRES}xargs\u27e7"
    cmd = rest or ["echo"]
    if repl:
        cmd = [x.replace(repl, marker) for x in cmd]
    else:
        cmd = cmd + [marker]
    return run_inner(st, c, cmd, dirty=True)   # items come from stdin at run time: whatever it does is conditional


# ---- flock -------------------------------------------------------------------------------

def h_flock(st: State, c: Cmd) -> Res:
    rest, bad = _skip_opts(c.argv[1:], {"-s": False, "-x": False, "-e": False, "-u": False, "-n": False, "-o": False,
                                        "-F": False, "--shared": False, "--exclusive": False, "--unlock": False,
                                        "--nonblock": False, "--nb": False, "--close": False, "--no-fork": False,
                                        "-w": True, "--timeout": True, "--wait": True, "-E": True,
                                        "--conflict-exit-code": True})
    if rest is None:
        return _bad(st, c, f"unsupported option {bad}")       # -c COMMAND runs a shell string
    if not rest:
        return _bad(st, c, "needs a lock file")
    lock, cmd = rest[0], rest[1:]
    if not lock.isdigit():
        st.add(A.WriteFile(path=st.abspath(lock), content="", append=True))      # the lock file is created if missing
    if not cmd:
        return Res("", 0)
    return run_inner(st, c, cmd)


# ---- the rest ----------------------------------------------------------------------------

def h_stdbuf(st: State, c: Cmd) -> Res:
    spec = {"-i": True, "-o": True, "-e": True, "--input": True, "--output": True, "--error": True}
    rest, bad = _skip_opts(c.argv[1:], spec)
    if rest is None:
        return _bad(st, c, f"unsupported option {bad}")
    return run_inner(st, c, rest) if rest else _bad(st, c, "no command to run")


def h_ionice(st: State, c: Cmd) -> Res:
    spec = {"-c": True, "-n": True, "-t": False, "--class": True, "--classdata": True, "--ignore": False}
    rest, bad = _skip_opts(c.argv[1:], spec)
    if rest is None:
        return _bad(st, c, f"unsupported option {bad}")       # -p/-P/-u change other processes
    return run_inner(st, c, rest) if rest else _benign(st, c)


HANDLERS = {
    "env": h_env, "timeout": h_timeout, "time": h_time, "command": h_command, "exec": h_exec,
    "builtin": _simple("builtin", {}, need_cmd=True),
    "nohup": _simple("nohup", {}, need_cmd=True),
    "nice": _simple("nice", {"-n": True, "--adjustment": True, "-N": False}),
    "setsid": _simple("setsid", {"-f": False, "--fork": False, "-w": False, "--wait": False, "-c": False,
                                 "--ctty": False}, need_cmd=True),
    "sudo": h_sudo, "doas": h_doas, "xargs": h_xargs, "flock": h_flock, "stdbuf": h_stdbuf, "ionice": h_ionice,
}
# the wrapped command handles any redirection itself (it gets the same stdout plumbing)
CONSUMES_REDIRECT = set(HANDLERS)
