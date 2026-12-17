"""unpipe command line."""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__, fetch, hostinfo, parsing
from . import actions as A
from .parsing import crosscheck
from .executor import ExecError, Executor, Options
from .interp import analyze
from .render import render


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="unpipe",
        description="Turn curl|bash installers into a reviewable, safely executed plan.",
        epilog="With no mode flag: show the plan, then (on a terminal) ask whether to run it. "
               "Examples:  unpipe install.sh   |   curl -fsSL https://x.example/i.sh | unpipe   |   unpipe --plan URL")
    ap.add_argument("--version", action="version", version=__version__)
    ap.add_argument("source", nargs="?", help="script URL or file, '-' for stdin, or a quoted 'curl ... | sh -s -- args' one-liner "
                    "(default: read the script from stdin when it is piped)")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--plan", action="store_true", help="only analyze and show what the script would do; never execute")
    mode.add_argument("--run", action="store_true", help="show the plan, then perform it natively (asks first unless -y)")
    ap.add_argument("--parser", default="builtin", choices=list(parsing.FACTORIES),
                    help="shell parser backend (default: builtin; bashlex needs `pip install bashlex`)")
    ap.add_argument("--cross-check", action=argparse.BooleanOptionalAction, default=True,
                    help="(default on) also parse with the other available parsers and shellcheck; a disagreement blocks "
                         "execution. Use --no-cross-check to skip")
    ap.add_argument("-v", "--verbose", action="store_true", help="show parser cross-check notes")
    ap.add_argument("--json", action="store_true", help="print the plan as JSON (implies --plan)")
    ap.add_argument("--arg", action="append", default=[], help="extra argument passed to the script (repeatable)")
    ap.add_argument("--os", dest="os_", help="analyze for another OS (linux|darwin)")
    ap.add_argument("--arch", help="analyze for another arch (amd64|arm64)")
    ap.add_argument("--distro", help="analyze for another distro id (debian, arch, fedora, ...)")
    ap.add_argument("--allow-insecure", "--allow-http", action="store_true", help="permit plain http (not recommended)")
    ap.add_argument("-y", "--yes", action="store_true", help="with --run: don't ask for confirmation")
    ap.add_argument("--dry-run", action="store_true", help="walk through the steps without changing anything")
    ap.add_argument("--allow-exec", action="store_true", help="allow running binaries the script downloaded or installed")
    ap.add_argument("--modify-shell", action="store_true", help="allow appending to shell rc files")
    ap.add_argument("--allow-path", action="append", default=[], help="extra directory writes may touch")
    ap.add_argument("--pin", action="append", default=[], metavar="URL=SHA256", help="require a download to match this checksum")
    return ap


def _tty_input(prompt: str) -> str | None:
    """Ask on the terminal even when stdin carries the script. None if there is no terminal."""
    if sys.stdin.isatty():
        return input(prompt)
    try:
        with open("/dev/tty", "r+") as tty:
            tty.write(prompt)
            tty.flush()
            return tty.readline()
    except OSError:
        return None


def _can_prompt() -> bool:
    if not sys.stdout.isatty():
        return False
    if sys.stdin.isatty():
        return True
    try:
        open("/dev/tty").close()
        return True
    except OSError:
        return False


def main(argv: list | None = None) -> int:
    ap = _build_parser()
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["--"]:
        argv = argv[1:]         # `uv run unpipe -- --plan URL`: a leading `--` is a separator for uv, not for us
    ns = ap.parse_args(argv)
    source = ns.source
    if source is None:
        if sys.stdin.isatty():
            ap.error("no script given: pass a URL/file, or pipe one in (curl -fsSL URL | unpipe)")
        source = "-"
    ns.source = source

    try:
        parsing.use(ns.parser)
        host = hostinfo.detect().with_overrides(ns.os_, ns.arch, ns.distro)
        src = fetch.load(ns.source, ns.arg, ns.allow_insecure)
        plan = analyze(src.text, host, src.origin, src.args)
    except (ValueError, OSError) as e:
        print(f"unpipe: {e}", file=sys.stderr)
        return 2
    if ns.cross_check:
        rep = crosscheck.cross_check(src.text, primary=ns.parser)
        if ns.verbose:
            for n in rep.notes:
                print(f"unpipe: cross-check: {n}", file=sys.stderr)
        for d in rep.disagreements:
            plan.warnings.append(f"parser cross-check: {d}")
            plan.actions.append(A.Unknown(command="<script>", reason=f"parsers disagree: {d}"))

    if ns.json:
        print(json.dumps(plan.to_dict(), indent=2))
        return 0
    if ns.plan:
        print(render(plan))
        return 0

    pins = dict(p.split("=", 1) for p in ns.pin if "=" in p)
    ex = Executor(plan, host, Options(ns.allow_exec, ns.modify_shell, ns.allow_insecure, ns.allow_path, pins, ns.dry_run))
    blockers = ex.blockers()
    print(render(plan, blockers=blockers))

    interactive = _can_prompt()
    if not ns.run and not interactive:
        return 0                    # default mode off a terminal: behave like --plan
    if blockers:
        print("\nRefusing to run: the plan contains steps unpipe can't perform safely. Review the script by hand.", file=sys.stderr)
        return 3
    if not (ns.yes or ns.dry_run):
        answer = _tty_input("\nRun this plan? [y/N] ") if (interactive or ns.run) else None
        if answer is None:
            print("\nunpipe: no terminal to ask on; pass -y to confirm.", file=sys.stderr)
            return 2
        if answer.strip().lower() not in ("y", "yes"):
            print("aborted.")
            return 1
    try:
        print()
        ex.execute()
    except (ExecError, OSError, ValueError, RuntimeError) as e:
        print(f"\nunpipe: {e}", file=sys.stderr)
        return 1
    except Exception as e:  # subprocess.CalledProcessError, tarfile errors, ...
        print(f"\nunpipe: failed: {e}", file=sys.stderr)
        return 1
    print("\ndone.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
