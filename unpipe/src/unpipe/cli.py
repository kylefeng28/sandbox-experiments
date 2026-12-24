"""unpipe command line."""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__, fetch, history, hostinfo, inventory, parsing, plandiff, shellrun, viewer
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
    ap.add_argument("--history", action="store_true", help="list the versions of this script unpipe has seen/run, then exit")
    ap.add_argument("--no-history", action="store_true", help="don't read or write the per-source history/cache")
    ap.add_argument("--history-dir", metavar="DIR", help="where history is kept (default: $XDG_STATE_HOME/unpipe)")
    ap.add_argument("--as", dest="as_", metavar="ID", help="track history under this name instead of the script's URL/path")
    ap.add_argument("--diff", action="store_true", help="when the script changed since the last run, always show the text diff (in a pager on a terminal)")
    ap.add_argument("--inventory", action="store_true", help="show the full file/network inventory (reads, writes, modifies, removes, "
                    "downloads, installed executables, sensitive paths); a compact one is always shown when non-empty")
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


def _ask_yes(prompt: str) -> bool:
    answer = _tty_input(prompt)
    return bool(answer) and answer.strip().lower() in ("y", "yes")


def _offer_script(ns, src) -> None:
    """No earlier version to compare with: offer to read the script itself (syntax colored, in a pager)."""
    if ns.json or not _can_prompt():
        return
    lines = src.text.count("\n") + 1
    if _ask_yes(f"\nShow the script ({lines} lines) before going on? [y/N] "):
        viewer.show(src.text, "script")


def _list_history(ns) -> int:
    src = ns.source
    if src == "-":
        print("unpipe: --history needs a URL or file to look up", file=sys.stderr)
        return 2
    one = fetch.parse_oneliner(src) if " " in src else None
    ident = ns.as_ or history.identity(src, one[0] if one else src)
    versions = history.History(ns.history_dir).versions(ident)
    if not versions:
        print(f"no history for {ident}")
        return 0
    print(f"history for {ident}")
    print(f"  {'first seen':<11} {'last seen':<11} {'last run':<11} {'sha256':<10} {'risk':<7} blockers")
    for v in sorted(versions, key=lambda v: v.first_seen):
        print(f"  {history.short_date(v.first_seen):<11} {history.short_date(v.last_seen):<11} "
              f"{history.short_date(v.last_ok_run):<11} {v.sha256[:8]:<10} {v.risk or '?':<7} {v.blockers}")
    return 0


def _track_history(ns, src, plan, host):
    """Record this script, compare it with the version last run, and print what changed.
    Returns (History, source id) when tracking is on, else (None, None)."""
    ident = None if ns.no_history else (ns.as_ or history.identity(ns.source, src.origin))
    if ident is None:
        _offer_script(ns, src)
        return None, None, None
    h = history.History(ns.history_dir)
    try:
        baseline, cur, is_new = h.record_seen(ident, src.text, plan.sha256, src.args, plan.max_risk, len(plan.blockers()))
    except OSError as e:
        print(f"unpipe: history disabled ({e})", file=sys.stderr)
        _offer_script(ns, src)
        return None, None, None
    info = {"source": ident, "new": is_new, "baseline": baseline.sha256 if baseline else None}
    sha8 = plan.sha256[:8]
    if baseline is None:
        print(f"history: first time this source has been seen (sha256 {sha8}); recorded." if is_new else
              f"history: seen before ({history.short_date(cur.first_seen)}), never run; no other version on record.")
        _offer_script(ns, src)
        return h, ident, info
    if baseline.sha256 == plan.sha256:
        print(f"history: unchanged since you last ran it on {history.short_date(baseline.last_ok_run)} (sha256 {sha8}).")
        return h, ident, info
    old_text = h.text(ident, baseline.sha256)
    when = (f"you last ran it on {history.short_date(baseline.last_ok_run)}" if baseline.last_ok_run
            else f"it was last seen on {history.short_date(baseline.last_seen)} (never run)")
    print(f"history: THE SCRIPT HAS CHANGED since {when}")
    print(f"         sha256 {baseline.sha256[:8]} -> {sha8}")
    if old_text is None:
        print("         (the old script text is no longer in the cache, so no comparison is possible)")
        return h, ident, info
    try:
        old_plan = analyze(old_text, host, src.origin, src.args)
        summary = plandiff.summarize(old_plan, plan, old_text, src.text)
    except Exception as e:          # never let history break the main flow
        print(f"         (could not compare with the previous version: {e})")
        return h, ident, info
    print("what changed in what the script does (old version re-analyzed on this machine):")
    print(viewer.safe_text(plandiff.render_summary(summary)))
    info["changes"] = summary.to_dict()
    diff = plandiff.unified(old_text, src.text, f"previous ({history.short_date(baseline.last_ok_run or baseline.last_seen)} {baseline.sha256[:8]})",
                            f"current ({sha8})")
    if ns.diff:
        print()
        viewer.show(diff, "diff")
    elif _can_prompt() and not ns.json:
        if _ask_yes("\nShow the full text diff against that version? [y/N] "):
            viewer.show(diff, "diff")
    else:
        print("  (pass --diff to see the text diff)")
    print()
    return h, ident, info


def _unsafe_fallback(ns, src, plan, blockers, note_run) -> int:
    """The plan can't be performed under the guardrails. Offer (never assume) to run the original script in a shell."""
    refuse = "\nRefusing to run: the plan contains steps unpipe can't perform safely. Review the script by hand."
    if ns.dry_run:
        print(refuse, file=sys.stderr)
        return 3
    if plan.max_risk == A.CRITICAL:
        bar = "!" * 78
        print(f"\n{bar}")
        if any(isinstance(a, A.AssembledCommand) for a in plan.actions):
            print("!! CRITICAL: the script constructs command names from obfuscated or assembled inputs.")
        if any(isinstance(a, A.NestedScript) and a.shell for a in plan.actions):
            print("!! CRITICAL: piped input can run arbitrary shell commands with your privileges.")
        if any(isinstance(a, A.SuspiciousText) and a.risk == A.CRITICAL for a in plan.actions):
            print("!! CRITICAL: hidden characters can disguise what the shell will execute (Trojan Source).")
        print(f"!! Do not run this script. Review the findings above.\n{bar}")
    print(f"\nunpipe can't run this under its guardrails: {len(blockers)} step(s) above are unknown, unverifiable or blocked.\n"
          f"You can still run the ORIGINAL script in a {shellrun.pick_shell(src.text)} shell. That is exactly what `curl | sh` would do:\n"
          "no guardrails, no checksum pins, full access to your account.")
    if plan.max_risk == A.CRITICAL:
        answer = _tty_input("CRITICAL risk. Type 'run anyway' to run it in a shell regardless: ")
        answer = "y" if answer and answer.strip().lower() == "run anyway" else "n"
    else:
        answer = _tty_input("Run the original script in a shell anyway? [y/N] ")     # -y deliberately does not answer this
    if answer is None or answer.strip().lower() not in ("y", "yes"):
        print(refuse, file=sys.stderr)
        return 3
    print()
    rc = shellrun.run(src.text, src.args)
    note_run("ok" if rc == 0 else "failed")
    if rc:
        print(f"\nunpipe: the script exited with status {rc}", file=sys.stderr)
    return rc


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
    if ns.history:
        return _list_history(ns)

    try:
        parsing.use(ns.parser)
        host = hostinfo.detect().with_overrides(ns.os_, ns.arch, ns.distro)
        src = fetch.load(ns.source, ns.arg, ns.allow_insecure)
        plan = analyze(src.text, host, src.origin, src.args)
    except (ValueError, OSError) as e:
        print(f"unpipe: {viewer.safe_text(str(e))}", file=sys.stderr)
        return 2
    if ns.cross_check:
        rep = crosscheck.cross_check(src.text, primary=ns.parser)
        if ns.verbose:
            for n in rep.notes:
                print(f"unpipe: cross-check: {viewer.safe_text(n)}", file=sys.stderr)
        for d in rep.disagreements:
            plan.warnings.append(f"parser cross-check: {d}")
            plan.actions.append(A.Unknown(command="<script>", reason=f"parsers disagree: {d}"))

    hist, ident, info = None, None, None
    if ns.json:
        import contextlib
        import io
        with contextlib.redirect_stdout(io.StringIO()):     # keep stdout pure JSON; the summary goes into the document
            hist, ident, info = _track_history(ns, src, plan, host)
        doc = plan.to_dict()
        doc["inventory"] = inventory.build(plan).to_dict()
        if info:
            doc["history"] = info
        print(json.dumps(doc, indent=2))
        return 0
    hist, ident, info = _track_history(ns, src, plan, host)
    if ns.plan:
        print(render(plan, inventory_detail=ns.inventory))
        return 0

    pins = dict(p.split("=", 1) for p in ns.pin if "=" in p)
    ex = Executor(plan, host, Options(ns.allow_exec, ns.modify_shell, ns.allow_insecure, ns.allow_path, pins, ns.dry_run))
    blockers = ex.blockers()
    print(render(plan, blockers=blockers, inventory_detail=ns.inventory))

    interactive = _can_prompt()
    if not ns.run and not interactive:
        return 0                    # default mode off a terminal: behave like --plan
    def note_run(status: str):
        if hist and not ns.dry_run:
            try:
                hist.record_run(ident, plan.sha256, status)
            except OSError:
                pass
    if blockers:
        return _unsafe_fallback(ns, src, plan, blockers, note_run)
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
        note_run("failed")
        print(f"\nunpipe: {e}", file=sys.stderr)
        return 1
    except Exception as e:  # subprocess.CalledProcessError, tarfile errors, ...
        note_run("failed")
        print(f"\nunpipe: failed: {e}", file=sys.stderr)
        return 1
    note_run("ok")
    print("\ndone.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
