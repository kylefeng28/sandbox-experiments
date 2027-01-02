"""Sign and audit local executable inventories."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys

from .enrollment import GROUPS, manual, reconcile
from .provenance import Options
from .verification import verify
from .packages import inventory
from .process import run
from .signing import load, save
from . import storage


def dispatch():
    parser = argparse.ArgumentParser(description=__doc__)
    locations = parser.add_mutually_exclusive_group()
    locations.add_argument("--state", type=Path, help="inventory directory")
    locations.add_argument("--system", dest="state", action="store_const", const=storage.SYSTEM,
                           help="use the root-owned system inventory")
    commands = parser.add_subparsers(dest="command", required=True)
    init = commands.add_parser("init")
    init.add_argument("--manager", choices=["dpkg", "rpm", "pacman"])
    enroll = commands.add_parser("enroll")
    enroll.add_argument("--yes", action="store_true")
    enroll.add_argument("packages", nargs="*")
    commands.add_parser("exclude").add_argument("packages", nargs="+")
    commands.add_parser("status")
    sync = commands.add_parser("sync")
    check = commands.add_parser("verify")
    check.add_argument("targets", nargs="*", help="executable paths or enrolled package names")
    check.add_argument("--group", action="append", choices=GROUPS, default=[])
    check.add_argument("-v", "--verbose", action="store_true")
    for command in (enroll, sync, check):
        levels = command.add_mutually_exclusive_group()
        for mode in ("local", "strict"):
            levels.add_argument("--" + mode, dest="mode", action="store_const", const=mode, default="auto")
        if command is enroll:
            levels.add_argument("--manual", dest="mode", action="store_const", const="manual")
        command.add_argument("--archives", type=Path, help="additional package archive directory")
        command.add_argument("--download", action="store_true", help="fetch missing exact versions")

    args = parser.parse_args()
    if getattr(args, "download", False) and args.mode in ("manual", "local"):
        parser.error("--download requires automatic or strict verification")
    os.umask(0o077)
    if os.geteuid() == 0:
        os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    directory = storage.location(args.state, args.command)
    with storage.access(directory, args.command):
        if args.command == "init":
            available = [m for m, tool in (("dpkg", "dpkg-query"), ("rpm", "rpm"), ("pacman", "pacman"))
                         if shutil.which(tool)]
            if not args.manager and len(available) != 1:
                parser.error("specify --manager")
            manager = args.manager or available[0]
            current = inventory(manager)
            run("openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt",
                "rsa_keygen_bits:3072", "-out", storage.private_key(directory), stderr=subprocess.PIPE)
            run("openssl", "pkey", "-in", storage.private_key(directory), "-pubout",
                "-out", directory / "public.pem")
            save(directory, dict(schema=1, manager=manager, installed=current, approved={},
                                 skipped=sorted(current), pending=[]))
            if directory == storage.SYSTEM:
                storage.publish(directory)
            print(f"Recorded {len(current)} baseline packages. Run enroll to approve them.")
            return 0
        state, signature = load(directory, with_signature=True)
        if args.command == "status":
            print("Manager", state["manager"])
            print("Manual paths", *state.get("manual", {}))
            print("Strict updates", *state.get("strict", []))
            for label in ("approved", "pending", "excluded", "skipped"):
                names = set(state.get(label, []))
                if label == "skipped":
                    names -= set(state.get("excluded", []))
                print(f"{label} ({len(names)})", *sorted(names))
            return 0
        options = Options(getattr(args, "mode", "auto"), getattr(args, "archives", None),
                          getattr(args, "download", False))
        shared_reader = directory == storage.SYSTEM and os.geteuid() != 0
        if options.archives is None and not shared_reader:
            options.archives = directory / "archives"
        if options.mode == "manual":
            manual(state, args.packages, args.yes)
            save(directory, state)
            return 0
        current = inventory(state["manager"])
        if args.command == "verify":
            return verify(state, current, signature, options, args.targets, args.group, args.verbose)
        if args.command == "sync" and current == state["installed"] and not state["pending"]:
            return 0
        status = reconcile(state, current, args.command, getattr(args, "packages", []),
                           getattr(args, "yes", False), options)
        if inventory(state["manager"]) != current:
            raise ValueError("package set changed during scan, retry")
        save(directory, state)
        return status


def main():
    try:
        return dispatch()
    except (ValueError, OSError, subprocess.CalledProcessError, EOFError, KeyError) as exc:
        print(f"linux-tcc — {exc}", file=sys.stderr)
        return 1
