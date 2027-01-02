"""Sign and audit local executable inventories."""
import argparse
import fcntl
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys

from .enrollment import reconcile
from .packages import inventory
from .process import run
from .signing import load, save


def dispatch():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, default=Path("/var/lib/linux-tcc"))
    commands = parser.add_subparsers(dest="command", required=True)
    init = commands.add_parser("init")
    init.add_argument("--manager", choices=["dpkg", "rpm", "pacman"])
    enroll = commands.add_parser("enroll")
    enroll.add_argument("--yes", action="store_true")
    enroll.add_argument("packages", nargs="*")
    commands.add_parser("exclude").add_argument("packages", nargs="+")
    commands.add_parser("status")
    commands.add_parser("sync")
    commands.add_parser("verify")
    args = parser.parse_args()
    os.umask(0o077)
    if os.geteuid() == 0:
        os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    directory = args.state
    if args.command == "init":
        directory.mkdir(mode=0o700, exist_ok=True)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("state must be a private directory owned by the caller")
    with (directory / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if args.command == "init":
            if any(p.name != "lock" for p in directory.iterdir()):
                raise ValueError("state directory already populated")
            available = [m for m, tool in (("dpkg", "dpkg-query"), ("rpm", "rpm"), ("pacman", "pacman"))
                         if shutil.which(tool)]
            if not args.manager and len(available) != 1:
                parser.error("specify --manager")
            manager = args.manager or available[0]
            current = inventory(manager)
            run("openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt",
                "rsa_keygen_bits:3072", "-out", directory / "private.pem", stderr=subprocess.PIPE)
            run("openssl", "pkey", "-in", directory / "private.pem", "-pubout",
                "-out", directory / "public.pem")
            save(directory, dict(schema=1, manager=manager, installed=current, approved={},
                                 skipped=sorted(current), pending=[]))
            print(f"Recorded {len(current)} baseline packages. Run enroll to approve them.")
            return 0
        state = load(directory)
        if args.command == "status":
            print("Manager", state["manager"])
            for label in ("approved", "pending", "excluded", "skipped"):
                names = set(state.get(label, []))
                if label == "skipped":
                    names -= set(state.get("excluded", []))
                print(f"{label} ({len(names)})", *sorted(names))
            return 0
        current = inventory(state["manager"])
        if args.command == "sync" and current == state["installed"] and not state["pending"]:
            return 0
        status = reconcile(state, current, args.command, getattr(args, "packages", []),
                           getattr(args, "yes", False))
        if args.command != "verify":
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
