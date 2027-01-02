#!/usr/bin/env python3
"""Sign and audit local executable inventories. Python 3.10+, OpenSSL 3."""
import argparse
import base64
import fcntl
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time

GROUPS = {
    "base": "coreutils coreutils-* grep sed gawk mawk findutils util-linux* busybox* libc6 glibc systemd systemd-* sudo",
    "shells": "sh bash bash-* dash zsh fish ksh* tcsh",
    "login": "sddm* gdm* lightdm* greetd* ly",
    "desktop": "plasma* kde* kwin* kscreen* dolphin konsole gnome* mutter* nautilus xfce* cinnamon* mate-* sway hyprland",
    "tools": "apt* dpkg* rpm* dnf* yum* pacman* git gcc* python* openssl",
    "other": "*",
}


def group(name):
    from fnmatch import fnmatchcase
    return next(g for g, patterns in GROUPS.items()
                if any(fnmatchcase(name, p) for p in patterns.split()))


def run(*args, data=None, stderr=None):
    return subprocess.run(args, input=data, stderr=stderr, stdout=subprocess.PIPE, check=True).stdout


def inventory(manager):
    if manager == "pacman":
        rows = [line.split() for line in run("pacman", "-Q").decode().splitlines()]
    elif manager == "dpkg":
        fmt = r"${db:Status-Status}\t${binary:Package}\t${Version}\n"
        rows = [line.split("\t")[1:] for line in
                run("dpkg-query", "-W", "--showformat=" + fmt).decode().splitlines()
                if line.startswith("installed\t")]
    else:
        fmt = r"%{NAME}.%{ARCH}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n"
        rows = [line.split("\t") for line in run("rpm", "-qa", "--qf", fmt).decode().splitlines()]
    result = {}
    for name, version in sorted(rows):
        if name.startswith("-") or "/" in name or "/" in version:
            raise ValueError("invalid package identifier")
        result.setdefault(name, []).append(version)
    if not result:
        raise ValueError("empty package inventory")
    return result


def pacman_files(path):
    with gzip.open(path, "rt", encoding="utf8") as stream:
        for line in stream:
            if not line.startswith("./"):
                continue
            name, *fields = line.split()
            if name in ("./.BUILDINFO", "./.PKGINFO", "./.MTREE", "./.INSTALL", "./.CHANGELOG"):
                continue
            if "type=dir" in fields or "type=link" in fields:
                continue
            raw = re.sub(rb"\\([0-7]{3})", lambda m: bytes([int(m[1], 8)]), name[1:].encode())
            yield os.fsdecode(raw), next((f.split("=", 1)[1] for f in fields
                                          if f.startswith("sha256digest=")), "")


def has_pacman_signature(name, versions):
    desc = Path("/var/lib/pacman/local") / f"{name}-{versions[0]}" / "desc"
    validation = desc.read_bytes().partition(b"%VALIDATION%\n")[2].split(b"\n\n")[0]
    return b"pgp" in validation.splitlines()


def candidates(manager, name, versions):
    if manager == "pacman":
        yield from pacman_files(Path("/var/lib/pacman/local") / f"{name}-{versions[0]}" / "mtree")
    elif manager == "dpkg":
        sums = Path("/var/lib/dpkg/info") / (name + ".md5sums")
        expected = {}
        if sums.exists():
            for line in sums.read_bytes().split(b"\n"):
                if line and not line.startswith(b"\\"):
                    expected["/" + os.fsdecode(line[34:])] = line[:32].decode()
        for line in run("dpkg-query", "-L", name).split(b"\n"):
            path = os.fsdecode(line)
            if path.startswith("/"):
                yield path, expected.get(path, "")
    else:
        fmt = r"[%{FILENAMES}\t%{FILEDIGESTS}\n]"
        for line in run("rpm", "-q", "--qf", fmt, name).splitlines():
            path, digest = line.rsplit(b"\t", 1)
            yield os.fsdecode(path), digest.decode()


def measure(path, expected):
    """Never execute candidates or follow final symlinks."""
    if not path.startswith("/") or ".." in Path(path).parts:
        raise ValueError("unsafe path")
    try:
        before = os.lstat(path)
    except FileNotFoundError:
        if expected:
            raise
        return None
    if not stat.S_ISREG(before.st_mode) or not before.st_mode & 0o111:
        if expected and not stat.S_ISREG(before.st_mode):
            raise ValueError("unexpected file type")
        return None
    if before.st_mode & 0o022 or (os.geteuid() == 0 and before.st_uid != 0):
        raise ValueError("unsafe owner or write permissions")
    if not re.fullmatch("[0-9a-f]{32}|[0-9a-f]{64}|[0-9a-f]{128}", expected):
        raise ValueError("missing or unsupported package digest")
    algorithm = {32: "md5", 64: "sha256", 128: "sha512"}[len(expected)]
    check = hashlib.new(algorithm, usedforsecurity=False)
    sha = check if algorithm == "sha256" else hashlib.sha256()
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        if not os.path.samestat(before, os.fstat(f.fileno())):
            raise ValueError("file replaced")
        while chunk := f.read(1024 * 1024):
            check.update(chunk)
            if check is not sha:
                sha.update(chunk)
        after = os.fstat(f.fileno())
        if before.st_ctime_ns != after.st_ctime_ns or not os.path.samestat(after, os.lstat(path)):
            raise ValueError("file changed")
    if check.hexdigest() != expected:
        raise ValueError("package digest mismatch")
    return dict(path=path, sha256=sha.hexdigest(), package_digest=expected,
                uid=before.st_uid, gid=before.st_gid, mode=stat.S_IMODE(before.st_mode))


def scan(manager, name, versions):
    files = {}
    for path, digest in candidates(manager, name, versions):
        try:
            record = measure(path, digest)
        except (ValueError, OSError) as error:
            raise ValueError(f"{path!r} {error}") from error
        if record:
            files[path] = record
    return files


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def load(directory):
    envelope = json.loads((directory / "inventory.json").read_bytes())
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        sig = Path(tmp) / "signature"
        sig.write_bytes(base64.b64decode(envelope["signature"], validate=True))
        run("openssl", "dgst", "-sha256", "-verify", directory / "public.pem",
            "-signature", sig, data=canonical(envelope["payload"]))
    return envelope["payload"]


def save(directory, state):
    state["updated"] = int(time.time())
    public = run("openssl", "pkey", "-in", directory / "private.pem", "-pubout")
    if public != (directory / "public.pem").read_bytes():
        raise ValueError("signing key does not match public key")
    signature = run("openssl", "dgst", "-sha256", "-sign", directory / "private.pem",
                    data=canonical(state))
    with tempfile.NamedTemporaryFile(dir=directory, delete=False) as f:
        f.write(canonical(dict(payload=state, signature=base64.b64encode(signature).decode())))
        f.flush()
        os.fsync(f)
    os.replace(f.name, directory / "inventory.json")


def review(names, manager, assume_yes):
    selected = set()
    for category in GROUPS:
        packages = sorted(n for n in names if group(
            n.rsplit(".", 1)[0] if manager == "rpm" else n.split(":")[0]) == category)
        if not packages:
            continue
        print(f"{category} ({len(packages)})", " ".join(packages))
        if assume_yes:
            selected.update(packages)
            continue
        answer = input("Enroll group [y/N], pick packages [p], or finish [q]? ").strip().lower()
        if answer == "q":
            break
        if answer == "y":
            selected.update(packages)
        if answer == "p":
            selected.update(set(input("Space-separated names? ").split()) & set(packages))
    return selected


def reconcile(state, current, command, requested=(), yes=False):
    manager = state["manager"]
    old = state["installed"]
    approved = state["approved"]
    excluded = set(state.get("excluded", []))
    pending = set(state["pending"]) & current.keys()
    changed = {name for name in current if current[name] != old.get(name)}
    if command == "verify":
        failed = current != old or bool(pending)
        if current != old:
            print("Package inventory changed. Run sync.")
        if pending:
            print("Pending", *sorted(pending))
        targets = approved.keys()
    else:
        failed = False
        for name in (set(approved) - current.keys()) | changed:
            approved.pop(name, None)
        # A skipped baseline package remains skipped through upgrades.
        pending.update(n for n in changed if n not in state["skipped"])
        if command == "exclude":
            excluded.update(requested)
            for name in excluded:
                approved.pop(name, None)
            pending -= excluded
            state["skipped"] = sorted(set(state["skipped"]) | excluded)
            targets = set()
        elif command == "sync":
            targets = pending.copy()
        else:
            unknown = set(requested) - current.keys()
            if unknown:
                raise ValueError(f"unknown packages {sorted(unknown)}")
            targets = review(requested or (current.keys() - approved.keys() - excluded), manager, yes)

        state["installed"] = current
    for name in sorted(targets):
        try:
            if name not in current or current[name] != state["installed"][name]:
                raise ValueError("version changed or removed")
            if command == "sync" and manager == "pacman" and not has_pacman_signature(name, current[name]):
                raise ValueError("no recorded PGP validation, review manually")
            files = scan(manager, name, current[name])
            if command == "verify":
                if files != approved[name]["files"]:
                    raise ValueError("executable inventory changed")
            else:
                approved[name] = dict(files=files, source="automatic" if command == "sync" else "manual")
                excluded.discard(name)
                pending.discard(name)
                if name in state["skipped"]:
                    state["skipped"].remove(name)
        except (OSError, ValueError, subprocess.CalledProcessError) as error:
            print(f"{name} {error}", file=sys.stderr)
            failed = True
    state["excluded"] = sorted(excluded)
    state["pending"] = sorted(pending)
    print(f"{len(approved)} packages approved, {sum(len(p['files']) for p in approved.values())} executables, "
          f"{len(pending)} pending")
    return int(failed or bool(pending))


def main():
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


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError, subprocess.CalledProcessError, EOFError, KeyError) as exc:
        sys.exit(f"Enrollment failed — {exc}")
