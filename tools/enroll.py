#!/usr/bin/env python3
"""Review installed executables in groups and enroll exact digests into sinterd."""
import argparse
from collections import defaultdict
import fcntl
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

POLICY = Path("/etc/sinter/policy")
GROUPS = {
    "core": r"coreutils.*|grep|sed|gawk|mawk|findutils|diffutils|util-linux.*|busybox.*|systemd.*|udev|libc6|glibc|dbus.*|sudo|polkit.*|login|shadow|passwd|kmod|mount|procps.*",
    "shells": r"bash.*|dash|zsh.*|fish|ksh.*|tcsh|sh",
    "login": r"sddm.*|gdm.*|lightdm.*|greetd.*|xdm|accountsservice|xserver-xorg.*|xorg-server.*|xwayland",
    "desktop": r"plasma.*|kde.*|kwin.*|kio.*|kded.*|kscreen.*|kglobalaccel.*|kactivitymanagerd|gnome.*|mutter.*|nautilus.*|xfce.*|cinnamon.*|xdg-.*|pipewire.*|wireplumber|network.?manager.*",
    "recovery": r"pacman.*|apt.*|dpkg.*|gnupg.*|gpg.*|openssh.*|ssh|nano|vim.*|neovim.*|python3?.*|systemrescue.*",
    "other": r".*",
}
HEX = re.compile(r"[0-9a-f]{64}")


def group(package):
    name = package.partition(":")[0].lower()
    return next(g for g, pattern in GROUPS.items() if re.fullmatch(pattern, name))


def installed():
    """Only use the package DB to discover paths. Never infer publisher trust."""
    db = Path("/var/lib/pacman/local")
    if db.is_dir():
        for desc in sorted(db.glob("*/desc")):
            name = desc.read_text().split("%NAME%\n")[1].splitlines()[0]
            paths = (desc.parent / "files").read_text(errors="surrogateescape")
            paths = paths.partition("%FILES%\n")[2].split("\n\n", 1)[0]
            yield name, ["/" + p for p in paths.splitlines() if not p.endswith("/")]
    else:
        output = subprocess.check_output(
            ["/usr/bin/dpkg-query", "-W", "-f=${binary:Package}\\t${db:Status-Status}\\n"],
            text=True,
        )
        for row in output.splitlines():
            name, status = row.split("\t")
            if status == "installed":
                listing = Path("/var/lib/dpkg/info") / (name + ".list")
                yield name, listing.read_text(errors="surrogateescape").splitlines()


def protected(info):
    return info.st_uid == 0 and not info.st_mode & 0o022


def candidate(path):
    if not path.is_absolute() or ".." in path.parts:
        return False
    try:
        info = path.lstat()
        return stat.S_ISREG(info.st_mode) and bool(info.st_mode & 0o111) and protected(info)
    except FileNotFoundError:
        return False


def measure(path):
    # Hash the opened object, ignoring symlink aliases and mutable parents.
    if not all(protected(p.stat()) for p in path.resolve(strict=True).parents):
        raise ValueError(f"unprotected parent of {path!r}")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        start = os.fstat(f.fileno())
        if not (stat.S_ISREG(start.st_mode) and protected(start) and start.st_mode & 0o111):
            raise ValueError(f"unsafe executable {path!r}")
        h = hashlib.sha256()
        while chunk := f.read(131072):
            h.update(chunk)
        end = os.fstat(f.fileno())
        if (start.st_size, start.st_ctime_ns) != (end.st_size, end.st_ctime_ns):
            raise ValueError(f"changed during enrollment {path!r}")
        return h.hexdigest()


def inventory(wanted):
    groups = defaultdict(lambda: defaultdict(list))
    for package, paths in installed():
        if wanted and package not in wanted:
            continue
        files = [p for p in map(Path, paths) if candidate(p)]
        if files:
            groups[group(package)][package].extend(files)
    return groups


def manifest_entries(data):
    entries = {}
    for line in data.decode().splitlines():
        digest, sep, path = line.partition("  ")
        if not (HEX.fullmatch(digest) and sep and path.startswith("/") and path not in entries):
            raise ValueError("expected unique absolute paths in sha256sum format")
        entries[path] = digest
    if not entries:
        raise ValueError("empty manifest")
    return entries


def verify_manifest(args):
    # Verify precisely the bytes parsed, with a snapshot of the pinned key.
    data = args.manifest.read_bytes()
    public_key = args.key.read_bytes()
    with tempfile.TemporaryDirectory() as td:
        key = Path(td) / "key.pub"
        key.write_bytes(public_key)
        subprocess.run(
            ["/usr/bin/cosign", "verify-blob", "--key", str(key),
             "--bundle", str(args.bundle.resolve(strict=True)), "-"],
            input=data, check=True,
        )
    return hashlib.sha256(public_key).hexdigest(), manifest_entries(data)


def package_rules(package, files, signed, verify_only):
    rules = []
    if signed:
        signer, entries = signed
        rules.append((f"publisher {signer}", "trusted key"))
    for path in files:
        digest = measure(path)
        comment = f"{package!a} {str(path)!a}"
        if signed:
            if entries.get(str(path)) != digest:
                raise ValueError(f"missing or mismatched signed digest for {path!r}")
            rules.append((f"verified {signer} {digest}", comment))
            if not verify_only:
                rules.append((f"approve {signer} {digest}", comment))
        else:
            rules.append((f"allow {digest}", "local administrator exception " + comment))
    return rules


def append_rules(path, rules):
    """Lock the policy directory across read/merge/replace. Preserve prior bytes."""
    path.parent.mkdir(mode=0o700, exist_ok=True)
    directory = os.open(path.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if not protected(os.fstat(directory)):
            raise ValueError("unsafe policy directory")
        fcntl.flock(directory, fcntl.LOCK_EX)
        try:
            info = path.lstat()
        except FileNotFoundError:
            old = b""
        else:
            if not stat.S_ISREG(info.st_mode) or not protected(info):
                raise ValueError("unsafe existing policy")
            old = path.read_bytes()
        known = {" ".join(line.partition("#")[0].split()) for line in old.decode().splitlines()}
        signers = {}
        for line in known.union(rule for rule, _ in rules):
            fields = line.lower().split()
            if len(fields) == 3 and fields[0] == "verified":
                _, key, digest = fields
                if signers.setdefault(digest, key) != key:
                    raise ValueError(f"conflicting publisher for {digest}")
        additions = []
        for rule, comment in rules:
            if rule not in known:
                known.add(rule)
                additions.append(f"# {comment}\n{rule}\n")
        if not additions:
            return 0
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
            tmp = Path(f.name)
            try:
                f.write(old)
                if old and not old.endswith(b"\n"):
                    f.write(b"\n")
                f.write("".join(additions).encode())
                f.flush()
                os.fsync(f.fileno())
                os.replace(tmp, path)
                os.fsync(directory)
            finally:
                tmp.unlink(missing_ok=True)
        return len(additions)
    finally:
        os.close(directory)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true", help="ask before writing policy")
    parser.add_argument("--local", action="store_true", help="allow local hashes without publisher verification")
    parser.add_argument("--package", action="append", help="limit to a package, repeatable")
    parser.add_argument("--group", choices=GROUPS, action="append", help="limit to a group, repeatable")
    parser.add_argument("--manifest", type=Path, help="signed sha256sum list with absolute paths")
    parser.add_argument("--key", type=Path, help="pinned Cosign public key")
    parser.add_argument("--bundle", type=Path, help="detached Cosign bundle")
    parser.add_argument("--verify-only", action="store_true", help="enroll verified provenance without approvals")
    args = parser.parse_args()
    cosign = (args.manifest, args.key, args.bundle)
    if any(cosign) and (args.local or not all(cosign)):
        parser.error("supply --manifest, --key and --bundle together without --local")
    if args.verify_only and not all(cosign):
        parser.error("--verify-only needs verified evidence")
    if args.apply and not (args.local or all(cosign)):
        parser.error("choose explicit --local or supply signed evidence")
    if args.apply and (os.geteuid() != 0 or not sys.stdin.isatty()):
        parser.error("--apply requires root and an interactive terminal")
    signed = verify_manifest(args) if all(cosign) else None
    if signed:
        print("Verified Cosign key SHA-256", signed[0])
    elif args.apply:
        print("WARNING: Local exceptions bypass publisher checks for all accounts.")
    groups = inventory(args.package)
    pending = []
    matched = False
    for name in GROUPS:
        if not groups[name] or (args.group and name not in args.group):
            continue
        matched = True
        packages = groups[name]
        print(name, sum(map(len, packages.values())), "executable files in", len(packages), "packages")
        print(" ".join(ascii(p) for p in sorted(packages)))
        if not args.apply:
            continue
        while True:
            answer = input("Enroll group? [y]es / [d]etails / [q]uit without saving / [N]o ").lower()
            if answer != "d":
                break
            for package, files in packages.items():
                for path in files:
                    print(ascii(package), ascii(str(path)))
        if answer == "q":
            return
        if answer == "y":
            for package, files in packages.items():
                pending.extend(package_rules(package, files, signed, args.verify_only))
    if not matched:
        raise ValueError("no matching installed executables")
    if pending:
        print("Added", append_rules(POLICY, pending), "rules to", POLICY)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, EOFError, subprocess.CalledProcessError) as err:
        sys.exit(f"Enrollment aborted: {err}")
