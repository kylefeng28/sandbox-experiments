#!/usr/bin/env python3
"""Review installed executables in groups and enroll exact digests into sinterd."""
import argparse
from collections import defaultdict
import fcntl
import gzip
import lzma
import tarfile
import time
from email.utils import parsedate_to_datetime
import hashlib
import shutil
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
            ["/usr/bin/dpkg-query", "-W", "--showformat=${binary:Package}\\t${db:Status-Status}\\n"],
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


def export_manifest(path, files):
    lines = []
    for item in sorted(set(files)):
        name = str(item)
        if len(name.splitlines()) != 1 or name.endswith(("\n", "\r")) or "\\" in name:
            raise ValueError(f"unsupported sha256sum path {item!r}")
        lines.append(f"{measure(item)}  {name}\n")
    data = "".join(lines).encode()
    manifest_entries(data)
    with path.open("xb") as f:
        f.write(data)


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


def authenticated_key(td, keyring, allowed_keys, arguments):
    gpg = ["/usr/bin/gpg", "--homedir", td, "--no-options", "--batch", "--no-autostart"]
    subprocess.run(gpg + ["--import", keyring.resolve(strict=True)], check=True,
                   stderr=subprocess.DEVNULL)
    status = subprocess.check_output(gpg + ["--status-fd", "1", *arguments], text=True)
    records = [line.split() for line in status.splitlines() if line.startswith("[GNUPG:] ")]
    valid = [r[-1] for r in records if r[1] == "VALIDSIG" and r[-1] in allowed_keys]
    rejected = {"EXPKEYSIG", "EXPSIG", "REVKEYSIG", "BADSIG", "ERRSIG", "KEYREVOKED"}
    if not valid or any(r[1] in rejected for r in records):
        raise ValueError("unacceptable or unpinned OpenPGP signature")
    primary = valid[0]
    exported = subprocess.check_output(gpg + ["--export", primary])
    if not exported:
        raise ValueError("could not export authenticated key")
    signer = hashlib.sha256(exported).hexdigest()
    print(f"OpenPGP primary {primary}, policy ID {signer}")
    return signer


def apt_catalog(args):
    """Follow a pinned InRelease signature to a Packages index by exact digest."""
    with tempfile.TemporaryDirectory() as td:
        plain = Path(td) / "Release"
        signer = authenticated_key(td, args.apt_keyring, args.fingerprint,
                                   ["--output", plain, "--verify", args.apt_release.resolve(strict=True)])
        release = plain.read_text()
    for line in release.splitlines():
        if line.startswith("Valid-Until: "):
            if parsedate_to_datetime(line[13:]).timestamp() <= time.time():
                raise ValueError("expired APT release")
    data = args.apt_index.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    matched = None
    for row in ("\n" + release).partition("\nSHA256:\n")[2].splitlines():
        if not row.startswith(" "):
            break
        fields = row.split()
        if len(fields) == 3 and fields[:2] == [digest, str(len(data))] and re.fullmatch(
            r"(?:.*/)?Packages(?:\.xz|\.gz)?", fields[2]
        ):
            matched = fields[2]
            break
    if not matched:
        raise ValueError("APT index missing from authenticated Release or digest mismatch")
    if matched.endswith(".xz"):
        data = lzma.decompress(data)
    elif matched.endswith(".gz"):
        data = gzip.decompress(data)
    index = {}
    for stanza in data.decode().split("\n\n"):
        record = dict(line.split(": ", 1) for line in stanza.splitlines()
                      if not line.startswith(" ") and ": " in line)
        if "Package" in record and HEX.fullmatch(record.get("SHA256", "")):
            index[record["Package"], record["Version"], record["Architecture"]] = record["SHA256"]
    return signer, index


def apt_evidence(package, catalog, archives):
    signer, index = catalog
    version, arch = subprocess.check_output(
        ["/usr/bin/dpkg-query", "-W", "--showformat=${Version}\\t${Architecture}", package], text=True
    ).split("\t")
    name = package.partition(":")[0]
    expected = index.get((name, version, arch))
    if not expected:
        raise ValueError(f"missing installed version in signed index for {package}")
    with tempfile.TemporaryDirectory() as td:
        archive = Path(td) / "archive.deb"
        for path in archives.glob(f"{name}_*_{arch}.deb"):
            shutil.copyfile(path, archive)
            with archive.open("rb") as f:
                digest = hashlib.sha256()
                while data := f.read(131072):
                    digest.update(data)
            if digest.hexdigest() == expected:
                break
        else:
            raise ValueError(f"no authenticated cached deb for {package}")
        entries = {}
        with subprocess.Popen(["/usr/bin/dpkg-deb", "--fsys-tarfile", archive],
                              stdout=subprocess.PIPE) as child:
            with tarfile.open(fileobj=child.stdout, mode="r|") as files:
                for item in files:
                    if item.isfile():
                        h = hashlib.sha256()
                        f = files.extractfile(item)
                        while block := f.read(131072):
                            h.update(block)
                        entries["/" + item.name.removeprefix("./")] = h.hexdigest()
            child.stdout.read()
            if child.wait():
                raise ValueError("failed to read authenticated deb")
    return signer, entries


def arch_evidence(package, keyring, allowed_keys):
    """Verify a matching signed archive in a private snapshot before parsing."""
    db = Path("/var/lib/pacman/local")
    desc = next(p.read_text() for p in db.glob(f"{package}-*/desc")
                if f"%NAME%\n{package}\n" in p.read_text())
    version = desc.split("%VERSION%\n")[1].splitlines()[0]
    arch = desc.split("%ARCH%\n")[1].splitlines()[0]
    source = Path("/var/cache/pacman/pkg") / f"{package}-{version}-{arch}.pkg.tar.zst"
    with tempfile.TemporaryDirectory() as td:
        archive = Path(td) / "archive"
        shutil.copyfile(source, archive)
        signature = Path(td) / "archive.sig"
        shutil.copyfile(str(source) + ".sig", signature)
        signer = authenticated_key(td, keyring, allowed_keys, ["--verify", signature, archive])
        tar = ["/usr/bin/bsdtar", "-xOf", archive]
        info = subprocess.check_output(tar + [".PKGINFO"], text=True).splitlines()
        if f"pkgname = {package}" not in info or f"pkgver = {version}" not in info or f"arch = {arch}" not in info:
            raise ValueError(f"wrong package archive for {package}")
        mtree = gzip.decompress(subprocess.check_output(tar + [".MTREE"]))
        entries = {}
        for line in mtree.splitlines():
            if not line.startswith(b"./"):
                continue
            name, *fields = line.split()
            name = re.sub(rb"\\([0-7]{3})", lambda m: bytes([int(m[1], 8)]), name[1:])
            for field in fields:
                if field.startswith(b"sha256digest="):
                    entries[os.fsdecode(name)] = field.partition(b"=")[2].decode("ascii")
        return signer, entries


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
    parser.add_argument("--arch-keyring", type=Path, help="OpenPGP public keys for Arch cached packages")
    parser.add_argument("--fingerprint", action="append", type=str.upper, help="trusted OpenPGP primary fingerprint, repeatable")
    parser.add_argument("--apt-keyring", type=Path, help="OpenPGP public keys for APT")
    parser.add_argument("--apt-release", type=Path, help="clear-signed InRelease")
    parser.add_argument("--apt-index", type=Path, help="original Packages, Packages.xz or Packages.gz")
    parser.add_argument("--apt-archives", type=Path, default=Path("/var/cache/apt/archives"))
    parser.add_argument("--export-manifest", type=Path, help="create unsigned sha256sum inventory on a trusted host")
    args = parser.parse_args()
    cosign = (args.manifest, args.key, args.bundle)
    if any(cosign) and (args.local or not all(cosign)):
        parser.error("supply --manifest, --key and --bundle together without --local")
    apt = (args.apt_keyring, args.apt_release, args.apt_index)
    if args.export_manifest and (args.apply or args.local or any(apt) or any(cosign) or args.arch_keyring):
        parser.error("--export-manifest only accepts package or group selection")
    if any(apt):
        if not Path("/usr/bin/dpkg-deb").is_file():
            parser.error("APT verification requires dpkg-deb")
        if not all(apt) or not args.fingerprint or args.local or any(cosign) or args.arch_keyring:
            parser.error("use --apt-keyring, --apt-release, --apt-index and --fingerprint together as the only source")
    elif args.arch_keyring or args.fingerprint:
        if not args.arch_keyring or not args.fingerprint or args.local or any(cosign):
            parser.error("use --arch-keyring and --fingerprint together and separately from other sources")
        if not Path("/var/lib/pacman/local").is_dir():
            parser.error("Arch verification requires an installed pacman database")
    if args.verify_only and not (all(cosign) or args.arch_keyring or all(apt)):
        parser.error("--verify-only needs verified evidence")
    if args.apply and not (args.local or all(cosign) or args.arch_keyring or all(apt)):
        parser.error("choose explicit --local or supply signed evidence")
    if args.apply and (os.geteuid() != 0 or not sys.stdin.isatty()):
        parser.error("--apply requires root and an interactive terminal")
    signed = verify_manifest(args) if all(cosign) else None
    if signed:
        print("Verified Cosign key SHA-256", signed[0])
    elif args.local and args.apply:
        print("WARNING: Local exceptions bypass publisher checks for all accounts.")
    catalog = apt_catalog(args) if all(apt) else None
    groups = inventory(args.package)
    pending = []
    export = []
    matched = False
    for name in GROUPS:
        if not groups[name] or (args.group and name not in args.group):
            continue
        matched = True
        packages = groups[name]
        print(name, sum(map(len, packages.values())), "executable files in", len(packages), "packages")
        print(" ".join(ascii(p) for p in sorted(packages)))
        if args.export_manifest:
            for files in packages.values():
                export.extend(files)
            continue
        if args.apply:
            while True:
                answer = input("Enroll group? [y]es / [d]etails / [q]uit without saving / [N]o ").lower()
                if answer != "d":
                    break
                for package, files in packages.items():
                    for path in files:
                        print(ascii(package), ascii(str(path)))
            if answer == "q":
                return
            if answer != "y":
                continue
        elif not (signed or args.arch_keyring or catalog):
            continue
        for package, files in packages.items():
            if args.arch_keyring:
                signed = arch_evidence(package, args.arch_keyring, args.fingerprint)
            elif catalog:
                signed = apt_evidence(package, catalog, args.apt_archives)
            rules = package_rules(package, files, signed, args.verify_only)
            if args.apply:
                pending.extend(rules)
        if not args.apply:
            print("All selected files verified. No policy changes.")
    if not matched:
        raise ValueError("no matching installed executables")
    if export:
        export_manifest(args.export_manifest, export)
        print("Wrote unsigned manifest to", args.export_manifest)
    if pending:
        print("Added", append_rules(POLICY, pending), "rules to", POLICY)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, EOFError, tarfile.TarError, lzma.LZMAError, subprocess.CalledProcessError) as err:
        sys.exit(f"Enrollment aborted: {err}")
