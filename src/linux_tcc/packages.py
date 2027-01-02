import gzip
import hashlib
import os
from pathlib import Path
import re
import stat

from .process import run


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


def measure(path, expected=None):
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
    if expected is not None and not re.fullmatch("[0-9a-f]{32}|[0-9a-f]{64}|[0-9a-f]{128}", expected):
        raise ValueError("missing or unsupported package digest")
    algorithm = {32: "md5", 64: "sha256", 128: "sha512"}[len(expected)] if expected else "sha256"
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
    if expected is not None and check.hexdigest() != expected:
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
