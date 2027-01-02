"""Authenticate exact package archives before inspecting their executable payloads."""
import base64
from dataclasses import dataclass
from glob import escape
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile

from .process import run


class Unavailable(ValueError):
    """No local archive or trust material. Never raised for invalid evidence."""


@dataclass
class Options:
    mode: str = "auto"
    archives: Path | None = None
    download: bool = False


def sha256(stream):
    digest = hashlib.sha256()
    while data := stream.read(1024 * 1024):
        digest.update(data)
    return digest.hexdigest()


def payload(command):
    """Stream authenticated contents without extracting paths onto the host."""
    hashes, links = {}, {}
    with subprocess.Popen(command, stdout=subprocess.PIPE) as proc:
        with proc.stdout, tarfile.open(fileobj=proc.stdout, mode="r|") as archive:
            for entry in archive:
                path = "/" + entry.name.removeprefix("./").lstrip("/")
                if ".." in Path(path).parts or path in hashes or path in links:
                    raise ValueError(f"ambiguous archive path {path!r}")
                if entry.islnk():
                    links[path] = "/" + entry.linkname.removeprefix("./").lstrip("/")
                elif entry.isfile() and entry.mode & 0o111:
                    hashes[path] = sha256(archive.extractfile(entry))
            # Allow the producer to finish writing tar padding.
            while proc.stdout.read(65536):
                pass
        if proc.wait():
            raise ValueError("archive reader failed")
    for path, target in links.items():
        if target in hashes:
            hashes[path] = hashes[target]
    return hashes


def arch_identity(name, version):
    desc = Path("/var/lib/pacman/local") / f"{name}-{version}" / "desc"
    arch = desc.read_text().partition("%ARCH%\n")[2].partition("\n")[0]
    if not re.fullmatch(r"[a-zA-Z0-9_+-]+", arch):
        raise ValueError("invalid Arch package architecture")
    return arch


APT_LISTS = Path("/var/lib/apt/lists")
KEYRINGS = Path("/usr/share/keyrings")


def debian_hash(name, version, arch):
    """Follow gpgv's authenticated plaintext through a local APT Packages index."""
    from email.parser import BytesHeaderParser
    from email.utils import parsedate_to_datetime
    import time

    invalid = False
    for distro in ("debian", "ubuntu"):
        key = KEYRINGS / f"{distro}-archive-keyring.gpg"
        if not key.exists():
            continue
        for release in sorted(APT_LISTS.glob("*_InRelease")):
            # Only use signed plaintext emitted by gpgv, never parse the wrapper.
            result = subprocess.run(["gpgv", "--keyring", key, "--output", "-", release],
                                    capture_output=True)
            if result.returncode:
                invalid = True
                continue
            metadata = BytesHeaderParser().parsebytes(result.stdout)
            if metadata.get("Valid-Until") and parsedate_to_datetime(metadata["Valid-Until"]).timestamp() < time.time():
                invalid = True
                continue
            for row in metadata.get("SHA256", "").splitlines():
                if not row.strip():
                    continue
                digest, size, member = row.split()
                if not re.fullmatch(r"[\w.+/-]+/binary-[\w-]+/Packages", member):
                    continue
                if arch != "all" and not member.endswith(f"/binary-{arch}/Packages"):
                    continue
                prefix = release.name.removesuffix("InRelease") + member.replace("/", "_")
                for suffix in ("", ".lz4", ".xz", ".gz", ".zst"):
                    index = APT_LISTS / (prefix + suffix)
                    if not index.is_file():
                        continue
                    data = run("/usr/lib/apt/apt-helper", "cat-file", index)
                    if len(data) != int(size) or hashlib.sha256(data).hexdigest() != digest:
                        raise ValueError("APT Packages index failed SHA-256 verification")
                    for block in data.split(b"\n\n"):
                        if not block.startswith(b"Package: " + name.encode() + b"\n"):
                            continue
                        info = BytesHeaderParser().parsebytes(block)
                        if info["Version"] == version and info["Architecture"] == arch:
                            if not re.fullmatch("[0-9a-f]{64}", info.get("SHA256", "")):
                                raise ValueError("missing authenticated .deb SHA-256")
                            return info["SHA256"], release.name, digest, str(key)
    if invalid:
        raise ValueError("APT metadata expired or failed authentication and no valid match exists")
    raise Unavailable("no matching authenticated APT index")


def locate(manager, name, version, options, tmp):
    if manager == "pacman":
        arch = arch_identity(name, version)
        package = name
        roots = [Path("/var/cache/pacman/pkg")]
        pattern = escape(f"{name}-{version}-{arch}") + ".pkg.tar*"
    elif manager == "dpkg":
        arch = run("dpkg-query", "-W", "--showformat=${Architecture}", name).decode().strip()
        package = name.split(":")[0]
        roots = [Path("/var/cache/apt/archives")]
        pattern = escape(f"{package}_{version.replace(':', '%3a')}_{arch}.deb")
    else:
        package, arch = name.rsplit(".", 1)
        roots = [Path("/var/cache") / x for x in ("dnf", "libdnf5", "yum")]
        pattern = escape(f"{package}-{version.split(':', 1)[-1]}.{arch}.rpm")
    if options.archives:
        roots.insert(0, options.archives)
    for root in roots:
        matches = root.rglob(pattern) if manager == "rpm" else root.glob(pattern)
        for file in sorted(matches):
            if file.is_file() and not file.name.endswith((".sig", ".part")):
                if manager == "pacman" and not Path(str(file) + ".sig").is_file():
                    continue
                return file, package, arch
    if not options.download:
        raise Unavailable("exact archive or detached signature unavailable")
    # Download only into a private scratch directory.
    if manager == "pacman":
        url = run("pacman", "-Sp", "--cachedir", tmp, "--print-format", "%l",
                  f"{name}={version}").decode().strip()
        filename = url.rsplit("/", 1)[-1]
        if not url.startswith("https://") or not filename.startswith(f"{name}-{version}-{arch}.pkg.tar"):
            raise ValueError("no exact HTTPS pacman URL")
        for suffix in ("", ".sig"):
            run("curl", "-q", "--proto", "=https", "-fsSL", "-o", tmp / (filename + suffix), url + suffix)
    elif manager == "dpkg":
        subprocess.run(["apt-get", "download", f"{name}={version}"], cwd=tmp, check=True)
    else:
        run("dnf", "download", "--destdir", tmp, f"{package}-{version}.{arch}")
    files = list(tmp.glob(pattern))
    files = [f for f in files if not f.name.endswith(".sig")]
    if len(files) != 1:
        raise ValueError("download did not yield one exact package")
    return files[0], package, arch


def authenticate(manager, archive, package, version, arch):
    if manager == "pacman":
        try:
            run("pacman-key", "--verify", str(archive) + ".sig", archive, stderr=subprocess.PIPE)
        except subprocess.CalledProcessError as error:
            raise ValueError(f"detached signature verification failed for {archive.name}") from error
        fields = run("bsdtar", "-xOf", archive, ".PKGINFO").decode().splitlines()
        for key, value in [("pkgname", package), ("pkgver", version), ("arch", arch)]:
            if [x for x in fields if x.startswith(key + " = ")] != [f"{key} = {value}"]:
                raise ValueError("Arch package identity mismatch")
        return dict(validation="pacman-key trusted detached PGP signature",
                    detached=base64.b64encode(Path(str(archive) + ".sig").read_bytes()).decode())
    if manager == "dpkg":
        expected, release, index, keyring = debian_hash(package, version, arch)
        with archive.open("rb") as stream:
            if sha256(stream) != expected:
                raise ValueError("authenticated .deb digest mismatch")
        return dict(validation="gpgv InRelease → Packages → .deb", release=release, keyring=keyring, index_sha256=index)
    report = subprocess.run(["rpmkeys", "--checksig", "--verbose", archive], check=True,
                            stdout=subprocess.PIPE, env=dict(os.environ, LC_ALL="C")).stdout.decode()
    # Digest-only RPMs can also exit zero.
    if not (re.search(r"(?im)^\s*(?:Header )?.*signature.*:\s*OK\s*$", report)
            and re.search(r"(?im)^\s*Payload SHA(?:256|384|512) digest:\s*OK\s*$", report)):
        raise ValueError("RPM requires verified signature and payload digest")
    fmt = "%{NAME} %{EPOCHNUM}:%{VERSION}-%{RELEASE} %{ARCH}"
    if run("rpm", "-qp", "--qf", fmt, archive).decode() != f"{package} {version} {arch}":
        raise ValueError("RPM identity mismatch")
    return {"validation": "rpmkeys signature and payload digest"}


def authenticated_files(manager, name, versions, options):
    hashes, proofs = {}, []
    for version in versions:
        if options.download and options.archives:
            options.archives.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=options.archives if options.download else None) as scratch:
            tmp = Path(scratch)
            source, package, arch = locate(manager, name, version, options, tmp)
            # Verify and read the same private snapshot even if the cache changes.
            archive = tmp / source.name
            if source != archive:
                shutil.copyfile(source, archive)
                if manager == "pacman":
                    shutil.copyfile(str(source) + ".sig", str(archive) + ".sig")
            evidence = authenticate(manager, archive, package, version, arch)
            with archive.open("rb") as stream:
                evidence.update(archive=archive.name, sha256=sha256(stream))
            proofs.append(evidence)
            command = (["dpkg-deb", "--fsys-tarfile", archive] if manager == "dpkg" else
                       ["bsdtar", "-cf", "-", "--format", "pax", "@" + str(archive)])
            try:
                entries = payload(command)
            except tarfile.TarError as error:
                raise ValueError("invalid archive payload") from error
            for path, digest in entries.items():
                if hashes.setdefault(path, digest) != digest:
                    raise ValueError(f"conflicting archive entries for {path}")
            if source == archive and options.archives:
                if manager == "pacman":
                    os.replace(str(archive) + ".sig", options.archives / (archive.name + ".sig"))
                os.replace(archive, options.archives / archive.name)
    return hashes, proofs
