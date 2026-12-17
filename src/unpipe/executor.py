"""Execute a plan natively, without invoking a shell."""

from __future__ import annotations

import base64
import fnmatch
import bz2
import gzip
import hashlib
import lzma
import os
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import time
import urllib.request
import zipfile
from dataclasses import dataclass, field
from urllib.parse import urlparse

from . import actions as A
from . import gpgkeys
from . import sedlib
from . import github, pkgmgr
from .hostinfo import HostInfo

MAX_DOWNLOAD = 1 << 30
MAX_UNPACKED = 4 << 30   # 4 GiB of decompressed output


class ExecError(Exception):
    pass


@dataclass
class Options:
    allow_exec: bool = False        # permit running binaries the script downloaded/installed
    modify_shell: bool = False      # permit editing shell rc files
    allow_insecure: bool = False
    allow_paths: list = field(default_factory=list)
    pins: dict = field(default_factory=dict)   # url -> expected sha256
    dry_run: bool = False
    keep_tmp: bool = False


class _HTTPSOnly(urllib.request.HTTPRedirectHandler):
    def __init__(self, allow_insecure: bool):
        self.allow_insecure = allow_insecure

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urlparse(newurl).scheme != "https" and not self.allow_insecure:
            raise ExecError(f"redirect to non-https URL refused: {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def decompress_file(fmt: str, src: str, dest: str, cap: int = MAX_UNPACKED):
    """Decompress one file. zstd uses the stdlib module when present (3.14+), else the `zstd` binary (argv, no shell)."""
    def copy(fin):
        n = 0
        with open(dest, "wb") as out:
            while chunk := fin.read(1 << 20):
                n += len(chunk)
                if n > cap:
                    raise ExecError("decompressed output exceeds the size limit (possible decompression bomb)")
                out.write(chunk)

    try:
        if fmt == "gzip":
            with gzip.open(src, "rb") as f:
                copy(f)
        elif fmt == "bz2":
            with bz2.open(src, "rb") as f:
                copy(f)
        elif fmt == "xz":
            with lzma.open(src, "rb") as f:
                copy(f)
        elif fmt == "zstd":
            try:
                from compression import zstd  # Python 3.14+
            except ImportError:
                exe = shutil.which("zstd")
                if not exe:
                    raise ExecError("this plan needs zstd; install it (e.g. your package manager's `zstd`) and retry") from None
                proc = subprocess.Popen([exe, "-d", "-q", "-c", "--", src], stdout=subprocess.PIPE)
                try:
                    copy(proc.stdout)
                finally:
                    proc.stdout.close()
                    if proc.wait() != 0:
                        raise ExecError(f"zstd failed to decompress {src}")
            else:
                with zstd.open(src, "rb") as f:
                    copy(f)
        else:
            raise ExecError(f"unsupported compression format {fmt}")
    except BaseException:
        if os.path.exists(dest):
            os.unlink(dest)
        raise


def dearmor(text: str) -> bytes:
    """ASCII-armored PGP block(s) -> binary packets (what `gpg --dearmor` writes)."""
    out, body, inside, header = b"", [], False, False
    for ln in text.splitlines():
        if ln.startswith("-----BEGIN PGP"):
            inside, header, body = True, True, []
        elif ln.startswith("-----END PGP") and inside:
            try:
                out += base64.b64decode("".join(body), validate=True)
            except ValueError as e:
                raise ExecError(f"corrupt PGP armor: {e}") from None
            inside = False
        elif inside:
            if header and (ln.strip() == "" or ": " in ln):
                header = ln.strip() != ""
                continue
            header = False
            if not ln.startswith("="):      # '=XXXX' is the CRC24 line
                body.append(ln.strip())
    if not out:
        raise ExecError("input is not ASCII-armored PGP data")
    return out


def apply_mode(current: int, spec: str, is_dir: bool = False) -> int:
    if re.fullmatch(r"[0-7]{3,4}", spec):
        return int(spec, 8)
    mode = current & 0o7777
    shift = {"u": 6, "g": 3, "o": 0}
    for clause in spec.split(","):
        m = re.fullmatch(r"([ugoa]*)([-+=])([rwxX]+)", clause)
        if not m:
            raise ExecError(f"unsupported chmod mode {spec!r}")
        who, op, perms = m.groups()
        classes = "ugo" if not who or "a" in who else who
        bits = 0
        for p in perms:
            if p == "X":
                p = "x" if is_dir or mode & 0o111 else ""
            bits |= {"r": 4, "w": 2, "x": 1, "": 0}[p]
        for w in classes:
            if op == "=":
                mode &= ~(7 << shift[w])
            mode = (mode & ~(bits << shift[w])) if op == "-" else (mode | (bits << shift[w]))
    return mode


class Executor:
    def __init__(self, plan: A.Plan, host: HostInfo, opts: Options | None = None, log=print):
        self.plan, self.host, self.opts, self.log = plan, host, opts or Options(), log
        self.home = os.path.expanduser("~")
        self.cwd = os.getcwd()
        self.tmp = ""
        self.env = {}

    # ---- gating ---------------------------------------------------------------------------
    def blockers(self) -> list:
        out = []
        for a in self.plan.actions:
            if a.conditional or (not a.executable and not (isinstance(a, A.RunBinary) and self.opts.allow_exec)):
                out.append(a)
        return out

    def roots(self) -> list:
        extra = [os.path.realpath(os.path.expanduser(p)) for p in self.opts.allow_paths]
        keyrings = ["/usr/share/keyrings", "/etc/apt/keyrings"]   # key files only; repo/source definitions stay off-limits
        base = [self.home, self.tmp, "/usr/local", "/opt", *keyrings] if self.tmp else [self.home, "/usr/local", "/opt", *keyrings]
        return [os.path.realpath(r) for r in base] + extra

    # ---- path helpers -----------------------------------------------------------------------
    def _env(self, name: str) -> str | None:
        defaults = {"HOME": self.home, "PWD": self.cwd, "UNPIPE_TMP": self.tmp,
                    "XDG_CONFIG_HOME": os.path.join(self.home, ".config"),
                    "XDG_DATA_HOME": os.path.join(self.home, ".local/share"),
                    "XDG_CACHE_HOME": os.path.join(self.home, ".cache"),
                    "XDG_BIN_HOME": os.path.join(self.home, ".local/bin")}
        if name in ("HOME", "PWD", "UNPIPE_TMP"):
            return defaults[name]
        if name in ("USER", "LOGNAME", "TMPDIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_BIN_HOME"):
            return os.environ.get(name) or defaults.get(name)
        return None

    def resolve(self, p: str) -> str:
        def sub(m):
            v = self._env(m.group(1) or m.group(2))
            if v is None:
                raise ExecError(f"path uses unsupported variable {m.group(0)!r}: {p!r}")
            return v
        out = os.path.expanduser(re.sub(r"\$(?:\{(\w+)\}|(\w+))", sub, p))
        if "$" in out or "\u27e6" in out:
            raise ExecError(f"unresolved value in path {p!r}")
        return out

    def safe_path(self, p: str, *, allow_root: bool = True) -> str:
        path = self.resolve(p)
        real = os.path.realpath(path)
        for r in self.roots():
            if real == r:
                if allow_root:
                    return path
                raise ExecError(f"refusing to operate on protected directory {path}")
            if real.startswith(r.rstrip("/") + "/"):
                return path
        raise ExecError(f"path outside allowed locations: {path} (use --allow-path to permit)")

    # ---- main loop ----------------------------------------------------------------------------
    def execute(self):
        bl = self.blockers()
        if bl:
            raise ExecError("plan cannot be executed safely:\n" + "\n".join(f"  - {a.describe()}" + (" [conditional]" if a.conditional else "") for a in bl))
        self.tmp = tempfile.mkdtemp(prefix="unpipe-")
        try:
            self._preflight()
            for i, a in enumerate(self.plan.actions, 1):
                self.log(f"[{i}/{len(self.plan.actions)}] {a.describe()}")
                if not self.opts.dry_run:
                    getattr(self, "do_" + a.kind.replace("-", "_"))(a)
        finally:
            if not self.opts.keep_tmp:
                shutil.rmtree(self.tmp, ignore_errors=True)

    def _preflight(self):
        """Fail before changing anything if a path is unresolvable or out of bounds."""
        for a in self.plan.actions:
            for attr in ("path", "dest", "homedir", "keyring"):
                v = getattr(a, attr, None)
                if v and v not in ("/dev/null", "-") and not isinstance(a, (A.PackageInstall,)):
                    if isinstance(a, A.VerifyChecksum) or isinstance(a, A.ShellRcEdit):
                        self.resolve(v)
                    else:
                        self.safe_path(v)
            if isinstance(a, A.Download):
                u = urlparse(a.url)
                if u.scheme != "https" and not (u.scheme == "http" and self.opts.allow_insecure):
                    raise ExecError(f"refusing non-https download: {a.url} (see --allow-insecure)")
            if isinstance(a, A.PackageInstall):
                if a.manager not in ("brew",) and self.host.pkg_manager and a.manager != self.host.pkg_manager and not (
                        {a.manager, self.host.pkg_manager} <= {"dnf", "yum"}):
                    raise ExecError(f"plan wants {a.manager} but host uses {self.host.pkg_manager}")
                pkgmgr.build_argv(a.manager, a.packages, a.update_only, True, a.privileged)

    # ---- actions --------------------------------------------------------------------------------
    def do_make_temp(self, a):
        os.makedirs(self.resolve(a.path), exist_ok=True)

    def do_mkdir(self, a):
        p = self.safe_path(a.path)
        os.makedirs(p, exist_ok=True)
        if a.mode:
            os.chmod(p, apply_mode(os.stat(p).st_mode, a.mode, True))

    def do_decompress(self, a):
        dest = self.safe_path(a.dest)
        decompress_file(a.format, self.safe_path(a.src, allow_root=True), dest)
        self.log(f"      {os.path.getsize(dest)} bytes")

    def do_dearmor_key(self, a):
        dest = self.safe_path(a.dest)
        with open(self.resolve(a.src), encoding="utf-8", errors="strict") as f:
            data = dearmor(f.read())
        with open(dest, "wb") as f:
            f.write(data)
        os.chmod(dest, 0o644)

    def _gpg(self, a, *args):
        exe = shutil.which("gpg") or shutil.which("gpg2")
        if not exe:
            raise ExecError("this plan needs gpg; install gnupg and retry")
        pre = ["--batch", "--no-tty"]
        if a.homedir:
            h = self.safe_path(a.homedir)
            os.makedirs(h, mode=0o700, exist_ok=True)
            os.chmod(h, 0o700)
            pre += ["--homedir", h]
        if a.keyring:
            pre += ["--no-default-keyring", "--keyring", self.safe_path(a.keyring)]
        r = subprocess.run([exe, *pre, *args], capture_output=True, text=True)
        for line in (r.stderr or "").splitlines()[:6]:
            self.log("      gpg: " + line)
        self._gpg_status = r.stdout or ""
        return r.returncode

    def do_gpg_import(self, a):
        key = self.resolve(a.path)
        if a.key_from:
            self.log(f"      key from: {a.key_from}")
        fprs = gpgkeys.fingerprints_of_file(key)
        for f in fprs:
            self.log(f"      key fingerprint: {f}")
        if a.fingerprints and fprs and not set(a.fingerprints) & set(fprs):
            raise ExecError(f"key {a.path} does not have the fingerprint the plan showed ({', '.join(a.fingerprints)})")
        if self._gpg(a, "--import", key) != 0:
            raise ExecError(f"gpg could not import {a.path}")

    def do_gpg_verify(self, a):
        self.log(f"      verifying {a.path} with signature {a.sig}")
        ok = self._gpg(a, "--status-fd=1", "--verify", self.resolve(a.sig), self.resolve(a.path)) == 0
        status = [l.split() for l in self._gpg_status.splitlines() if l.startswith("[GNUPG:]")]
        signer = None
        for f in status:
            if len(f) > 2 and f[1] == "GOODSIG":
                self.log(f"      good signature from {' '.join(f[3:])} (key id {f[2]})")
            elif len(f) > 2 and f[1] == "VALIDSIG":
                signer = f[11] if len(f) > 11 else f[2]
                self.log(f"      signed by key {signer} (signing key {f[2]})")
            elif len(f) > 1 and f[1] in ("BADSIG", "ERRSIG", "NO_PUBKEY", "EXPSIG", "EXPKEYSIG", "REVKEYSIG"):
                self.log(f"      gpg status: {' '.join(f[1:4])}")
        if not ok:
            raise ExecError(f"PGP signature verification FAILED for {a.path}; nothing further was run")
        if a.fingerprints and signer and signer not in a.fingerprints:
            raise ExecError(f"signature was made by {signer}, not by the key the plan showed ({', '.join(a.fingerprints)})")
        self.log("      signature OK")

    def do_package_install(self, a):
        argv = pkgmgr.build_argv(a.manager, a.packages, a.update_only, self.host.is_root, a.privileged)
        self.log("      $ " + " ".join(argv))
        subprocess.run(argv, check=True)

    def do_download(self, a):
        if a.dest == "/dev/null":
            return
        dest = self.safe_path(a.dest)
        url = a.url
        https_only = urllib.request.build_opener(_HTTPSOnly(self.opts.allow_insecure))
        req = urllib.request.Request(url, headers={"User-Agent": "unpipe"})
        os.makedirs(os.path.dirname(dest) or ".", exist_ok=True)
        h, n = hashlib.sha256(), 0
        with https_only.open(req, timeout=60) as r, open(dest, "wb") as f:  # noqa: S310
            if urlparse(r.geturl()).scheme != "https" and not self.opts.allow_insecure:
                raise ExecError(f"download ended on non-https URL {r.geturl()}")
            while chunk := r.read(1 << 20):
                n += len(chunk)
                if n > MAX_DOWNLOAD:
                    raise ExecError("download exceeds 1 GiB limit")
                h.update(chunk)
                f.write(chunk)
        digest = h.hexdigest()
        self.log(f"      sha256 {digest} ({n} bytes)")
        pin = self.opts.pins.get(url)
        if pin:
            if pin.lower() != digest:
                os.unlink(dest)
                raise ExecError(f"checksum mismatch for {url}: expected {pin}, got {digest}")
            self.log("      matches --pin")
            return
        rel = github.parse_release_url(url)
        if rel:
            published = github.published_digest(rel)
            if published is None:
                self.log("      note: GitHub published no digest for this asset; integrity not independently verified")
            elif published != digest:
                os.unlink(dest)
                raise ExecError(f"checksum mismatch for {url}: GitHub says {published}, got {digest}")
            else:
                self.log("      matches digest published by GitHub")

    def do_verify_checksum(self, a):
        if a.expected:
            got = sha256_file(self.resolve(a.path))
            self.log(f"      expected sha256 {a.expected.lower()}")
            self.log(f"      actual   sha256 {got}")
            if a.expected_from:
                self.log(f"      expected value from: {a.expected_from}")
            if got != a.expected.lower():
                raise ExecError(f"checksum mismatch for {a.path}: expected {a.expected.lower()}, got {got}")
            self.log("      checksum OK")
            return
        base = self.resolve(a.path)
        if a.path_from:
            self.log(f"      checksum file from: {a.path_from}")
        with open(self.resolve(a.checksum_file), encoding="utf-8") as f:
            for line in f:
                m = re.match(r"^([0-9a-fA-F]{64})\s+\*?(.+)$", line.strip())
                if not m:
                    continue
                target = os.path.join(base, m.group(2))
                got = sha256_file(target)
                self.log(f"      {m.group(2)}: expected {m.group(1).lower()}")
                self.log(f"      {' ' * len(m.group(2))}  actual   {got}")
                if got != m.group(1).lower():
                    raise ExecError(f"checksum mismatch for {target}: expected {m.group(1).lower()}, got {got}")
                self.log("      checksum OK")

    def do_extract(self, a):
        archive, dest = self.safe_path(a.archive), self.safe_path(a.dest)
        os.makedirs(dest, exist_ok=True)
        want = [m.rstrip("/") for m in a.members]

        def selected(name: str) -> bool:
            return not want or any(name == w or name.startswith(w + "/") for w in want)

        if a.format == "zip":
            with zipfile.ZipFile(archive) as z:
                for info in z.infolist():
                    name = info.filename
                    if not selected(name):
                        continue
                    target = os.path.realpath(os.path.join(dest, name))
                    if name.startswith("/") or not target.startswith(os.path.realpath(dest) + os.sep):
                        raise ExecError(f"unsafe path in zip: {name}")
                    if stat.S_ISLNK(info.external_attr >> 16):
                        raise ExecError(f"zip contains symlink: {name}")
                    if info.is_dir():
                        os.makedirs(target, exist_ok=True)
                        continue
                    os.makedirs(os.path.dirname(target), exist_ok=True)
                    with z.open(info) as src, open(target, "wb") as out:
                        shutil.copyfileobj(src, out)
                    perm = (info.external_attr >> 16) & 0o777
                    if perm:
                        os.chmod(target, perm)
            return
        with open(archive, "rb") as f:
            magic = f.read(4)
        if magic == b"\x28\xb5\x2f\xfd":      # zstd frame: tarfile can't read it directly
            unpacked = os.path.join(self.tmp, f"unzstd-{os.path.basename(archive)}.tar")
            decompress_file("zstd", archive, unpacked)
            archive = unpacked
        with tarfile.open(archive, "r:*") as t:
            members = []
            for m in t.getmembers():
                if not selected(re.sub(r"^(\./)+", "", m.name)):
                    continue
                parts = [p for p in m.name.split("/") if p not in ("", ".")]
                if len(parts) <= a.strip_components:
                    continue
                m.name = "/".join(parts[a.strip_components:])
                members.append(m)
            t.extractall(dest, members=members, filter="data")

    def do_file_op(self, a):
        src = self.resolve(a.src)
        dest = self.safe_path(a.dest)
        if a.op == "symlink":
            if os.path.lexists(dest):
                os.unlink(dest)
            os.symlink(a.src if not a.src.startswith(("$", "~")) else src, dest)
            return
        if a.op == "move":
            self.safe_path(a.src)
        if a.dest.endswith("/") or os.path.isdir(dest):
            dest = os.path.join(dest, os.path.basename(src.rstrip("/")))
            self.safe_path(dest)
        if a.op == "install":
            if os.path.isdir(src):
                raise ExecError(f"install: omitting directory {src}")
            part = f"{dest}.unpipe-{os.getpid()}"
            try:
                shutil.copyfile(src, part)
                os.chmod(part, apply_mode(0o644, a.mode or "755"))
                os.replace(part, dest)        # atomic; never writes through a symlink or into a running binary
            finally:
                if os.path.lexists(part):
                    os.unlink(part)
            return
        if a.op == "move":
            shutil.move(src, dest)
        elif os.path.isdir(src):
            shutil.copytree(src, dest, symlinks=True, dirs_exist_ok=True)
        else:
            if os.path.lexists(dest) and not os.path.isdir(dest):
                os.unlink(dest)  # replace, don't write through a symlink or into a running binary
            shutil.copy2(src, dest)
        if a.mode and os.path.isfile(dest):
            os.chmod(dest, apply_mode(os.stat(dest).st_mode, a.mode))

    def do_edit_file(self, a):
        """sed -i, applied by unpipe's own engine. Atomic replace, mode preserved, optional backup."""
        p = self.safe_path(a.path)
        if not os.path.isfile(p) or os.path.islink(p):
            raise ExecError(f"sed -i: {p} is not a regular file")
        with open(p, encoding="utf-8", errors="surrogateescape", newline="") as f:
            text = f.read()
        try:
            new = sedlib.apply(a.script, text, extended=a.extended, quiet=a.quiet)
        except sedlib.SedError as e:
            raise ExecError(f"sed edit of {p} failed: {e}") from None
        if a.backup_suffix:
            shutil.copy2(p, p + a.backup_suffix)
        mode = os.stat(p).st_mode
        part = f"{p}.unpipe-{os.getpid()}"
        try:
            with open(part, "w", encoding="utf-8", errors="surrogateescape", newline="") as f:
                f.write(new)
            os.chmod(part, mode & 0o7777)
            os.replace(part, p)
        finally:
            if os.path.lexists(part):
                os.unlink(part)
        self.log(f"      {'changed' if new != text else 'no change'}")

    def _find_matches(self, root: str, a) -> list:
        def keep(path: str, depth: int) -> bool:
            if depth < a.mindepth or (a.maxdepth is not None and depth > a.maxdepth):
                return False
            st_ = os.lstat(path)
            kind = "l" if stat.S_ISLNK(st_.st_mode) else "d" if stat.S_ISDIR(st_.st_mode) else "f" if stat.S_ISREG(st_.st_mode) else "?"
            if a.type and kind != a.type:
                return False
            base = os.path.basename(path.rstrip("/")) or path
            if a.name and not fnmatch.fnmatchcase(base, a.name):
                return False
            if a.iname and not fnmatch.fnmatchcase(base.lower(), a.iname.lower()):
                return False
            if a.older_days is not None and (time.time() - st_.st_mtime) <= a.older_days * 86400:
                return False
            return True

        if not os.path.lexists(root):
            return []
        found = [root] if keep(root, 0) else []
        if os.path.islink(root) or not os.path.isdir(root):
            return found
        for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
            depth = dirpath[len(root):].count(os.sep) + (1 if dirpath != root else 0) if dirpath != root else 0
            if a.maxdepth is not None and depth >= a.maxdepth:
                dirnames[:] = []
            for n in dirnames + filenames:
                full = os.path.join(dirpath, n)
                if keep(full, depth + 1):
                    found.append(full)
        return found

    def do_find_apply(self, a):
        root = self.safe_path(a.root)
        matches = self._find_matches(root, a)
        for m in matches:                                   # validate everything before touching anything
            self.safe_path(m, allow_root=False)
        self.log(f"      {len(matches)} match(es)")
        if a.op == "chmod":
            for m in matches:
                if not os.path.islink(m):
                    os.chmod(m, apply_mode(os.stat(m).st_mode, a.mode, os.path.isdir(m)))
            return
        for m in sorted(matches, key=lambda x: x.count(os.sep), reverse=True):   # children before parents
            if not os.path.lexists(m):
                continue
            if os.path.islink(m) or os.path.isfile(m):
                os.unlink(m)
            elif os.path.isdir(m):
                if a.op == "remove-tree":
                    shutil.rmtree(m)
                else:
                    try:
                        os.rmdir(m)                         # find -delete only removes empty directories
                    except OSError:
                        pass

    def do_chmod(self, a):
        p = self.safe_path(a.path)
        os.chmod(p, apply_mode(os.stat(p).st_mode, a.mode, os.path.isdir(p)))

    def do_remove(self, a):
        p = self.safe_path(a.path, allow_root=False)
        if os.path.islink(p) or os.path.isfile(p):
            os.unlink(p)
        elif os.path.isdir(p):
            if not a.recursive:
                raise ExecError(f"{p} is a directory (rm without -r)")
            shutil.rmtree(p)

    def do_write_file(self, a):
        p = self.safe_path(a.path)
        with open(p, "a" if a.append else "w", encoding="utf-8") as f:
            f.write(a.content)

    def do_shell_rc_edit(self, a):
        p = self.resolve(a.path)
        if not self.opts.modify_shell:
            self.log(f"      skipped (use --modify-shell). Add this to {p} yourself if you want it: {a.line.strip()}")
            return
        existing = ""
        if os.path.exists(p):
            with open(p, encoding="utf-8") as f:
                existing = f.read()
        if a.line.strip() in existing:
            self.log("      already present")
            return
        with open(p, "a", encoding="utf-8") as f:
            f.write(("\n" if existing and not existing.endswith("\n") else "") + a.line.rstrip("\n") + "\n")

    def do_run_binary(self, a):
        argv = [self.resolve(x) if x.startswith(("$", "~")) else x for x in a.argv]
        self.log("      $ " + " ".join(argv))
        subprocess.run(argv, check=True, cwd=self.cwd, env={**os.environ, "UNPIPE_TMP": self.tmp})
