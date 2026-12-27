"""Shared policy for the wxguard launchers. Run with Python -I -S."""
import argparse
import ctypes
import hashlib
import os
from pathlib import Path
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit
import uuid

ROOT = Path(__file__).resolve().parent
POLICY = ROOT / "policy"
LIMIT = 16 * 1024 * 1024
MAC = sys.platform == "darwin"


class Denied(Exception):
    pass


def warn(message):
    print("wxguard:", message, file=sys.stderr, flush=True)


def entries(name):
    return {s.strip() for s in (POLICY / name).read_text().splitlines()
            if s.strip() and not s.lstrip().startswith("#")}


def attribute(fd, name, value, create=False):
    if MAC:
        libc = ctypes.CDLL(None, use_errno=True)
        if value is None:
            result = libc.fgetxattr(fd, name.encode(), None, ctypes.c_size_t(0), 0, 0)
        else:
            result = libc.fsetxattr(fd, name.encode(), value, ctypes.c_size_t(len(value)),
                                    0, 2 if create else 0)
        if result < 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err))
    elif value is None:
        os.getxattr(fd, name)
    else:
        os.setxattr(fd, name, value, os.XATTR_CREATE if create else 0)


MARK = "com.apple.quarantine" if MAC else "user.quarantine"


def mark(fd, origin=None):
    value = f"0083;{int(time.time()):x};wxguard;{uuid.uuid4()}".encode() if MAC else b"1"
    attribute(fd, MARK, value, create=True)
    if origin:
        if MAC:
            attribute(fd, "com.apple.metadata:kMDItemWhereFroms",
                      plistlib.dumps([origin], fmt=plistlib.FMT_BINARY))
        else:
            attribute(fd, "user.xdg.origin.url", origin.encode())


def bounded(stream):
    data = stream.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise Denied("input exceeds 16 MiB")
    return data


def regular(path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise Denied("expected a regular file")
        return bounded(stream)


def signed(original, snapshot):
    # Verify the copy that will run. Never search the caller's PATH for verifiers.
    for ext in (".minisig", ".sig", ".asc"):
        sidecar = Path(str(original) + ext)
        if not sidecar.is_file():
            continue
        sig = snapshot.parent / "signature"
        sig.write_bytes(regular(sidecar))
        if ext == ".minisig":
            commands = [["minisign", "-Vm", snapshot, "-x", sig, "-p", pub]
                        for pub in (POLICY / "minisign_keys").glob("*.pub")]
        else:
            ring = POLICY / "trusted.gpg"
            commands = [["gpgv", "--keyring", ring, sig, snapshot]] if ring.is_file() else []
        for command in commands:
            tool = ROOT / "real" / command[0]
            if tool.exists():
                result = subprocess.run([tool, *command[1:]], stdin=subprocess.DEVNULL,
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                        timeout=10, env={"PATH": "/usr/bin:/bin"})
                if result.returncode == 0:
                    return True
    return False


def approve(data, reason, original=None, snapshot=None):
    if original and signed(original, snapshot):
        return
    digest = hashlib.sha256(data).hexdigest()
    if digest in entries("allowed_hashes.txt"):
        return
    if original:
        fd = os.open(original, os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDONLY)
        try:
            info = os.fstat(fd)
            try:
                attribute(fd, MARK, None)
                warn("quarantine present")
            except OSError:
                if stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1:
                    try:
                        mark(fd)
                    except OSError as error:
                        warn(f"cannot mark local file: {error}")
        finally:
            os.close(fd)
    warn(f"untrusted {reason} (SHA-256 {digest})")
    if os.geteuid() == 0 or os.getenv("WXGUARD_DENY") == "1":
        raise Denied("approval disabled")
    try:
        with open("/dev/tty", "r+b", buffering=0) as tty:
            tty.write(f"wxguard: {reason}\nFirst 400 bytes: {data[:400]!r}\nAllow once? [y/N] ".encode())
            if tty.readline(16).strip().lower() in (b"y", b"yes"):
                return
    except OSError:
        pass
    raise Denied("approval required")


def download_args(name, args):
    curl = name == "curl"
    short, long = ("-o", "--output") if curl else ("-O", "--output-document")
    url = output = None
    flags = []
    args = iter(args)
    for arg in args:
        combined = re.fullmatch(r"-([fsSL]+)([oO].*)" if curl else r"-(q)(O.*)", arg)
        if combined:
            flags.append("-" + combined[1])
            arg = "-" + combined[2]
        if arg in (short, long) or arg.startswith((short, long + "=")) or (
                curl and arg in ("-O", "--remote-name")):
            if output is not None:
                raise Denied("one output only")
            if arg in (short, long):
                output = next(args, "")
            elif arg.startswith(short):
                output = arg[2:]
            elif arg.startswith(long + "="):
                output = arg.split("=", 1)[1]
            else:
                output = True
            if not output:
                raise Denied("missing filename")
        elif curl and re.fullmatch("-[fsSL]+|--(fail|silent|show-error|location)", arg):
            flags.append(arg)
        elif not curl and arg in ("-q", "--quiet", "-nv"):
            flags.append(arg)
        elif url is None and arg.startswith(("https://", "http://")):
            url = arg
        else:
            raise Denied("unsupported option or multiple URLs")
    if not url or not url.isascii() or re.search(r"[\x00-\x20\x7f\\]", url):
        raise Denied("expected one ASCII HTTP(S) URL")
    parts = urlsplit(url)
    if not re.fullmatch(r"[a-zA-Z0-9.-]+(:[0-9]+)?", parts.netloc) or not parts.hostname:
        raise Denied("invalid host or credentials in URL")
    if output is True or (not curl and output is None):
        output = parts.path.split("/")[-1] or ("index.html" if not curl else "")
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._-]*", output):
            raise Denied("unsafe remote filename, specify a local name")
    return flags, url, output or "-", parts


def download(name, real, args):
    flags, url, output, parts = download_args(name, args)
    origin = parts._replace(query="", fragment="").geturl()
    trusted = parts.scheme == "https" and "https://" + parts.netloc.lower() in entries("allowed_domains.txt")
    mode = os.fstat(1).st_mode
    redirected = output == "-" and stat.S_ISREG(mode)
    if redirected:
        warn("stdout is a file, use curl -o/-O or wget -O for atomic quarantine")
    elif output == "-" and not os.isatty(1):
        warn("stdout is a pipe or non-terminal stream")
    if name == "curl":
        cmd = [real, "-q", "-g", "-f", "--proto", "=http,https", *flags]
        if trusted:
            cmd.extend(["-L", "--max-redirs", "0"])
    else:
        cmd = [real, "--no-config", "--no-hsts", "-O", "-", *flags]
        if trusted:
            cmd.append("--max-redirect=0")
    with subprocess.Popen([*cmd, url], stdout=subprocess.PIPE) as child:
        try:
            with child.stdout:
                data = bounded(child.stdout)
        except BaseException:
            child.kill()
            raise
        if child.wait():
            return child.returncode
    if output != "-":
        dest = Path(output)
        with tempfile.NamedTemporaryFile(dir=dest.parent) as temp:
            mark(temp.fileno(), origin)
            temp.write(data)
            temp.flush()
            os.link(temp.name, dest)
    else:
        if redirected:
            mark(1, origin)
        elif not os.isatty(1) and not trusted:
            approve(data, f"{name} stream to downstream process")
        sys.stdout.buffer.write(data)
    return 0


def target(name, args):
    """Return (kind, index). Reject options whose code inputs aren't modeled."""
    if name in ("bash", "sh", "zsh"):
        simple = "euxvfn"
        inline = {"-c"}
    elif name == "fish":
        simple, inline = "N", {"-c", "--command"}
    elif name.startswith("python"):
        simple, inline = "IBESsuOq", {"-c"}
    elif name == "node":
        simple, inline = "", {"-e", "--eval", "-p", "--print"}
    elif name == "perl":
        simple, inline = "w", {"-e", "-E"}
    else:
        simple, inline = "E", {"-e"}
    for i, arg in enumerate(args):
        if arg == "--":
            i += 1
            break
        if arg == "-" or not arg.startswith(("-", "+")):
            break
        if arg == "-s" and name in ("bash", "sh", "zsh"):
            if args[i+1:] and args[i+1] != "--":
                raise Denied("use -s -- before positional arguments")
            return "stdin", None
        if arg in inline or ("-c" in inline and re.fullmatch("-[" + simple + "]+c", arg)):
            if i + 1 >= len(args) or (name in ("bash", "sh", "zsh") and args[i+1].startswith(("-", "+"))):
                raise Denied("missing or ambiguous inline code")
            if name in ("perl", "lua") and len(args) != i + 2:
                raise Denied("multiple code inputs unsupported")
            return "inline", i + 1
        if not simple or not re.fullmatch("-[" + simple + "]+", arg):
            raise Denied("unsupported runtime option")
    else:
        return "stdin", None
    if i == len(args) or args[i] == "-":
        return "stdin", None
    return "file", i


def runtime(name, real, args):
    kind, index = target(name, args)
    piped = stat.S_ISFIFO(os.fstat(0).st_mode)
    if piped:
        warn(f"pipe into {name} stdin")
    if kind == "inline":
        approve(os.fsencode(args[index]), f"{name} inline code")
    elif kind == "stdin" and not os.isatty(0):
        data = bounded(sys.stdin.buffer)
        if data:
            approve(data, f"{name} stdin")
        with tempfile.TemporaryFile() as buf:
            buf.write(data)
            buf.seek(0)
            os.dup2(buf.fileno(), 0)
    elif kind == "file":
        original = Path(args[index])
        data = regular(original)
        with tempfile.TemporaryDirectory(prefix="wxguard-", dir="/tmp") as folder:
            snapshot = Path(folder) / ("entry" + original.suffix)
            snapshot.write_bytes(data)
            approve(data, f"{name} file {ascii(str(original))}", original, snapshot)
            if name == "source":
                sys.stdout.buffer.write(data)
                return 0
            args[index] = str(snapshot)
            return subprocess.call([real, *args])
    os.execv(real, [str(real), *args])


def execute(name, args):
    real = ROOT / "real" / name
    if name in ("curl", "wget"):
        return download(name, real, args)
    if name == "source" and (len(args) != 1 or args[0].startswith(("-", "+"))):
        raise Denied("expected a source path")
    if name != "source" and (Path(name).name != name or not real.is_symlink()):
        raise Denied("unknown runtime")
    return runtime(name, real, args)


TOOLS = "curl wget bash sh zsh fish python python3 lua node perl".split()


def main():
    parser = argparse.ArgumentParser(prog="wxguard", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("exec", help="run a tool through wxguard policy")
    # Capture the tool together with its arguments so argparse preserves its "--".
    run.add_argument("argv", nargs=argparse.REMAINDER, metavar="TOOL [ARGS...]",
                     help=", ".join([*TOOLS, "source"]))
    options = parser.parse_args()
    if not options.argv or options.argv[0] not in [*TOOLS, "source"]:
        run.error("expected a supported tool")
    return execute(options.argv[0], options.argv[1:])


if __name__ == "__main__":
    try:
        status = main()
        sys.exit(status if status >= 0 else 128 - status)
    except (Denied, OSError, ValueError, subprocess.TimeoutExpired) as error:
        warn("blocked: " + ascii(str(error)))
        sys.exit(126)
