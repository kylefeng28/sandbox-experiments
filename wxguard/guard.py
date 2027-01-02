"""Shared policy for the wxguard launchers. Run with Python -I -S."""
import argparse
from contextlib import ExitStack, contextmanager
import ctypes
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import select
import shutil
import signal
import socket
import struct
import stat
import subprocess
import sys
import tempfile
import termios
import time
from urllib.parse import urlsplit
import uuid

ROOT = Path(__file__).resolve().parent
# The installed launcher uses -IS, which excludes the script directory.
sys.path.append(str(ROOT))
import wxcontext
import wxgit

PARENT = wxcontext.parent()
POLICY = ROOT / "policy"
LIMIT = 16 * 1024 * 1024
MAC = sys.platform == "darwin"


class Denied(Exception):
    pass


LABEL = "wxguard"
COLORS = {"warning": 33, "blocked": 31, "saved": 32, "prompt": 36}


def style(stream, text, kind):
    if not stream.isatty() or os.getenv("NO_COLOR") or os.getenv("TERM") == "dumb":
        return text
    return f"\033[1;{COLORS[kind]}m{text}\033[0m"


def log(message, kind="warning"):
    print(style(sys.stderr, LABEL + ":", kind), message, file=sys.stderr, flush=True)


def audit_path():
    base = os.getenv("XDG_STATE_HOME") or Path.home() / ".local/state"
    return Path(base) / "wxguard/audit.jsonl"


def redact(text):
    return re.sub(r"""(https?://[^\s?#'"]+)[?#][^\s'"]*""", r"\1", text)


def audit(decision, **fields):
    if os.getenv("WXGUARD_AUDIT") != "1":
        return
    try:
        path = audit_path()
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        directory = path.parent.lstat()
        if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.geteuid()
                or directory.st_mode & 0o077):
            raise OSError("unsafe audit directory")
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NONBLOCK | os.O_NOFOLLOW
        with os.fdopen(os.open(path, flags, 0o600), "ab") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_nlink != 1 or info.st_mode & 0o077):
                raise OSError("unsafe audit file")
            record = dict(time=time.time(), pid=os.getpid(), parent=PARENT._asdict(),
                          label=LABEL, decision=decision, **fields)
            fcntl.flock(stream, fcntl.LOCK_EX)
            stream.write((json.dumps(record) + "\n").encode())
            stream.flush()
    except (OSError, RuntimeError) as error:
        log(f"cannot write audit log: {ascii(str(error))}")


PROMPT_TIMEOUT = 60
ZENITY = "/usr/bin/zenity"
OSASCRIPT = "/usr/bin/osascript"
MAC_ALERT = """
use framework "Foundation"
use scripting additions
on run argv
    set stream to current application's NSFileHandle's fileHandleWithStandardInput()
    set payload to stream's readDataToEndOfFile()
    set bodyText to (current application's NSString's alloc()'s initWithData:payload encoding:(current application's NSUTF8StringEncoding)) as text
    set choices to {"Allow once", "Deny"}
    if item 2 of argv is "persist" then set choices to {"Allow once", "Always allow", "Deny"}
    if item 2 of argv is "session" then set choices to {"Allow once", "More options", "Deny"}
    set alertResult to display alert (item 1 of argv) message bodyText as critical buttons choices default button "Allow once" cancel button "Deny"
    if (button returned of alertResult) is "More options" then
        set alertResult to display alert (item 1 of argv) message bodyText as critical buttons {"Session", "Always allow", "Deny"} default button "Deny" cancel button "Deny"
    end if
    return button returned of alertResult
end run
"""


def details(reason, digest, data, scope, session=None):
    detail = f"  Always applies to {scope}.\n" if scope else ""
    if session:
        detail += (f"  Session allows {session.executable!a} {session.subcommand} via {session.runtime} "
                   "in all projects until this parent exits.\n")
        if session.subcommand == "gitgutter-diff":
            detail += "  Compares the raw index blob without running text converters.\n"
    if PARENT.start:
        detail += "  Includes identical requests already waiting from this parent.\n"
    preview = "Command" if reason.endswith("inline code") else "First 400 bytes"
    return (f"  {reason}\n  {wxcontext.describe(PARENT)}\n  SHA-256: {digest}\n"
            f"  {preview}: {data[:400]!r}{'...' if len(data) > 400 else ''}\n{detail}")


def foreground(fd):
    # Editors can share our process group while owning a raw terminal.
    flags = termios.tcgetattr(fd)[3]
    return (os.tcgetpgrp(fd) == os.getpgrp()
            and flags & termios.ICANON and flags & termios.ECHO)


def prompt(tty, reason, digest, data, scope, session=None):
    fd = tty.fileno()
    if not foreground(fd):
        raise Denied("approval needs a foreground terminal in normal line mode")
    header = style(tty, f"{LABEL}: Approval required", "prompt")
    choices = "[y] once, [a] always, [N] deny" if scope else "[y] once, [N] deny"
    if session:
        choices = "[y] once, [s] session, [a] always, [N] deny"
    question = style(tty, f"Allow? {choices}", "prompt")
    os.set_blocking(fd, False)
    message = f"\n{header}\n{details(reason, digest, data, scope, session)}\n{question} ".encode()
    if tty.write(message) != len(message):
        raise Denied("incomplete approval prompt")
    # Losing foreground ownership between the check and read must not
    # suspend the job. Restore the disposition before exec.
    previous = signal.signal(signal.SIGTTIN, signal.SIG_IGN)
    try:
        deadline = time.monotonic() + PROMPT_TIMEOUT
        while foreground(fd):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise Denied("approval timed out")
            if select.select([fd], [], [], min(remaining, 0.25))[0] and foreground(fd):
                line = os.read(fd, 4096)
                return line.strip().lower() if line.endswith(b"\n") else b""
        raise Denied("lost foreground terminal")
    finally:
        signal.signal(signal.SIGTTIN, previous)


def mac_prompt(reason, digest, data, scope, session=None):
    # Only fixed script text goes to the AppleScript compiler.
    command = [OSASCRIPT, "-e", MAC_ALERT, f"{LABEL}: Approval required",
               "session" if session else "persist" if scope else "once"]
    result = subprocess.run(command, input=details(reason, digest, data, scope, session).encode(),
                            capture_output=True, timeout=PROMPT_TIMEOUT)
    if result.returncode == 0:
        if result.stdout.strip() == b"Allow once":
            return b"y"
        if session and result.stdout.strip() == b"Session":
            return b"s"
        if scope and result.stdout.strip() == b"Always allow":
            return b"a"
    return b""


def gui_prompt(reason, digest, data, scope, session=None):
    if MAC:
        return mac_prompt(reason, digest, data, scope, session)
    # Keep the preview out of process listings. Text-info accepts plain stdin.
    command = [ZENITY, "--text-info", f"--title={LABEL}: Approval required",
               "--width=680", "--height=360",
               "--ok-label=Allow once", "--cancel-label=Deny"]
    if session:
        command.append("--extra-button=Session")
    if scope:
        command.append("--extra-button=Always")
    result = subprocess.run(command, input=details(reason, digest, data, scope, session).encode(),
                            stdout=subprocess.PIPE, timeout=PROMPT_TIMEOUT,
                            env={k: v for k, v in os.environ.items() if not k.startswith("ZENITY_")})
    if session and result.returncode in (0, 1) and result.stdout.strip() == b"Session":
        return b"s"
    if scope and result.returncode in (0, 1) and result.stdout.strip() == b"Always":
        return b"a"
    if result.returncode == 0 and not result.stdout.strip():
        return b"y"
    return b""


def local_display():
    if MAC:
        try:
            return os.stat("/dev/console").st_uid == os.geteuid()
        except OSError:
            return False
    return bool(os.getenv("DISPLAY") or os.getenv("WAYLAND_DISPLAY"))


def backend():
    if approval_disabled():
        return "disabled"
    mode = os.getenv("WXGUARD_PROMPT", "auto")
    if mode not in ("auto", "gui", "tty"):
        raise Denied("expected WXGUARD_PROMPT=auto, gui or tty")
    remote = any(os.getenv(key) for key in ("SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"))
    if mode == "gui" or (mode == "auto" and not remote and local_display()):
        if os.access(OSASCRIPT if MAC else ZENITY, os.X_OK):
            return "gui"
        if mode == "gui":
            return "unavailable"
    try:
        with open("/dev/tty", "r+b", buffering=0) as tty:
            if foreground(tty.fileno()):
                return "tty"
    except (OSError, termios.error):
        pass
    return "unavailable"


def entries(name):
    return {s.strip() for s in (POLICY / name).read_text().splitlines()
            if s.strip() and not s.lstrip().startswith("#")}


def attribute(fd, name, value, create=False):
    if MAC:
        libc = ctypes.CDLL(None, use_errno=True)
        if value is None:
            buf = ctypes.create_string_buffer(65536)
            result = libc.fgetxattr(fd, name.encode(), buf, ctypes.c_size_t(len(buf)), 0, 0)
            if result >= 0:
                return buf.raw[:result]
        else:
            result = libc.fsetxattr(fd, name.encode(), value, ctypes.c_size_t(len(value)),
                                    0, 2 if create else 0)
        if result < 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err))
    elif value is None:
        return os.getxattr(fd, name)
    else:
        os.setxattr(fd, name, value, os.XATTR_CREATE if create else 0)


MARK = "com.apple.quarantine" if MAC else "user.quarantine"
ORIGIN_XATTR = {
    "linux": "user.xdg.origin.url",
    "darwin": "com.apple.metadata:kMDItemWhereFroms",
}


def mark(fd, origin=None):
    value = f"0083;{int(time.time()):x};wxguard;{uuid.uuid4()}".encode() if MAC else b"1"
    attribute(fd, MARK, value, create=True)
    if origin and sys.platform in ORIGIN_XATTR:
        encoded = (plistlib.dumps([origin], fmt=plistlib.FMT_BINARY)
                   if MAC else origin.encode("utf-8"))
        attribute(fd, ORIGIN_XATTR[sys.platform], encoded)


def bounded(stream):
    data = stream.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise Denied("input exceeds 16 MiB")
    return data


def regular(path, inspect=False):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise Denied("expected a regular file")
        if inspect:
            describe_attributes(fd)
        return bounded(stream)


def describe_attributes(fd):
    origin = ORIGIN_XATTR.get(sys.platform)
    for name in ([MARK, origin] if origin else [MARK]):
        try:
            raw = attribute(fd, name, None)
        except OSError as error:
            missing = error.errno in (errno.ENODATA, getattr(errno, "ENOATTR", None))
            value = "absent" if missing else f"unavailable ({error.strerror})"
        else:
            if MAC and name == origin:
                try:
                    value = ascii(plistlib.loads(raw))
                except (plistlib.InvalidFileException, ValueError, TypeError):
                    value = "invalid plist"
            else:
                value = ascii(raw.decode(errors="replace"))
        print(f"{name}: {value[:1024]}")


def signed(original, snapshot, report):
    # Verify the copy that will run. Never search the caller's PATH for verifiers.
    found = False
    for ext in (".minisig", ".sig", ".asc"):
        sidecar = Path(str(original) + ext)
        if not sidecar.is_file():
            continue
        found = True
        sig = snapshot.parent / "signature"
        sig.write_bytes(regular(sidecar))
        if ext == ".minisig":
            commands = [["minisign", "-Vm", snapshot, "-x", sig, "-p", pub]
                        for pub in (POLICY / "minisign_keys").glob("*.pub")]
        else:
            ring = POLICY / "trusted.gpg"
            commands = [["gpgv", "--status-fd", "1", "--keyring", ring, sig, snapshot]] if ring.is_file() else []
        if not commands:
            report(f"Signature {ext}: no trusted public keys configured")
            continue
        for command in commands:
            tool = ROOT / "real" / command[0]
            if not tool.exists():
                report(f"Signature {ext}: {command[0]} unavailable")
                break
            else:
                result = subprocess.run([tool, *command[1:]], stdin=subprocess.DEVNULL,
                                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                        timeout=10, env={"PATH": "/usr/bin:/bin"})
                if result.returncode == 0:
                    key = ascii(command[-1].name)
                    if ext != ".minisig":
                        match = re.search(rb"^\[GNUPG:\] VALIDSIG ([0-9A-F]+) ", result.stdout, re.M)
                        key = match[1].decode() if match else "trusted.gpg"
                    report(f"Signature {ext}: verified with public key {key}")
                    return True
        else:
            report(f"Signature {ext}: verification failed")
    if not found:
        report("Signature: no detached signature")
    return False


FILES = "allowed_files.txt"
INLINE = "allowed_inline.txt"


def approval_record(original, digest):
    if original is None:
        return INLINE, digest
    return FILES, digest + "\t" + json.dumps(str(original))


def valid_file_record(line):
    digest, _, encoded = line.partition("\t")
    if not re.fullmatch("[0-9a-f]{64}", digest) or not encoded.startswith('"/'):
        return False
    try:
        path = json.loads(encoded)
    except ValueError:
        return False
    return "\0" not in path and json.dumps(path) == encoded


def script_path(path):
    # Resolve parent aliases once. regular() still refuses final symlinks.
    return path.parent.resolve(strict=True) / path.name


def trusted(data, original, snapshot, report=None):
    verified = original is not None and signed(original, snapshot, report or (lambda _: None))
    digest = hashlib.sha256(data).hexdigest()
    if verified and not report:
        return True, digest
    try:
        database, record = approval_record(original, digest)
        matched = record in entries(database)
    except OSError:
        if not verified:
            raise
        report("Hash allowlist: unavailable")
        return True, digest
    if report:
        report("SHA-256: " + digest)
        scope = "path + SHA-256" if original else "exact bytes"
        report(f"Hash allowlist: {'match' if matched else 'no match'} ({database}, {scope})")
    return verified or matched, digest


def approval_disabled():
    return os.geteuid() == 0 or os.getenv("WXGUARD_DENY") == "1"


def show(path):
    path = script_path(path)
    print("File:", ascii(str(path)))
    data = regular(path, inspect=True)
    with tempfile.TemporaryDirectory(prefix="wxguard-", dir="/tmp") as folder:
        snapshot = Path(folder) / "entry"
        snapshot.write_bytes(data)
        allowed, _ = trusted(data, path, snapshot, print)
    return explain_result(allowed)


def explain_result(allowed):
    if allowed:
        print("Decision: ALLOW")
        return 0
    mode = backend()
    print("Interactive approval:", mode)
    if mode in ("gui", "tty"):
        print("Decision: ASK (interactive approval required)")
        return 1
    print("Decision: DENY (approval unavailable)")
    return 1


def remember(original, digest, *, quiet=False):
    database, record = approval_record(original, digest)
    fd = os.open(POLICY / database, os.O_RDWR | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "a+b") as store:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != os.geteuid() or info.st_mode & 0o022):
            raise Denied("unsafe approval store, refusing to save")
        fcntl.flock(fd, fcntl.LOCK_EX)
        store.seek(0)
        contents = store.read()
        line = record.encode("ascii")
        if line not in contents.splitlines():
            separator = b"\n" if contents and not contents.endswith(b"\n") else b""
            store.write(separator + line + b"\n")
            store.flush()
            os.fsync(fd)
    if not quiet:
        log(f"saved approval in {database}", "saved")


def approve(data, reason, original=None, snapshot=None, *, persist=True, pipeline=False, command=None):
    allowed, digest = trusted(data, original, snapshot)
    if allowed:
        audit("allow", basis="trusted", sha256=digest)
        if pipeline:
            log(f"Previously approved. {reason}")
        return
    if original:
        fd = os.open(original, os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDONLY)
        try:
            info = os.fstat(fd)
            try:
                attribute(fd, MARK, None)
                log("quarantine present")
            except OSError:
                if stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1:
                    try:
                        mark(fd)
                    except OSError as error:
                        log(f"cannot mark local file: {error}")
        finally:
            os.close(fd)
    if not approval_disabled() and wxcontext.session_active(PARENT, command):
        audit("allow", basis="session", sha256=digest)
        return "session"
    mode = backend()
    if mode not in ("tty", "gui"):
        log(f"untrusted {reason} (SHA-256 {digest})")
        raise Denied(f"approval {mode}")
    request = [LABEL, reason, digest, persist, mode, command]
    with wxcontext.pending(PARENT, request, PROMPT_TIMEOUT + 1) as decision:
        if decision.shared:
            audit("shared", result=decision.result, sha256=digest)
            if decision.result == "session" and wxcontext.session_active(PARENT, command):
                return "session"
            if decision.result != "allow":
                raise Denied("matching request denied")
            return
        with wxcontext.session_gate(PARENT, command, PROMPT_TIMEOUT) as gate:
            if gate is not None and gate.read(8) == b"session":
                decision.result = "session"
            else:
                session = command if gate is not None else None
                result = ask(mode, data, reason, digest, original, persist, pipeline, session)
                if result == "session":
                    wxcontext.save_session(gate, PARENT)
                    if sys.stderr.isatty():
                        log(f"approved git {command.subcommand} for parent PID {PARENT.pid}", "saved")
                    decision.result = "session"
                else:
                    decision.result = "allow"
        if decision.result == "session":
            audit("allow", basis="session", sha256=digest)
            return "session"


def ask(mode, data, reason, digest, original, persist, pipeline, session):
    # Neovim system() merges stderr into Git's machine-readable output.
    # Async GitGutter jobs also interpret any stderr as an error.
    quiet = session is not None and not sys.stderr.isatty()
    if pipeline:
        # The foreground prompt already includes the full pipeline warning.
        if mode != "tty" or not sys.stderr.isatty():
            log(f"Untrusted download. {reason}\n  SHA-256: {digest}")
    elif not quiet:
        log(f"untrusted {reason} (SHA-256 {digest})")
    scope = "this path and SHA-256" if original else "these bytes across inline code and streams"
    if not persist:
        scope = None
    audit("ask", backend=mode, sha256=digest)
    if mode == "gui":
        answer = gui_prompt(reason, digest, data, scope, session)
    else:
        with open("/dev/tty", "r+b", buffering=0) as tty:
            answer = prompt(tty, reason, digest, data, scope, session)
    if answer in (b"y", b"yes"):
        audit("allow", basis="once", sha256=digest)
        return
    if session and answer in (b"s", b"session"):
        return "session"
    if persist and answer in (b"a", b"always"):
        try:
            remember(original, digest, quiet=quiet)
            audit("allow", basis="saved", sha256=digest)
        except OSError as error:
            raise Denied(f"cannot save approval ({error.strerror}), use y for one run") from error
        return
    raise Denied("execution denied" if pipeline else "approval required")


def download_args(name, args):
    curl = name == "curl"
    short, long = ("-o", "--output") if curl else ("-O", "--output-document")
    url = output = None
    flags = []
    args = iter(args)
    for arg in args:
        combined = re.fullmatch(r"-([fsSL]+)([oOm].*)" if curl else r"-(q)(O.*)", arg)
        if combined:
            flags.append("-" + combined[1])
            arg = "-" + combined[2]
        if curl:
            if arg.startswith("-m"):
                option, value = "--max-time", arg[2:] or None
            else:
                option, equals, value = arg.partition("=")
                if not equals:
                    value = None
            if option in ("--retry", "--retry-delay", "--retry-max-time",
                          "--connect-timeout", "--max-time"):
                if value is None:
                    value = next(args, "")
                pattern = r"[0-9]+" if option.startswith("--retry") else r"[0-9]+(?:\.[0-9]+)?"
                if not re.fullmatch(pattern, value):
                    raise Denied(f"invalid or missing value for {option}")
                flags.extend([option, value])
                continue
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


# Darwin sys/proc_info.h, 64-bit pipe_fdinfo. Only the handles are used.
# proc_fileinfo (24), vinfo_stat (136), two uint64_t, status and padding.
DARWIN_PIPE_INFO = struct.Struct("=24x136xQQi4x")
PROC_PIDFDPIPEINFO = 6


def pipe_identity(fd):
    """Identify both ends of one live anonymous pipe, never a named FIFO."""
    try:
        if MAC:
            proc = ctypes.CDLL("/usr/lib/libproc.dylib").proc_pidfdinfo
            proc.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
            proc.restype = ctypes.c_int
            buf = ctypes.create_string_buffer(DARWIN_PIPE_INFO.size)
            if proc(os.getpid(), fd, PROC_PIDFDPIPEINFO, buf, len(buf)) != len(buf):
                return None
            local, remote, _ = DARWIN_PIPE_INFO.unpack(buf.raw)
            if local and remote and local != remote:
                return tuple(sorted((local, remote)))
        elif sys.platform == "linux":
            pipe = os.readlink(f"/proc/self/fd/{fd}")
            if re.fullmatch(r"pipe:\[\d+\]", pipe):
                return pipe
    except (AttributeError, OSError):
        pass
    return None


def socket_address(pipe_id, runtime, *, filesystem=False):
    key = os.fsencode(ROOT) + b"\0" + str(pipe_id).encode("ascii")
    folder = f"wxguard-{os.geteuid()}-{hashlib.sha256(key).hexdigest()[:24]}"
    if sys.platform == "linux" and not MAC and not filesystem:
        return f"\0{folder}/{runtime}"
    base = Path(os.getenv("TMPDIR") or "/tmp")
    # Darwin sun_path has 104 bytes including the terminator. Make the
    # fallback independent of which runtime the producer is probing.
    if not base.is_absolute() or len(os.fsencode(base / folder)) + 2 + max(map(len, RUNTIMES)) > 104:
        base = Path("/tmp")
    return str(base / folder / runtime)


def socket_addresses(pipe_id, runtime):
    preferred = socket_address(pipe_id, runtime)
    yield preferred
    if preferred.startswith("\0"):
        yield socket_address(pipe_id, runtime, filesystem=True)


def verify_peer(peer):
    try:
        if MAC:
            getpeereid = ctypes.CDLL(None).getpeereid
            getpeereid.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_uint32),
                                   ctypes.POINTER(ctypes.c_uint32)]
            getpeereid.restype = ctypes.c_int
            uid, gid = ctypes.c_uint32(), ctypes.c_uint32()
            return (getpeereid(peer.fileno(), ctypes.byref(uid), ctypes.byref(gid)) == 0
                    and uid.value == os.geteuid())
        if sys.platform == "linux":
            cred = peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("iII"))
            return struct.unpack("iII", cred)[1] == os.geteuid()
    except (AttributeError, OSError, struct.error):
        pass
    return False


@contextmanager
def approval_listener(pipe_id, name):
    for address in socket_addresses(pipe_id, name):
        with ExitStack() as cleanup:
            try:
                listener = cleanup.enter_context(socket.socket(socket.AF_UNIX))
                if address.startswith("\0"):
                    listener.bind(address)
                else:
                    # Only clean up paths created by this listener.
                    folder = Path(address).parent
                    folder.mkdir(mode=0o700)
                    cleanup.callback(folder.rmdir)
                    listener.bind(address)
                    cleanup.callback(os.unlink, address)
                listener.listen(1)
                listener.setblocking(False)
            except OSError:
                continue
            yield listener
            return
    yield None


def read_code(name):
    pipe_id = None if approval_disabled() else pipe_identity(0)
    if not pipe_id:
        return bounded(sys.stdin.buffer), False
    with approval_listener(pipe_id, name) as listener:
        data = bounded(sys.stdin.buffer)
        if listener is None:
            return data, False
        # Consent was queued before stdout was written. Never wait for
        # a producer after EOF if there is no connection.
        try:
            peer, _ = listener.accept()
            with peer:
                peer.settimeout(0.2)
                if verify_peer(peer) and peer.recv(32, socket.MSG_WAITALL) == hashlib.sha256(data).digest():
                    return data, True
        except OSError:
            pass
        return data, False


def receiver(pipe_id):
    # Allow a late-starting interpreter a short chance to register.
    deadline = time.monotonic() + 0.15
    addresses = [(address, name) for name in RUNTIMES
                 for address in socket_addresses(pipe_id, name)]
    addresses.sort(key=lambda pair: not pair[0].startswith("\0"))
    while True:
        for address, name in addresses:
            try:
                peer = socket.socket(socket.AF_UNIX)
            except OSError:
                return None, None
            try:
                peer.settimeout(0.1)
                peer.connect(address)
                if verify_peer(peer):
                    return peer, name
            except OSError:
                pass
            peer.close()
        if time.monotonic() >= deadline:
            return None, None
        time.sleep(0.01)


def release(name, data, origin):
    global LABEL
    pipe_id = None if approval_disabled() else pipe_identity(1)
    peer, runtime_name = receiver(pipe_id) if pipe_id else (None, None)
    if peer is None:
        log("stdout is a pipe or non-terminal stream")
        approve(data, f"{name} stream to downstream process", persist=False)
        return
    with peer:
        LABEL = f"wxguard[{name} | {runtime_name}]"
        reason = f"Downloaded content will be executed directly by {runtime_name}.\n  Source: {origin!a}"
        approve(data, reason, pipeline=True)
        peer.sendall(hashlib.sha256(data).digest())


def listed_origin(parts):
    return parts.scheme == "https" and "https://" + parts.netloc.lower() in entries("allowed_domains.txt")


def download(name, real, args):
    flags, url, output, parts = download_args(name, args)
    origin = parts._replace(query="", fragment="").geturl()
    trusted = listed_origin(parts)
    mode = os.fstat(1).st_mode
    redirected = output == "-" and stat.S_ISREG(mode)
    if redirected:
        log("stdout is a file, use curl -o/-O or wget -O for atomic quarantine")
    elif trusted and output == "-" and not os.isatty(1):
        log("stdout is a pipe or non-terminal stream")
    if name == "curl":
        cmd = [real, "-q", "-g", "-f", "--proto", "=http,https", *flags]
        if trusted:
            cmd.extend(["-L", "--max-redirs", "0"])
    else:
        cmd = [real, "--no-config", "--no-hsts", "-O", "-", *flags]
        if trusted:
            cmd.append("--max-redirect=0")
    if output != "-":
        dest = Path(output)
        with tempfile.NamedTemporaryFile(dir=dest.parent) as temp:
            status = subprocess.call([*cmd, url], stdout=temp)
            if status:
                return status
            mark(temp.fileno(), origin)
            os.link(temp.name, dest)
            audit("publish", path=str(dest))
        return 0

    with subprocess.Popen([*cmd, url], stdout=subprocess.PIPE) as child:
        try:
            with child.stdout:
                data = bounded(child.stdout)
        except BaseException:
            child.kill()
            raise
        if child.wait():
            return child.returncode
    if redirected:
        mark(1, origin)
    elif not os.isatty(1) and not trusted:
        release(name, data, origin)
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


def git_rule(parent, command, report=None):
    if command is None:
        if report:
            report("Git rules: outside supported command grammar")
        return None
    if report:
        report(f"Git executable: {command.executable!a}, subcommand: {command.subcommand}")
    if not parent:
        if report:
            report("Git rules: parent unavailable")
        return None
    try:
        rules = wxgit.read_rules(POLICY / "rules.json")
    except (ValueError, OSError) as error:
        (report or log)(f"Git rules disabled: {str(error)!a}")
        return None
    rule = wxgit.match(rules, parent, command)
    if report:
        report(f"Git rule: {rule!a}" if rule else "Git rules: no match")
    return rule


def runtime(name, real, args):
    kind, index = target(name, args)
    piped = stat.S_ISFIFO(os.fstat(0).st_mode)
    command = wxgit.parse(name, args) if kind == "inline" else None
    if piped and kind != "stdin" and not command:
        log(f"pipe into {name} stdin")
    if kind == "inline":
        rule = git_rule(PARENT.path, command)
        if rule:
            audit("allow", basis="rule", rule=rule)
            return command.execute()
        result = approve(os.fsencode(args[index]), f"{name} inline code", command=command)
        if result == "session":
            return command.execute()
    elif kind == "stdin" and not os.isatty(0):
        data, approved = read_code(name)
        if approved:
            audit("allow", basis="pipeline", sha256=hashlib.sha256(data).hexdigest())
        if data and not approved:
            if piped:
                log(f"pipe into {name} stdin")
            approve(data, f"{name} stdin")
        with tempfile.TemporaryFile() as buf:
            buf.write(data)
            buf.seek(0)
            os.dup2(buf.fileno(), 0)
    elif kind == "file":
        original = script_path(Path(args[index]))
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


def explain(name, args, parent):
    print("Tool:", name)
    if parent is not None:
        if not os.path.isabs(parent):
            raise Denied("--parent requires an absolute executable path")
        print("Simulated parent:", ascii(parent))
    else:
        print(wxcontext.describe(PARENT))
    if name in TOOLS and os.getenv("WXGUARD_OFF") == "1" and not approval_disabled():
        print("Wrappers disabled for this command tree")
        return explain_result(True)
    if name in ("curl", "wget"):
        _, _, output, parts = download_args(name, args)
        print("Origin:", ascii(parts._replace(query="", fragment="").geturl()))
        if output != "-":
            print("Named download requires successful transfer, tagging and publication")
        else:
            listed = listed_origin(parts)
            print("Listed HTTPS origin:", listed)
            print("Stdout policy depends on destination and downloaded bytes")
        print("Decision: DEFER (no network request made)")
        return 1
    kind, index = target(name, args)
    print("Input:", kind)
    if kind == "file":
        return show(Path(args[index]))
    if kind == "inline":
        data = os.fsencode(args[index])
        print("Command:", ascii(args[index]))
    elif os.isatty(0):
        print("Interactive terminal")
        return explain_result(True)
    else:
        data = bounded(sys.stdin.buffer)
        if not data:
            print("Empty stdin")
            return explain_result(True)
    allowed, _ = trusted(data, None, None, print)
    if kind == "inline":
        command = wxgit.parse(name, args)
        rule = git_rule(parent or PARENT.path, command, print)
        allowed = allowed or bool(rule)
        if command and parent is None:
            active = not approval_disabled() and wxcontext.session_active(PARENT, command)
            print("Git session:", "match" if active else "no active approval")
            allowed = allowed or active
    return explain_result(allowed)


def execute(name, args, inspect=False, parent=None):
    if name == "source" and (len(args) != 1 or args[0].startswith(("-", "+"))):
        raise Denied("expected a source path")
    if name != "source" and not (ROOT / "real" / name).is_symlink():
        raise Denied("unknown runtime")
    if inspect:
        return explain(name, args, parent)
    if os.getenv("WXGUARD_AUDIT") == "1":
        audit("invoke", tool=name, argv=[redact(arg) for arg in args])
    real = ROOT / "real" / name
    if name in TOOLS and os.getenv("WXGUARD_OFF") == "1" and not approval_disabled():
        audit("bypass")
        os.execv(real, [name, *args])
    if name in ("curl", "wget"):
        return download(name, real, args)
    return runtime(name, real, args)


RUNTIMES = "bash sh zsh fish python python3 lua node perl".split()
TOOLS = ["curl", "wget", *RUNTIMES]


def platform_status():
    if MAC:
        engine = "Santa"
        rules = Path("/private/var/db/wxguard/Access.plist")
        inbox = rules.parent / "inbox"
        probe = ["/usr/bin/systemextensionsctl", "list"]
    elif sys.platform == "linux":
        engine = "fapolicyd"
        rules = Path("/etc/fapolicyd/rules.d/01-wxguard.rules")
        inbox = Path("/var/lib/wxguard/inbox")
        probe = ["/usr/bin/systemctl", "is-active", "fapolicyd.service"]
    else:
        print("No platform integration")
        return
    print(f"{engine} rules: {rules} ({file_status(rules)})")
    print(f"Inbox: {inbox} ({'present' if inbox.is_dir() else 'missing or inaccessible'})")
    try:
        result = subprocess.run(probe, stdin=subprocess.DEVNULL, capture_output=True,
                                timeout=3, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        status = result.stdout.decode(errors="replace").strip()
        if MAC:
            status = " ".join(line for line in status.splitlines() if "santa" in line.lower())
            if not status and not result.returncode:
                status = "no matching system extension"
    except (OSError, subprocess.TimeoutExpired):
        status = ""
    print(f"{engine} status: {ascii(status[:512]) if status else 'unknown'}")
    print("Rule enforcement has not been verified.")


def file_status(path):
    try:
        info = path.stat()
    except FileNotFoundError:
        return "missing"
    except OSError:
        return "inaccessible"
    if not stat.S_ISREG(info.st_mode) or not os.access(path, os.R_OK):
        return "unreadable"
    return f"{info.st_size} bytes" if info.st_size else "empty"


def executable(path):
    return path.is_file() and os.access(path, os.X_OK)


def doctor():
    print("Prefix:", ascii(str(ROOT)))
    print("Platform:", sys.platform, "Python:", sys.version.split()[0])
    print("Interactive approval:", backend())
    if os.getenv("WXGUARD_OFF") == "1" and not approval_disabled():
        print("Wrappers disabled for this command tree")
    broken = False
    for name in ("wxguard", *TOOLS, "check-source"):
        wrapper = ROOT / ("check-source" if name == "check-source" else "bin/" + name)
        target = ROOT / "real" / name
        if name not in ("wxguard", "check-source"):
            if not wrapper.exists() and not target.is_symlink():
                continue
            if not executable(target):
                print(f"{name}: missing or broken real tool")
                broken = True
        if not executable(wrapper):
            print(f"{name}: missing or non-executable wrapper")
            broken = True
        elif name != "check-source":
            selected = shutil.which(name)
            active = selected and Path(selected).resolve() == wrapper.resolve()
            print(f"{name}: " + ("on PATH" if active else "installed, not first on PATH"))

    print("Policy:", ascii(str(POLICY)))
    try:
        print("rules.json:", len(wxgit.read_rules(POLICY / "rules.json")), "Git rules")
    except (OSError, ValueError) as error:
        print(f"rules.json: {str(error)!a}")
        broken = True
    checks = {
        FILES: valid_file_record,
        INLINE: re.compile(r"[0-9a-f]{64}").fullmatch,
        "allowed_domains.txt": re.compile(r"https://[a-z0-9.-]+(:[0-9]+)?").fullmatch,
    }
    if (POLICY / "allowed_hashes.txt").exists():
        print("Legacy allowed_hashes.txt ignored. Review and reapprove entries by scope.")
    for name, valid in checks.items():
        try:
            values = entries(name)
        except (OSError, UnicodeError):
            print(f"{name}: missing or unreadable")
            broken = True
            continue
        invalid = sum(not valid(value) for value in values)
        print(f"{name}: {len(values)} unique entries, {invalid} malformed")
        broken |= bool(invalid)
    keys = POLICY / "minisign_keys"
    try:
        pubs = sorted(keys.glob("*.pub"))
        if not keys.is_dir() or not os.access(keys, os.R_OK | os.X_OK):
            raise OSError
        print(f"Minisign public keys: {len(pubs)}")
        for pub in pubs:
            print(f"  {ascii(pub.name)}: {file_status(pub)}")
    except OSError:
        print("Minisign key directory missing or unreadable")
        broken = True
    print("OpenPGP trusted.gpg:", file_status(POLICY / "trusted.gpg"))
    for name in ("minisign", "gpgv"):
        print(f"{name}: " + ("available" if executable(ROOT / "real" / name) else "unavailable"))
    platform_status()
    return int(broken)


def main():
    global LABEL
    parser = argparse.ArgumentParser(prog="wxguard", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("doctor", help="inspect installation, trust stores and platform setup")
    preview = commands.add_parser("show", help="preview file trust without marking or running it")
    preview.add_argument("file", type=Path)
    off = commands.add_parser("off", help="disable wrappers for one command and its descendants")
    off.add_argument("argv", nargs=argparse.REMAINDER, metavar="COMMAND [ARGS...]")
    run = commands.add_parser("exec", help="run a tool through wxguard policy")
    # Capture the tool together with its arguments so argparse preserves its "--".
    run.add_argument("argv", nargs=argparse.REMAINDER, metavar="TOOL [ARGS...]",
                     help=", ".join([*TOOLS, "source"]))
    inspect = commands.add_parser("explain", help="preview a wrapper decision without execution")
    inspect.add_argument("--parent", help="simulate an absolute parent path for rule matching")
    inspect.add_argument("argv", nargs=argparse.REMAINDER, metavar="TOOL [ARGS...]")
    options = parser.parse_args()
    LABEL = f"wxguard[{options.command}]"
    if options.command == "doctor":
        return doctor()
    if options.command == "show":
        return show(options.file)
    if options.command == "off":
        args = options.argv
        if args[:1] == ["--"]:
            args = args[1:]
        if not args:
            off.error("expected a command")
        if approval_disabled():
            raise Denied("cannot disable checks as root or with WXGUARD_DENY=1")
        os.execvpe(args[0], args, dict(os.environ, WXGUARD_OFF="1"))
    if not options.argv or options.argv[0] not in [*TOOLS, "source"]:
        run.error("expected a supported tool")
    LABEL = f"wxguard[{options.argv[0]}]"
    if options.command == "explain":
        return execute(options.argv[0], options.argv[1:], inspect=True, parent=options.parent)
    return execute(options.argv[0], options.argv[1:])


if __name__ == "__main__":
    try:
        status = main()
        sys.exit(status if status >= 0 else 128 - status)
    except (Denied, OSError, termios.error, ValueError, subprocess.TimeoutExpired) as error:
        audit("deny", reason=redact(str(error)))
        log("blocked: " + ascii(str(error)), "blocked")
        sys.exit(126)
