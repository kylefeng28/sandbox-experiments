"""Process identity and short-lived state for cooperating wxguard wrappers."""
from contextlib import contextmanager
import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
import time
from typing import NamedTuple


class Parent(NamedTuple):
    pid: int
    path: str
    start: str


def darwin_process(pid):
    lib = ctypes.CDLL("/usr/lib/libproc.dylib")
    path = ctypes.create_string_buffer(4096)
    if lib.proc_pidpath(pid, path, len(path)) <= 0:
        return None
    # sys/proc_info.h: PROC_PIDTBSDINFO (3), 64-bit proc_bsdinfo.
    layout = struct.Struct("=12xI104xQQ")
    info = ctypes.create_string_buffer(layout.size)
    if lib.proc_pidinfo(pid, 3, ctypes.c_uint64(0), info, len(info)) != len(info):
        return None
    found, sec, usec = layout.unpack(info.raw)
    if found == pid and sec:
        return Parent(pid, os.fsdecode(path.value), f"{sec}.{usec:06d}")


def process(pid):
    try:
        if sys.platform == "darwin":
            return darwin_process(pid)
        if sys.platform == "linux":
            base = Path("/proc") / str(pid)
            path = os.readlink(base / "exe")
            # comm can contain spaces and closing parentheses. Starttime is field 22.
            ticks = int((base / "stat").read_bytes().rsplit(b") ", 1)[1].split()[19])
            boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            if boot and ticks and not path.endswith(" (deleted)"):
                return Parent(pid, path, f"{boot}:{ticks}")
    except (OSError, ValueError, AttributeError, IndexError, struct.error):
        pass
    return None


def parent():
    pid = os.getppid()
    identity = process(pid) if pid > 1 else None
    if identity and os.getppid() == pid and os.path.isabs(identity.path):
        return identity
    return Parent(pid, "", "")


def describe(identity):
    path = ascii(identity.path) if identity.path else "unavailable"
    return f"Parent: {path} (PID {identity.pid})"


def state_dir(create=True):
    root = Path(__file__).resolve().parent
    prefix = hashlib.sha256(os.fsencode(root)).hexdigest()[:20]
    base = Path(os.getenv("TMPDIR") or "/tmp")
    if not base.is_absolute():
        raise OSError("relative TMPDIR")
    path = base / f"wxguard-state-{os.geteuid()}-{prefix}"
    if create:
        path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & 0o077):
        raise OSError("unsafe wxguard state directory")
    return path


def state_key(parts):
    return hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()


def lock(fd, timeout):
    deadline = time.monotonic() + timeout
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            break
        except BlockingIOError:
            if time.monotonic() >= deadline:
                raise TimeoutError("waiting for matching approval timed out")
            time.sleep(0.025)


class Decision:
    def __init__(self, shared=False, result="deny"):
        self.shared = shared
        self.result = result


@contextmanager
def pending(identity, request, timeout):
    """Share only with callers that opened this request before the decision."""
    if not identity.start:
        yield Decision()
        return
    try:
        key = state_key([identity, request, os.getcwd(), sys.argv, dict(os.environ)])
        path = state_dir() / ("pending-" + key)
        flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
        fd = os.open(path, flags, 0o600)
    except OSError:
        yield Decision()
        return
    with os.fdopen(fd, "r+b", buffering=0) as file:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise OSError("unsafe approval request")
        lock(fd, timeout)
        if os.fstat(fd).st_nlink == 0:
            yield Decision(True, file.read(16).decode("ascii"))
            return
        if info.st_nlink != 1:
            raise OSError("unsafe approval request")
        decision = Decision()
        try:
            yield decision
        finally:
            # Unlink before publishing. Later requests get a fresh inode,
            # even if this wrapper dies while writing its answer.
            path.unlink()
            file.write(decision.result.encode("ascii"))


def prune_sessions(directory):
    # Expiry follows from the identity key. This only reclaims stale files.
    for path in directory.glob("session-*"):
        match = re.fullmatch(r"session-([1-9][0-9]{0,8})-[a-f0-9]{64}", path.name)
        if match:
            try:
                os.kill(int(match[1]), 0)
            except ProcessLookupError:
                path.unlink(missing_ok=True)
            except OSError:
                pass


def session_path(identity, command, create):
    scope = [command.runtime, command.executable, command.subcommand]
    key = state_key([identity, scope])
    return state_dir(create) / f"session-{identity.pid}-{key}"


def safe_session(fd):
    info = os.fstat(fd)
    return (stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            and info.st_uid == os.geteuid() and not info.st_mode & 0o077)


def session_active(identity, command):
    if not identity.start or not command:
        return False
    try:
        path = session_path(identity, command, False)
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as file:
            return safe_session(fd) and file.read(8) == b"session" and parent() == identity
    except OSError:
        return False


@contextmanager
def session_gate(identity, command, timeout):
    """Queue varying Git paths for one operation while the user decides."""
    if not identity.start or not command:
        yield None
        return
    try:
        path = session_path(identity, command, True)
        if not path.exists():
            prune_sessions(path.parent)
        flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
        fd = os.open(path, flags, 0o600)
    except OSError:
        yield None
        return
    with os.fdopen(fd, "r+b", buffering=0) as file:
        if not safe_session(fd):
            yield None
            return
        lock(fd, timeout)
        if parent() != identity:
            raise OSError("approval parent has changed")
        yield file


def save_session(file, identity):
    if parent() != identity or not safe_session(file.fileno()):
        raise OSError("cannot verify approval session")
    file.seek(0)
    if file.write(b"session") != 7:
        raise OSError("incomplete session approval")
    file.truncate()
