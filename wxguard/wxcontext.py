"""Process identity and short-lived state for cooperating wxguard wrappers."""
import ctypes
import os
from pathlib import Path
import struct
import sys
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
