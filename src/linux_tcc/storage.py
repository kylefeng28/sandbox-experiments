"""Separate system-wide read access from owner-only signing operations."""
from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import stat

SYSTEM = Path("/var/lib/linux-tcc")
READ_ONLY = {"status", "verify"}


def location(explicit, command):
    if explicit is not None:
        return explicit
    if os.geteuid() == 0:
        return SYSTEM
    personal = Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local/state")) / "linux-tcc"
    if command in READ_ONLY and not personal.exists() and SYSTEM.exists():
        return SYSTEM
    return personal


def check(path, owner, *, directory=False, public=False):
    info = path.lstat()
    correct_type = stat.S_ISDIR if directory else stat.S_ISREG
    if (not correct_type(info.st_mode) or info.st_uid != owner
            or info.st_mode & (0o022 if public else 0o077)
            or (not directory and info.st_nlink != 1)):
        raise ValueError(f"unsafe ownership, permissions or file type for {path}")


def private_key(directory):
    return (directory / "private" if directory == SYSTEM else directory) / "private.pem"


def publish(directory):
    # Expose the directory only after the key has been secured.
    for path, mode in ((directory / "private", 0o700), (private_key(directory), 0o600),
                       (directory / "public.pem", 0o644), (directory / "inventory.json", 0o644),
                       (directory, 0o755)):
        os.chown(path, 0, 0)
        path.chmod(mode)


@contextmanager
def access(directory, command):
    system = directory == SYSTEM
    owner = 0 if system else os.geteuid()
    reading = command in READ_ONLY
    if system and not reading and os.geteuid() != 0:
        raise PermissionError("only root can change the system inventory")
    if command == "init":
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    check(directory, owner, directory=True, public=system)
    if command != "init":
        for name in ("public.pem", "inventory.json"):
            check(directory / name, owner, public=system)
    if reading:
        # The public key is stable and inventory replacement is atomic.
        yield
        return
    private = private_key(directory).parent
    if command == "init":
        allowed = private if system else private / "lock"
        if any(p != allowed for p in directory.iterdir()):
            raise ValueError("state directory already populated")
    if system:
        if command == "init":
            private.mkdir(mode=0o700, exist_ok=True)
        check(private, owner, directory=True)
    if command != "init":
        check(private_key(directory), owner)
    with (private / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if command == "init" and any(p != private / "lock" for p in private.iterdir()):
            raise ValueError("state directory already populated")
        yield
