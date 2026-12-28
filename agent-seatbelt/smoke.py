"""Run from an unsandboxed macOS terminal. Uses only disposable fixtures."""

import os
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROBE = r"""
from pathlib import Path
import os, socket, subprocess, shutil, sys
root = Path.cwd()
tmp = Path(os.environ["TMPDIR"])
(root / "result").write_text("ok")
assert (root / "result").read_text() == "ok"
subprocess.run(["./child"], check=True)
assert (root / "readonly").read_text() == "readable"

def denied(label, operation):
    try:
        operation()
    except PermissionError:
        print("blocked", label, flush=True)
        return
    raise RuntimeError("unexpectedly allowed " + label)

assert (root.parent / "sibling").read_text() == "fixture"
denied("edit sibling", lambda: (root.parent / "sibling").write_text("changed"))
denied("read outside repository", (root.parent.parent / "other").read_text)
denied("symlink to sibling", (root / "link").read_text)
denied("explicit deny", (root / "secret").read_text)
denied("read-only write", lambda: (root / "readonly").write_text("changed"))
denied("write sibling", lambda: (root.parent / "new").touch())
home = Path.home()
for name in (".", ".config", "Library", ".local"):
    directory = home / name
    assert "hidden-content" in os.listdir(directory)
    denied(f"file contents in {name}", (directory / "hidden-content").read_text)
denied("nested private listing", lambda: os.listdir(home / "Documents"))
denied("other projects listing", lambda: os.listdir(root.parent.parent))
with socket.socket(socket.AF_UNIX) as server, socket.socket(socket.AF_UNIX) as client:
    name = str(tmp / "test.sock")
    server.bind(name)
    server.listen()
    client.connect(name)
    server.accept()[0].close()
with socket.socket(socket.AF_UNIX) as client:
    denied("outside socket", lambda: client.connect(str(root / "outside.sock")))
with socket.socket() as client:
    denied("outside TCP", lambda: client.connect(("127.0.0.1", int(sys.argv[1]))))
if shutil.which("tmux"):
    subprocess.run(["tmux", "-f", "/dev/null", "new-session", "-d", "-s", "check",
                    "./child && touch pane-ok"], check=True, timeout=10)
    import time
    for _ in range(50):
        if (root / "pane-ok").exists():
            break
        time.sleep(0.1)
    else:
        raise RuntimeError("tmux pane did not pass isolation check")
    print("tmux pane passed")
"""

with tempfile.TemporaryDirectory(dir="/private/tmp") as fixture:
    home = Path(fixture)
    root = home / "Projects/repo/test"
    root.mkdir(parents=True)
    (home / "Documents").mkdir()
    for name in (".", ".config", "Library", ".local"):
        directory = home / name
        directory.mkdir(exist_ok=True)
        (directory / "hidden-content").write_text("fixture")
    (root.parent / ".git").mkdir()
    (root.parent / "sibling").write_text("fixture")
    (root.parent.parent / "other").write_text("fixture")
    (root / "link").symlink_to(root.parent.parent / "other")
    (root / "secret").write_text("fixture")
    (root / "readonly").write_text("readable")
    (root / "child").write_text("#!/bin/sh\nif cat ../../other >/dev/null 2>&1; then exit 1; fi\n")
    (root / "child").chmod(0o700)
    config = home / "test.toml"
    config.write_text('paths.read=["readonly"]\npaths.deny=["secret"]\nnetwork.mode="off"\n')
    with socket.socket(socket.AF_UNIX) as unix, socket.socket() as tcp:
        unix.bind(str(root / "outside.sock"))
        unix.listen()
        tcp.bind(("127.0.0.1", 0))
        tcp.listen()
        result = subprocess.run(
            [
                HERE / "belt",
                "-w",
                root,
                "-c",
                HERE / "examples/mux.toml",
                "-c",
                config,
                "run",
                sys.executable,
                "-I",
                "-c",
                PROBE,
                str(tcp.getsockname()[1]),
            ],
            env=dict(os.environ, HOME=fixture),
            timeout=30,
            check=False,
        )
        if result.returncode:
            sys.exit(result.returncode)
    print("Seatbelt smoke test passed")
