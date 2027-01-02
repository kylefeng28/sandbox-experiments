import ctypes
import hashlib
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
from pathlib import Path
import plistlib
import pty
import select
import shlex
import socket
import struct
import sys
import time
import shutil
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

import guard
import install_rules
import wxcontext
import wxgit

SCRIPT = b'printf "reviewed:%s" "$1"\n'


def gutter_command(repo, name, num):
    launch = f"git -C {repo} --no-pager"
    old = repo / f"0.1.{num}.py"
    new = repo / f"1.1.{num}.py"
    return (f"({launch} show --textconv :{name} > {old} || exit 0) && "
            f'({launch} -c "diff.autorefreshindex=0" -c "diff.noprefix=false" '
            f'-c "core.safecrlf=false" diff --no-ext-diff --no-color -U0  -- {old} {new} || exit 0)')


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/retry" and not self.server.retried:
            self.server.retried = True
            self.send_error(503)
            return
        self.send_response(404 if self.path == "/bad" else 200)
        if self.path == "/partial":
            self.send_header("Content-Length", str(len(SCRIPT) + 1))
        self.end_headers()
        if self.path == "/large":
            for _ in range(16):
                self.wfile.write(b"x" * (1024 * 1024))
            self.wfile.write(b"!")
            return
        self.wfile.write(SCRIPT)

    def log_message(self, *args):
        pass


class GuardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.getuid():
            raise unittest.SkipTest("run without sudo")
        cls.temp = tempfile.TemporaryDirectory()
        cls.base = Path(cls.temp.name)
        cls.root = cls.base / "guard"
        subprocess.run(["./install.sh", cls.root], check=True)
        cls.server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.server.server_port}/run.sh"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.temp.cleanup()

    def setUp(self):
        self.rules = self.root / "policy/rules.json"
        self.rules.write_text("[]")
        self.hashes = self.root / "policy/allowed_files.txt"
        self.hashes.write_text("")
        self.inline = self.root / "policy/allowed_inline.txt"
        self.inline.write_text("")
        self.file = self.base / "sample script"
        self.file.write_bytes(SCRIPT)

    def trust(self, path=None):
        path = (path or self.file).resolve()
        _, record = guard.approval_record(path, hashlib.sha256(path.read_bytes()).hexdigest())
        self.hashes.write_text(record+"\n")

    def trust_inline(self, data=SCRIPT):
        self.inline.write_text(hashlib.sha256(data).hexdigest()+"\n")

    def call(self, name, *args, data=b"", code=0, out=subprocess.PIPE):
        proc = subprocess.run([self.root / "bin" / name, *args], input=data, cwd=self.base,
                              stdout=out, stderr=subprocess.PIPE, timeout=8,
                              env=dict(os.environ, WXGUARD_DENY="1"))
        self.assertEqual(proc.returncode, code, proc.stderr)
        return proc

    def terminal(self, command, answer=None, code=0, delay=0):
        master, slave = pty.openpty()
        env = dict(os.environ, PATH=f"{self.root}/bin:/usr/bin:/bin",
                   WXGUARD_DENY="0", WXGUARD_PROMPT="tty", NO_COLOR="1")
        bootstrap = """
import fcntl, os, sys, termios
fcntl.ioctl(0, termios.TIOCSCTTY, 0)
os.execv("/bin/bash", ["bash", "-c", sys.argv[1]])
"""
        proc = subprocess.Popen(["/usr/bin/python3", "-IS", "-c", bootstrap, command],
                                cwd=self.base, env=env, start_new_session=True,
                                stdin=slave, stdout=slave, stderr=slave)
        os.close(slave)
        answers = list(answer) if isinstance(answer, list) else ([] if answer is None else [answer])
        sent = 0
        output = b""
        deadline = time.monotonic() + 6
        try:
            while True:
                if not select.select([master], [], [], max(0, deadline - time.monotonic()))[0]:
                    self.fail(f"stalled terminal: {output!r}")
                try:
                    chunk = os.read(master, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                output += chunk
                if sent < len(answers) and output.count(b"[N] deny") > sent:
                    if delay:
                        time.sleep(delay)
                    os.write(master, answers[sent] + b"\n")
                    sent += 1
        finally:
            os.close(master)
            proc.wait(timeout=2)
        self.assertEqual(proc.returncode, code, output)
        return output

    def interact(self, answer, *args, code=0):
        output = self.terminal(shlex.join(["sh", *map(str, args)]) + " >result", answer, code)
        self.assertIn(b"Allow? [y] once, [a] always, [N] deny", output)
        return (self.base / "result").read_bytes()

    def test_pipe_identity(self):
        r, w = os.pipe()
        try:
            self.assertIsNotNone(guard.pipe_identity(r))
            self.assertEqual(guard.pipe_identity(r), guard.pipe_identity(w))
        finally:
            os.close(r)
            os.close(w)
        fifo = self.base / "named-fifo"
        os.mkfifo(fifo)
        with os.fdopen(os.open(fifo, os.O_RDONLY | os.O_NONBLOCK), "rb") as f:
            self.assertIsNone(guard.pipe_identity(f.fileno()))
        left, right = socket.socketpair()
        with left, right:
            self.assertTrue(guard.verify_peer(left))

    @patch.object(guard, "MAC", True)
    @patch("ctypes.CDLL")
    def test_darwin_pipe(self, library):
        def info(pid, fd, flavor, buf, size):
            self.assertEqual((pid, flavor, size), (os.getpid(), 6, 184))
            struct.pack_into("=QQ", buf, 160, 12 + fd, 13 - fd)
            return size

        proc = library.return_value.proc_pidfdinfo
        proc.side_effect = info
        self.assertEqual(guard.pipe_identity(0), (12, 13))
        self.assertEqual(guard.pipe_identity(1), (12, 13))
        proc.side_effect = None
        proc.return_value = 160
        self.assertIsNone(guard.pipe_identity(0))
        proc.return_value = 184
        self.assertIsNone(guard.pipe_identity(0))
        uid = os.geteuid()

        def credentials(fd, user, group):
            ctypes.cast(user, ctypes.POINTER(ctypes.c_uint32))[0] = uid
            return 0

        getpeer = library.return_value.getpeereid
        getpeer.side_effect = credentials
        self.assertTrue(guard.verify_peer(Mock()))
        uid += 1
        self.assertFalse(guard.verify_peer(Mock()))
        getpeer.side_effect = None
        getpeer.return_value = -1
        self.assertFalse(guard.verify_peer(Mock()))

    @patch.object(guard, "MAC", True)
    def test_darwin_socket_address(self):
        with patch.dict(os.environ, TMPDIR="/" + "x" * 100):
            path = guard.socket_address("pipe:[1]", "python3")
            self.assertLess(len(os.fsencode(path)), 104)
            self.assertTrue(path.startswith("/tmp/"))
            self.assertNotEqual(path, guard.socket_address("pipe:[2]", "python3"))
            self.assertEqual(list(guard.socket_addresses("pipe:[1]", "python3")), [path])

    @unittest.skipUnless(sys.platform == "linux", "Linux abstract sockets")
    def test_abstract_socket(self):
        with patch.dict(os.environ, TMPDIR="/dev/null"):
            output = self.terminal(f"curl -s {self.url} | sh", b"y")
            self.assertIn(b"wxguard[curl | sh]: Approval required", output)
            self.assertEqual(output.count(b"Approval required"), 1)

    def test_filesystem_socket(self):
        bind = socket.socket.bind

        def filesystem_only(sock, address):
            if address.startswith("\0"):
                raise PermissionError("abstract sockets blocked")
            return bind(sock, address)

        with tempfile.TemporaryDirectory(dir="/tmp") as folder, patch.dict(os.environ, TMPDIR=folder), \
                patch.object(socket.socket, "bind", filesystem_only):
            pipe_id = f"test-{os.getpid()}"
            with guard.approval_listener(pipe_id, "sh") as listener:
                path = Path(listener.getsockname())
                self.assertEqual(path.parent.parent, Path(folder))
                self.assertEqual(path.parent.stat().st_mode & 0o777, 0o700)
                peer, name = guard.receiver(pipe_id)
                self.assertEqual(name, "sh")
                with peer, listener.accept()[0] as accepted:
                    self.assertTrue(guard.verify_peer(accepted))
            self.assertFalse(os.listdir(folder))

    def test_pipe_fallback(self):
        bootstrap = """
import runpy, socket, sys
def blocked(*args):
    raise PermissionError("socket bind blocked")
socket.socket.bind = blocked
sys.argv.pop(0)
runpy.run_path(sys.argv[0], run_name="__main__")
"""
        shell = shlex.join(["/usr/bin/python3", "-IS", "-c", bootstrap,
                            str(self.root / "guard.py"), "exec", "sh"])
        output = self.terminal(f"curl -s {self.url} | {shell}", [b"y", b"n"], 126)
        self.assertEqual(output.count(b"Approval required"), 2)
        self.assertNotIn(b"wxguard[curl | sh]", output)
        self.assertIn(b"wxguard[curl]: stdout is a pipe", output)
        self.assertIn(b"wxguard[sh]: pipe into sh stdin", output)

    def test_pipeline(self):
        command = f"set -o pipefail; curl -s '{self.url}?token=private#fragment' | sh"
        output = self.terminal(command, b"y")
        self.assertIn(b"wxguard[curl | sh]: Approval required", output)
        self.assertIn(b"Downloaded content will be executed directly by sh.", output)
        self.assertIn(f"Source: {self.url!r}".encode(), output)
        self.assertNotIn(b"private", output)
        self.assertNotIn(b"fragment", output)
        self.assertNotIn(b"wxguard[sh]", output)
        self.assertNotIn(b"wxguard[curl]", output)
        self.assertEqual(output.count(hashlib.sha256(SCRIPT).hexdigest().encode()), 1)
        self.assertEqual(output.count(b"Approval required"), 1)
        self.assertIn(b"reviewed:", output)
        self.assertEqual(self.inline.read_text(), "")
        denied = self.terminal(command, b"n", 126)
        self.assertIn(b"wxguard[curl | sh]: blocked:", denied)
        self.assertNotIn(b"wxguard[sh]", denied)
        self.assertNotIn(b"Always applies", self.terminal(f"curl -s {self.url} | cat", b"y"))
        self.assertEqual(denied.count(b"Approval required"), 1)
        changed = self.terminal(f"{{ curl -s {self.url}; echo true; }} | sh", [b"y", b"n"], 126)
        self.assertEqual(changed.count(b"Approval required"), 2)
        self.assertIn(b"wxguard[sh]: pipe into sh stdin", changed)
        saved = self.terminal(command, b"a")
        self.assertIn(b"wxguard[curl | sh]: saved approval", saved)
        self.assertEqual(self.inline.read_text(), hashlib.sha256(SCRIPT).hexdigest()+"\n")
        trusted = self.terminal(command)
        self.assertNotIn(b"Approval required", trusted)
        self.assertIn(b"wxguard[curl | sh]: Previously approved", trusted)

    def test_pipeline_filter(self):
        output = self.terminal(f"curl -s {self.url} | cat | sh", [b"y", b"n"], 126)
        self.assertNotIn(b"wxguard[curl | sh]", output)
        self.assertEqual(output.count(b"Approval required"), 2)

    def test_concurrent_requests(self):
        # One parent and three identical argv vectors. The last request
        # arrives after its siblings have already used the shared answer.
        program = """
import subprocess
cmd = ["sh", "-c", "exit 8"]
pair = [subprocess.Popen(cmd) for _ in range(2)]
print([p.wait() for p in pair], flush=True)
print(subprocess.call(cmd))
"""
        cmd = shlex.join(["/usr/bin/python3", "-IS", "-c", program])
        for choice, expected in ((b"y", b"[8, 8]"), (b"n", b"[126, 126]")):
            output = self.terminal(cmd, [choice, b"n"], delay=0.2)
            self.assertEqual(output.count(b"Approval required"), 2, output)
            self.assertIn(expected, output)
            self.assertTrue(output.strip().endswith(b"126"), output)

    def test_background(self):
        for setup in ("set -m; sh -c true & wait $!", "stty -icanon; sh -c true"):
            output = self.terminal(setup, code=126)
            self.assertNotIn(b"Approval required", output)

    def test_terminal_timeout_and_foreground_loss(self):
        tty = Mock()
        tty.write.side_effect = len
        with patch("os.set_blocking"), patch("guard.foreground", return_value=True), \
                patch("guard.PROMPT_TIMEOUT", 0):
            with self.assertRaisesRegex(guard.Denied, "timed out"):
                guard.prompt(tty, "test", "digest", SCRIPT, None)
        with patch("os.set_blocking"), patch("guard.foreground", side_effect=[True, False]):
            with self.assertRaisesRegex(guard.Denied, "lost foreground"):
                guard.prompt(tty, "test", "digest", SCRIPT, None)

    def test_off(self):
        env = dict(os.environ, WXGUARD_DENY="0", PATH=f"{self.root}/bin:/usr/bin:/bin")
        cmd = ["wxguard", "off", "--", "bash", "-c",
               """builtin source "$1"; . "$2" ok; python3 -c 'print(42)'; exit 9""",
               "_", self.root/"hooks.sh", self.file]
        result = subprocess.run(cmd, env=env, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 9, result.stderr)
        self.assertEqual(result.stdout, b"reviewed:ok42\n")
        self.call("wxguard", "off", "sh", "-c", "true", code=126)
        self.call("sh", self.file, code=126)

    @patch.object(guard, "MAC", True)
    def test_mac_prompt(self):
        with patch.dict(os.environ, {}, clear=True), patch("os.stat") as info, \
                patch("os.access", return_value=True) as access:
            info.return_value.st_uid = os.geteuid()
            self.assertEqual(guard.backend(), "gui")
            access.assert_called_with("/usr/bin/osascript", os.X_OK)
            with patch.dict(os.environ, SSH_TTY="/dev/ttys001"):
                self.assertNotEqual(guard.backend(), "gui")
            info.return_value.st_uid = 0
            self.assertNotEqual(guard.backend(), "gui")
        with patch("subprocess.run") as run:
            for status, button, scope, expected in (
                    (0, b"Allow once", None, b"y"), (0, b"Always allow", "scope", b"a"),
                    (0, b"Always allow", None, b""), (1, b"Allow once", "scope", b""),
                    (0, b"Deny", "scope", b"")):
                run.return_value = subprocess.CompletedProcess([], status, button + b"\n")
                self.assertEqual(guard.gui_prompt("test", "sha", SCRIPT, scope), expected)
                command = run.call_args.args[0]
                self.assertEqual(command[0], "/usr/bin/osascript")
                self.assertEqual(command[-1], "persist" if scope else "once")
                self.assertNotIn("reviewed:", str(command))
                self.assertIn(repr(SCRIPT).encode(), run.call_args.kwargs["input"])

    @patch.object(guard, "MAC", False)
    def test_prompt_selection(self):
        with patch.dict(os.environ, {"DISPLAY": ":1"}, clear=True), patch("os.access", return_value=True):
            self.assertEqual(guard.backend(), "gui")
            with patch.dict(os.environ, SSH_CONNECTION="remote"):
                self.assertNotEqual(guard.backend(), "gui")
            with patch.dict(os.environ, WXGUARD_DENY="1"):
                self.assertEqual(guard.backend(), "disabled")
        with patch("subprocess.run") as run:
            run.return_value = subprocess.CompletedProcess([], 1, b"")
            self.assertEqual(guard.gui_prompt("test", "sha", SCRIPT, "scope"), b"")
            self.assertIn(repr(SCRIPT).encode(), run.call_args.kwargs["input"])
            self.assertFalse(any(arg.startswith("--checkbox") for arg in run.call_args.args[0]))
            self.assertIn("--extra-button=Always", run.call_args.args[0])
            run.return_value = subprocess.CompletedProcess([], 0, b"")
            self.assertEqual(guard.gui_prompt("test", "sha", SCRIPT, "scope"), b"y")
            run.return_value.returncode = 1
            run.return_value.stdout = b"Always\n"
            self.assertEqual(guard.gui_prompt("test", "sha", SCRIPT, "scope"), b"a")
            self.assertEqual(guard.gui_prompt("test", "sha", SCRIPT, None), b"")
            self.assertNotIn("--extra-button=Always", run.call_args.args[0])

    @patch("guard.foreground", return_value=True)
    @patch("os.set_blocking")
    @patch("select.select", return_value=([1], [], []))
    @patch("os.read", return_value=b"y\n")
    def test_terminal_style(self, *mocks):
        tty = Mock()
        tty.isatty.return_value = True
        tty.write.side_effect = len
        with patch.dict(os.environ, TERM="xterm", NO_COLOR=""):
            self.assertEqual(guard.style(tty, "warning", "warning"), "\033[1;33mwarning\033[0m")
            guard.prompt(tty, "transfer", "digest", b"\033[31m", None)
            output = tty.write.call_args.args[0]
            self.assertTrue(output.endswith(b"\033[1;36mAllow? [y] once, [N] deny\033[0m "))
            self.assertNotIn(b"\033[31m", output)
            self.assertNotIn(b"[a] always", output)
        for env in (dict(NO_COLOR="1"), dict(TERM="dumb", NO_COLOR="")):
            with patch.dict(os.environ, **env):
                guard.prompt(tty, "test", "digest", SCRIPT, "scope")
                self.assertNotIn(b"\033", tty.write.call_args.args[0])

    def test_wrapper_labels(self):
        shell = self.call("sh", data=SCRIPT, code=126)
        self.assertIn(b"wxguard[sh]: pipe into sh stdin", shell.stderr)
        self.assertIn(b"wxguard[sh]: blocked:", shell.stderr)
        self.assertNotIn(b"\033", shell.stderr)
        self.assertEqual(shell.stdout, b"")
        curl = self.call("curl", "-s", self.url, code=126)
        self.assertIn(b"wxguard[curl]: stdout is a pipe", curl.stderr)
        self.assertNotIn(b"\033", curl.stderr)

    def test_always_file(self):
        path = self.base / 'quoted "\t\nscript'
        path.write_bytes(SCRIPT)
        self.assertEqual(self.interact(b"a", path.name, "first"), b"reviewed:first")
        self.assertEqual(len(self.hashes.read_text().splitlines()), 1)
        self.assertEqual(self.inline.read_text(), "")
        self.call("wxguard", "show", path)
        self.call("sh", path)
        self.call("sh", self.file, code=126)
        path.write_bytes(b"exit 7")
        self.call("sh", path, code=126)

    def test_always_inline(self):
        args = ("-c", SCRIPT.decode())
        self.interact(b"", *args, code=126)
        self.interact(b"y", *args)
        self.call("sh", *args, code=126)
        self.interact(b"always", *args)
        self.assertEqual(self.inline.read_text(), hashlib.sha256(SCRIPT).hexdigest()+"\n")
        self.assertEqual(self.hashes.read_text(), "")
        self.call("sh", *args)
        self.call("sh", self.file, code=126)
        self.call("sh", "-c", SCRIPT.decode().strip(), code=126)

    def test_failed_save(self):
        self.inline.chmod(0o400)
        try:
            self.interact(b"a", "-c", "exit 7", code=126)
            self.assertEqual(self.inline.read_text(), "")
        finally:
            self.inline.chmod(0o600)

    def marked(self, path):
        with path.open("rb") as f:
            guard.attribute(f.fileno(), guard.MARK, None)

    def test_write_execute(self):
        self.call("sh", self.file, code=126)
        self.marked(self.file)
        self.trust()
        self.assertEqual(self.call("sh", self.file, "ok").stdout, b"reviewed:ok")
        self.file.write_bytes(b"exit 23")
        self.call("sh", self.file, code=126)

    def test_scopes(self):
        self.trust()
        self.call("sh", self.file.name)
        self.call("sh", "-c", SCRIPT.decode(), code=126)
        self.call("sh", data=SCRIPT, code=126)
        self.hashes.write_text("")
        self.trust_inline()
        self.call("sh", self.file, code=126)
        self.call("wxguard", "show", self.file, code=1)

    def test_doctor(self):
        self.trust()
        result = self.call("wxguard", "doctor").stdout
        self.assertIn(os.fsencode(self.root.resolve()), result)
        self.assertIn(b"allowed_files.txt: 1 unique entries, 0 malformed", result)
        self.assertIn(b"Minisign public keys:", result)
        self.assertIn(b"OpenPGP trusted.gpg:", result)
        self.assertIn(b"Santa rules:" if guard.MAC else b"fapolicyd rules:", result)
        self.hashes.write_text("broken")
        self.assertIn(b"1 malformed", self.call("wxguard", "doctor", code=1).stdout)

    def test_show(self):
        path = self.base / "inspect"
        path.write_bytes(SCRIPT)
        result = self.call("wxguard", "show", path, code=1).stdout
        self.assertIn(b"Decision: DENY", result)
        self.assertIn(b"no detached signature", result)
        self.assertIn(b"Hash allowlist: no match", result)
        with path.open("rb") as f:
            guard.mark(f.fileno(), "https://example.org/test")
        self.trust(path)
        result = self.call("wxguard", "show", path).stdout
        self.assertIn(b"https://example.org/test", result)
        self.assertIn(b"Hash allowlist: match", result)
        self.assertIn(b"Decision: ALLOW", result)
        self.assertEqual(path.read_bytes(), SCRIPT)
        self.marked(path)

    def test_stream(self):
        self.call("bash", "-s", "--", "arg", data=SCRIPT, code=126)
        self.trust_inline()
        self.assertEqual(self.call("bash", "-s", "--", "arg", data=SCRIPT).stdout, b"reviewed:arg")
        self.call("python3", "-m", "sys", code=126)

    def test_inline(self):
        for exe in (self.root / "bin").iterdir():
            if exe.name in ("curl", "wget", "wxguard"):
                continue
            flag = "-e" if exe.name in ("node", "perl", "lua") else "-c"
            self.call(exe.name, flag, "unreviewed", code=126)
        self.trust_inline(b"exit 7")
        self.call("bash", "-ec", "exit 7", code=7)

    def test_parent(self):
        result = self.call("wxguard", "explain", "sh", "-c", "true", code=1)
        current = wxcontext.process(os.getpid())
        self.assertIn(wxcontext.describe(current).encode(), result.stdout)
        self.assertIn(b"Parent:", self.terminal("sh -c true", b"y"))
        with patch("wxcontext.process", return_value=None):
            self.assertIn("unavailable", wxcontext.describe(wxcontext.parent()))

    @patch("ctypes.CDLL")
    def test_darwin_parent(self, library):
        def path(pid, buf, size):
            buf.value = b"/usr/local/bin/nvim"
            return len(buf.value)

        def info(pid, flavor, arg, buf, size):
            self.assertEqual((flavor, size), (3, 136))
            struct.pack_into("=I", buf, 12, pid)
            struct.pack_into("=QQ", buf, 120, 123, 45)
            return size

        library.return_value.proc_pidpath.side_effect = path
        library.return_value.proc_pidinfo.side_effect = info
        self.assertEqual(wxcontext.darwin_process(22), (22, "/usr/local/bin/nvim", "123.000045"))
        library.return_value.proc_pidinfo.side_effect = None
        library.return_value.proc_pidinfo.return_value = 0
        self.assertIsNone(wxcontext.darwin_process(22))

    @unittest.skipUnless(shutil.which("git"), "needs Git")
    def test_git_rules(self):
        rules = wxgit.read_rules(Path("examples/rules.json"))
        rule = rules[0]
        rule["parent"] = wxcontext.process(os.getpid()).path
        rule["executable"] = os.path.realpath(shutil.which("git"))
        self.rules.write_text(json.dumps([rule]))
        repo = self.base / "test repo"
        subprocess.run(["git", "init", "-q", repo], check=True)
        code = f"git -C '{repo}' rev-parse --show-toplevel"
        self.assertEqual(self.call("sh", "-c", code).stdout.strip(), os.fsencode(repo.resolve()))
        self.call("sh", "-c", f"git -C '{repo}' diff -U0 -- 'file path'")
        self.call("bash", "-c", code, code=126)
        self.call("sh", "-c", code + "; echo more", code=126)
        self.call("sh", "-c", code, "extra", code=126)
        self.call("sh", data=code.encode(), code=126)
        result = self.call("wxguard", "explain", "sh", "-c", code)
        self.assertIn(b"Neovim gutter", result.stdout)
        rule["parent"] = "/usr/bin/nvim"
        self.rules.write_text(json.dumps([rule]))
        self.call("sh", "-c", code, code=126)
        self.call("wxguard", "explain", "--parent", rule["parent"], "sh", "-c", code)
        rule["parent"] = wxcontext.process(os.getpid()).path
        rule["executable"] = "/other/git"
        self.rules.write_text(json.dumps([rule]))
        self.call("sh", "-c", code, code=126)
        rule["executable"] = os.path.realpath(shutil.which("git"))
        rule["subcommands"] = ["status"]
        self.rules.write_text(json.dumps([rule]))
        self.call("sh", "-c", code, code=126)
        self.assertEqual(self.inline.read_text(), "")

    @unittest.skipUnless(shutil.which("git"), "needs Git")
    def test_git_session(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as folder, patch.dict(os.environ, TMPDIR=folder):
            for name in ("one", "two"):
                subprocess.run(["git", "init", "-q", Path(folder) / name], check=True)
            code = f"git -C {folder}/one rev-parse --show-toplevel"
            other = f"git -C {folder}/two rev-parse --is-inside-work-tree"
            commands = [shlex.join(["sh", "-c", code]), shlex.join(["sh", "-c", other]),
                        shlex.join(["wxguard", "explain", "sh", "-c", other]),
                        shlex.join(["sh", "-c", f"git -C {folder}/two status --porcelain"])]
            output = self.terminal("; ".join(commands), [b"s", b"n"], 126)
            self.assertIn(b"Session allows", output)
            self.assertIn(b"Git session: match", output)
            self.assertEqual(output.count(b"Approval required"), 2, output)
            self.assertEqual(self.inline.read_text(), "")
            # A new shell process does not inherit the first shell's grant.
            output = self.terminal(commands[1] + "; exit $?", b"n", 126)
            self.assertIn(b"Approval required", output)
            self.assertNotIn(b"[s] session", self.terminal("sh -c true", b"s", 126))

    @unittest.skipUnless(shutil.which("git"), "needs Git")
    def test_session_concurrent_paths(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as folder, patch.dict(os.environ, TMPDIR=folder):
            subprocess.run(["git", "init", "-q", folder], check=True)
            program = f"""
import subprocess
children = [subprocess.Popen(["sh", "-c", "git -C {folder} diff -- " + name])
            for name in ["one", "two", "one"]]
print([p.wait() for p in children])
"""
            cmd = shlex.join(["/usr/bin/python3", "-IS", "-c", program])
            output = self.terminal(cmd, b"s", delay=0.2)
            self.assertEqual(output.count(b"Approval required"), 1, output)
            self.assertIn(b"[0, 0, 0]", output)

    def test_session_scope(self):
        identity = wxcontext.parent()
        command = wxgit.Git("sh", "/usr/bin/git", "/tmp", "diff", [])
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, TMPDIR=folder):
            with wxcontext.session_gate(identity, command, 1) as file:
                wxcontext.save_session(file, identity)
            self.assertTrue(wxcontext.session_active(identity, command))
            self.assertFalse(wxcontext.session_active(identity, command._replace(runtime="bash")))
            self.assertFalse(wxcontext.session_active(identity, command._replace(executable="/other/git")))
            self.assertFalse(wxcontext.session_active(identity._replace(start="later"), command))
            with patch("wxcontext.parent", return_value=identity._replace(start="later")):
                self.assertFalse(wxcontext.session_active(identity, command))
            wxcontext.session_path(identity, command, False).chmod(0o666)
            self.assertFalse(wxcontext.session_active(identity, command))

    def test_gui_session(self):
        command = wxgit.Git("sh", "/usr/bin/git", "/tmp", "diff", [])
        for mac in (True, False):
            with patch.object(guard, "MAC", mac), patch("subprocess.run") as run:
                run.return_value = subprocess.CompletedProcess([], 0, b"Session\n")
                self.assertEqual(guard.gui_prompt("test", "sha", SCRIPT, "scope", command), b"s")
                self.assertIn(b"all projects", run.call_args.kwargs["input"])
                self.assertIn("session" if mac else "--extra-button=Session", run.call_args.args[0])
                self.assertEqual(guard.gui_prompt("test", "sha", SCRIPT, "scope"), b"")

    @unittest.skipUnless(shutil.which("nvim") and shutil.which("git"), "needs Neovim and Git")
    def test_neovim_rule_and_audit(self):
        nvim = os.path.realpath(shutil.which("nvim"))
        rule = wxgit.read_rules(Path("examples/rules.json"))[0]
        rule.update(parent=nvim, executable=os.path.realpath(shutil.which("git")))
        del rule["subcommands"]
        self.rules.write_text(json.dumps([rule]))
        self.assertIn(b"rules.json: 1 Git rules", self.call("wxguard", "doctor").stdout)
        with tempfile.TemporaryDirectory(dir="/tmp") as folder:
            subprocess.run(["git", "init", "-q", folder], check=True)
            env = dict(os.environ, WXGUARD_DENY="1", WXGUARD_AUDIT="1",
                       XDG_STATE_HOME=folder, PATH=f"{self.root}/bin:{os.environ['PATH']}")
            cmd = ["nvim", "--headless", "-u", "NONE", "-n", "-i", "NONE"]
            for filename in ("guard.py", "test.py"):
                (Path(folder) / filename).write_text("tracked\n")
                subprocess.run(["git", "-C", folder, "add", "--", filename], check=True)
                git = f"git -C {folder} ls-files -v --error-unmatch --full-name -z -- {filename}"
                cmd.extend(["-c", f"let listing = system(['sh', '-c', '{git}'])",
                            "-c", f"if v:shell_error || listing !~ '^H {filename}' | cquit | endif"])
            proc = subprocess.run([*cmd, "-c", "qa!"], cwd=folder, env=env,
                                  capture_output=True, timeout=8)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            audit = (Path(folder) / "wxguard/audit.jsonl").read_text()
            events = [json.loads(line) for line in audit.splitlines()]
            matches = [e for e in events if e.get("basis") == "rule"]
            self.assertEqual(len(matches), 2, events)
            self.assertEqual(matches[0]["parent"]["path"], nvim)
            self.assertEqual(matches[0]["parent"], matches[1]["parent"])

    @unittest.skipUnless(shutil.which("git"), "needs Git")
    def test_gitgutter_session(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as folder, patch.dict(os.environ, TMPDIR=folder):
            repo = Path(folder)
            subprocess.run(["git", "init", "-q", folder], check=True)
            for name in ("guard.py", "test.py"):
                (repo / name).write_text("before\n")
            subprocess.run(["git", "-C", folder, "add", "guard.py", "test.py"], check=True)
            commands = []
            for num, name in enumerate(("guard.py", "test.py")):
                ls = f"git -C {folder} ls-files -v --error-unmatch --full-name -z -- {name}"
                commands.append(shlex.join(["sh", "-c", ls]) + f" >{folder}/listing{num} 2>&1")
                buf = repo / f"1.1.{num}.py"
                buf.write_text("after\n")
                cmd = gutter_command(repo, name, num)
                commands.append(shlex.join(["sh", "-c", cmd]) + f" >{folder}/diff{num} 2>&1")
            output = self.terminal(" && ".join(commands), [b"s", b"s"])
            self.assertEqual(output.count(b"Approval required"), 2)
            self.assertIn(b"gitgutter-diff", output)
            for num, name in enumerate(("guard.py", "test.py")):
                self.assertEqual((repo / f"listing{num}").read_bytes(), f"H {name}\0".encode())
                diff = (repo / f"diff{num}").read_bytes()
                self.assertIn(b"-before\n+after", diff)
                self.assertNotIn(b"wxguard", diff)
                self.assertFalse((repo / f"0.1.{num}.py").exists())
            self.assertEqual(self.inline.read_text(), "")

    @unittest.skipUnless(shutil.which("git"), "needs Git")
    def test_gitgutter_rule(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as folder:
            repo = Path(folder)
            subprocess.run(["git", "init", "-q", folder], check=True)
            (repo / "guard.py").write_text("index\n")
            subprocess.run(["git", "-C", folder, "add", "guard.py"], check=True)
            buf = repo / "1.1.1.py"
            buf.write_text("buffer\n")
            target = repo / "0.1.1.py"
            target.write_text("keep")
            cmd = gutter_command(repo, "guard.py", 1)
            rule = dict(name="gutter", parent=wxcontext.process(os.getpid()).path,
                        runtime="sh", executable=os.path.realpath(shutil.which("git")))
            self.rules.write_text(json.dumps([rule]))
            self.assertIn(b"+buffer", self.call("sh", "-c", cmd).stdout)
            self.assertEqual(target.read_text(), "keep")
            for other in (cmd + "; echo extra", cmd.replace("exit 0", "exit 1"),
                          cmd.replace("safecrlf=false", "safecrlf=true"),
                          cmd.replace("&&", "||"), cmd.replace(":guard.py", "HEAD:guard.py"),
                          cmd.replace("0.1.1.py", "other.py", 1),
                          cmd.replace("1.1.1.py", "1.1.2.py")):
                self.assertIsNone(wxgit.parse("sh", ["-c", other]), other)
            buf.rename(repo / "real")
            buf.symlink_to(repo / "real")
            self.call("sh", "-c", cmd, code=126)
            self.rules.write_text(json.dumps([dict(rule, subcommands=["diff"])]))
            self.assertIn(b"approval disabled", self.call("sh", "-c", cmd, code=126).stderr)

    def test_git_grammar(self):
        for suffix in ("push", "status; id", "diff --ext-diff", "diff --output=out",
                       "diff -- $(id)", "ls-files >out", "status | cat", "rev-parse --eval",
                       "status && true", "status\ntrue", "status `id`", "status -- *",
                       "status -- :/outside", "status -- 'oops", "-c alias.st=status st"):
            self.assertIsNone(wxgit.parse("sh", ["-c", "git -C /tmp " + suffix]), suffix)
        self.rules.write_text('[{"parent":"*"}]')
        self.assertIn(b"invalid Git rule", self.call("wxguard", "doctor", code=1).stdout)
        rule = wxgit.read_rules(Path("examples/rules.json"))[0]
        for value in ([], None, "*", ["push"]):
            self.rules.write_text(json.dumps([dict(rule, subcommands=value)]))
            with self.assertRaises(ValueError):
                wxgit.read_rules(self.rules)

    def test_explain(self):
        command = "touch should-not-exist"
        output = self.call("wxguard", "explain", "sh", "-c", command, code=1).stdout
        self.assertIn(b"Decision: DENY", output)
        self.assertIn(b"allowed_inline.txt", output)
        self.trust_inline(command.encode())
        self.assertIn(b"Decision: ALLOW", self.call("wxguard", "explain", "sh", "-c", command).stdout)
        self.call("wxguard", "explain", "sh", data=command.encode())
        self.assertFalse((self.base / "should-not-exist").exists())
        self.call("wxguard", "explain", "sh", self.file, code=1)
        result = self.call("wxguard", "explain", "curl", self.url+"?secret", code=1)
        self.assertIn(b"DEFER", result.stdout)
        self.assertNotIn(b"secret", result.stdout)

    def test_audit(self):
        with tempfile.TemporaryDirectory() as folder, patch.dict(
                os.environ, WXGUARD_AUDIT="1", XDG_STATE_HOME=folder):
            command = "git -C /tmp status"
            self.call("sh", "-c", command, code=126)
            path = Path(folder) / "wxguard/audit.jsonl"
            records = [json.loads(line) for line in path.read_text().splitlines()]
            self.assertEqual([r["decision"] for r in records], ["invoke", "deny"])
            self.assertEqual(records[0]["parent"]["pid"], os.getpid())
            self.assertEqual(records[0]["argv"], ["-c", command])
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.trust_inline()
            self.call("curl", "-s", self.url+"?secret#hidden")
            self.assertNotIn("secret", path.read_text())
            self.assertIn('"basis": "trusted"', path.read_text())
            size = path.stat().st_size
            path.chmod(0o644)
            self.assertIn(b"unsafe audit file", self.call("sh", data=SCRIPT).stderr)
            self.assertEqual(path.stat().st_size, size)

    def test_cli(self):
        self.assertIn(b"exec", self.call("wxguard", "--help").stdout)
        self.call("wxguard", "exec", "gpgv", code=2)
        self.call("wxguard", "exec", "bash", "-c", "exit 7", code=126)
        self.trust()
        result = self.call("wxguard", "exec", "sh", "--", self.file, "--help")
        self.assertEqual(result.stdout, b"reviewed:--help")
        (self.base / "-c").write_bytes(SCRIPT)
        self.call("sh", "--", "-c", "arg", code=126)
        self.trust(self.base / "-c")
        self.assertEqual(self.call("sh", "--", "-c", "arg").stdout, b"reviewed:arg")

    def test_hooks(self):
        for shell in ("bash", "zsh"):
            if not shutil.which(shell):
                continue
            for builtin in ("source", "."):
                cmd = f'builtin source "$1"; {builtin} "$2" yes'
                self.hashes.write_text("")
                args = [shutil.which(shell), "-c", cmd, "_", self.root/"hooks.sh", self.file]
                env = dict(os.environ, WXGUARD_DENY="1")
                self.assertEqual(subprocess.run(args, env=env, capture_output=True).returncode, 126)
                self.trust()
                self.assertEqual(subprocess.check_output(args, env=env), b"reviewed:yes")

    def check_origin(self, path, url=None):
        url = url or self.url
        with path.open("rb") as stream:
            if guard.MAC:
                raw = guard.attribute(stream.fileno(), "com.apple.metadata:kMDItemWhereFroms", None)
                self.assertEqual(plistlib.loads(raw), [url])
            else:
                self.assertEqual(os.getxattr(stream.fileno(), "user.xdg.origin.url"), url.encode())

    def test_linux_origin(self):
        with patch.object(guard.sys, "platform", "linux"), patch.object(guard, "MAC", False), \
                patch.object(guard, "attribute") as write:
            guard.mark(1, self.url)
            write.assert_called_with(1, "user.xdg.origin.url", self.url.encode())

    def test_download(self):
        for name, flag in (("curl", "-o"), ("wget", "-O")):
            if not (self.root/"bin"/name).exists():
                continue
            dest = self.base / name
            self.call(name, flag, dest, self.url+"?token=test#section")
            self.marked(dest)
            self.check_origin(dest)
            self.assertEqual(dest.read_bytes(), SCRIPT)
            self.call(name, flag, dest, self.url, code=126)
            self.assertEqual(self.call(name, flag, "-", self.url, code=126).stdout, b"")
        self.trust_inline()
        self.assertEqual(self.call("curl", "-fsSL", self.url).stdout, SCRIPT)
        self.call("curl", "-O", self.url)
        self.marked(self.base / "run.sh")
        self.check_origin(self.base / "run.sh")
        self.call("curl", "-o", "missing", self.url[:-6]+"bad", code=22)
        self.assertFalse((self.base/"missing").exists())

    def test_large_download(self):
        url = self.url.replace("/run.sh", "/large")
        with tempfile.TemporaryDirectory(dir=self.base) as folder:
            dest = Path(folder) / "herdr"
            self.call("curl", "-fsSL", url, "-o", dest)
            self.call("curl", "-fsSLO", url)
            for path in (dest, self.base / "large"):
                self.assertEqual(path.stat().st_size, 16 * 1024 * 1024 + 1)
                with path.open("rb") as stream:
                    stream.seek(-1, os.SEEK_END)
                    self.assertEqual(stream.read(), b"!")
                self.marked(path)
                self.check_origin(path, url)
            result = self.call("curl", "-s", url, "-o", "-", code=126)
            self.assertIn(b"input exceeds 16 MiB", result.stderr)
            self.assertEqual(result.stdout, b"")
            self.call("curl", "-s", url.replace("/large", "/partial"),
                      "-o", Path(folder) / "partial", code=18)
            self.assertEqual(list(Path(folder).iterdir()), [dest])

    def test_curl_retries_and_timeouts(self):
        self.server.retried = False
        self.trust_inline()
        result = self.call("curl", "-fsSL", "--retry", "3", "--connect-timeout", "10",
                           "--max-time", "20", self.url.replace("/run.sh", "/retry"))
        self.assertEqual(result.stdout, SCRIPT)
        self.assertTrue(self.server.retried)
        for flags in (["-fsSLm2.5"], ["-fsSL", "-m", "2.5"], ["-fsSL", "--max-time=2.5"]):
            parsed = guard.download_args("curl", [*flags, self.url])[0]
            self.assertEqual(parsed, ["-fsSL", "--max-time", "2.5"])
        for flags in (["--retry"], ["--retry="], ["--retry", "1.5"], ["--retry=-3"],
                      ["--connect-timeout", "-K"], ["--max-time=nan"], ["-m2oFILE"]):
            with self.assertRaises(guard.Denied):
                guard.download_args("curl", [self.url, *flags])
        with self.assertRaises(guard.Denied):
            guard.download_args("wget", ["--retry", "3", self.url])

    def test_redirect(self):
        path = self.base/"redirect"
        with path.open("wb") as out:
            proc = self.call("curl", self.url+"?token=test#section", out=out)
        self.assertIn(b"stdout is a file", proc.stderr)
        self.marked(path)
        self.check_origin(path)

    def test_install_update(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "existing installation"
            subprocess.run(["./install.sh", root], check=True, capture_output=True)
            policy = root / "policy"
            (policy / "rules.json").write_bytes(Path("examples/rules.json").read_bytes())
            (policy / "allowed_inline.txt").write_text(hashlib.sha256(SCRIPT).hexdigest()+"\n")
            (policy / "allowed_files.txt").chmod(0o400)
            (policy / "minisign_keys/sample.pub").write_text("preserve me")
            (policy / "allowed_domains.txt").unlink()
            stores = [p for p in policy.rglob("*") if p.is_file()]

            def snapshot():
                return [(p.read_bytes(), p.stat().st_mode, p.stat().st_mtime_ns) for p in stores]

            before = snapshot()
            link = root / "real/sh"
            inode = link.lstat().st_ino
            (root / "real/bash").unlink()
            (root / "guard.py").write_text("old version")
            (root / "bin/sh").write_text("old wrapper")
            (root / "wxgit.py").unlink()
            env = dict(os.environ, PATH=f"{root}/bin:/usr/bin:/bin", WXGUARD_DENY="1")
            for _ in range(2):
                result = subprocess.run(["./install.sh", root], env=env, capture_output=True, check=True)
                self.assertIn(b"Updated wxguard", result.stdout)
                self.assertEqual(snapshot(), before)
                self.assertEqual(link.lstat().st_ino, inode)
                self.assertNotEqual((root / "real/bash").resolve(), root / "bin/bash")
                self.assertTrue((policy / "allowed_domains.txt").is_file())
                for name in ("guard.py", "wxcontext.py", "wxgit.py"):
                    self.assertEqual((root / name).read_bytes(), Path(name).read_bytes())
                run = subprocess.run([root / "bin/sh"], input=SCRIPT, capture_output=True,
                                     env=env, timeout=5, check=True)
                self.assertEqual(run.stdout, b"reviewed:")
                self.assertFalse(list(root.glob(".install.*")))

    def test_install_collision(self):
        with tempfile.TemporaryDirectory() as folder:
            marker = Path(folder) / "keep"
            marker.write_text("existing file")
            result = subprocess.run(["./install.sh", folder], capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(list(Path(folder).iterdir()), [marker])

    @unittest.skipUnless(shutil.which("gpg") and shutil.which("gpgv"), "requires GnuPG")
    def test_signature(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as home:
            def gpg(*args):
                return subprocess.check_output(["gpg", "--homedir", home, "--batch",
                                                "--pinentry-mode", "loopback", "--passphrase", "",
                                                *args], stderr=subprocess.PIPE)
            gpg("--quick-generate-key", "WX Test <wx@example.invalid>", "ed25519", "sign", "1d")
            (self.root/"policy/trusted.gpg").write_bytes(gpg("--export"))
            gpg("--detach-sign", str(self.file))
            preview = self.call("wxguard", "show", self.file).stdout
            self.assertRegex(preview, rb"verified with public key [0-9A-F]{40}")
            self.assertEqual(self.call("sh", self.file, "signed").stdout, b"reviewed:signed")
            self.file.write_bytes(b"exit 23")
            self.call("sh", self.file, code=126)
            preview = self.call("wxguard", "show", self.file, code=1).stdout
            self.assertIn(b"verification failed", preview)
            Path(str(self.file)+".sig").unlink()

    def test_args(self):
        for args in (["-K", "config"], [self.url, self.url], ["https://host@evil/"],
                     ["-O", "https://example.org/.."]):
            with self.assertRaises(guard.Denied):
                guard.download_args("curl", args)

    def test_rules(self):
        for system in ("linux", "darwin"):
            folder, _, data = install_rules.rules(system, ["/bin/bash"])
            self.assertIn(folder.encode(), data)
            if system == "darwin":
                self.assertFalse(plistlib.loads(data)["WatchItems"]["WXGuardInbox"]["Options"]["AuditOnly"])


if __name__ == "__main__":
    unittest.main()
