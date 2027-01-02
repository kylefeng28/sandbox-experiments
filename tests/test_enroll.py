import gzip
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from linux_tcc.verification import verify
from linux_tcc.provenance import Options
from linux_tcc import cli, enrollment as e, packages, signing


class Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.exe = self.root / "app"
        self.exe.write_bytes(b"hello")
        self.exe.chmod(0o755)
        self.digest = hashlib.sha256(b"hello").hexdigest()

    def test_package_queries(self):
        with patch("linux_tcc.packages.run", return_value=b"installed\tbash:amd64\t1\nconfig-files\tfoo\t2\n"):
            self.assertEqual(packages.inventory("dpkg"), {"bash:amd64": ["1"]})
        with patch("linux_tcc.packages.run", return_value=b"kernel.x86_64\t0:2-3\nkernel.x86_64\t0:1-3\n"):
            self.assertEqual(packages.inventory("rpm"), {"kernel.x86_64": ["0:1-3", "0:2-3"]})
        with patch("linux_tcc.packages.run", return_value=b"bash 1:1-1\n"):
            self.assertEqual(packages.inventory("pacman"), {"bash": ["1:1-1"]})

    def test_file_lists(self):
        with patch("linux_tcc.packages.run", return_value=b"/usr/bin/a b\tabcd\n"):
            self.assertEqual(list(packages.candidates("rpm", "pkg.x86_64", ["1"])), [("/usr/bin/a b", "abcd")])
        with patch("linux_tcc.packages.run", return_value=b"/usr/bin/a b\n"), patch.object(Path, "exists", return_value=True), \
                patch.object(Path, "read_bytes", return_value=b"a" * 32 + b"  usr/bin/a b\n"):
            self.assertEqual(list(packages.candidates("dpkg", "pkg", ["1"])), [("/usr/bin/a b", "a"*32)])
        with gzip.open(self.root / "mtree", "wb") as f:
            f.write(b"./usr type=dir\n./usr/bin/\\133 sha256digest=abcd\n")
        self.assertEqual(list(packages.pacman_files(self.root / "mtree")), [("/usr/bin/[", "abcd")])

    def test_file_checks(self):
        path = str(self.exe)
        md5 = hashlib.md5(b"hello", usedforsecurity=False).hexdigest()
        self.assertEqual(packages.measure(path, md5)["sha256"], self.digest)
        self.exe.write_bytes(b"other")
        with self.assertRaises(ValueError):
            packages.measure(path, self.digest)
        self.exe.chmod(0o777)
        with self.assertRaises(ValueError):
            packages.measure(path, self.digest)
        self.exe.unlink()
        self.exe.symlink_to("/bin/sh")
        with self.assertRaises(ValueError):
            packages.measure(path, self.digest)

    def test_review(self):
        with patch("builtins.input", side_effect=["y", "p", "bash", "", "q"]):
            self.assertEqual(e.review(["plasma-desktop", "fish", "bash", "sddm", "grep"], "dpkg", False),
                             {"grep", "bash"})

    def test_lifecycle(self):
        state = dict(manager="pacman", installed={"old": ["1"]}, approved={}, pending=[], skipped=["old"])
        current = {"old": ["2"], "new": ["1"]}
        with patch("linux_tcc.verification.has_pacman_signature", return_value=True), \
                patch("linux_tcc.verification.candidates", return_value=[(str(self.exe), self.digest)]), \
                patch("linux_tcc.packages.candidates", return_value=[(str(self.exe), self.digest)]), \
                patch("linux_tcc.enrollment.has_pacman_signature", return_value=False) as signature:
            self.assertEqual(e.reconcile(state, current, "sync", options=Options("local")), 1)
            self.assertEqual(state["pending"], ["new"])
            signature.return_value = True
            self.assertEqual(e.reconcile(state, current, "sync", options=Options("local")), 0)
            self.assertEqual(list(state["approved"]), ["new"])
            self.exe.chmod(0o644)
            self.assertEqual(verify(state, current, "sig", Options("local")), 1)
            self.exe.chmod(0o755)
            self.exe.write_bytes(b"bad")
            updated = dict(current, new=["2"])
            self.assertEqual(e.reconcile(state, updated, "sync", options=Options("local")), 1)
            self.assertFalse(state["approved"])
            self.assertEqual(e.reconcile(state, updated, "exclude", ["new"]), 0)
            self.assertEqual(e.reconcile(state, current, "sync", options=Options("local")), 0)
            self.assertFalse(state["approved"])
            self.exe.write_bytes(b"hello")
            self.assertEqual(e.reconcile(state, current, "enroll", ["new"], True, Options("local")), 0)
            self.assertIn("new", state["approved"])
            self.assertEqual(e.reconcile(state, {"old": ["2"]}, "sync"), 0)
            self.assertFalse(state["approved"])

    def test_signature(self):
        with patch("sys.argv", ["linux-tcc", "--state", str(self.root / "state"), "init", "--manager", "rpm"]), \
                patch("linux_tcc.cli.inventory", return_value={"bash.x86_64": ["1"]}):
            self.assertEqual(cli.main(), 0)
        directory = self.root / "state"
        self.assertEqual(signing.load(directory)["manager"], "rpm")
        manifest = directory / "inventory.json"
        obj = json.loads(manifest.read_bytes())
        obj["payload"]["manager"] = "dpkg"
        manifest.write_text(json.dumps(obj))
        with self.assertRaises(subprocess.CalledProcessError):
            signing.load(directory)
