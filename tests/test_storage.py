import io
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

from linux_tcc import cli, signing, storage


class StorageTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.system = self.root / "system"
        state = patch.object(storage, "SYSTEM", self.system)
        state.start()
        self.addCleanup(state.stop)

    def invoke(self, *args):
        with patch("sys.argv", ["linux-tcc", *args]), \
                patch.object(cli, "inventory", return_value={"grep": ["1"]}), \
                patch("sys.stdout", new_callable=io.StringIO):
            return cli.dispatch()

    def test_reject_all_unprivileged_writes(self):
        with patch("os.geteuid", return_value=1001):
            for command in ("init", "sync", "exclude", "enroll"):
                with self.subTest(command=command), self.assertRaises(PermissionError):
                    with storage.access(self.system, command):
                        self.fail("writer reached protected state")
        self.assertFalse(self.system.exists())

    def test_personal_inventory_stays_private(self):
        state = self.root / "personal"
        self.invoke("--state", str(state), "init", "--manager", "rpm")
        for path in [state, *state.iterdir()]:
            self.assertEqual(path.stat().st_mode & 0o077, 0)
        with patch("os.geteuid", return_value=1001), patch.dict(os.environ, XDG_STATE_HOME=str(self.root)):
            self.system.mkdir()
            self.assertEqual(storage.location(None, "verify"), self.system)
            self.assertNotEqual(storage.location(None, "enroll"), self.system)
            (self.root / "linux-tcc").mkdir()
            self.assertEqual(storage.location(None, "status"), self.root / "linux-tcc")

    @unittest.skipUnless(os.geteuid() == 0, "run under unshare --user --map-root-user")
    def test_publication_and_read_only_verification(self):
        self.invoke("--system", "init", "--manager", "rpm")
        key = self.system / "private/private.pem"
        public = self.system / "public.pem"
        manifest = self.system / "inventory.json"
        modes = {self.system: 0o755, key.parent: 0o700, key: 0o600, public: 0o644, manifest: 0o644}

        def check_modes():
            for path, mode in modes.items():
                info = path.stat()
                self.assertEqual((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)), (0, 0, mode))

        check_modes()
        self.assertFalse((self.system / "private.pem").exists())

        exe = self.root / "app"
        exe.write_bytes(b"hello")
        exe.chmod(0o755)
        self.invoke("--system", "enroll", "--manual", "--yes", str(exe))
        check_modes()
        self.assertIn(str(exe), signing.load(self.system)["manual"])
        old = {p: p.stat().st_mtime_ns for p in self.system.rglob("*")}
        with patch("os.geteuid", return_value=1001), patch("fcntl.flock", side_effect=AssertionError):
            self.assertEqual(self.invoke("--system", "status"), 0)
            self.assertEqual(self.invoke("--system", "verify", str(exe)), 0)
            self.assertEqual(old, {p: p.stat().st_mtime_ns for p in self.system.rglob("*")})
            public.chmod(0o666)
            with self.assertRaises(ValueError):
                self.invoke("--system", "status")
