import ctypes
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

CLI = Path(__file__).resolve().with_name("belt")
belt = runpy.run_path(str(CLI))


class Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()
        self.root = self.home / 'Projects/hello "世界"'
        self.root.mkdir(parents=True)
        env = patch.dict(os.environ, HOME=str(self.home), SECRET="do not inherit")
        env.start()
        self.addCleanup(env.stop)

    def cli(self, *args, ok=True):
        result = subprocess.run([CLI, "-w", self.root, *args], text=True, capture_output=True)
        self.assertEqual(result.returncode == 0, ok, result.stderr)
        return result.stdout

    def test_paths(self):
        first, second = self.home / "a", self.home / "b"
        first.write_text('[paths]\nread=["~/sdk"]\nwrite=["~/cache"]\n')
        second.write_text('[paths]\nread=["~/tools"]\ndeny=[".env"]')
        policy = self.cli("-c", first, "-c", second, "profile")
        for name in ["sdk", "tools", "cache"]:
            self.assertIn(f'(subpath "{self.home}/{name}")', policy)
        self.assertIn(r'hello \"世界\"/.env', policy.split("(deny file-read*")[-1])
        self.assertNotIn(f'(subpath "{self.root.parent}")', policy)
        self.assertNotIn(".ssh", policy)

    def test_invalid(self):
        file = self.home / "bad"
        for data in ['paths.writ = []', 'paths.read = [1]', 'paths.write = [".."]',
                     'paths.read = ["a\\nb"]', 'run.build = 1']:
            file.write_text(data)
            self.cli("-c", file, "profile", ok=False)

    def test_launch(self):
        for agent, flag in [("codex", "on-request"), ("claude", "--settings")]:
            with patch.object(sys, "argv", ["belt", "-a", agent, "run", "--", "a b"]), \
                    patch("os.chdir"), patch("os.execve") as execute:
                belt["main"]()
                binary, argv, env = execute.call_args.args
                self.assertEqual(binary, "/usr/bin/sandbox-exec")
                self.assertEqual(argv[3], agent)
                self.assertIn(flag, argv)
                self.assertEqual(argv[-1], "a b")
                self.assertNotIn("SECRET", env)
                self.assertTrue(Path(env["TMPDIR"]).is_dir())

    @unittest.skipUnless(sys.platform == "darwin", "macOS compiler")
    def test_compile(self):
        lib = ctypes.CDLL("/usr/lib/libsandbox.dylib")
        lib.sandbox_compile_string.restype = ctypes.c_void_p
        error = ctypes.c_char_p()
        compiled = lib.sandbox_compile_string(self.cli("profile").encode(), None, ctypes.byref(error))
        self.assertTrue(compiled, error.value)
        lib.sandbox_free_profile(ctypes.c_void_p(compiled))
