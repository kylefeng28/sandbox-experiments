"""sb.paths: the single data-root helper (platform default, XDG override, legacy fallback)."""
import io
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

from sb import paths


class DataHome(unittest.TestCase):
    def test_darwin_default(self):
        self.assertEqual(paths.data_home("/h", "darwin", {}), Path("/h/Library/Application Support/sb"))

    def test_linux_default(self):
        self.assertEqual(paths.data_home("/h", "linux", {}), Path("/h/.local/share/sb"))

    def test_xdg_wins_everywhere(self):
        for plat in ("darwin", "linux"):
            self.assertEqual(paths.data_home("/h", plat, {"XDG_DATA_HOME": "/x"}), Path("/x/sb"))

    def test_empty_xdg_is_unset(self):
        self.assertEqual(paths.data_home("/h", "linux", {"XDG_DATA_HOME": ""}), Path("/h/.local/share/sb"))

    def test_subdirs(self):
        with mock.patch.dict(os.environ, {"XDG_DATA_HOME": "/x"}):
            self.assertEqual(paths.profiles_dir(), Path("/x/sb/profiles"))
            self.assertEqual(paths.apps_dir(), Path("/x/sb/apps"))
            self.assertEqual(paths.instances_root(), Path("/x/sb/instances"))


class LegacyFallback(unittest.TestCase):
    def setUp(self):
        self.home = os.path.realpath(tempfile.mkdtemp(prefix="sbpaths-"))
        self.addCleanup(shutil.rmtree, self.home, True)
        os.makedirs(f"{self.home}/.local/share/sb/instances/old")

    def test_darwin_uses_legacy_when_new_has_none(self):
        self.assertEqual(paths.legacy_instances_dir(self.home, "darwin", {}),
                         Path(self.home) / ".local/share/sb/instances")

    def test_new_instances_dir_wins(self):
        os.makedirs(f"{self.home}/Library/Application Support/sb/instances")
        self.assertIsNone(paths.legacy_instances_dir(self.home, "darwin", {}))

    def test_xdg_and_linux_never_fall_back(self):
        self.assertIsNone(paths.legacy_instances_dir(self.home, "darwin", {"XDG_DATA_HOME": "/x"}))
        self.assertIsNone(paths.legacy_instances_dir(self.home, "linux", {}))

    def test_no_legacy_dir(self):
        shutil.rmtree(f"{self.home}/.local")
        self.assertIsNone(paths.legacy_instances_dir(self.home, "darwin", {}))

    def test_instances_root_notice_once(self):
        env = {k: v for k, v in os.environ.items() if k != "XDG_DATA_HOME"}
        env["HOME"] = self.home
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(paths, "_platform", lambda p: "darwin"), \
                mock.patch.object(paths, "_notified", False):
            err = io.StringIO()
            with redirect_stderr(err):
                a = paths.instances_root()
                b = paths.instances_root()
            self.assertEqual(a, Path(self.home) / ".local/share/sb/instances")
            self.assertEqual(a, b)
            self.assertEqual(err.getvalue().count("legacy instances dir"), 1)


if __name__ == "__main__":
    unittest.main()
