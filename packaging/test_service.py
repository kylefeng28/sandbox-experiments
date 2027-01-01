"""Exercise the installer against temporary records without touching systemd."""
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import Mock, patch
import uuid


class ServiceTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.state = self.root / "state"
        self.state.mkdir(mode=0o700)
        self.boot = self.root / "boot"
        self.boot.write_text(f"{uuid.uuid4()}\n")
        self.binary = self.root / "sinterd"
        self.binary.touch(mode=0o700)
        self.control = self.root / "sinterctl"
        self.control.touch(mode=0o700)
        self.unit = self.root / "sinterd.service"
        self.policy = self.root / "policy"
        self.policy.write_text("allow " + "f" * 64 + "\n")
        self.policy.chmod(0o600)
        self.confirmed = self.state / "confirmed"
        self.helper = runpy.run_path(str(Path(__file__).with_name("sinterd-service")))
        functions = self.helper["install"].__globals__
        functions.update(STATE=self.state, BOOT=self.boot, BINARY=self.binary, CONTROL=self.control,
                         UNIT=self.unit, POLICY=self.policy, check_state=Mock(),
                         subprocess=Mock(), systemctl=Mock())
        # Only substitute the owner's UID. Keep the actual file type and mode checks.
        lstat = Path.lstat

        def stat_as_root(path):
            values = list(lstat(path))
            values[4] = 0
            return os.stat_result(values)

        ownership = patch.object(Path, "lstat", stat_as_root)
        ownership.start()
        self.addCleanup(ownership.stop)
        self.commands = functions["subprocess"]
        self.helper["install"]()

    def reboot(self):
        self.boot.write_text(f"{uuid.uuid4()}\n")

    def confirm(self, answer):
        with patch("sys.stdin.isatty", return_value=True), patch("builtins.input", return_value=answer):
            self.helper["confirm"](1000)

    def test_reboot_and_manual_confirmation(self):
        with self.assertRaisesRegex(ValueError, "reboot required"):
            self.confirm("ENABLE STANDALONE")
        self.reboot()
        self.assertFalse(self.confirmed.exists())
        with self.assertRaisesRegex(ValueError, "cancelled"):
            self.confirm("no")
        self.assertFalse(self.confirmed.exists())
        self.confirm("ENABLE STANDALONE")
        self.commands.run.assert_called_with([str(self.control), "check-policy"], check=True)
        nonce = (self.state / "installed").read_text().split()[0]
        self.assertEqual(self.confirmed.read_text(), f"sinter-v1 standalone 1000 {nonce} {self.boot.read_text()}")
        self.assertEqual(self.confirmed.stat().st_mode & 0o777, 0o600)
        self.helper["monitor"]()
        self.assertFalse(self.confirmed.exists())

    def test_no_legacy_consent_or_root_desktop(self):
        self.reboot()
        with self.assertRaisesRegex(ValueError, "cancelled"):
            self.confirm("ENABLE LOCKDOWN")
        with self.assertRaisesRegex(ValueError, "desktop account"):
            self.helper["confirm"](0)
        self.assertFalse(self.confirmed.exists())

    def test_install_rejects_conflicts_and_missing_cli(self):
        legacy = self.root / "santad.service"
        legacy.touch()
        with self.assertRaisesRegex(ValueError, "legacy"):
            self.helper["install"]()
        legacy.unlink()
        self.unit.write_text("unrelated")
        for action in ("install", "uninstall"):
            with self.assertRaisesRegex(ValueError, "different unit"):
                self.helper[action]()
        self.assertEqual(self.unit.read_text(), "unrelated")
        self.control.unlink()
        with self.assertRaises(FileNotFoundError):
            self.helper["install"]()

    def test_reinstall_and_uninstall(self):
        self.reboot()
        self.confirm("ENABLE STANDALONE")
        self.helper["install"]()
        self.assertFalse(self.confirmed.exists())
        with self.assertRaisesRegex(ValueError, "reboot required"):
            self.confirm("ENABLE STANDALONE")
        self.helper["uninstall"]()
        self.assertFalse(self.unit.exists())
        self.assertTrue(self.binary.exists())
        self.assertTrue(self.control.exists())
        self.assertTrue(self.policy.exists())

    def test_bad_policy_or_unsafe_state_never_confirms(self):
        self.reboot()
        self.policy.write_text("# no entries\n")
        with self.assertRaisesRegex(ValueError, "baseline"):
            self.confirm("ENABLE STANDALONE")
        (self.state / "installed").chmod(0o666)
        with self.assertRaisesRegex(ValueError, "unsafe"):
            self.confirm("ENABLE STANDALONE")
        self.assertFalse(self.confirmed.exists())


if __name__ == "__main__":
    unittest.main()
