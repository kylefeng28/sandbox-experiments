from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import enroll


class EnrollmentTests(unittest.TestCase):
    def test_order(self):
        self.assertEqual(
            [enroll.group(p) for p in ["grep", "bash", "sddm", "plasma-desktop", "apt", "foo"]],
            list(enroll.GROUPS),
        )
        self.assertEqual(enroll.group("libc6:amd64"), "core")

    def test_manifest(self):
        digest = "a" * 64
        row = f"{digest}  /usr/bin/a b\n".encode()
        self.assertEqual(enroll.manifest_entries(row), {"/usr/bin/a b": digest})
        for bad in [b"", row * 2, b"x  /a\n", row.replace(b"/usr", b"usr")]:
            with self.assertRaises(ValueError):
                enroll.manifest_entries(bad)

    @patch("enroll.measure", return_value="a" * 64)
    def test_verified_and_local_rules_are_distinct(self, _):
        digest, key = "a" * 64, "b" * 64
        path = Path("/usr/bin/a")
        evidence = key, {str(path): digest}
        local = enroll.package_rules("test", [path], None, False)
        self.assertEqual([r for r, _ in local], [f"allow {digest}"])
        verified = enroll.package_rules("test", [path], evidence, True)
        self.assertEqual([r for r, _ in verified], [f"publisher {key}", f"verified {key} {digest}"])
        approved = enroll.package_rules("test", [path], evidence, False)
        self.assertEqual(approved[-1][0], f"approve {key} {digest}")
        with self.assertRaises(ValueError):
            enroll.package_rules("test", [path], (key, {str(path): key}), False)

    @patch("enroll.protected", return_value=True)
    def test_atomic_merge_and_conflict(self, _):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "policy"
            out.write_text("# admin")
            self.assertEqual(enroll.append_rules(out, [("verified a b", "x")] * 2), 1)
            self.assertEqual(enroll.append_rules(out, [("verified a b", "x")]), 0)
            with self.assertRaises(ValueError):
                enroll.append_rules(out, [("verified c b", "bad")])
            self.assertEqual(out.read_text(), "# admin\n# x\nverified a b\n")
            self.assertEqual(out.stat().st_mode & 0o777, 0o600)

    def test_untrusted_policy_directory(self):
        with tempfile.TemporaryDirectory() as td:
            directory = Path(td)
            directory.chmod(0o777)
            with self.assertRaises(ValueError):
                enroll.append_rules(directory / "policy", [("allow a", "x")])


if __name__ == "__main__":
    unittest.main()
