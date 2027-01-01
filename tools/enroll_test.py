from pathlib import Path
import tempfile
from types import SimpleNamespace
import io
import tarfile
import hashlib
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

    @patch("enroll.measure", return_value="a" * 64)
    def test_manifest_export_deduplicates_without_overwriting(self, _):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "manifest"
            paths = [Path("/usr/bin/true"), Path("/usr/bin/true")]
            enroll.export_manifest(out, paths)
            self.assertEqual(enroll.manifest_entries(out.read_bytes()), {"/usr/bin/true": "a" * 64})
            with self.assertRaises(FileExistsError):
                enroll.export_manifest(out, paths)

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

    def test_apt_release_binding(self):
        with tempfile.TemporaryDirectory() as td:
            directory = Path(td)
            index = directory / "Packages"
            index.write_text("Package: sample\nVersion: 1\nArchitecture: amd64\nSHA256: " + "a" * 64)
            args = SimpleNamespace(apt_keyring=None, fingerprint=None,
                                   apt_release=index, apt_index=index)
            digest = hashlib.sha256(index.read_bytes()).hexdigest()

            def fake_signature(td, *_):
                (Path(td) / "Release").write_text(
                    f"SHA256:\n {digest} {index.stat().st_size} main/binary-amd64/Packages\n")
                return "signer"

            with patch("enroll.authenticated_key", side_effect=fake_signature):
                key, catalog = enroll.apt_catalog(args)
                self.assertEqual(key, "signer")
                self.assertEqual(catalog["sample", "1", "amd64"], "a" * 64)
                index.write_text("tampered")
                with self.assertRaises(ValueError):
                    enroll.apt_catalog(args)

    @patch("enroll.subprocess.check_output", return_value="1\tamd64")
    @patch("enroll.subprocess.Popen")
    def test_apt_archive_binding(self, child, _):
        payload = io.BytesIO()
        with tarfile.open(mode="w", fileobj=payload) as out:
            entry = tarfile.TarInfo("./usr/bin/sample")
            entry.size = 3
            out.addfile(entry, io.BytesIO(b"abc"))
        payload.seek(0)
        process = child.return_value.__enter__.return_value
        process.stdout = payload
        process.wait.return_value = 0
        with tempfile.TemporaryDirectory() as td:
            archive = Path(td) / "sample_1_amd64.deb"
            archive.write_bytes(b"fixture")
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            proof = "key", {("sample", "1", "amd64"): digest}
            _, files = enroll.apt_evidence("sample", proof, Path(td))
            self.assertEqual(files["/usr/bin/sample"], hashlib.sha256(b"abc").hexdigest())
            archive.write_bytes(b"tampered")
            with self.assertRaises(ValueError):
                enroll.apt_evidence("sample", proof, Path(td))
            child.assert_called_once()

    def test_untrusted_policy_directory(self):
        with tempfile.TemporaryDirectory() as td:
            directory = Path(td)
            directory.chmod(0o777)
            with self.assertRaises(ValueError):
                enroll.append_rules(directory / "policy", [("allow a", "x")])


if __name__ == "__main__":
    unittest.main()
