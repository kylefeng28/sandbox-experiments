from contextlib import redirect_stdout
import hashlib
import io
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from linux_tcc import enrollment, provenance as p
from linux_tcc.packages import measure
from linux_tcc.verification import verify


class TrustTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.exe = self.root / "tool"
        self.exe.write_bytes(b"approved")
        self.exe.chmod(0o755)
        self.path = str(self.exe)
        self.digest = hashlib.sha256(b"approved").hexdigest()
        self.current = {"coreutils": ["1"]}
        self.state = dict(manager="dpkg", installed=self.current, approved={}, pending=[])
        self.files = {self.path: measure(self.path, self.digest)}
        self.state["approved"]["coreutils"] = dict(files=self.files, level=2)
        self.output = io.StringIO()
        self.context = redirect_stdout(self.output)
        self.context.__enter__()
        self.addCleanup(self.context.__exit__, None, None, None)

    def check(self, mode="auto", **kwargs):
        return verify(self.state, self.current, "exact-signature", p.Options(mode), **kwargs)

    def test_manual_exception(self):
        self.state["approved"].clear()
        enrollment.manual(self.state, [self.path], True)
        self.assertEqual(self.check(targets=[self.path]), 0)
        self.assertIn("Manual approval", self.output.getvalue())
        self.assertEqual(self.check("strict"), 1)
        self.exe.write_bytes(b"changed")
        self.assertEqual(self.check(), 1)

    def test_target_scope_and_report(self):
        self.state["approved"]["coreutils"]["files"]["/missing"] = {}
        with patch("linux_tcc.verification.candidates", return_value=[(self.path, self.digest)]):
            self.assertEqual(self.check("local", targets=[self.path], verbose=True), 0)
            for token in (self.digest, "exact-signature", "dpkg -S", "debsums coreutils"):
                self.assertIn(token, self.output.getvalue())
            self.assertEqual(self.check("local", targets=[self.path, "/unknown"]), 1)
            self.exe.write_bytes(b"changed")
            self.assertEqual(self.check("local", targets=[self.path]), 1)
            self.assertIn("Digest match       FAIL", self.output.getvalue())

    def test_group_and_proof_policy(self):
        with patch("linux_tcc.verification.candidates", return_value=[(self.path, self.digest)]), \
                patch("linux_tcc.verification.authenticated_files", side_effect=p.Unavailable()) as auth:
            self.assertEqual(self.check(groups=["base"]), 0)
            self.assertEqual(self.check(groups=["shells"]), 1)
            self.assertEqual(self.check("strict"), 1)
            self.state["approved"]["coreutils"]["level"] = 3
            self.assertEqual(self.check(), 1)
            self.assertEqual(self.check("local"), 0)
            auth.side_effect = ValueError("bad signature")
            self.assertEqual(self.check(), 1)

    def test_no_automatic_downgrade_on_bad_evidence(self):
        with patch("linux_tcc.enrollment.scan", return_value=self.files), \
                patch("linux_tcc.enrollment.authenticated_files") as auth:
            def approve(mode):
                return enrollment.approve("dpkg", "coreutils", ["1"], p.Options(mode), False)
            auth.side_effect = p.Unavailable()
            self.assertEqual(approve("auto")["level"], 2)
            with self.assertRaises(p.Unavailable):
                approve("strict")
            auth.side_effect = ValueError("invalid signature")
            with self.assertRaises(ValueError):
                approve("auto")
            auth.side_effect = None
            auth.return_value = ({self.path: "bad"}, [{"sha256": "archive"}])
            with self.assertRaises(ValueError):
                approve("auto")
            auth.return_value = ({self.path: self.digest}, [{"sha256": "archive"}])
            self.assertEqual(approve("auto")["level"], 3)

    def test_strict_updates_remain_pending_without_evidence(self):
        self.state.update(skipped=[], strict=["coreutils"])
        with patch("linux_tcc.enrollment.authenticated_files", side_effect=p.Unavailable("missing")):
            for _ in range(2):
                self.assertEqual(enrollment.reconcile(self.state, {"coreutils": ["2"]}, "sync"), 1)
                self.assertEqual(self.state["pending"], ["coreutils"])
                self.assertFalse(self.state["approved"])

    def test_debian_chain(self):
        (self.root / "debian-archive-keyring.gpg").touch()
        (self.root / "repo_InRelease").touch()
        (self.root / "repo_main_binary-amd64_Packages.lz4").touch()
        data = f"Package: app\nVersion: 1\nArchitecture: amd64\nSHA256: {self.digest}\n".encode()
        index = hashlib.sha256(data).hexdigest()
        release = f"SHA256:\n {index} {len(data)} main/binary-amd64/Packages\n".encode()
        with patch.object(p, "KEYRINGS", self.root), patch.object(p, "APT_LISTS", self.root), \
                patch.object(p, "run", return_value=data) as read, \
                patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0, release)) as gpg:
            def auth():
                return p.authenticate("dpkg", self.exe, "app", "1", "amd64")
            self.assertEqual(auth()["index_sha256"], index)
            self.exe.write_bytes(b"wrong archive")
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                auth()
            read.return_value = b"changed"
            with self.assertRaisesRegex(ValueError, "index failed"):
                auth()
            gpg.return_value.returncode = 1
            with self.assertRaisesRegex(ValueError, "failed authentication"):
                auth()

    def test_rpm_requires_signature_and_payload(self):
        digest = b"    Payload SHA256 digest: OK\n"
        with patch.object(p, "run", return_value=b"app 0:1-2 x86_64"), \
                patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0, digest)) as rpm:
            def auth():
                return p.authenticate("rpm", self.exe, "app", "0:1-2", "x86_64")
            with self.assertRaises(ValueError):
                auth()
            rpm.return_value.stdout += b"    Header V4 RSA/SHA256 Signature, key ID 12345678: OK\n"
            self.assertIn("rpmkeys", auth()["validation"])

    def test_payload_stream(self):
        archive = self.root / "test.tar"
        with tarfile.open(archive, "w") as stream:
            stream.add(self.exe, arcname="./usr/bin/app")
        self.assertEqual(p.payload(["cat", archive]), {"/usr/bin/app": self.digest})
