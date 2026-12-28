import plistlib
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import santa

SAMPLE = """version: v1
rules:
  Keys:
    paths: [/Users/*/.ssh/id_*]
    mode: audit
    allow: [{signing_id: "platform:com.apple.ssh"}]
"""


class SantaTests(unittest.TestCase):
    def test_audit(self):
        item = santa.policy(SAMPLE)["WatchItems"]["Keys"]
        self.assertTrue(item["Options"]["AuditOnly"])
        self.assertFalse(item["Options"]["AllowReadAccess"])
        self.assertEqual(item["Processes"], [{"PlatformBinary": True}, {"SigningID": "com.apple.ssh", "PlatformBinary": True}])

    def test_interval(self):
        for value in ["14", "-1", "true", "null", "'20'", "15.5"]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                santa.policy(f"{santa.INTERVAL}: {value}\n"+SAMPLE)
        with tempfile.TemporaryDirectory() as folder, patch.object(santa,"ROOT",Path(folder)):
            config = Path(folder) / "test.yaml"
            config.write_text(f"{santa.INTERVAL}: 42\n"+SAMPLE)
            with patch.object(santa,"STAGED",Path(folder)/"faa.xml"):
                santa.stage(config, generate_profile=True)
            profile = plistlib.loads((Path(folder)/"generated.mobileconfig").read_bytes())
            self.assertEqual(santa.safety.profile_payload(profile)[santa.INTERVAL],42)

    def test_bad_input(self):
        for bad in ["mode: typo", "mode: audit\n    mode: enforce", "mod: audit",
                    "mode: enforce\n    allow_read_access: 'false'"]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                santa.policy(SAMPLE.replace("mode: audit", bad))

    def test_stage_and_lint_failure(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "test.xml"
            with patch.object(santa, "STAGED", output):
                santa.stage(santa.ROOT / "file_access_rules.yaml")
                before = output.read_bytes()
                items = plistlib.loads(before)["WatchItems"]
                self.assertTrue(items["ChromeCookies"]["Paths"][0]["IsPrefix"])
                self.assertFalse(items["SSHKeys"]["Options"]["AuditOnly"])
                self.assertNotIn(b"PlatformBinary", before)
                self.assertNotIn(b"FileAccessPolicyUpdateIntervalSec", before)
                for rule, tools in [("SSHKeys", ["ssh", "ssh-add", "ssh-keygen"]),
                                    ("ChromeCookies", ["mdworker_shared", "mds"])]:
                    for tool in tools:
                        self.assertIn({"SigningID": f"platform:com.apple.{tool}"}, items[rule]["Processes"])
                config = Path(folder) / "test.yaml"
                config.write_text(SAMPLE)
                with (
                    patch("subprocess.run", side_effect=subprocess.CalledProcessError(1, "plutil")),
                    self.assertRaises(subprocess.CalledProcessError),
                ):
                    santa.stage(config)
                self.assertEqual(before, output.read_bytes())

    @patch("safety.load_plist", side_effect=[{}, santa.policy(SAMPLE)])
    @patch("subprocess.run")
    @patch("subprocess.check_output")
    def test_install(self, read, run, load):
        read.return_value = "/wrong/path"
        with self.assertRaises(ValueError):
            santa.install()
        run.assert_not_called()
        read.return_value = "/etc/santa/file_access_rules.xml\n"
        santa.install()
        run.assert_called_once_with(["sudo", "/usr/bin/install", "-m", "644", "-o", "root",
                                     "-g", "wheel", santa.STAGED, santa.DEST], check=True)

    @patch("subprocess.run")
    @patch("subprocess.check_output")
    def test_approve(self, read, run):
        with tempfile.TemporaryDirectory(suffix=".app") as folder:
            read.side_effect = ["EQHXZ8M8AV:com.google.Chrome", "No matching rule exists", "Block"]
            santa.approve([Path(folder), Path("/usr/bin/ssh")], False, False)
            run.assert_called_once_with(["sudo", santa.SANTACTL, "rule", "--allow",
                                         "--signingid", "--identifier", "EQHXZ8M8AV:com.google.Chrome"],
                                        check=True)
