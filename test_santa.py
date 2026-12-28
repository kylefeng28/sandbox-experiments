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

    def test_profile_settings(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(santa, "ROOT", Path(folder)):
            root = Path(folder)
            config = root / "custom.yaml"
            config.write_text("""file_access_policy:
  source: alternate.yaml
  deployed_path: /Library/Santa/custom.plist
  update_interval_sec: 42
""")
            (root / "alternate.yaml").write_text(SAMPLE)
            with patch.object(santa, "STAGED", root / "faa.xml"):
                santa.stage(santa.load_config(config), generate_profile=True)
                self.assertEqual(plistlib.loads(santa.STAGED.read_bytes()), santa.policy(SAMPLE))
            profile = plistlib.loads((root / "generated.mobileconfig").read_bytes())
            payload = santa.safety.profile_payload(profile)
            self.assertEqual(payload["FileAccessPolicyPlist"], "/Library/Santa/custom.plist")
            self.assertEqual(payload["FileAccessPolicyUpdateIntervalSec"], 42)

    def test_invalid_profile_settings(self):
        with self.assertRaises(ValueError):
            santa.policy("FileAccessPolicyUpdateIntervalSec: 15\n" + SAMPLE)
        with tempfile.TemporaryDirectory() as folder:
            config = Path(folder) / "custom.yaml"
            for interval, path in [("14", "/ok"), ("true", "/ok"), ("null", "/ok"),
                                   ("'20'", "/ok"), ("15.5", "/ok"), ("15", "relative"),
                                   ("15", "/etc/../bad"), ("15", "/etc/")]:
                config.write_text(f"""file_access_policy:
  source: rules.yaml
  deployed_path: {path}
  update_interval_sec: {interval}
""")
                with self.subTest(interval=interval, path=path), self.assertRaises(ValueError):
                    santa.load_config(config)

    def test_bad_input(self):
        for bad in ["mode: typo", "mode: audit\n    mode: enforce", "mod: audit",
                    "mode: enforce\n    allow_read_access: 'false'"]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                santa.policy(SAMPLE.replace("mode: audit", bad))

    def test_stage_and_lint_failure(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "test.xml"
            with patch.object(santa, "STAGED", output):
                santa.stage(santa.load_config())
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
                    santa.stage(santa.load_config(source_override=config))
                self.assertEqual(before, output.read_bytes())

    @patch("safety.load_plist", side_effect=[{}, santa.policy(SAMPLE)])
    @patch("subprocess.run")
    @patch("subprocess.check_output")
    def test_install(self, read, run, load):
        config = santa.FileAccessPolicy(Path("rules.yaml"), Path("/etc/santa/other.xml"), 30)
        read.return_value = "/etc/santa/file_access_rules.xml"
        with self.assertRaises(ValueError):
            santa.install(config)
        run.assert_not_called()
        read.return_value = "/etc/santa/other.xml\n"
        santa.install(config)
        run.assert_called_once_with(["sudo", "/usr/bin/install", "-m", "644", "-o", "root",
                                     "-g", "wheel", santa.STAGED, config.deployed_path], check=True)

    @patch("subprocess.run")
    @patch("subprocess.check_output")
    def test_approve(self, read, run):
        with tempfile.TemporaryDirectory(suffix=".app") as folder:
            read.side_effect = ["EQHXZ8M8AV:com.google.Chrome", "No matching rule exists", "Block"]
            santa.approve([Path(folder), Path("/usr/bin/ssh")], False, False)
            run.assert_called_once_with(["sudo", santa.SANTACTL, "rule", "--allow",
                                         "--signingid", "--identifier", "EQHXZ8M8AV:com.google.Chrome"],
                                        check=True)
