import plistlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import execution
import safety
import santa

SOURCE = """version: v1
rules:
  Keys:
    paths: [/Users/*/.ssh/id_*]
    allow: [/usr/bin/ssh]
"""


class SafetyTests(unittest.TestCase):
    def test_audit_requires_explicit_opt_out(self):
        for setting, audit in [("", True), ("    audit_only: false\n", False)]:
            item = santa.policy(SOURCE + setting)["WatchItems"]["Keys"]
            self.assertIs(item["Options"]["AuditOnly"], audit)
            self.assertIn({"PlatformBinary": True}, item["Processes"])
        for setting in (
            "    audit_only: 'false'",
            "    mode: audit\n    audit_only: false",
        ):
            with self.assertRaises(ValueError):
                santa.policy(SOURCE + setting)

    def test_selective_user_rules(self):
        source = SOURCE + "    platform_binary: false\n"
        for path in ["/Users/*/.ssh/id_*", "/Users/alice/private/file"]:
            policy = santa.policy(source.replace("/Users/*/.ssh/id_*", path))
            self.assertNotIn(b"PlatformBinary", plistlib.dumps(policy))
            self.assertFalse(list(safety.faa_issues(policy)))
            policy["WatchItems"]["Keys"]["Paths"].append({"Path": "/System"})
            self.assertTrue(list(safety.faa_issues(policy)))
        for path in [
            "/Users",
            "/Users/*",
            "/UsersElse/*/file",
            "/Users/alice/../../System",
            "/Users/*/file, /Library",
            "/System/x",
            "/*/alice/file",
            "/Users//x/y",
        ]:
            with self.subTest(path=path), self.assertRaises(ValueError):
                santa.policy(source.replace("/Users/*/.ssh/id_*", path))
        with self.assertRaises(ValueError):
            santa.policy(SOURCE + "    platform_binary: 'false'")

    def test_deny_lists(self):
        base = SOURCE.split("    allow:")[0]
        deny = "deny: [{signing_id: ABC1234567:org.example.app}]"
        for bad in ["", "allow: []", "deny:", "deny: false", "deny: /tmp/app",
                    "allow: [/tmp/app]\n    deny: []", "deny: []\n    platform_binary: true",
                    "deny: [/usr/bin/ssh]", deny + "\n    audit_only: false"]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                santa.policy(base + "    " + bad)
        item = santa.policy(base + "    " + deny)["WatchItems"]["Keys"]
        self.assertTrue(item["Options"]["AuditOnly"])
        self.assertEqual(item["Processes"], [{"TeamID": "ABC1234567", "SigningID": "org.example.app"}])

    def test_empty_deny_exception_requires_explicit_empty_processes(self):
        source = SOURCE.replace("allow: [/usr/bin/ssh]", "deny: []") + "    audit_only: false\n"
        policy = santa.policy(source)
        self.assertFalse(list(safety.faa_issues(policy)))
        item = policy["WatchItems"]["Keys"]
        item["ProcessesWithOptions"] = [{"PlatformBinary": True}]
        self.assertTrue(list(safety.faa_issues(policy)))
        del item["ProcessesWithOptions"], item["Processes"]
        self.assertTrue(list(safety.faa_issues(policy)))

    def test_system_scopes(self):
        for path in (
            "/",
            "/System/*",
            "/Library",
            "/var/db",
            "/private/var/db",
            "/usr/libexec",
            "/*",
            "/Users/*",
        ):
            source = SOURCE.replace("/Users/*/.ssh/id_*", path)
            with self.subTest(path=path):
                santa.policy(source)
                with self.assertRaisesRegex(ValueError, "system or broad"):
                    santa.policy(source + "    audit_only: false")

    def test_restricted_platform_is_not_an_exception(self):
        policy = santa.policy(SOURCE)
        item = policy["WatchItems"]["Keys"]
        item["Processes"] = [{"PlatformBinary": True, "SigningID": "com.apple.mds"}]
        self.assertTrue(list(safety.faa_issues(policy)))
        item["Processes"] = [{"PlatformBinary": 1}]
        self.assertTrue(list(safety.faa_issues(policy)))
        item["Processes"] = [{"PlatformBinary": True}]
        for kind in [
            "PathsWithDeniedProcesses",
            "ProcessesWithAllowedPaths",
            "ProcessesWithDeniedPaths",
        ]:
            item["Options"]["RuleType"] = kind
            self.assertTrue(list(safety.faa_issues(policy)))

    def test_embedded_precedence(self):
        config = {
            "FileAccessPolicy": santa.policy(SOURCE),
            "FileAccessPolicyPlist": "/absent",
        }
        self.assertEqual(list(safety.config_issues(config, installed=True)), [])
        config["FileAccessPolicy"]["WatchItems"]["Keys"]["Processes"] = []
        self.assertTrue(list(safety.config_issues(config, installed=True)))

    def test_blocks(self):
        for kind, target in [
            ("SIGNINGID", "platform:com.apple.loginwindow"),
            ("SIGNINGID", "ABC1234567:com.apple.finder"),
            ("CERTIFICATE", "a" * 64),
            ("BINARY", "b" * 64),
            ("CDHASH", "c" * 40),
        ]:
            rule = {
                "rule_type": kind,
                "identifier": target,
                "policy": "SILENT_BLOCKLIST",
            }
            with self.assertRaisesRegex(ValueError, "CRITICAL"):
                santa.check_execution([rule])
            self.assertTrue(list(safety.config_issues({"StaticRules": [rule]})))
        self.assertTrue(list(safety.config_issues({"BlockedPathRegex": "^/System"})))
        santa.check_execution(
            [
                {
                    "policy": "ALLOWLIST",
                    "rule_type": "SIGNINGID",
                    "identifier": "platform:com.apple.finder",
                }
            ]
        )

    @patch("execution.plan")
    @patch(
        "execution.current_rules",
        return_value=[
            {
                "policy": "BLOCKLIST",
                "rule_type": "SIGNINGID",
                "identifier": "platform:com.apple.loginwindow",
            }
        ],
    )
    def test_import_stops_before_planning(self, current, plan):
        with self.assertRaisesRegex(ValueError, "CRITICAL"):
            execution.import_rules(
                [{"type": "binary", "path": "/bin/ls"}],
                False,
                check_existing=santa.check_execution,
            )
        plan.assert_not_called()

    def test_unsafe_staged_import(self):
        with tempfile.TemporaryDirectory() as td:
            staged = Path(td) / "staged.xml"
            policy = santa.policy(SOURCE)
            policy["WatchItems"]["Keys"]["Processes"] = []
            staged.write_bytes(plistlib.dumps(policy))
            with (
                patch.object(santa, "STAGED", staged),
                self.assertRaisesRegex(ValueError, "CRITICAL"),
            ):
                santa.check_import(santa.load_config(), True)

    @patch("safety.COMPONENTS", ["/bin/ls"])
    @patch(
        "safety.fileinfo",
        return_value={"/bin/ls": {"Signing ID": "platform:com.apple.ls"}},
    )
    @patch("safety.decision_batch")
    def test_live_rule_and_decision(self, batch, info):
        for rule, decision, blocked, unknown in [
            ("Platform Binary", "Allow", False, False),
            ("Platform Binary", "Deny", True, False),
            ("Block (Static)", "Unknown", True, False),
            ("Could not communicate with daemon", "", False, True),
        ]:
            batch.return_value = {
                "/bin/ls": {"Rule": rule, "Expected Decision": decision}
            }
            issues, _, incomplete = safety.component_checks()
            self.assertEqual((bool(issues), incomplete), (blocked, unknown))

    @patch("execution.current_rules", return_value=[])
    @patch("safety.component_checks", return_value=([], set(), False))
    @patch("safety.load_plist")
    def test_doctor_exit_codes(self, load, components, current):
        load.return_value = {"FileAccessPolicy": santa.policy(SOURCE)}
        self.assertEqual(safety.doctor(), 0)
        components.return_value = ([], set(), True)
        self.assertEqual(safety.doctor(), 1)
        load.return_value["FileAccessPolicy"]["WatchItems"]["Keys"]["Processes"] = []
        self.assertEqual(safety.doctor(), 2)
