import contextlib
import io
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import execution as ex


class ExecutionTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name).resolve() / "tool"
        self.path.write_bytes(b"example")
        self.path.chmod(0o755)
        self.rule = {"type": "binary", "path": str(self.path)}
        self.digest = ex.identity(self.path, "binary")
        self.row = {
            "rule_type": "BINARY",
            "identifier": self.digest,
            "policy": "ALLOWLIST",
        }
        self.output = io.StringIO()
        capture = contextlib.redirect_stdout(self.output)
        capture.__enter__()
        self.addCleanup(capture.__exit__, None, None, None)

    def test_compiler_promotion(self):
        compiler = dict(self.rule, compiler=True)
        self.assertFalse(ex.plan([self.rule], [self.row]))
        (change,) = ex.plan([self.rule, compiler], [self.row])
        self.assertIn("--compiler", change.command())
        self.assertIn(self.digest, change.command())
        for policy in ("ALLOWLIST_COMPILER", "BLOCKLIST", "CEL"):
            self.assertFalse(ex.plan([compiler], [dict(self.row, policy=policy)]))

    def test_glob_regex_and_duplicate(self):
        alias = self.path.with_name("alias")
        alias.symlink_to(self.path)
        spec = {"type": "binary", "glob": str(self.path.parent / "*"), "regex": "a.+"}
        self.assertEqual(list(ex.expand(spec)), [self.path])
        self.assertEqual(len(ex.plan([self.rule, spec], [])), 1)
        self.assertFalse(ex.plan([spec, dict(self.rule, identifier="0" * 64)], []))
        self.assertIn("CONFLICT", self.output.getvalue())

    @patch("execution.identity", return_value="ABCDEFGHIJ:org.app")
    def test_publisher(self, identity):
        pin = dict(self.rule, type="signingid", identifier="ABCDEFGHIJ:org.app")
        other = "0123456789:org.app"
        row = {"rule_type": "SIGNINGID", "identifier": other, "policy": "ALLOWLIST"}
        self.assertFalse(ex.plan([pin], [row]))
        self.assertFalse(ex.plan([dict(pin, identifier=other), self.rule], []))
        self.assertFalse(
            ex.plan(
                [pin],
                [
                    dict(
                        row,
                        identifier=pin["identifier"],
                        policy="ALLOWLIST_LOCAL_SIGNINGID",
                    )
                ],
            )
        )
        (change,) = ex.plan([pin], [])
        self.assertIn("--signingid", change.command())
        identity.return_value = "ABCDEFGHIJ"
        (change,) = ex.plan([dict(pin, type="teamid", identifier="ABCDEFGHIJ")], [])
        self.assertIn("--teamid", change.command())

    def test_invalid_config(self):
        for spec in [
            dict(self.rule, type="teamid"),
            dict(self.rule, typo=True),
            dict(self.rule, compiler="false"),
            dict(self.rule, identifier="abc"),
            dict(self.rule, xcrun="ld"),
        ]:
            with self.assertRaises(ValueError):
                ex.validate(spec)

    @patch("subprocess.run")
    def test_linker(self, run):
        run.return_value = subprocess.CompletedProcess([], 0, str(self.path))
        rule = {"type": "binary", "xcrun": "ld", "compiler": True}
        (change,) = ex.plan([rule], [])
        self.assertTrue(change.compiler)
        self.assertEqual(run.call_args.args[0], ["/usr/bin/xcrun", "--find", "ld"])

    @patch("execution.current_rules", return_value=[])
    @patch("subprocess.run")
    @patch("builtins.input")
    def test_review(self, answer, run, current):
        ex.import_rules([self.rule], True)
        answer.assert_not_called()
        for choice in ("", "no", "dry-run"):
            answer.return_value = choice
            ex.import_rules([self.rule], False)
        run.assert_not_called()
        answer.return_value = "y"
        ex.import_rules([self.rule], False)
        run.assert_called_once()
        self.assertIn(self.digest, run.call_args.args[0])
        current.side_effect = [[], [self.row]]
        with self.assertRaises(ValueError):
            ex.import_rules([self.rule], False)
        run.assert_called_once()

    def test_export_preview_only(self):
        with self.assertRaises(ValueError):
            ex.import_rules([self.rule], False, Path("snapshot.json"))
