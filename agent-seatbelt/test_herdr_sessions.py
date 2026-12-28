import contextlib
import io
import json
import subprocess
import unittest
from unittest.mock import patch

import herdr_sessions as sessions


class Management(unittest.TestCase):
    def invoke(self, args, counts):
        labs = [(3, "abcdef-a", 1, "/lab/a"), (2, "abcdef-b", 2, "/lab/b")]
        with (patch("sys.argv", ["herdr-lab", *args]),
              patch.object(sessions, "discover", return_value=labs),
              patch.object(sessions, "status", side_effect=counts),
              patch.object(subprocess, "run") as run,
              contextlib.redirect_stdout(io.StringIO())):
            sessions.main()
            return run

    def test_stop_empty(self):
        run = self.invoke(["stop-empty"], [1, 0, 0])
        run.assert_called_once()
        self.assertEqual(run.call_args.kwargs["env"]["HC_SOCKET"], "/lab/b")
        self.assertEqual(run.call_args.args[0], ["hc", "server", "stop"])

    def test_unknown_status_skipped(self):
        self.invoke(["stop-empty"], [ValueError(), 1]).assert_not_called()

    def test_recheck_before_stop(self):
        with self.assertRaisesRegex(SystemExit, "changed"):
            self.invoke(["stop-empty"], [0, 1])

    def test_live_requires_confirmation(self):
        with patch("builtins.input", return_value="no"), self.assertRaisesRegex(SystemExit, "Cancelled"):
            self.invoke(["stop", "abcdef-a"], [1])

    def test_client_environment(self):
        with patch.dict("os.environ", HC_SOCKET="/old", HC_SESSION="host"):
            env = sessions.client_env("/new")
            self.assertEqual(env["HC_SOCKET"], "/new")
            self.assertNotIn("HC_SESSION", env)

    @patch.object(sessions, "ensure_gui_labels")
    def test_add_machine(self, repair):
        with (patch.dict("os.environ", HC_SOCKET="/old", HC_SESSION="old"),
              patch.object(sessions, "server_info", return_value={"core": {"id": "new"}}),
              patch.object(subprocess, "check_output", return_value=b'{"machines":[]}'),
              patch.object(subprocess, "run") as run, contextlib.redirect_stdout(io.StringIO())):
            sessions.register_machine("AbCdeF-a", 1, "/lab/a")
        repair.assert_called_once_with("AbCdeF-a", "/lab/a")
        run.assert_called_once()
        self.assertEqual(run.call_args.args[0], ["hc", "machine", "add", "--name",
                         "sandbox-abcdef-a", "--via", sessions.machine_via("/lab/a")])
        self.assertNotIn("HC_SOCKET", run.call_args.kwargs["env"])
        self.assertNotIn("HC_SESSION", run.call_args.kwargs["env"])

    def test_machine_error_message(self):
        error = subprocess.CalledProcessError(
            6, ["hc"], output='{"error":{"message":"bad name"}}'
        )
        with (patch.object(sessions, "server_info", return_value={"core": {"id": "new"}}),
              patch.object(subprocess, "check_output", return_value=b'{"machines":[]}'),
              patch.object(subprocess, "run", side_effect=error),
              self.assertRaisesRegex(ValueError, "^bad name$")):
            sessions.register_machine("AbCdeF-a", 1, "/lab/a")

    @patch.object(sessions, "ensure_gui_labels")
    def test_existing_machine(self, repair):
        machines = b'{"machines":[{"id":"abc","name":"sandbox-abcdef-a","state":"connected"}]}'
        with (patch.object(subprocess, "check_output", return_value=machines),
              patch.object(subprocess, "run") as run,
              patch.object(sessions, "server_info", return_value={"core": {"id": "abc"}}),
              contextlib.redirect_stdout(io.StringIO()) as output):
            sessions.register_machine("abcdef-b", 2, "/lab/b")
            repair.assert_called_once_with("abcdef-b", "/lab/b")
            self.assertIn("sandbox-abcdef-a (connected)", output.getvalue())
            with patch.object(sessions, "server_info", return_value={"core": {"id": "xyz"}}):
                with self.assertRaisesRegex(SystemExit, "already assigned"):
                    sessions.register_machine("AbCdeF-a", 1, "/lab/a")
            run.assert_not_called()

    def test_missing_socket(self):
        command = sessions.machine_via("/dev/null/missing.sock")
        result = subprocess.run(["/bin/sh", "-c", command + " 'exit 0'"])
        self.assertNotEqual(result.returncode, 0)

    def test_gui_labels(self):
        item = {"address": "t2", "name": "codex-b", "state": "live"}
        for labels, expected in [
            ({}, ["herdr.space=herdr-lab", "herdr.tab=codex-b"]),
            ({"herdr.space": "sp1"}, ["herdr.tab=codex-b"]),
            ({"herdr.tab": "tb1"}, ["herdr.space=herdr-lab"]),
            ({"herdr.tab": "tb1", "herdr.space": "sp1"}, []),
        ]:
            responses = [json.dumps({"terminals": [item]}), json.dumps(dict(item, labels=labels))]
            with (self.subTest(labels=labels), patch.object(subprocess, "check_output", side_effect=responses),
                  patch.object(subprocess, "run") as run, contextlib.redirect_stdout(io.StringIO())):
                sessions.ensure_gui_labels("abcdef-b", "/lab/b")
                if expected:
                    run.assert_called_once()
                    self.assertEqual(run.call_args.args[0], ["hc", "label", "t2", *expected])
                    self.assertEqual(run.call_args.kwargs["env"]["HC_SOCKET"], "/lab/b")
                else:
                    run.assert_not_called()

    def test_gui_skips_unrelated_terminals(self):
        listing = {"terminals": [
            {"address": "remote/t2", "name": "codex-b", "state": "live"},
            {"address": "t3", "name": "codex-b", "state": "finished"},
            {"address": "t4", "name": "shell", "state": "live"},
        ]}
        with (patch.object(subprocess, "check_output", return_value=json.dumps(listing)) as read,
              patch.object(subprocess, "run") as run):
            sessions.ensure_gui_labels("abcdef-b", "/lab/b")
            read.assert_called_once()
            run.assert_not_called()
