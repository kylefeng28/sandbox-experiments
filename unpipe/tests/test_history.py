import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from unpipe import actions as A
from unpipe import cli, history, plandiff
from unpipe.hostinfo import HostInfo
from unpipe.interp import analyze

HOST = HostInfo(kernel="Linux", machine="x86_64", os_release={"ID": "debian"}, uid=1000, libc="gnu", pkg_manager="apt",
                tools=frozenset("curl wget tar jq zstd sha256sum shasum gzip xz bzip2 chmod mkdir mktemp rm rmdir uname ldd grep cut head "
                                "tail awk sed od tr sort ls cat dirname basename sleep mv cp ln install gpg zcat".split()))
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
V1 = 'curl -fsSL https://old.example/tool -o "$HOME/tool"\nchmod +x "$HOME/tool"\n'
V2 = ('curl -fsSL https://new.example/tool -o "$HOME/tool"\ncurl -fsSL https://new.example/tool.sha256 -o "$HOME/tool.sha256"\n'
      'sum=$(cut -d" " -f1 "$HOME/tool.sha256")\nactual=$(sha256sum "$HOME/tool" | cut -d" " -f1)\n'
      '[ "$actual" = "' + "ab" * 32 + '" ] || exit 1\nchmod +x "$HOME/tool"\n')
V1_COMMENTED = "# a harmless comment added upstream\n" + V1


def plan(src):
    return analyze(src, HOST)


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="sc-hist-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.h = history.History(self.root)

    def seen(self, text, when, src="https://x.example/i.sh"):
        p = plan(text)
        return self.h.record_seen(src, text, p.sha256, [], p.max_risk, len(p.blockers()), when), p

    def test_first_sighting_has_no_baseline(self):
        (base, cur, new), _ = self.seen(V1, "2025-01-01T00:00:00Z")
        self.assertEqual((base, new), (None, True))
        self.assertEqual(self.h.text("https://x.example/i.sh", cur.sha256), V1)

    def test_baseline_is_the_last_version_that_was_run(self):
        (_, c1, _), p1 = self.seen(V1, "2025-01-01T00:00:00Z")
        self.h.record_run("https://x.example/i.sh", p1.sha256, "ok", "2025-01-02T00:00:00Z")
        self.seen(V2, "2025-02-01T00:00:00Z")                      # seen but never run
        (base, cur, new), p3 = self.seen(V1_COMMENTED, "2025-03-01T00:00:00Z")
        self.assertTrue(new)
        self.assertEqual(base.sha256, p1.sha256)                    # not the in-between V2, which was never run

    def test_unchanged_since_last_run_returns_the_same_version(self):
        (_, _, _), p1 = self.seen(V1, "2025-01-01T00:00:00Z")
        self.h.record_run("https://x.example/i.sh", p1.sha256, "ok", "2025-01-02T00:00:00Z")
        (base, cur, new), _ = self.seen(V1, "2025-03-01T00:00:00Z")
        self.assertEqual((base.sha256, new), (cur.sha256, False))
        self.assertEqual(cur.last_seen, "2025-03-01T00:00:00Z")
        self.assertEqual(cur.first_seen, "2025-01-01T00:00:00Z")

    def test_failed_runs_do_not_count_as_the_last_run(self):
        (_, _, _), p1 = self.seen(V1, "2025-01-01T00:00:00Z")
        self.h.record_run("https://x.example/i.sh", p1.sha256, "failed", "2025-01-02T00:00:00Z")
        (base, _, _), _ = self.seen(V2, "2025-02-01T00:00:00Z")
        self.assertEqual(base.sha256, p1.sha256)                    # falls back to most recently seen other version
        self.assertIsNone(base.last_ok_run)

    def test_sources_are_independent(self):
        self.seen(V1, "2025-01-01T00:00:00Z", "https://a.example/i.sh")
        (base, _, new), _ = self.seen(V1, "2025-01-02T00:00:00Z", "https://b.example/i.sh")
        self.assertEqual((base, new), (None, True))

    def test_corrupt_or_mismatched_history_is_ignored_not_fatal(self):
        self.seen(V1, "2025-01-01T00:00:00Z")
        meta = self.h._meta_path("https://x.example/i.sh")
        with open(meta, "w") as f:
            f.write("{ not json")
        self.assertEqual(self.h.versions("https://x.example/i.sh"), [])
        with open(meta, "w") as f:
            json.dump({"source": "https://other.example", "versions": [{"sha256": "x", "first_seen": "a", "last_seen": "b"}]}, f)
        self.assertEqual(self.h.versions("https://x.example/i.sh"), [])
        (base, _, new), _ = self.seen(V2, "2025-02-01T00:00:00Z")       # recovers by starting fresh
        self.assertTrue(new)

    def test_history_is_capped(self):
        with mock.patch.object(history, "MAX_VERSIONS", 3):
            for i in range(6):
                self.seen(V1 + f"# v{i}\n", f"2025-01-0{i + 1}T00:00:00Z")
        self.assertEqual(len(self.h.versions("https://x.example/i.sh")), 3)
        self.assertEqual(len([f for f in os.listdir(self.h._dir("https://x.example/i.sh")) if f.endswith(".sh")]), 3)

    def test_state_dir_resolution(self):
        with mock.patch.dict(os.environ, {"UNPIPE_STATE_DIR": "/x/y"}):
            self.assertEqual(history.state_dir(), "/x/y")
        with mock.patch.dict(os.environ, {"XDG_STATE_HOME": "/s"}, clear=False):
            os.environ.pop("UNPIPE_STATE_DIR", None)
            self.assertEqual(history.state_dir(), "/s/unpipe")

    def test_identity(self):
        self.assertIsNone(history.identity("-", "<stdin>"))
        self.assertEqual(history.identity("https://a/b", "https://a/b"), "https://a/b")
        self.assertEqual(history.identity("x.sh", __file__), os.path.abspath(__file__))


class PlanDiffTests(unittest.TestCase):
    def test_host_change_and_new_verification_are_called_out(self):
        sm = plandiff.summarize(plan(V1), plan(V2), V1, V2)
        self.assertEqual((sm.old_verifications, sm.new_verifications), (0, 1))
        self.assertFalse(sm.verification_weakened)
        self.assertEqual((sm.hosts_added, sm.hosts_removed), (["new.example"], ["old.example"]))
        text = plandiff.render_summary(sm)
        self.assertIn("0 -> 1 checksum/signature checks", text)
        self.assertIn("+new.example -old.example", text)
        self.assertIn("[old.example -> new.example]", text)          # the download is shown as a paired, word-diffed step

    def test_removed_verification_is_flagged_as_weakening(self):
        sm = plandiff.summarize(plan(V2), plan(V1))
        self.assertTrue(sm.verification_weakened)
        self.assertIn("FEWER CHECKS THAN BEFORE", plandiff.render_summary(sm))

    def test_cosmetic_text_change_leaves_the_plan_unchanged(self):
        sm = plandiff.summarize(plan(V1), plan(V1_COMMENTED), V1, V1_COMMENTED)
        self.assertTrue(sm.plan_unchanged)
        self.assertEqual((sm.text_added, sm.text_removed), (1, 0))
        self.assertIn("unchanged", plandiff.render_summary(sm))

    def test_risk_increase_is_flagged(self):
        sm = plandiff.summarize(plan('mkdir -p "$HOME/x"\n'), plan('mkdir -p "$HOME/x"\necho hi > /etc/motd\n'))
        self.assertTrue(sm.risk_increased)
        self.assertIn("(HIGHER)", plandiff.render_summary(sm))

    def test_inline_diff(self):
        self.assertEqual(plandiff.inline_diff("get https://a.com/x", "get https://b.com/x"), "get https://[a.com -> b.com]/x")

    def test_to_dict_is_json_serialisable(self):
        json.dumps(plandiff.summarize(plan(V1), plan(V2)).to_dict())


class CliHistoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="sc-clih-")
        self.state = os.path.join(self.tmp, "state")
        self.home = os.path.join(self.tmp, "home")
        os.makedirs(self.home)
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.env = mock.patch.dict(os.environ, {"HOME": self.home, "UNPIPE_STATE_DIR": self.state})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.script = os.path.join(self.tmp, "install.sh")

    def write(self, text):
        with open(self.script, "w") as f:
            f.write(text)

    def ran(self, text):
        """Record that this version was run successfully (V1/V2 point at fake hosts, so they can't really be executed)."""
        import hashlib
        self.write(text)
        self.cli("--plan", self.script)
        history.History(self.state).record_run(os.path.abspath(self.script), hashlib.sha256(text.encode()).hexdigest(), "ok",
                                               "2025-01-02T00:00:00Z")

    def cli(self, *argv, prompt=None, interactive=False):
        out, err = io.StringIO(), io.StringIO()
        asked = []

        def fake(p):
            asked.append(p)
            return prompt
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                mock.patch.object(cli, "_tty_input", fake), mock.patch.object(cli, "_can_prompt", lambda: interactive):
            rc = cli.main(["--no-cross-check", *argv])
        return rc, out.getvalue(), err.getvalue(), asked

    def test_first_time_then_unchanged_then_changed(self):
        self.write(V1)
        rc, out, _, _ = self.cli("--plan", self.script)
        self.assertIn("first time this source has been seen", out)
        self.ran(V1)
        rc, out, _, _ = self.cli("--plan", self.script)
        self.assertIn("unchanged since you last ran it", out)
        self.write(V2)
        rc, out, _, _ = self.cli("--plan", self.script)
        self.assertIn("THE SCRIPT HAS CHANGED since you last ran it", out)
        self.assertIn("0 -> 1 checksum/signature checks", out)
        self.assertIn("+new.example -old.example", out)
        self.assertIn("(pass --diff to see the text diff)", out)
        self.assertNotIn("--- previous", out)

    def test_diff_flag_prints_the_text_diff(self):
        self.ran(V1)
        self.write(V2)
        _, out, _, _ = self.cli("--plan", "--diff", self.script)
        self.assertIn("--- previous", out)
        self.assertIn("-curl -fsSL https://old.example/tool", out)
        self.assertIn("+curl -fsSL https://new.example/tool", out)

    def test_hostile_characters_never_reach_the_terminal_raw(self):
        self.ran(V1)
        self.write(V2 + "\n# harmless\u202e comment \x1b[2J\u200b\n")
        _, out, err, _ = self.cli("--plan", "--diff", self.script)
        for ch in out + err:
            self.assertTrue(ch in "\n\t" or 0x20 <= ord(ch) < 0x7F, f"raw {ch!r} in output")
        self.assertIn("<U+202E RLO>", out)

    def test_script_prompt_view_is_escaped(self):
        self.write("echo hi # \u202e\u200b\x1b[2J\n")
        _, out, err, asked = self.cli(self.script, prompt="y", interactive=True)
        self.assertTrue(any("Show the script" in q for q in asked))
        for ch in out + err:
            self.assertTrue(ch in "\n\t" or 0x20 <= ord(ch) < 0x7F, f"raw {ch!r} in output")
        self.assertIn("<U+202E RLO>", out)

    def test_interactive_prompt_shows_diff_only_when_accepted(self):
        self.ran(V1)
        self.write(V2)
        _, out, _, asked = self.cli("--plan", self.script, prompt="n\n", interactive=True)
        self.assertEqual(len(asked), 1)
        self.assertIn("Show the full text diff", asked[0])
        self.assertNotIn("--- previous", out)
        self.cli("--plan", self.script, prompt="n\n", interactive=True)       # (sha already recorded as seen)
        _, out, _, asked = self.cli("--plan", self.script, prompt="y\n", interactive=True)
        self.assertIn("--- previous", out)

    def test_summary_is_always_shown_even_when_the_diff_is_declined(self):
        self.ran(V1)
        self.write(V2)
        _, out, _, _ = self.cli("--plan", self.script, prompt="n\n", interactive=True)
        self.assertIn("what changed in what the script does", out)
        self.assertIn("steps changed", out)

    def test_cosmetic_change_says_so(self):
        self.ran(V1)
        self.write(V1_COMMENTED)
        _, out, _, _ = self.cli("--plan", self.script)
        self.assertIn("what it does is unchanged", out)

    def test_a_real_successful_run_is_recorded_and_recognised_next_time(self):
        self.write('mkdir -p "$HOME/made"\n')
        self.assertEqual(self.cli("--run", "-y", self.script)[0], 0)
        self.assertTrue(os.path.isdir(os.path.join(self.home, "made")))
        _, out, _, _ = self.cli("--plan", self.script)
        self.assertIn("unchanged since you last ran it on", out)
        self.write('mkdir -p "$HOME/made"\nmkdir -p "$HOME/more"\n')
        _, out, _, _ = self.cli("--plan", self.script)
        self.assertIn("THE SCRIPT HAS CHANGED since you last ran it", out)
        self.assertIn("mkdir -p $HOME/more", out)

    def test_dry_run_does_not_count_as_a_run(self):
        self.write('mkdir -p "$HOME/made"\n')
        self.cli("--run", "-y", "--dry-run", self.script)
        (v,) = history.History(self.state).versions(os.path.abspath(self.script))
        self.assertEqual(v.runs, [])

    def test_plan_only_never_counts_as_a_run(self):
        self.write(V1)
        self.cli("--plan", self.script)
        self.write(V2)
        _, out, _, _ = self.cli("--plan", self.script)
        self.assertIn("never run", out)                                       # baseline is the merely-seen version

    def test_failed_run_is_recorded_as_failed(self):
        self.write('curl -fsSL http://127.0.0.1:1/x -o "$HOME/x"\n')
        rc, *_ = self.cli("--run", "-y", "--allow-http", self.script)
        self.assertEqual(rc, 1)
        (v,) = history.History(self.state).versions(os.path.abspath(self.script))
        self.assertEqual([r["status"] for r in v.runs], ["failed"])

    def test_no_history_flag_touches_nothing(self):
        self.write(V1)
        self.cli("--plan", "--no-history", self.script)
        self.assertFalse(os.path.exists(self.state))

    def test_as_names_the_history_identity_and_history_lists_it(self):
        self.write("mkdir -p \"$HOME/x\"\n")
        self.assertEqual(self.cli("--run", "-y", "--as", "https://x.example/i.sh", self.script)[0], 0)
        rc, out, _, _ = self.cli("--history", "--as", "https://x.example/i.sh", self.script)
        self.assertIn("history for https://x.example/i.sh", out)
        self.assertIn("blockers", out)
        rc, out, _, _ = self.cli("--history", "https://never.example/seen.sh")
        self.assertIn("no history", out)

    def test_json_output_stays_pure_json_and_carries_the_summary(self):
        self.ran(V1)
        self.write(V2)
        _, out, _, _ = self.cli("--json", self.script)
        doc = json.loads(out)
        self.assertIn("changes", doc["history"])
        self.assertTrue(doc["history"]["changes"]["hosts_added"] == ["new.example"])

    def test_stdin_is_not_tracked(self):
        with mock.patch("sys.stdin", io.StringIO(V1)):
            self.cli("--plan", "-")
        self.assertFalse(os.path.exists(self.state))

    def test_unwritable_history_dir_does_not_break_the_run(self):
        self.write(V1)
        blocker = os.path.join(self.tmp, "file")
        open(blocker, "w").close()
        rc, out, err, _ = self.cli("--plan", "--history-dir", os.path.join(blocker, "sub"), self.script)
        self.assertEqual(rc, 0)
        self.assertIn("history disabled", err)


class SampleVersionTests(unittest.TestCase):
    """The bundled examples/ should keep demonstrating real, visible changes."""

    def pair(self, name):
        with open(os.path.join(ROOT, "examples", "older", f"{name}.sh")) as f:
            old = f.read()
        with open(os.path.join(ROOT, "examples", "current", f"{name}.sh")) as f:
            new = f.read()
        args = ["-y"] if name == "rustup" else []
        return analyze(old, HOST, name, args), analyze(new, HOST, name, args), old, new

    def test_every_older_sample_differs_in_what_it_does(self):
        for name in ("mise", "rustup", "claude"):
            o, n, ot, nt = self.pair(name)
            sm = plandiff.summarize(o, n, ot, nt)
            self.assertFalse(sm.plan_unchanged, name)
            self.assertTrue(ot.splitlines()[1].startswith("# SYNTHETIC SAMPLE"), name)

    def test_claude_older_sample_has_no_verification_and_a_different_host(self):
        o, n, ot, nt = self.pair("claude")
        sm = plandiff.summarize(o, n, ot, nt)
        self.assertEqual(sm.old_verifications, 0)
        self.assertGreater(sm.new_verifications, 0)
        self.assertIn("downloads.claude.ai", sm.hosts_added)
        self.assertTrue(plandiff.summarize(n, o).verification_weakened)           # going backwards is flagged

    def test_seed_script_populates_a_state_dir(self):
        import subprocess
        import sys
        state = tempfile.mkdtemp(prefix="sc-seed-")
        self.addCleanup(shutil.rmtree, state, True)
        r = subprocess.run([sys.executable, os.path.join(ROOT, "examples", "seed_history.py"), "--dir", state, "--days", "10"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        h = history.History(state)
        for url in ("https://mise.run", "https://sh.rustup.rs", "https://claude.ai/install.sh"):
            (v,) = h.versions(url)
            self.assertIsNotNone(v.last_ok_run)


if __name__ == "__main__":
    unittest.main()
