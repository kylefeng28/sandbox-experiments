import os
import re
import tempfile
import unittest
from unittest import mock

from unpipe import shellrun, viewer

ANSI = re.compile(r"\033\[[0-9;]*m")
DIFF = "--- previous\n+++ current\n@@ -1 +1 @@\n-old line\n+new line\n context\n"
SCRIPT = '#!/bin/sh\n# a comment\nset -e\nif [ -n "$HOME" ]; then echo \'hi\' ${USER}; fi\n'


class ViewerTests(unittest.TestCase):
    def test_diff_colors(self):
        out = viewer.color_diff(DIFF)
        self.assertIn(viewer.GREEN + "+new line", out)
        self.assertIn(viewer.RED + "-old line", out)
        self.assertIn(viewer.CYAN + "@@ -1 +1 @@", out)
        self.assertEqual(ANSI.sub("", out), DIFF)

    def test_script_highlight_keeps_text_intact(self):
        out = viewer.highlight_script(SCRIPT)
        self.assertEqual(ANSI.sub("", out), SCRIPT)
        for token, color in (("# a comment", viewer.CYAN), ("'hi'", viewer.GREEN), ("${USER}", viewer.YELLOW), ("if", viewer.MAGENTA)):
            self.assertIn(token, ANSI.sub("", out))
            self.assertRegex(out, re.escape(color) + r"[^\n]*" + re.escape(token))

    def test_hash_inside_a_word_is_not_a_comment(self):
        out = viewer.highlight_script("echo a#b\n")
        self.assertNotIn(viewer.DIM, out)

    def test_page_feeds_the_pager(self):
        d = tempfile.mkdtemp()
        dest = os.path.join(d, "got")
        with mock.patch.dict(os.environ, {"UNPIPE_PAGER": f"tee {dest}"}):
            viewer.page("hello\n")
        with open(dest) as f:
            self.assertEqual(f.read(), "hello\n")

    def test_missing_pager_falls_back_to_printing(self):
        import contextlib
        import io
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"UNPIPE_PAGER": "no-such-pager-xyz"}), contextlib.redirect_stdout(out):
            viewer.page("plain\n")
        self.assertEqual(out.getvalue(), "plain\n")

    def test_show_is_plain_when_not_a_terminal(self):
        import contextlib
        import io
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            viewer.show(DIFF, "diff")
        self.assertEqual(out.getvalue(), DIFF)


class ShellRunTests(unittest.TestCase):
    def test_picks_shell_from_shebang(self):
        self.assertEqual(shellrun.pick_shell("#!/bin/sh\n"), "sh")
        self.assertEqual(shellrun.pick_shell("#!/usr/bin/env bash\n"), "bash")
        self.assertEqual(shellrun.pick_shell("#!/usr/bin/python3\nx"), "bash")
        self.assertEqual(shellrun.pick_shell("echo hi\n"), "bash")

    def test_runs_script_with_args_and_returns_status(self):
        d = tempfile.mkdtemp()
        out = os.path.join(d, "out")
        rc = shellrun.run(f'echo "$1-$2" > {out}\nexit 7\n', ["a", "b"])
        self.assertEqual(rc, 7)
        with open(out) as f:
            self.assertEqual(f.read().strip(), "a-b")


if __name__ == "__main__":
    unittest.main()
