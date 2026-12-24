import contextlib
import importlib.util
import io
import os
import tempfile
import unittest
from unittest import mock

from unpipe import actions as A
from unpipe import cli, parsing
from unpipe import shparse as S
from unpipe.hostinfo import HostInfo
from unpipe.interp import analyze
from unpipe.parsing import crosscheck, shellcheck

HAVE_BASHLEX = importlib.util.find_spec("bashlex") is not None
HAVE_SHELLCHECK = shellcheck.available()
HOST = HostInfo(kernel="Linux", machine="x86_64", os_release={"ID": "debian"}, pkg_manager="apt", tools=frozenset({"curl", "tar"}))
FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")

SNIPPETS = [
    'FOO=1 BAR="a $x ${y:-z} $(date)" curl -fsSL "$u" -o f > out 2>&1 <in',
    'if [ -n "$a" ]; then echo a; elif true; then echo b; else echo c; fi',
    "for i in 1 2; do echo $i; done; while true; do break; done",
    "f() { echo hi; }; a && b || c | d &",
    "(cd /tmp && ls) > o; { a; b; } 2>&1",
    "x=$(a | b)\nuntil a; do b; done\n! a | b",
    "cat <<EOF >out\nhello $x\nEOF\necho after\n",
    "a &\nb\n",
    'curl -fsSL "https://x/$v/a.tgz" | tar -xz -C "$d" --strip-components=1',
]


class Restore(unittest.TestCase):
    def setUp(self):
        self.addCleanup(parsing.use, "builtin")


class InterfaceTests(Restore):
    def test_builtin_is_default_and_always_available(self):
        self.assertEqual(parsing.current(), "builtin")
        self.assertIn("builtin", parsing.available())
        self.assertIsInstance(parsing.parse("echo hi\n"), S.Seq)

    def test_unknown_backend_is_an_error(self):
        with self.assertRaises(ValueError):
            parsing.use("nope")

    def test_missing_optional_backend_is_reported_not_crashed(self):
        with mock.patch.dict(parsing.FACTORIES, {"ghost": lambda: (_ for _ in ()).throw(ImportError("no module ghost"))}):
            with self.assertRaises(ValueError) as cm:
                parsing.use("ghost")
            self.assertIn("not available", str(cm.exception))
            self.assertNotIn("ghost", parsing.available())

    def test_interpreter_uses_the_selected_backend_including_nested_substitutions(self):
        class Spy:
            name = "spy"
            seen: list = []

            def parse(self, src):
                Spy.seen.append(src)
                return S.parse(src)
        with mock.patch.dict(parsing.FACTORIES, {"spy": Spy}):
            parsing.use("spy")
            analyze('v=$(echo 1.2)\ncurl -fsSLO "https://x.example/$v"\n', HOST)
        self.assertGreaterEqual(len(Spy.seen), 2)             # the script, then the $(...) body
        self.assertTrue(any(s.strip() == "echo 1.2" for s in Spy.seen))


@unittest.skipUnless(HAVE_BASHLEX, "bashlex not installed")
class BashlexTests(Restore):
    def test_same_skeleton_as_builtin(self):
        for src in SNIPPETS:
            rep = crosscheck.cross_check(src, use_shellcheck=False)
            self.assertTrue(rep.ok, (src, rep.disagreements))
            self.assertTrue(any("agrees" in n for n in rep.notes), (src, rep.notes))

    def test_words_keep_their_quoting(self):
        seq = parsing.parse('echo "$a b" $c \'$d\'\n', "bashlex")
        (cmd,) = seq.items
        quoted = [[(type(p).__name__, getattr(p, "quoted", None)) for p in w] for w in cmd.words[1:]]
        self.assertEqual(quoted[0][0], ("Var", True))
        self.assertEqual(quoted[1][0], ("Var", False))
        self.assertEqual(quoted[2], [("Lit", True)])

    def test_identical_plans_for_scripts_both_can_parse(self):
        scripts = SNIPPETS[:1] + ['d="$HOME/.local/bin"\nmkdir -p "$d"\ncurl -fsSL https://x.example/t.tgz -o /tmp/t.tgz\n'
                                  'tar -xzf /tmp/t.tgz -C "$d"\nchmod +x "$d/t"\n']
        with open(os.path.join(FIXTURES, "github_release.sh")) as f:
            scripts.append(f.read())
        compared = 0
        for src in scripts:
            plans = {}
            for name in ("builtin", "bashlex"):
                parsing.use(name)
                plans[name] = [a.describe() for a in analyze(src, HOST).actions]
            if any("could not parse script" in d for d in plans["bashlex"]):
                continue                                  # bashlex can't read it: fail-closed, nothing to compare
            compared += 1
            self.assertEqual(plans["builtin"], plans["bashlex"], src)
        self.assertGreaterEqual(compared, 2)

    def test_unsupported_syntax_fails_closed(self):
        for src in ["case $x in a) echo 1;; esac\n", "[[ -n $a ]] && echo y\n", "echo $((1+2))\n", "for ((i=0;i<3;i++)); do :; done\n"]:
            with self.assertRaises(S.ParseError, msg=src):
                parsing.parse(src, "bashlex")

    def test_analysis_with_an_unparseable_script_is_a_blocker_not_a_crash(self):
        parsing.use("bashlex")
        plan = analyze("case $x in a) echo 1;; esac\n", HOST)
        self.assertFalse(plan.executable)


@unittest.skipUnless(HAVE_SHELLCHECK, "shellcheck not installed")
class ShellcheckTests(unittest.TestCase):
    def test_syntax_errors_are_detected(self):
        self.assertFalse([f for f in shellcheck.lint("echo ok\n") if f.is_syntax_error])
        bad = shellcheck.lint("if true; then echo x\n")
        self.assertTrue(any(f.is_syntax_error for f in bad))

    def test_style_findings_are_not_syntax_errors(self):
        findings = shellcheck.lint("echo $x\n")           # SC2086 quoting warning
        self.assertTrue(findings)
        self.assertFalse([f for f in findings if f.is_syntax_error])

    def test_script_is_passed_as_data(self):
        marker = tempfile.mktemp()
        shellcheck.lint(f"touch {marker}\n$(touch {marker})\n")
        self.assertFalse(os.path.exists(marker))


class CrossCheckTests(Restore):
    def test_structural_disagreement_is_reported_and_blocks(self):
        class Lying:
            name = "lying"

            def parse(self, src):
                seq = S.parse(src)
                seq.items = seq.items[:-1]               # silently drops the last command
                return seq
        with mock.patch.dict(parsing.FACTORIES, {"lying": Lying}):
            rep = crosscheck.cross_check("echo a\nrm /x\n", others=["lying"], use_shellcheck=False)
        self.assertFalse(rep.ok)
        self.assertIn("differently", rep.disagreements[0])

    def test_other_parser_failing_is_only_a_note(self):
        class Failing:
            name = "failing"

            def parse(self, src):
                raise S.ParseError("nope")
        with mock.patch.dict(parsing.FACTORIES, {"failing": Failing}):
            rep = crosscheck.cross_check("echo a\n", others=["failing"], use_shellcheck=False)
        self.assertTrue(rep.ok)
        self.assertTrue(any("could not parse" in n for n in rep.notes))

    def test_primary_rejecting_what_another_accepts_is_a_disagreement(self):
        rep = crosscheck.cross_check("if then\n", others=["builtin"], primary="builtin", use_shellcheck=False)
        self.assertTrue(rep.ok)                           # same parser, nothing to compare
        class Permissive:
            name = "permissive"

            def parse(self, src):
                return S.parse("true\n")
        with mock.patch.dict(parsing.FACTORIES, {"permissive": Permissive}):
            rep = crosscheck.cross_check("if then\n", others=["permissive"], use_shellcheck=False)
        self.assertFalse(rep.ok)

    @unittest.skipUnless(HAVE_SHELLCHECK, "shellcheck not installed")
    def test_shellcheck_syntax_verdict_is_compared(self):
        rep = crosscheck.cross_check('echo "ok"\n', others=[])
        self.assertTrue(rep.ok)
        self.assertTrue(any("shellcheck" in n for n in rep.notes))

    def test_cli_cross_check_disagreement_blocks_running(self):
        home = tempfile.mkdtemp(prefix="sc-pc-")
        fd, path = tempfile.mkstemp(suffix=".sh")
        os.write(fd, b'mkdir -p "$HOME/zz"\n')
        os.close(fd)
        self.addCleanup(os.unlink, path)
        forced = crosscheck.Report(disagreements=["forced disagreement"], notes=[])
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {"HOME": home}), \
                mock.patch.object(crosscheck, "cross_check", lambda src, primary: forced), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(["--run", "-y", "--cross-check", path])
        self.assertEqual(rc, 3)
        self.assertFalse(os.path.exists(os.path.join(home, "zz")))
        self.assertIn("parsers disagree", out.getvalue() + err.getvalue())

    def test_cli_cross_check_agreement_does_not_block(self):
        home = tempfile.mkdtemp(prefix="sc-pc-")
        fd, path = tempfile.mkstemp(suffix=".sh")
        os.write(fd, b'mkdir -p "$HOME/zz"\n')
        os.close(fd)
        self.addCleanup(os.unlink, path)
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {"HOME": home}), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(["--run", "-y", "--cross-check", path])
        self.assertEqual(rc, 0, err.getvalue())
        self.assertTrue(os.path.isdir(os.path.join(home, "zz")))


if __name__ == "__main__":
    unittest.main()
