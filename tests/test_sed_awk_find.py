import os
import shutil
import stat
import tempfile
import time
import unittest
from unittest import mock

from unpipe import actions as A
from unpipe import awklib, sedlib
from unpipe.executor import ExecError, Executor, Options
from unpipe.hostinfo import HostInfo
from unpipe.interp import analyze
from tests.test_executor import read

HOST = HostInfo(kernel="Linux", machine="x86_64", os_release={"ID": "debian"}, pkg_manager="apt",
                tools=frozenset({"curl", "tar"}))


def kinds(p, cls):
    return [a for a in p.actions if isinstance(a, cls)]


def url(src):
    (dl,) = kinds(analyze(src, HOST), A.Download)
    return dl.url


class SedEngineTests(unittest.TestCase):
    def sed(self, script, text, **kw):
        return sedlib.apply(script, text, **kw)

    def test_substitute_flags_and_delimiters(self):
        self.assertEqual(self.sed("s/a/X/", "aaa\n"), "Xaa\n")
        self.assertEqual(self.sed("s/a/X/g", "aaa\n"), "XXX\n")
        self.assertEqual(self.sed("s/a/X/2", "aaa\n"), "aXa\n")
        self.assertEqual(self.sed("s/a/X/2g", "aaaa\n"), "aXXX\n")
        self.assertEqual(self.sed("s/A/x/I", "a\n"), "x\n")
        self.assertEqual(self.sed("s|/usr/bin|/opt|", "/usr/bin/x\n"), "/opt/x\n")
        self.assertEqual(self.sed("s,a\\,b,Z,", "a,b\n"), "Z\n")
        self.assertEqual(self.sed("s/b/[&]/", "abc\n"), "a[b]c\n")
        self.assertEqual(self.sed(r"s/b/\&/", "abc\n"), "a&c\n")

    def test_bre_vs_ere(self):
        self.assertEqual(self.sed(r"s/\(a*\)b/<\1>/", "aab\n"), "<aa>\n")
        self.assertEqual(self.sed("s/(a+)b/<\\1>/", "aab\n", extended=True), "<aa>\n")
        self.assertEqual(self.sed("s/(a)/X/", "(a) a\n"), "X a\n")             # BRE: parens are literal
        self.assertEqual(self.sed("s/a+/X/", "aa a+\n"), "aa X\n")           # BRE: + is literal
        self.assertEqual(self.sed(r"s/a\+/X/", "aa a+\n"), "X a+\n")          # BRE \+ is the operator
        self.assertEqual(self.sed("s/[[:digit:]]\\{2\\}/N/", "a123\n"), "aN3\n")
        self.assertEqual(self.sed("s/^v//", "v1.2\nxv\n"), "1.2\nxv\n")
        self.assertEqual(self.sed("s/a$//", "a\nab a\n"), "\nab \n")

    def test_the_classic_version_extraction(self):
        text = '{\n  "tag_name": "v1.4.2",\n  "name": "x"\n}\n'
        self.assertEqual(self.sed(r's/.*"tag_name": *"\(.*\)".*/\1/p', text, quiet=True), "v1.4.2\n")

    def test_addresses_ranges_and_commands(self):
        t = "1\n2\n3\n4\n5\n"
        self.assertEqual(self.sed("2d", t), "1\n3\n4\n5\n")
        self.assertEqual(self.sed("2,4d", t), "1\n5\n")
        self.assertEqual(self.sed("$d", t), "1\n2\n3\n4\n")
        self.assertEqual(self.sed("2!d", t), "2\n")
        self.assertEqual(self.sed("/3/,/4/d", t), "1\n2\n5\n")
        self.assertEqual(self.sed("2q", t), "1\n2\n")
        self.assertEqual(self.sed("2,3p", t, quiet=True), "2\n3\n")
        self.assertEqual(self.sed("/2/s/2/two/", t).splitlines()[1], "two")
        self.assertEqual(self.sed("y/123/abc/", t).splitlines()[:3], ["a", "b", "c"])
        self.assertEqual(self.sed("s/1/x/;s/2/y/", t).splitlines()[:2], ["x", "y"])
        self.assertEqual(self.sed("3=", "a\nb\nc\n", quiet=True), "3\n")

    def test_no_trailing_newline_preserved(self):
        self.assertEqual(self.sed("s/a/b/", "a"), "b")

    def test_dangerous_and_unmodelled(self):
        for s in ("w /tmp/x", "s/a/b/w /tmp/x", "s/a/b/e", "e", "r /etc/passwd", "1R x"):
            with self.assertRaises(sedlib.SedDangerous, msg=s):
                sedlib.parse(s)
        for s in ("a\\text", "{p}", "N", "s/a/\\U&/", "h"):
            with self.assertRaises(sedlib.SedError, msg=s):
                sedlib.parse(s)


class AwkEngineTests(unittest.TestCase):
    T = "alpha 1 x\nbeta 22 y\ngamma 333 z\n"

    def test_fields_and_patterns(self):
        self.assertEqual(awklib.run("{print $2}", self.T), "1\n22\n333\n")
        self.assertEqual(awklib.run("{print $1, $3}", self.T).splitlines()[0], "alpha x")
        self.assertEqual(awklib.run("NR==2{print $1}", self.T), "beta\n")
        self.assertEqual(awklib.run("NR>1", self.T).count("\n"), 2)
        self.assertEqual(awklib.run("/gam/{print $NF}", self.T), "z\n")
        self.assertEqual(awklib.run("$2>20{print $1}", self.T), "beta\ngamma\n")
        self.assertEqual(awklib.run('$3=="y"{print $1}', self.T), "beta\n")
        self.assertEqual(awklib.run("{print $(NF-1)}", self.T).splitlines()[0], "1")
        self.assertEqual(awklib.run('{print $1 "-" $3}', self.T).splitlines()[0], "alpha-x")

    def test_separators_variables_and_begin_end(self):
        self.assertEqual(awklib.run("{print $2}", "a,b,c\n", fs=","), "b\n")
        self.assertEqual(awklib.run("{print $2}", "a::b\n", fs="::"), "b\n")
        self.assertEqual(awklib.run("{print v $1}", "x\n", variables={"v": "pre-"}), "pre-x\n")
        self.assertEqual(awklib.run("END{print NR}", self.T), "3\n")
        self.assertEqual(awklib.run("{s+=$2} END{print s}", self.T), "356\n")
        self.assertEqual(awklib.run('BEGIN{print "start"} {n++} END{print n " lines"}', self.T), "start\n3 lines\n")
        self.assertEqual(awklib.run('{printf "%s=%d\\n", $1, $2}', self.T).splitlines()[1], "beta=22")
        self.assertEqual(awklib.run("{print toupper($1), length($1)}", "ab\n"), "AB 2\n")
        self.assertEqual(awklib.run("{print substr($1, 2, 3)}", "abcdef\n"), "bcd\n")
        self.assertEqual(awklib.run("NR==1{next} {print}", self.T).count("\n"), 2)

    def test_unsupported_raises_and_danger_detected(self):
        with self.assertRaises(awklib.AwkError):
            awklib.run("{a[$1]=1} END{for(k in a) print k}", self.T)
        for prog in ('BEGIN{system("id")}', '{print $1 > "/tmp/x"}', '{print | "sh"}', '"date" | getline x', '{print >> "f"}'):
            self.assertTrue(awklib.dangerous(prog), prog)
        for prog in ('NR>1{print $1}', '$1=="a||b"{print}', '{print $1 || $2}', "{if ($1 >= 3) print $1}"):
            self.assertFalse(awklib.dangerous(prog), prog)


class SedAwkInScriptsTests(unittest.TestCase):
    def test_values_flow_through_sed_and_awk(self):
        self.assertEqual(url('v=$(echo "v1.2.3" | sed "s/^v//")\ncurl -fsSLO "https://x.example/$v"\n'), "https://x.example/1.2.3")
        self.assertEqual(url("a=$(echo 'x86_64' | sed -e 's/x86_64/amd64/' -e 's/aarch64/arm64/')\ncurl -fsSLO https://x.example/$a\n"), "https://x.example/amd64")
        self.assertEqual(url('a=$(uname -m | sed "s/x86_64/amd64/;s/aarch64/arm64/")\ncurl -fsSLO https://x.example/$a\n'), "https://x.example/amd64")
        self.assertEqual(url("v=$(printf 'name ver\\nfoo 9.9\\n' | awk 'NR==2{print $2}')\ncurl -fsSLO https://x.example/$v\n"), "https://x.example/9.9")
        self.assertEqual(url("v=$(echo 'a:b:c' | awk -F: '{print $3}')\ncurl -fsSLO https://x.example/$v\n"), "https://x.example/c")
        self.assertEqual(url("v=$(echo 'a b' | awk -v p=pre '{print p $2}')\ncurl -fsSLO https://x.example/$v\n"), "https://x.example/preb")
        self.assertEqual(url("v=$(echo 'q' | sed -En 's/(q)/<\\1>/p')\ncurl -fsSLO https://x.example/$v\n"), "https://x.example/<q>")

    def test_unknown_input_stays_unresolved_but_is_not_a_blocker_itself(self):
        p = analyze("v=$(sed -n 1p /etc/hostname)\nw=$(awk '{print $1}' /etc/hostname)\ncurl -fsSLO https://x.example/$v/$w\n", HOST)
        self.assertFalse(kinds(p, A.Unknown))
        self.assertTrue(kinds(p, A.Download)[0].conditional)

    def test_unevaluable_awk_is_read_only_not_unknown(self):
        p = analyze("v=$(echo x | awk '{a[$1]=1} END{for (k in a) print k}')\ncurl -fsSLO https://x.example/$v\n", HOST)
        self.assertFalse(kinds(p, A.Unknown))

    def test_dangerous_programs_are_blockers(self):
        for src in ("echo x | awk '{system(\"id\")}'", "echo x | awk '{print > \"/tmp/f\"}'", "echo x | sed 'w /tmp/f'",
                    "echo x | sed -e 's/x/id/e'", "sed -f script.sed file", "awk -f prog.awk file", "echo | sed 'e'"):
            self.assertFalse(analyze(src + "\n", HOST).executable, src)

    def test_sed_i_forms_become_edit_actions(self):
        p = analyze("sed -i 's/a/b/' \"$HOME/f1\"\nsed -i.bak -E -e 's/x+/y/' -e '/z/d' \"$HOME/f2\" \"$HOME/f3\"\n"
                    "sed -i '' 's/a/b/' \"$HOME/f4\"\nsed --in-place=.orig -n '2p' \"$HOME/f5\"\nsed -ni 's/q/r/p' \"$HOME/f6\"\n", HOST)
        edits = kinds(p, A.EditFile)
        self.assertEqual([e.path for e in edits], [f"$HOME/f{i}" for i in range(1, 7)])
        self.assertEqual([e.backup_suffix for e in edits], [None, ".bak", ".bak", None, ".orig", None])
        self.assertEqual(edits[1].script, "s/x+/y/\n/z/d")
        self.assertTrue(edits[1].extended and edits[4].quiet and edits[5].quiet)
        self.assertTrue(p.executable)


class FindAnalysisTests(unittest.TestCase):
    def test_read_only_find_is_harmless(self):
        p = analyze('b=$(find "$HOME/x" -name tool -type f | head -n1)\nfind . -maxdepth 2 -print\ncurl -fsSLO https://x.example/f\n', HOST)
        self.assertFalse(kinds(p, A.Unknown))
        self.assertFalse(kinds(p, A.FindApply))

    def test_delete_and_exec_forms(self):
        p = analyze('find "$HOME/c" -mindepth 1 -maxdepth 1 -name ".staging.*" -exec rm -rf {} +\n'
                    'find "$HOME/c" -type f -mtime +7 -delete\nfind "$HOME/bin" -type f -exec chmod +x {} \\;\n', HOST)
        a, b, c = kinds(p, A.FindApply)
        self.assertEqual((a.op, a.name, a.mindepth, a.maxdepth), ("remove-tree", ".staging.*", 1, 1))
        self.assertEqual((b.op, b.type, b.older_days), ("remove", "f", 7))
        self.assertEqual((c.op, c.mode), ("chmod", "+x"))
        self.assertTrue(p.executable)

    def test_unsupported_destructive_find_is_blocked(self):
        for src in ('find . -name a -o -name b -delete', 'find . -exec sh -c "x" {} \\;', 'find . -perm 777 -delete',
                    'find . -name a -fprint /tmp/out', 'find . -exec rm {} \\; -quit'):
            self.assertFalse(analyze(src + "\n", HOST).executable, src)


class ExecutionTests(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="sc-home-")
        self.env = mock.patch.dict(os.environ, {"HOME": self.home})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        shutil.rmtree(self.home, ignore_errors=True)

    def path(self, *p):
        return os.path.join(self.home, *p)

    def write(self, rel, text, mode=0o644):
        os.makedirs(os.path.dirname(self.path(rel)), exist_ok=True)
        with open(self.path(rel), "w") as f:
            f.write(text)
        os.chmod(self.path(rel), mode)

    def run_script(self, src):
        Executor(analyze(src, HOST), HOST, Options(), log=lambda m: None).execute()

    def test_sed_i_edits_in_place_keeping_mode_and_backup(self):
        self.write("cfg", "port=80\nhost=a\nport=81\n", 0o640)
        self.run_script("sed -i.bak -e 's/^port=.*/port=8080/' -e '/^host=/d' \"$HOME/cfg\"\n")
        self.assertEqual(read(self.path("cfg")), "port=8080\nport=8080\n")
        self.assertEqual(read(self.path("cfg.bak")), "port=80\nhost=a\nport=81\n")
        self.assertEqual(stat.S_IMODE(os.stat(self.path("cfg")).st_mode), 0o640)
        self.assertEqual(sorted(os.listdir(self.home)), ["cfg", "cfg.bak"])

    def test_sed_i_refuses_outside_roots_and_symlinks(self):
        with self.assertRaises(ExecError):
            Executor(analyze("sed -i 's/a/b/' /etc/hostname\n", HOST), HOST, Options(), log=lambda m: None).execute()
        self.write("real", "a\n")
        os.symlink(self.path("real"), self.path("link"))
        with self.assertRaises(ExecError):
            self.run_script("sed -i 's/a/b/' \"$HOME/link\"\n")
        self.assertEqual(read(self.path("real")), "a\n")

    def test_sed_i_on_missing_file_fails_cleanly(self):
        with self.assertRaises(ExecError):
            self.run_script("sed -i 's/a/b/' \"$HOME/nope\"\n")

    def test_find_delete_and_exec_rm(self):
        self.write("c/.staging.1/x", "x")
        self.write("c/.staging.2/deep/y", "y")
        self.write("c/keep/z", "z")
        self.write("c/.staging.file", "f")
        self.write("c/old.txt", "o")
        os.utime(self.path("c/old.txt"), (time.time() - 10 * 86400,) * 2)
        self.run_script('find "$HOME/c" -mindepth 1 -maxdepth 1 -name ".staging.*" -exec rm -rf {} +\n'
                        'find "$HOME/c" -type f -mtime +7 -delete\n')
        self.assertEqual(sorted(os.listdir(self.path("c"))), ["keep"])
        self.assertTrue(os.path.exists(self.path("c/keep/z")))

    def test_find_delete_leaves_nonempty_dirs_and_respects_depth(self):
        self.write("d/a/b/f.tmp", "1")
        self.write("d/top.tmp", "2")
        self.run_script('find "$HOME/d" -maxdepth 1 -name "*.tmp" -delete\nfind "$HOME/d" -type d -name a -delete\n')
        self.assertFalse(os.path.exists(self.path("d/top.tmp")))
        self.assertTrue(os.path.exists(self.path("d/a/b/f.tmp")))      # deeper than maxdepth; dir not empty

    def test_find_chmod_and_symlinks_not_followed(self):
        self.write("bin/t1", "#!/bin/sh\n")
        self.write("outside/secret", "s", 0o600)
        os.symlink(self.path("outside"), self.path("bin/link"))
        self.run_script('find "$HOME/bin" -type f -exec chmod 755 {} +\nfind "$HOME/bin" -name link -delete\n')
        self.assertEqual(stat.S_IMODE(os.stat(self.path("bin/t1")).st_mode), 0o755)
        self.assertEqual(stat.S_IMODE(os.stat(self.path("outside/secret")).st_mode), 0o600)   # not followed through the link
        self.assertFalse(os.path.lexists(self.path("bin/link")))
        self.assertTrue(os.path.exists(self.path("outside/secret")))

    def test_find_never_removes_protected_roots_or_escapes(self):
        with self.assertRaises(ExecError):
            self.run_script('find "$HOME" -maxdepth 0 -type d -delete\n')
        with self.assertRaises(ExecError):
            self.run_script("find /etc -name hostname -delete\n")
        self.assertTrue(os.path.isdir(self.home))

    def test_mkdir_mode(self):
        self.run_script('mkdir -p -m 700 "$HOME/priv/x"\n')
        self.assertEqual(stat.S_IMODE(os.stat(self.path("priv/x")).st_mode), 0o700)


if __name__ == "__main__":
    unittest.main()


class RedirectRiskTests(unittest.TestCase):
    def risk(self, target, pre=""):
        p = analyze(f'{pre}echo x | head -c 3 > {target}\nls -l > {target}\n', HOST)
        return [a.risk for a in p.actions], p

    def test_known_output_is_written_natively(self):
        p = analyze('echo hello | head -c 3 > "$HOME/f"\n', HOST)
        (w,) = kinds(p, A.WriteFile)
        self.assertEqual((w.path, w.content, w.risk), ("$HOME/f", "hel", A.MEDIUM))
        self.assertTrue(p.executable)

    def test_unknown_output_risk_follows_path(self):
        cases = {"/tmp/o": A.LOW, '"$UNPIPE_TMP/o"': A.LOW, '"$HOME/o"': A.MEDIUM, "/etc/o": A.HIGH,
                 '"$HOME/.local/share/$(hostname)/o"': A.MEDIUM, '"$(hostname)/o"': A.HIGH,
                 '"$HOME/$(hostname)"': A.MEDIUM, '"/tmp$(hostname)"': A.HIGH, '"$HOME/.claude/dl/claude-$(hostname)-x"': A.MEDIUM, '"$(hostname)"': A.HIGH, '"$HOME/../etc/o"': A.HIGH}
        for target, want in cases.items():
            p = analyze(f"ls -l > {target}\n", HOST)
            (u,) = kinds(p, A.Unknown)
            self.assertEqual(u.risk, want, target)
            self.assertFalse(p.executable)

    def test_dev_null_is_ignored(self):
        p = analyze("ls > /dev/null\ncurl -fsSLO https://x.example/f\n", HOST)
        self.assertFalse(kinds(p, A.Unknown))

    def test_stream_into_file_with_unknown_size_is_graded(self):
        p = analyze('curl -fsSL https://x.example/a.zst | zstd -dc | head -c "$(hostname)" > /tmp/out\n', HOST)
        (u,) = kinds(p, A.Unknown)
        self.assertEqual(u.risk, A.LOW)

    def test_partly_unknown_variable_keeps_its_known_prefix(self):
        p = analyze('d="$HOME/.claude/downloads"\nbp="$d/claude-$(hostname)-linux"\nls > "$bp"\n', HOST)
        (u,) = kinds(p, A.Unknown)
        self.assertIn("$HOME/.claude/downloads/claude-", u.reason)
        self.assertNotIn("$PWD", u.reason)
        self.assertEqual(u.risk, A.MEDIUM)
