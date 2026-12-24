import unittest

from unpipe import actions as A
from unpipe.commands import posixtext as T
from unpipe.hostinfo import HostInfo
from unpipe.interp import Interp, analyze

HOST = HostInfo(kernel="Linux", machine="x86_64", os_release={"ID": "debian"}, pkg_manager="apt",
                tools=frozenset({"curl", "tar"}))
MAC = HostInfo(kernel="Darwin", machine="arm64", tools=frozenset())


def plan(src, host=HOST):
    return analyze(src, host)


def blockers(p):
    # the "no actions extracted" placeholder only appears because these scripts do nothing else
    return [a for a in p.actions if isinstance(a, A.Unknown) and a.command != "<script>"]


def written(src, host=HOST):
    """Content written to /tmp/out by a script that ends with `> /tmp/out` (known output) -> text, else None."""
    p = plan(src + "\n", host)
    ws = [a for a in p.actions if isinstance(a, A.WriteFile)]
    return (ws[-1].content if ws else None), p


class FilterTests(unittest.TestCase):
    def test_fold(self):
        self.assertEqual(T.fold("abcdefgh\n", ["-w", "3"]), "abc\ndef\ngh\n")
        self.assertEqual(T.fold("abcdefgh\n", ["-3"]), "abc\ndef\ngh\n")
        self.assertEqual(T.fold("hello world foo\n", ["-s", "-w", "8"]), "hello \nworld \nfoo\n")
        self.assertEqual(T.fold("ab\n", ["-b", "-w5"]), "ab\n")
        self.assertIsNone(T.fold("a\tb\n", ["-w", "3"]))
        self.assertIsNone(T.fold("x\n", ["-w", "0"]))
        self.assertIsNone(T.fold("x\n", ["--bogus"]))
        self.assertIsNone(T.fold("x\n", ["file"]))

    def test_column(self):
        self.assertEqual(T.column("a bb\nccc d\n", ["-t"]), "a    bb\nccc  d\n")
        self.assertEqual(T.column("a:bb\nccc:d\n", ["-t", "-s", ":"]), "a    bb\nccc  d\n")
        self.assertEqual(T.column("a bb\nccc d\n", ["-t", "-o", " | "]), "a   | bb\nccc | d\n")
        self.assertIsNone(T.column("a b\n", []))                    # terminal-width dependent
        self.assertIsNone(T.column("a::b\n", ["-t", "-s", ":"]))    # empty fields differ between implementations

    def test_fmt(self):
        self.assertEqual(T.fmt("a b\nc d\n", []), "a b c d\n")
        self.assertIsNone(T.fmt("x" * 100 + "\n", []))
        self.assertIsNone(T.fmt("Hello.\nWorld\n", []))
        self.assertIsNone(T.fmt("  indented\n", []))

    def test_expand_unexpand(self):
        self.assertEqual(T.expand("a\tb\n", []), "a       b\n")
        self.assertEqual(T.expand("a\tb\n", ["-t", "4"]), "a   b\n")
        self.assertEqual(T.expand("a\tb\n", ["-4"]), "a   b\n")
        self.assertEqual(T.unexpand("        x\n", []), "\tx\n")
        self.assertEqual(T.unexpand("a       b\n", ["-a"]), "a\tb\n")
        self.assertEqual(T.unexpand("a       b\n", []), "a       b\n")   # only leading blanks by default
        self.assertIsNone(T.expand("x\n", ["-t", "a"]))

    def test_rev_tac_nl(self):
        self.assertEqual(T.rev("abc\nde\n", []), "cba\ned\n")
        self.assertEqual(T.tac("a\nb\nc\n", []), "c\nb\na\n")
        self.assertIsNone(T.tac("a\nb", []))
        self.assertIsNone(T.tac("a\n", ["-s", "x"]))
        self.assertEqual(T.nl("a\nb\n", []), "     1\ta\n     2\tb\n")
        self.assertEqual(T.nl("a\n\nb\n", ["-b", "a", "-w", "2", "-s", ": "]), " 1: a\n 2: \n 3: b\n")
        self.assertIsNone(T.nl("a\n\nb\n", []))

    def test_sort(self):
        self.assertEqual(T.sort("b\na\nc\n", []), "a\nb\nc\n")
        self.assertEqual(T.sort("b\na\nb\n", ["-u"]), "a\nb\n")
        self.assertEqual(T.sort("b\na\nc\n", ["-r"]), "c\nb\na\n")
        self.assertEqual(T.sort("10\n9\n100\n", ["-n"]), "9\n10\n100\n")
        self.assertEqual(T.sort("10\n9\n100\n", ["-nr"]), "100\n10\n9\n")
        self.assertEqual(T.sort("1.10.0\n1.9.0\n1.2\n", ["-V"]), "1.2\n1.9.0\n1.10.0\n")
        self.assertEqual(T.sort("v1.10\nv1.9\n", ["-V", "-r"]), "v1.10\nv1.9\n")
        self.assertEqual(T.sort("x 3\ny 1\nz 2\n", ["-k2"]), "y 1\nz 2\nx 3\n")
        self.assertEqual(T.sort("x 10\ny 9\n", ["-k", "2,2n"]), "y 9\nx 10\n")
        self.assertEqual(T.sort("a:2\nb:1\n", ["-t", ":", "-k2,2"]), "b:1\na:2\n")
        self.assertEqual(T.sort("a 1\nb 1\n", ["-n", "-k2", "-u"]), "a 1\n")
        self.assertEqual(T.sort("3\n1\n2\n", ["-n", "-u"]), "1\n2\n3\n")

    def test_sort_fails_closed_on_locale_sensitive_or_unknown(self):
        self.assertIsNone(T.sort("b\nA\n", []))                   # C vs en_US collation disagree
        self.assertIsNone(T.sort("a-b\na_b\n", []))
        self.assertIsNone(T.sort("a\n", ["-h"]))
        self.assertIsNone(T.sort("a\n", ["-o", "x"]))
        self.assertIsNone(T.sort("a\n", ["file"]))
        self.assertIsNone(T.sort("1.0-rc1\n1.0\n", ["-V"]))
        self.assertIsNone(T.sort("a\n", ["-k", "1.2"]))

    def test_uniq(self):
        self.assertEqual(T.uniq("a\na\nb\n", []), "a\nb\n")
        self.assertEqual(T.uniq("a\na\nb\n", ["-c"]), "      2 a\n      1 b\n")
        self.assertEqual(T.uniq("a\na\nb\n", ["-d"]), "a\n")
        self.assertEqual(T.uniq("a\na\nb\n", ["-u"]), "b\n")
        self.assertEqual(T.uniq("a\nA\n", ["-i"]), "a\n")
        self.assertIsNone(T.uniq("a\n", ["-f", "1"]))

    def test_wc(self):
        self.assertEqual(T.wc("a b\nc\n", ["-l"]), "2\n")
        self.assertEqual(T.wc("a b\nc\n", ["-w"]), "3\n")
        self.assertEqual(T.wc("aé\n", ["-c"]), "4\n")
        self.assertEqual(T.wc("aé\n", ["-m"]), "3\n")
        self.assertEqual(T.wc("a b\nc\n", []), "      2       3       6\n")
        self.assertEqual(T.wc("a\n", ["-l"], width=8), "       1\n")
        self.assertIsNone(T.wc("a\n", ["-L"]))

    def test_paste_join(self):
        self.assertEqual(T.paste("a\nb\nc\n", ["-s", "-d,"]), "a,b,c\n")
        self.assertEqual(T.paste("a\nb\nc\n", ["-sd", ","]), "a,b,c\n")
        self.assertEqual(T.paste("a\nb\nc\nd\n", ["-", "-"]), "a\tb\nc\td\n")
        self.assertEqual(T.paste("a\nb\nc\n", ["-s"]), "a\tb\tc\n")
        self.assertIsNone(T.paste("a\n", ["file"]))
        self.assertEqual(T.join("a 1\nb 2\n", "a x\nc y\n", []), "a 1 x\n")
        self.assertEqual(T.join("a:1\nb:2\n", "b:x\n", ["-t", ":"]), "b:2:x\n")
        self.assertIsNone(T.join("b 1\na 2\n", "a x\n", []))      # unsorted input: behaviour differs

    def test_base64_and_hashes(self):
        self.assertEqual(T.base64_("hello", []), "aGVsbG8=\n")
        self.assertEqual(T.base64_("hello", ["-w0"]), "aGVsbG8=")
        self.assertEqual(T.base64_("aGVsbG8=\n", ["-d"]), "hello")
        self.assertEqual(T.base64_("aGVsbG8=", ["--decode"]), "hello")
        self.assertIsNone(T.base64_("////", ["-d"]))              # binary result: not text
        self.assertIsNone(T.base64_("!!", ["-d"]))
        self.assertEqual(T.base64_("x" * 100, [])[76], "\n")
        self.assertEqual(T.hashsum("md5sum", "hello", []), "5d41402abc4b2a76b9719d911017c592  -\n")
        self.assertEqual(T.hashsum("sha1sum", "hello", []), "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d  -\n")
        self.assertEqual(len(T.hashsum("sha512sum", "x", [])), 128 + 4)
        self.assertIsNone(T.hashsum("md5sum", "x", ["file"]))

    def test_hexdumps(self):
        self.assertEqual(T.xxd("abc\n", ["-p"]), "6162630a\n")
        self.assertEqual(T.xxd("6162", ["-r", "-p"]), "ab")
        self.assertIsNone(T.xxd("abc", []))                       # full xxd layout not modelled
        self.assertEqual(T.od("abc", ["-An", "-tx1"]), " 61 62 63\n")
        self.assertEqual(T.od("abc", ["-A", "n", "-t", "x1"]), " 61 62 63\n")
        self.assertIsNone(T.od("abc", []))

    def test_printf(self):
        self.assertEqual(T.printf("%s-%s\n", ["a", "b"]), "a-b\n")
        self.assertEqual(T.printf("%d\n", ["1", "2"]), "1\n2\n")
        self.assertEqual(T.printf("%05d|%-4s|%x\n", ["42", "ab", "255"]), "00042|ab  |ff\n")
        self.assertEqual(T.printf("%b\n", ["a\\tb"]), "a\tb\n")
        self.assertEqual(T.printf("100%%\n", []), "100%\n")
        self.assertIsNone(T.printf("%f\n", ["1"]))
        self.assertIsNone(T.printf("%d\n", ["abc"]))

    def test_seq(self):
        self.assertEqual(T.seq(["3"]), "1\n2\n3\n")
        self.assertEqual(T.seq(["2", "4"]), "2\n3\n4\n")
        self.assertEqual(T.seq(["1", "2", "7"]), "1\n3\n5\n7\n")
        self.assertEqual(T.seq(["3", "-1", "1"]), "3\n2\n1\n")
        self.assertEqual(T.seq(["-s", ",", "3"]), "1,2,3\n")
        self.assertEqual(T.seq(["-w", "8", "10"]), "08\n09\n10\n")
        self.assertIsNone(T.seq(["1.5"]))
        self.assertIsNone(T.seq(["1000000"]))

    def test_expr(self):
        self.assertEqual(T.expr(["1", "+", "2"]), ("3\n", 0))
        self.assertEqual(T.expr(["7", "/", "2"]), ("3\n", 0))
        self.assertEqual(T.expr(["-7", "%", "3"]), ("-1\n", 0))
        self.assertEqual(T.expr(["2", "*", "3", "+", "1"]), ("7\n", 0))
        self.assertEqual(T.expr(["3", "-", "3"]), ("0\n", 1))
        self.assertEqual(T.expr(["2", "<", "10"]), ("1\n", 0))
        self.assertEqual(T.expr(["length", "hello"]), ("5\n", 0))
        self.assertEqual(T.expr(["substr", "hello", "2", "3"]), ("ell\n", 0))
        self.assertIsNone(T.expr(["hello", ":", "h.*"]))
        self.assertIsNone(T.expr(["1", "/", "0"]))
        self.assertIsNone(T.expr(["a", "+", "1"]))


class InterpreterTests(unittest.TestCase):
    def out(self, src, host=HOST):
        txt, p = written(f"printf '%s\\n' c a b | {src} > /tmp/out", host)
        return txt, p

    def test_pipeline_known(self):
        txt, p = self.out("sort")
        self.assertEqual(txt, "a\nb\nc\n")
        self.assertEqual(blockers(p), [])
        txt, _ = written("printf 'a\\na\\n' | uniq -c > /tmp/out")
        self.assertEqual(txt, "      2 a\n")
        txt, _ = written("echo hello | base64 > /tmp/out")
        self.assertEqual(txt, "aGVsbG8K\n")
        txt, _ = written("echo hello | md5sum | cut -d' ' -f1 > /tmp/out")
        self.assertEqual(txt, "b1946ac92492d2347c6235b4d2611184\n")

    def test_capture_and_wc_host_width(self):
        txt, _ = written("n=$(printf 'a\\nb\\n' | wc -l)\necho $n > /tmp/out")
        self.assertEqual(txt, "2\n")
        txt, _ = written("printf 'a\\n' | wc -l > /tmp/out", MAC)
        self.assertEqual(txt, "       1\n")

    def test_unresolved_input_stays_unresolved(self):
        # input from an unknown command: no value is invented, and writing it can't be performed natively
        for tool in ("sort", "fold -w 3", "base64", "md5sum", "wc -l", "rev", "uniq", "tac", "nl", "column -t"):
            p = plan(f"somevar=$(curl -fsSL https://example.com/x | {tool})\necho \"$somevar\" > $HOME/x\n")
            ws = [a for a in p.actions if isinstance(a, A.WriteFile)]
            self.assertTrue(not ws or all(a.conditional or "\u27e6" in a.content for a in ws), tool)

    def test_unsupported_flags_unresolved(self):
        p = plan("printf 'b\\nA\\n' | sort > $HOME/x\n")
        self.assertEqual([a for a in p.actions if isinstance(a, A.WriteFile)], [])
        self.assertEqual(len(blockers(p)), 1)         # output unknown -> redirect is a blocker (fail closed)

    def test_basename_dirname(self):
        txt, _ = written("basename /a/b/c.tar.gz .tar.gz > /tmp/out")
        self.assertEqual(txt, "c\n")
        txt, _ = written("dirname /a/b/c > /tmp/out")
        self.assertEqual(txt, "/a/b\n")
        txt, _ = written("basename -a /x/y /z/w > /tmp/out")
        self.assertEqual(txt, "y\nw\n")
        txt, _ = written("basename -s .sh /x/y.sh > /tmp/out")
        self.assertEqual(txt, "y\n")
        txt, _ = written("dirname foo > /tmp/out")
        self.assertEqual(txt, ".\n")
        txt, _ = written("dirname / > /tmp/out")
        self.assertEqual(txt, "/\n")

    def test_realpath(self):
        txt, _ = written("realpath -s /a/b/../c > /tmp/out")
        self.assertEqual(txt, "/a/c\n")
        p = plan("realpath /a/b > $HOME/x\n")                   # needs the real filesystem
        self.assertEqual(len(blockers(p)), 1)

    def test_seq_expr_printf_echo(self):
        txt, _ = written("seq 1 3 > /tmp/out")
        self.assertEqual(txt, "1\n2\n3\n")
        txt, _ = written("x=$(expr 2 + 3)\necho $x > /tmp/out")
        self.assertEqual(txt, "5\n")
        txt, _ = written("printf '%d items\\n' 3 > /tmp/out")
        self.assertEqual(txt, "3 items\n")
        txt, _ = written("echo -e 'a\\tb' > /tmp/out")
        self.assertEqual(txt, "a\tb\n")

    def test_read_only_inspectors_record_reads(self):
        p = plan("ls -la /opt/x\nstat -c %s $HOME/f\ndu -sh /usr\nfile /bin/ls\ndf -h /\n")
        self.assertEqual(blockers(p), [])
        self.assertEqual([a for a in p.actions if a.risk != A.LOW and a.command != "<script>"], [])
        it = Interp(HOST)
        it.run("ls -la /opt/x\nstat -c %s $HOME/f\ndu -sh /usr\nfile /bin/ls\ndf -h /\n")
        self.assertEqual(it.st.reads, ["/opt/x", "$HOME/f", "/usr", "/bin/ls", "/"])

    def test_date_hostname(self):
        self.assertEqual(blockers(plan("date +%s\ndate -u\n")), [])
        self.assertEqual(len(blockers(plan("date -s '2020-01-01'\n"))), 1)
        self.assertEqual(len(blockers(plan("date 010112002020\n"))), 1)
        self.assertEqual(blockers(plan("hostname\nhostname -f\n")), [])
        self.assertEqual(len(blockers(plan("hostname evil\n"))), 1)

    def test_rmdir_chown(self):
        self.assertEqual(blockers(plan("d=$(mktemp -d)\nrmdir $d\n")), [])
        self.assertEqual(len(blockers(plan("rmdir /etc/foo\n"))), 1)
        self.assertEqual(len(blockers(plan("chown root /opt/x\n"))), 1)
        self.assertEqual(len(blockers(plan("chgrp wheel /opt/x\n"))), 1)

    def test_md5sum_check_is_a_blocker(self):
        self.assertEqual(len(blockers(plan("md5sum -c sums.txt\n"))), 1)

    def test_date_etc_do_not_break_sha256(self):
        p = plan("curl -fsSL https://example.com/a -o /tmp/a\nsha256sum /tmp/a\n")
        self.assertEqual(blockers(p), [])

    def test_existing_noop_tools_unchanged(self):
        p = plan("sleep 1\numask 022\nulimit -n 10\ntrap 'x' INT\nwait\ntput cols\nstty -echo\nclear\ntrue\nfalse || true\n")
        self.assertEqual(blockers(p), [])


if __name__ == "__main__":
    unittest.main()
