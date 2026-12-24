import unittest

from unpipe import actions as A
from unpipe.hostinfo import HostInfo
from unpipe.interp import analyze

HOST = HostInfo(kernel="Linux", machine="x86_64", os_release={"ID": "debian"}, pkg_manager="apt",
                tools=frozenset({"curl", "tar", "gpg"}))


def acts(src):
    # an analysis with no actions at all gets a blanket "<script>" Unknown; ignore that here
    return [a for a in analyze(src, HOST).actions if getattr(a, "command", "") != "<script>"]


def unknowns(src):
    return [a for a in acts(src) if isinstance(a, A.Unknown)]


class WrapperTests(unittest.TestCase):
    def test_plain_wrappers_run_inner(self):
        for w in ("env FOO=1", "env -i FOO=1", "env -u X", "nice", "nice -n 5", "nice -5", "nohup", "time", "time -p",
                  "timeout 10", "timeout -k 5 -s TERM 10", "command", "exec", "setsid", "setsid -f", "stdbuf -oL",
                  "ionice -c 3", "flock /tmp/x.lock", "env -C /tmp", "env -S 'A=1'"):
            with self.subTest(w=w):
                a = acts(f"{w} mkdir /tmp/d\n")
                self.assertEqual([x.kind for x in a if x.kind != "write-file"], ["mkdir"], a)
                self.assertFalse([x for x in a if x.kind == "unknown"])

    def test_inner_risk_inherited(self):
        a = acts("timeout 5 rm -rf $HOME\n")
        self.assertEqual(a[0].risk, A.HIGH)
        a = acts("nice rm -f $UNPIPE_TMP/x\n")
        self.assertEqual(a[0].risk, A.LOW)

    def test_inner_unknown_blocks(self):
        self.assertEqual(len(unknowns("env A=1 frobnicate --now\n")), 1)
        self.assertEqual(len(unknowns("sudo timeout 3 frobnicate\n")), 1)

    def test_env_no_command_is_benign(self):
        self.assertEqual(acts("env\n"), [])
        self.assertEqual(acts("env -i A=b\n"), [])

    def test_unknown_options_fail_closed(self):
        for s in ("env --bogus ls", "timeout --bogus 3 true", "nohup -x ls", "time -o f ls", "exec -z ls",
                  "xargs -a f ls", "flock -c 'ls' /tmp/l", "sudo -s", "sudo", "sudo -i", "read X; env -S \"$X\" ls",
                  "ionice -p 1 -c 3 ls"):
            with self.subTest(s=s):
                self.assertTrue(unknowns(s + "\n"), s)

    def test_sudo_is_privileged_and_high(self):
        (a,) = acts("sudo mkdir /opt/x\n")
        self.assertTrue(a.privileged)
        self.assertEqual(a.risk, A.HIGH)
        (a,) = acts("sudo -n -u root mkdir $UNPIPE_TMP/x\n")
        self.assertEqual(a.risk, A.HIGH)
        (a,) = acts("doas -u root mkdir $UNPIPE_TMP/x\n")
        self.assertEqual((a.risk, a.privileged), (A.HIGH, True))
        (a,) = acts("sudo env A=1 mkdir $UNPIPE_TMP/x\n")
        self.assertEqual((a.risk, a.privileged), (A.HIGH, True))

    def test_sudo_list_is_benign(self):
        self.assertEqual(acts("sudo -v\nsudo -n -l\n"), [])

    def test_command_v_still_lookup(self):
        p = analyze('if command -v curl >/dev/null; then mkdir /tmp/a; fi\n', HOST)
        self.assertEqual([a.kind for a in p.actions], ["mkdir"])

    def test_xargs_is_conditional(self):
        (a,) = acts("xargs rm -f\n")
        self.assertEqual(a.kind, "remove")
        self.assertTrue(a.conditional)
        (a,) = acts("xargs -0 -I{} chmod 600 {}\n")
        self.assertTrue(a.conditional)

    def test_xargs_unknown_inner(self):
        self.assertTrue(unknowns("xargs frobnicate\n"))

    def test_flock_records_lock_file(self):
        a = acts("flock /tmp/x.lock mkdir /tmp/d\n")
        self.assertEqual([x.kind for x in a], ["write-file", "mkdir"])

    def test_redirect_not_doubled(self):
        a = acts("env A=1 echo hi > $HOME/f\n")
        self.assertEqual([x.kind for x in a], ["write-file"])
        a = acts("sudo tee $HOME/f <<EOF\nhello\nEOF\n")
        self.assertEqual([x.kind for x in a], ["write-file"])


class FindExecTests(unittest.TestCase):
    def test_plain_find_is_readonly(self):
        self.assertEqual(acts("find /usr -name '*.so' -print\n"), [])

    def test_exec_readonly_inner(self):
        self.assertEqual(acts("find . -type f -exec stat {} +\n"), [])
        self.assertEqual(acts("find . -execdir ls -l {} \\;\n"), [])

    def test_exec_unknown_inner_blocks(self):
        self.assertEqual(len(unknowns("find . -exec frobnicate {} \\;\n")), 1)

    def test_exec_inner_takes_inner_risk(self):
        (a,) = acts("find $HOME/x -exec cp {} $HOME/y \\;\n")
        self.assertEqual(a.kind, "file-op")
        self.assertTrue(a.conditional)

    def test_existing_findapply_kept(self):
        (a,) = acts("find $UNPIPE_TMP/x -name '*.o' -exec rm -f {} +\n")
        self.assertIsInstance(a, A.FindApply)
        (a,) = acts("find $HOME/x -type f -exec chmod 644 {} \\;\n")
        self.assertIsInstance(a, A.FindApply)

    def test_ok_and_unterminated(self):
        self.assertEqual(acts("find . -ok stat {} \\;\n"), [])
        self.assertTrue(unknowns("find . -exec stat {}\n"))

    def test_sudo_inside_exec(self):
        (a,) = acts("find . -exec sudo mkdir {} \\;\n")
        self.assertEqual((a.risk, a.privileged), (A.HIGH, True))


if __name__ == "__main__":
    unittest.main()
