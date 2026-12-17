import unittest

from unpipe import actions as A
from unpipe.hostinfo import HostInfo
from unpipe.interp import analyze
from unpipe.shparse import ArrayLit, parse

HOST = HostInfo(kernel="Linux", machine="x86_64", os_release={"ID": "debian"}, pkg_manager="apt",
                tools=frozenset({"curl", "tar", "gpg"}))


def downloads(src):
    return [a for a in analyze(src, HOST).actions if isinstance(a, A.Download)]


class ArrayTests(unittest.TestCase):
    def test_literal_keeps_elements(self):
        t = parse('x=(a "b c" $(echo d))\n')
        (lit,) = [p for p in t.items[0].assigns[0][1] if isinstance(p, ArrayLit)]
        self.assertEqual(len(lit.words), 3)

    def test_expansion_forms(self):
        (dl,) = downloads('a=(one "two words" three)\nb+=(four)\na+=(five)\n'
                          'n=${#a[@]}\nsecond=${a[1]}\n'
                          'curl -fsSL "https://x.example/$n/${a[0]}/${a[3]}" -o "$HOME/f"\n')
        self.assertEqual(dl.url, "https://x.example/4/one/five")
        self.assertFalse(dl.conditional)

    def test_quoted_at_expands_to_separate_arguments(self):
        p = analyze('pk=(jq git)\nsudo apt-get install -y "${pk[@]}"\n', HOST)
        (inst,) = [a for a in p.actions if isinstance(a, A.PackageInstall)]
        self.assertEqual(inst.packages, ["jq", "git"])

    def test_local_array_and_loop(self):
        p = analyze('f() { local urls=(https://x.example/a https://x.example/b); for u in "${urls[@]}"; do curl -fsSLO "$u"; done; }\nf\n', HOST)
        self.assertEqual([a.url for a in p.actions if isinstance(a, A.Download)], ["https://x.example/a", "https://x.example/b"])
        self.assertTrue(p.executable)

    def test_empty_array_expands_to_nothing(self):
        p = analyze('opts=()\ncurl "${opts[@]}" -fsSLO https://x.example/a\n', HOST)
        self.assertEqual(len(downloads('opts=()\ncurl "${opts[@]}" -fsSLO https://x.example/a\n')), 1)
        self.assertTrue(p.executable)

    def test_aws_style_gpg_options_array(self):
        src = ('t=$(mktemp -d)\ngpg_opts=(--homedir "$t/gpghome" --batch --quiet)\nmkdir -p "$t/gpghome"\n'
               'curl -fsSLo "$t/k" https://x.example/key\ncurl -fsSLo "$t/z.sig" https://x.example/z.sig\ncurl -fsSLo "$t/z" https://x.example/z\n'
               'gpg "${gpg_opts[@]}" --import "$t/k"\ngpg "${gpg_opts[@]}" --verify "$t/z.sig" "$t/z"\n')
        p = analyze(src, HOST)
        self.assertTrue(p.executable, [a.describe() for a in p.blockers()])
        (imp,) = [a for a in p.actions if isinstance(a, A.GpgImport)]
        (ver,) = [a for a in p.actions if isinstance(a, A.GpgVerify)]
        self.assertEqual(imp.homedir, "$UNPIPE_TMP/tmp1/gpghome")
        self.assertEqual(ver.homedir, "$UNPIPE_TMP/tmp1/gpghome")

    def test_undecidable_branch_makes_array_unresolved(self):
        p = analyze('if grep -q avx /proc/cpuinfo; then o=(--a); else o=(--b); fi\ncurl "${o[@]}" https://x.example/f -o "$HOME/f"\n', HOST)
        self.assertTrue(all(a.conditional for a in p.actions if isinstance(a, A.Download)))

    def test_array_cannot_hide_a_command(self):
        # the old misparse treated `(curl ...)` as a subshell and *ran* it; now it is inert data
        p = analyze('local required=(curl mktemp uname)\n', HOST)
        self.assertFalse([a for a in p.actions if isinstance(a, A.Download)])


if __name__ == "__main__":
    unittest.main()
