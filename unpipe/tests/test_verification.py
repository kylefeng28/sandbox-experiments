import hashlib
import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from unpipe import actions as A
from unpipe import gpgkeys
from unpipe.executor import ExecError, Executor, Options
from unpipe.hostinfo import HostInfo
from unpipe.interp import analyze
from unpipe.render import render
from tests.test_executor import Server

HOST = HostInfo(kernel="Linux", machine="x86_64", os_release={"ID": "debian"}, pkg_manager="apt",
                tools=frozenset({"curl", "tar", "sha256sum"}))
HAVE_GPG = shutil.which("gpg") is not None
HEX = hashlib.sha256(b"payload\n").hexdigest()


def checks(plan):
    return [a for a in plan.actions if isinstance(a, A.VerifyChecksum)]


class ChecksumPlanTests(unittest.TestCase):
    def test_exact_checksum_is_printed_when_statically_known(self):
        p = analyze(f'curl -fsSL https://x.example/t.tgz -o "$HOME/t.tgz"\necho "{HEX}  $HOME/t.tgz" | sha256sum -c -\n', HOST)
        (v,) = checks(p)
        self.assertEqual((v.expected, v.path_from, v.expected_from), (HEX, "https://x.example/t.tgz", None))
        self.assertFalse(v.conditional)
        text = render(p, color=False)
        self.assertIn(f"expected sha256: {HEX}", text)
        self.assertIn("file comes from: https://x.example/t.tgz", text)

    def test_shell_comparison_idiom_is_recognised_for_sha256sum_and_shasum(self):
        for tool in ("sha256sum", "shasum -a 256"):
            p = analyze(f'curl -fsSL https://x.example/t -o "$HOME/t"\nactual=$({tool} "$HOME/t" | cut -d" " -f1)\n'
                        f'[ "$actual" = "{HEX}" ] || exit 1\n', HOST)
            (v,) = checks(p)
            self.assertEqual((v.path, v.expected), ("$HOME/t", HEX), tool)

    def test_comparison_inside_a_function_and_if(self):
        p = analyze(f'm() {{ local a; a=$(sha256sum "$1" | cut -d" " -f1); [ "$a" = "$2" ]; }}\n'
                    f'curl -fsSL https://x.example/t -o "$HOME/t"\nif ! m "$HOME/t" {HEX}; then echo bad; exit 1; fi\n', HOST)
        (v,) = checks(p)
        self.assertEqual(v.expected, HEX)
        self.assertTrue(p.executable)

    def test_runtime_checksum_names_its_variable_and_manifest(self):
        p = analyze('base=https://dl.example/rel\nman=$(curl -fsSL "$base/manifest.json")\nsum=$(echo "$man" | jq -r .sha)\n'
                    'curl -fsSL "$base/tool" -o "$HOME/tool"\n'
                    'actual=$(sha256sum "$HOME/tool" | cut -d" " -f1)\n[ "$actual" = "$sum" ] || exit 1\n', HOST)
        (v,) = checks(p)
        self.assertTrue(v.conditional)
        self.assertIn("$sum", v.expected_from)
        self.assertIn("https://dl.example/rel/manifest.json", v.expected_from)
        self.assertEqual(v.path_from, "https://dl.example/rel/tool")
        text = render(p, color=False)
        self.assertIn("expected value comes from: $sum, derived from the response of https://dl.example/rel/manifest.json", text)
        self.assertFalse(p.executable)           # still a blocker: the expected value only exists at run time

    def test_checksum_file_form_names_where_the_list_came_from(self):
        p = analyze('curl -fsSL https://x.example/SHA256SUMS -o "$HOME/SUMS"\ncurl -fsSL https://x.example/t -o "$HOME/t"\n'
                    'cd "$HOME" && sha256sum -c SUMS\n', HOST)
        (v,) = checks(p)
        self.assertEqual(v.path_from, "https://x.example/SHA256SUMS")
        self.assertIn("checksum file comes from: https://x.example/SHA256SUMS", render(p, color=False))

    def test_checksum_list_computed_at_run_time_is_a_labelled_blocker(self):
        p = analyze('s=$(curl -fsSL https://x.example/SUMS)\necho "$s" | grep tool | sha256sum -c\n', HOST)
        (v,) = checks(p)
        self.assertEqual(v.checksum_file, "<stdin>")
        self.assertTrue(v.conditional)
        self.assertFalse([a for a in p.actions if isinstance(a, A.Unknown)])
        self.assertFalse(p.executable)

    def test_malformed_expected_value_is_warned_about(self):
        p = analyze('curl -fsSL https://x.example/t -o "$HOME/t"\na=$(sha256sum "$HOME/t" | cut -d" " -f1)\n[ "$a" = "deadbeef" ]\n', HOST)
        self.assertTrue(any("not a sha256" in w for w in p.warnings))

    def test_two_computed_hashes_compared_is_not_a_verification(self):
        p = analyze('a=$(sha256sum /x | cut -d" " -f1)\nb=$(sha256sum /y | cut -d" " -f1)\n[ "$a" = "$b" ]\n', HOST)
        self.assertFalse(checks(p))


class ChecksumExecutionTests(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="sc-ver-")
        self.env = mock.patch.dict(os.environ, {"HOME": self.home})
        self.env.start()
        self.srv = Server({"/t": b"payload\n"})
        self.addCleanup(self.srv.close)
        self.addCleanup(shutil.rmtree, self.home, True)
        self.addCleanup(self.env.stop)

    def run_script(self, expected):
        log = []
        src = (f'curl -fsSL http://127.0.0.1:{self.srv.port}/t -o "$HOME/t"\n'
               f'a=$(sha256sum "$HOME/t" | cut -d" " -f1)\n[ "$a" = "{expected}" ] || exit 1\ncp "$HOME/t" "$HOME/installed"\n')
        Executor(analyze(src, HOST), HOST, Options(allow_insecure=True), log=log.append).execute()
        return "\n".join(log)

    def test_logs_expected_and_actual_digest(self):
        out = self.run_script(HEX)
        self.assertIn(f"expected sha256 {HEX}", out)
        self.assertIn(f"actual   sha256 {HEX}", out)
        self.assertIn("checksum OK", out)
        self.assertTrue(os.path.exists(os.path.join(self.home, "installed")))

    def test_mismatch_aborts_before_install_and_reports_both_digests(self):
        bad = "0" * 64
        with self.assertRaises(ExecError) as cm:
            self.run_script(bad)
        self.assertIn(bad, str(cm.exception))
        self.assertIn(HEX, str(cm.exception))
        self.assertFalse(os.path.exists(os.path.join(self.home, "installed")))


@unittest.skipUnless(HAVE_GPG, "gpg binary not installed")
class GpgVerificationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gh = tempfile.mkdtemp(prefix="sc-gpgv-")
        os.chmod(cls.gh, 0o700)
        def run(*a, **k):
            try:
                return subprocess.run(["gpg", "--batch", "--homedir", cls.gh, *a], capture_output=True, check=True, **k)
            except (subprocess.CalledProcessError, OSError) as e:      # e.g. key generation fails in a sandbox
                shutil.rmtree(cls.gh, ignore_errors=True)
                raise unittest.SkipTest(f"gpg unusable here: {e}")
        run("--passphrase", "", "--quick-gen-key", "unpipe-verify@example.invalid", "ed25519", "sign", "never")
        cls.armored = run("--armor", "--export").stdout
        cls.fpr = next(l.split(":")[9] for l in run("--list-keys", "--with-colons").stdout.decode().splitlines() if l.startswith("fpr:"))
        path = os.path.join(cls.gh, "payload")
        with open(path, "wb") as f:
            f.write(b"release artifact\n")
        run("--detach-sign", "--output", path + ".sig", path)
        with open(path + ".sig", "rb") as f:
            cls.sig = f.read()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.gh, ignore_errors=True)

    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="sc-home-")
        self.env = mock.patch.dict(os.environ, {"HOME": self.home})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.addCleanup(shutil.rmtree, self.home, True)

    def test_literal_key_fingerprint_is_shown_in_the_plan(self):
        self.assertEqual(gpgkeys.fingerprints(self.armored.decode()), [self.fpr])
        src = (f'mkdir -p "$HOME/g"\ncat > "$HOME/g/key.asc" <<\'EOF\'\n{self.armored.decode()}EOF\n'
               'gpg --batch --homedir "$HOME/g/h" --import "$HOME/g/key.asc"\n'
               'curl -fsSL https://x.example/payload -o "$HOME/g/payload"\ncurl -fsSL https://x.example/payload.sig -o "$HOME/g/payload.sig"\n'
               'gpg --batch --homedir "$HOME/g/h" --verify "$HOME/g/payload.sig" "$HOME/g/payload"\n')
        p = analyze(src, HOST)
        (imp,) = [a for a in p.actions if isinstance(a, A.GpgImport)]
        (ver,) = [a for a in p.actions if isinstance(a, A.GpgVerify)]
        self.assertEqual(imp.fingerprints, [self.fpr])
        self.assertEqual(imp.key_from, "literal in the script")
        self.assertEqual((ver.fingerprints, ver.sig_from, ver.data_from, ver.key_from),
                         ([self.fpr], "https://x.example/payload.sig", "https://x.example/payload", "literal in the script"))
        text = render(p, color=False)
        self.assertIn(f"key fingerprint: {self.fpr}", text)
        self.assertIn(f"trusted key fingerprint: {self.fpr}", text)
        self.assertIn("signature comes from: https://x.example/payload.sig", text)

    def test_downloaded_key_is_attributed_to_its_url(self):
        p = analyze('curl -fsSL https://x.example/key.asc -o "$HOME/k"\ngpg --batch --homedir "$HOME/h" --import "$HOME/k"\n', HOST)
        (imp,) = [a for a in p.actions if isinstance(a, A.GpgImport)]
        self.assertEqual(imp.key_from, "https://x.example/key.asc")
        self.assertEqual(imp.fingerprints, [])           # unknown until the key is downloaded

    def run_flow(self, sig, payload, log):
        srv = Server({"/key.asc": self.armored, "/payload": payload, "/payload.sig": sig})
        self.addCleanup(srv.close)
        port = srv.port
        src = (f't=$(mktemp -d)\ncurl -fsSL http://127.0.0.1:{port}/key.asc -o "$t/key.asc"\n'
               'gpg --batch --homedir "$t/gh" --import "$t/key.asc"\n'
               f'curl -fsSL http://127.0.0.1:{port}/payload -o "$t/payload"\ncurl -fsSL http://127.0.0.1:{port}/payload.sig -o "$t/payload.sig"\n'
               'gpg --batch --homedir "$t/gh" --verify "$t/payload.sig" "$t/payload"\ncp "$t/payload" "$HOME/installed"\n')
        Executor(analyze(src, HOST), HOST, Options(allow_insecure=True), log=log.append).execute()

    def test_execution_logs_key_fingerprint_and_signer(self):
        log = []
        self.run_flow(self.sig, b"release artifact\n", log)
        out = "\n".join(log)
        self.assertIn(f"key fingerprint: {self.fpr}", out)
        self.assertIn("good signature from", out)
        self.assertIn(f"signed by key {self.fpr}", out)
        self.assertIn("signature OK", out)

    def test_bad_signature_is_logged_and_aborts(self):
        log = []
        with self.assertRaises(ExecError):
            self.run_flow(self.sig, b"TAMPERED\n", log)
        self.assertIn("BADSIG", "\n".join(log))
        self.assertFalse(os.path.exists(os.path.join(self.home, "installed")))

    def test_signature_by_a_different_key_than_planned_is_refused(self):
        a = A.GpgVerify(sig="s", path="p", fingerprints=["0" * 40])
        ex = Executor(A.Plan(origin="t", sha256="", host=""), HOST, Options(), log=lambda m: None)
        ex._gpg = lambda *args, **k: 0
        ex._gpg_status = f"[GNUPG:] VALIDSIG {self.fpr} 2024-01-01 1 0 4 0 22 10 00 {self.fpr}\n"
        ex.resolve = lambda p: p
        with self.assertRaises(ExecError) as cm:
            ex.do_gpg_verify(a)
        self.assertIn("not by the key the plan showed", str(cm.exception))


class CliDefaultsTests(unittest.TestCase):
    def test_cross_check_is_on_by_default_and_can_be_disabled(self):
        from unpipe import cli
        ns = cli._build_parser().parse_args(["x.sh"])
        self.assertTrue(ns.cross_check)
        self.assertFalse(cli._build_parser().parse_args(["--no-cross-check", "x.sh"]).cross_check)


if __name__ == "__main__":
    unittest.main()
