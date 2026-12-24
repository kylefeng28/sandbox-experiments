import os
import unittest
from unittest import mock

from unpipe import actions as A
from unpipe.fetch import parse_oneliner
from unpipe.hostinfo import HostInfo
from unpipe.interp import analyze

FIX = os.path.join(os.path.dirname(__file__), "fixtures")


def host(kernel="Linux", machine="x86_64", distro="debian", pm="apt", tools=("curl", "tar", "apt-get"), like=""):
    return HostInfo(kernel=kernel, machine=machine, os_release={"ID": distro, "ID_LIKE": like},
                    pkg_manager=pm, tools=frozenset(tools))


def plan(name, h=None, args=None):
    with open(os.path.join(FIX, name), encoding="utf-8") as f:
        return analyze(f.read(), h or host(), name, args)


def kinds(p, cls):
    return [a for a in p.actions if isinstance(a, cls)]


class GithubReleaseTests(unittest.TestCase):
    def test_linux_amd64(self):
        p = plan("github_release.sh")
        self.assertTrue(p.executable, [a.describe() for a in p.blockers()])
        (dl,) = kinds(p, A.Download)
        self.assertEqual(dl.url, "https://github.com/acme/tool/releases/latest/download/tool_linux_amd64.tar.gz")
        (fo,) = kinds(p, A.FileOp)
        self.assertEqual((fo.dest, fo.mode), ("$HOME/.local/bin/tool", "755"))
        (rc,) = kinds(p, A.ShellRcEdit)
        self.assertIn(".bashrc", rc.path)

    def test_darwin_arm64_resolves_differently(self):
        p = plan("github_release.sh", host("Darwin", "arm64", pm="brew", tools=("curl", "tar")))
        self.assertTrue(p.executable)
        self.assertTrue(kinds(p, A.Download)[0].url.endswith("tool_darwin_arm64.tar.gz"))

    def test_unsupported_arch_reports_early_exit(self):
        p = plan("github_release.sh", host(machine="riscv64"))
        self.assertFalse(kinds(p, A.Download))
        self.assertTrue(any("unconditional `exit 1`" in w for w in p.warnings))

    def test_missing_prereq_detected(self):
        p = plan("github_release.sh", host(tools=("tar",)))
        self.assertFalse(kinds(p, A.Download))
        self.assertTrue(any("exit 1" in w for w in p.warnings))

    def test_trap_cleanup_runs_at_end(self):
        p = plan("github_release.sh")
        self.assertIsInstance(p.actions[-1], A.Remove)
        self.assertEqual(p.messages[0], "Downloading https://github.com/acme/tool/releases/latest/download/tool_linux_amd64.tar.gz")


class DistroTests(unittest.TestCase):
    def test_debian_uses_apt(self):
        p = plan("distro_pkgs.sh", host())
        pk = kinds(p, A.PackageInstall)
        self.assertEqual([(a.manager, a.packages, a.update_only) for a in pk],
                         [("apt", [], True), ("apt", ["jq", "git"], False)])
        self.assertTrue(all(a.privileged for a in pk))
        self.assertTrue(p.executable)

    def test_arch_via_id_like(self):
        with mock.patch("unpipe.interp.os.path.isfile", side_effect=lambda path: path == "/etc/os-release"):
            p = plan("distro_pkgs.sh", host(distro="manjaro", like="arch", pm="pacman", tools=()))
        self.assertEqual([a.manager for a in kinds(p, A.PackageInstall)], ["pacman"])

    def test_mac_uses_brew(self):
        p = plan("distro_pkgs.sh", host("Darwin", "arm64", pm="brew", tools=()))
        self.assertEqual([(a.manager, a.packages) for a in kinds(p, A.PackageInstall)], [("brew", ["jq"])])

    def test_odd_package_names_are_refused(self):
        p = analyze("apt-get install -y ./evil.deb\nbrew install attacker/tap/pkg\n", host("Linux"))
        self.assertEqual(len(kinds(p, A.Unknown)), 2)
        self.assertFalse(p.executable)


class HostileTests(unittest.TestCase):
    def test_every_hostile_line_blocks_execution(self):
        p = plan("hostile.sh")
        self.assertEqual(p.max_risk, A.CRITICAL)
        self.assertFalse(p.executable)
        descs = " | ".join(a.describe() for a in p.blockers())
        for needle in ("evil.example/payload.sh", "sends data", "python3", "/tmp/x"):
            self.assertIn(needle, descs)
        self.assertTrue(any(isinstance(a, A.Remove) and a.risk == A.HIGH for a in p.actions))

    def test_sed_i_on_a_system_file_is_planned_but_refused_by_the_executor(self):
        from unpipe.executor import ExecError, Executor, Options
        p = analyze("sed -i 's/a/b/' /etc/passwd\n", host())
        self.assertTrue(any(isinstance(a, A.EditFile) for a in p.actions))
        with self.assertRaises(ExecError):
            Executor(p, host(), Options(), log=lambda m: None).execute()

    def test_unparseable_script_fails_closed(self):
        p = analyze("if then fi fi (((", host())
        self.assertFalse(p.executable)

    def test_empty_plan_is_never_silently_clean(self):
        p = analyze("exit 0\n", host())
        self.assertFalse(p.executable)
        self.assertEqual(p.max_risk, A.HIGH)
        self.assertIn("no actions could be extracted", p.actions[0].describe())

    def test_unresolved_value_makes_actions_conditional(self):
        p = analyze('v=$(curl -s https://x.example/latest)\ncurl -fsSL "https://x.example/t-$v.tgz" -o /tmp/t\n', host())
        dl = kinds(p, A.Download)[-1]
        self.assertTrue(dl.conditional)
        self.assertFalse(p.executable)

    def test_runtime_flags_taint_branches(self):
        p = analyze('if grep -q avx /proc/cpuinfo; then curl -fsSLO https://x.example/a; else curl -fsSLO https://x.example/b; fi', host())
        self.assertEqual(len(kinds(p, A.Download)), 2)
        self.assertTrue(all(a.conditional for a in kinds(p, A.Download)))

    def test_insecure_and_http_warn(self):
        p = analyze("curl -k https://a.example/x -o x\ncurl http://b.example/y -o y\n", host())
        self.assertEqual(len(p.warnings), 2)


class ArgsTests(unittest.TestCase):
    def test_script_arguments_and_shift_loop(self):
        src = 'while [ $# -gt 0 ]; do case "$1" in -y) YES=1;; --bin) BIN="$2"; shift;; esac; shift; done\n' \
              '[ "${YES:-}" = 1 ] && curl -fsSL "https://x.example/$BIN" -o "$HOME/bin/$BIN"\n'
        p = analyze(src, host(), args=["-y", "--bin", "tool"])
        (dl,) = kinds(p, A.Download)
        self.assertEqual(dl.url, "https://x.example/tool")
        self.assertFalse(dl.conditional)
        self.assertFalse(kinds(analyze(src, host(), args=["--bin", "tool"]), A.Download))

    def test_empty_dollar_at_is_zero_args(self):
        p = analyze('f() { [ $# -eq 0 ] && curl -fsSLO https://x.example/ok; }\nf "$@"\n', host())
        self.assertEqual(len(kinds(p, A.Download)), 1)


class OnelinerTests(unittest.TestCase):
    CASES = {
        "aws": ("curl -fsSL https://awscli.amazonaws.com/v2/install.sh | bash", "https://awscli.amazonaws.com/v2/install.sh", []),
        "rustup": ("curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y", "https://sh.rustup.rs", ["-y"]),
        "mise": ("curl -fsSL https://mise.run | sh", "https://mise.run", []),
        "claude": ("curl -fsSL https://claude.ai/install.sh | bash", "https://claude.ai/install.sh", []),
        "codex": ("curl -fsSL https://chatgpt.com/codex/install.sh | sh", "https://chatgpt.com/codex/install.sh", []),
    }

    def test_oneliners(self):
        for name, (spec, url, args) in self.CASES.items():
            self.assertEqual(parse_oneliner(spec), (url, args), name)

    def test_not_a_oneliner(self):
        self.assertIsNone(parse_oneliner("ls -la"))
        with self.assertRaises(ValueError):
            parse_oneliner("curl https://$HOST/x | sh")


if __name__ == "__main__":
    unittest.main()
