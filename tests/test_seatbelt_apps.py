"""M7.5: mach_register / unix_socket_bind / seatbelt_features / [launch] app templates.

Golden SBPL, policy plumbing and CLI tests run on any platform; the real
sandbox-exec tests (Mach registration, unix socket bind) need macOS.
"""
import argparse
import contextlib
import io
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest import mock

from sb import backends, explain, instance, policy as P, preview, runner, templates, tomlw
from sb.backends.base import BackendError, LaunchContext
from sb.backends.bwrap import BwrapBackend
from sb.backends.seatbelt import SeatbeltBackend
from sb.policy import NetPolicy, PathRule, Policy

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TMP = "/opt/sbtest-tmp"
ENV = {"PATH": "/opt/sbtest-bin", "HOME": "/opt/sbtest-home"}


def profile(p):
    return SeatbeltBackend(create_tmp=False).profile(p, ENV, TMP)


def load(tpl: dict, bases=None, **kw):
    bases = bases or {}

    def lookup(name):
        return bases[name]
    kw.setdefault("home", "/h")
    kw.setdefault("cwd", "/w")
    kw.setdefault("platform", "darwin")
    return P.load_policy(tpl, lookup, **kw)


class Golden(unittest.TestCase):
    def test_nothing_emitted_by_default(self):
        s = profile(Policy(name="t"))
        for needle in ("mach-register", "unix-socket", "seatbelt_features", "mach_register"):
            self.assertNotIn(needle, s)

    def test_mach_register_prefix_and_exact(self):
        s = profile(Policy(name="t", mach_register=("com.google.Chrome.", "com.example.exact")))
        self.assertIn("(allow mach-register mach-lookup\n"
                      '    (global-name-prefix "com.google.Chrome.")', s)
        self.assertIn('(global-name "com.example.exact")', s)
        self.assertNotIn('(global-name-prefix "com.example.exact")', s)

    def test_unix_socket_bind(self):
        s = profile(Policy(name="t", unix_socket_bind=("/opt/sbtest-sock",)))
        self.assertIn('(allow network-bind network-inbound (local unix-socket '
                      '(subpath "/opt/sbtest-sock")))', s)
        self.assertIn('(allow network-outbound (remote unix-socket (subpath "/opt/sbtest-sock")))', s)

    def test_features_have_why_comments_and_requires(self):
        s = profile(Policy(name="t", seatbelt_features=("macos-gui",)))
        # macos-gui pulls in clipboard
        self.assertIn("; seatbelt_features: clipboard", s)
        self.assertIn('(global-name "com.apple.pasteboard.1")   ; pasteboard service', s)
        self.assertIn('(iokit-user-client-class "RootDomainUserClient")   ; ', s)
        self.assertIn('(local-name "com.apple.axserver")', s)
        self.assertNotIn("lsopen", s)
        # every grant line of every feature carries a comment
        for name in ("gpu", "clipboard", "macos-gui", "chromium", "launch-services"):
            text = profile(Policy(name="t", seatbelt_features=(name,)))
            block = text.split(f"; seatbelt_features: {name}\n", 1)[1].split("\n\n", 1)[0]
            for line in block.splitlines():
                if line.startswith("    "):
                    self.assertIn("; ", line, f"{name}: {line}")

    def test_launch_services_feature_is_explicit(self):
        s = profile(Policy(name="t", seatbelt_features=("launch-services",)))
        self.assertIn("(allow lsopen)", s)
        self.assertIn("ESCAPES the sandbox", s)

    def test_keychain_feature_emits_keychain_grants(self):
        s = profile(Policy(name="t", seatbelt_features=("keychain",)))
        self.assertIn("(global-name \"com.apple.securityd\")", s)
        self.assertEqual(s.count("; keychain: a rule opens"), 1)
        # a rule opening ~/Library/Keychains + the feature: emitted once
        both = Policy(name="t", seatbelt_features=("keychain",),
                      rules=(PathRule(path="/opt/sbtest-home/Library/Keychains", mode="rw"),))
        self.assertEqual(profile(both).count("; keychain: a rule opens"), 1)

    def test_features_sbpl_compiles_on_macos(self):
        if sys.platform != "darwin":
            self.skipTest("needs macOS sandbox-exec")
        text = profile(Policy(
            name="t", seatbelt_features=tuple(P.SEATBELT_FEATURES), mach_register=("a.b.", "c.d"),
            unix_socket_bind=(tempfile.gettempdir(),)))
        with tempfile.NamedTemporaryFile("w", suffix=".sb") as f:
            f.write(text)
            f.flush()
            r = subprocess.run(["/usr/bin/sandbox-exec", "-f", f.name, "/usr/bin/true"],
                               capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_persisted_profile_contains_the_rules(self):
        with tempfile.TemporaryDirectory() as d:
            be = SeatbeltBackend(create_tmp=False, profile_dir=d)
            be.build_command(Policy(name="t", mach_register=("org.mozilla.machname.",)),
                             ["true"], env=ENV)
            with open(be.last_profile_path) as f:
                self.assertIn('(global-name-prefix "org.mozilla.machname.")', f.read())


class PolicyParse(unittest.TestCase):
    def test_parse_and_defaults(self):
        pol = load({"name": "a", "mach_register": ["x.y.", "x.y.", "z"],
                    "unix_socket_bind": ["$DARWIN_USER_TEMP_DIR", "/s"],
                    "seatbelt_features": ["gpu"]})
        self.assertEqual(pol.mach_register, ("x.y.", "z"))
        self.assertEqual(pol.unix_socket_bind[1], "/s")
        self.assertTrue(pol.unix_socket_bind[0].startswith("/"))
        self.assertEqual(pol.seatbelt_features, ("gpu",))
        self.assertIsNone(pol.launch)
        none = load({"name": "n"})
        self.assertEqual((none.mach_register, none.unix_socket_bind, none.seatbelt_features),
                         ((), (), ()))

    def test_validation(self):
        for bad in ({"mach_register": "x."}, {"mach_register": [""]}, {"mach_register": ['a"b']},
                    {"mach_register": ["a*"]}, {"unix_socket_bind": ["/a/*"]},
                    {"seatbelt_features": ["gpuu"]}, {"seatbelt_features": "gpu"},
                    {"launch": "x"}, {"launch": {"command": ""}}, {"launch": {"args": ["a"]}},
                    {"launch": {"command": "c", "args": "a"}}, {"launch": {"command": "c", "env": {"A": 1}}},
                    {"launch": {"command": "c", "bogus": 1}}):
            with self.subTest(bad=bad), self.assertRaises(P.PolicyError):
                load({"name": "b", **bad})

    def test_extends_merge(self):
        base = {"mach_register": ["a."], "seatbelt_features": ["gpu"], "unix_socket_bind": ["/s1"],
                "launch": {"command": "/bin/app", "args": ["--a"], "env": {"A": "1", "B": "1"}}}
        child = {"name": "c", "extends": ["base"], "mach_register": ["b.", "a."],
                 "seatbelt_features": ["macos-gui"], "unix_socket_bind": ["/s2"],
                 "launch": {"args": ["--b"], "env": {"B": "2"}}}
        pol = load(child, {"base": base})
        self.assertEqual(pol.mach_register, ("a.", "b."))
        self.assertEqual(pol.seatbelt_features, ("gpu", "macos-gui"))
        self.assertEqual(pol.unix_socket_bind, ("/s1", "/s2"))
        # command inherited, args replaced, env merged
        self.assertEqual((pol.launch.command, pol.launch.args), ("/bin/app", ("--b",)))
        self.assertEqual(pol.launch.env, {"A": "1", "B": "2"})

    def test_launch_without_command_is_an_error(self):
        with self.assertRaises(P.PolicyError):
            load({"name": "x", "launch": {"args": ["a"]}})

    def test_hash_only_when_set(self):
        plain = load({"name": "p"})
        h = P.policy_hash(plain)
        self.assertNotEqual(h, P.policy_hash(load({"name": "p", "mach_register": ["a."]})))
        self.assertNotEqual(h, P.policy_hash(load({"name": "p", "unix_socket_bind": ["/s"]})))
        self.assertNotEqual(h, P.policy_hash(load({"name": "p", "seatbelt_features": ["gpu"]})))
        self.assertNotEqual(h, P.policy_hash(load({"name": "p", "launch": {"command": "c"}})))
        # a policy that sets none of them keeps the pre-M7.5 document (order-insensitive lists)
        self.assertEqual(P.policy_hash(load({"name": "p", "mach_register": ["a.", "b."]})),
                         P.policy_hash(load({"name": "p", "mach_register": ["b.", "a."]})))

    def test_tokens_app_data_and_temp(self):
        env = {k: v for k, v in os.environ.items() if k != "XDG_DATA_HOME"}
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(P, "current_platform", lambda: "darwin"):
            self._tokens_app_data_and_temp()

    def _tokens_app_data_and_temp(self):
        pol = load({"name": "t", "path": [{"path": "$APP_DATA/x", "mode": "rw"}],
                    "launch": {"command": "~/bin/a", "args": ["--d=$APP_DATA/x", "--t=$DARWIN_USER_TEMP_DIR/q",
                                                              "--lit=$UNKNOWN", "~/notpath"],
                               "env": {"E": "$APP_DATA/e"}}}, home="/h")
        root = "/h/Library/Application Support/sb/apps"
        self.assertEqual(pol.app_data, root)
        self.assertEqual(pol.rules[0].path, root + "/x")
        self.assertEqual(pol.launch.command, "/h/bin/a")
        self.assertEqual(pol.launch.args[0], f"--d={root}/x")
        self.assertEqual(pol.launch.args[2], "--lit=$UNKNOWN")   # unknown $NAME left alone in args
        self.assertEqual(pol.launch.args[3], "/h/notpath")   # a leading ~/ is expanded, like in paths
        self.assertEqual(pol.launch.env, {"E": root + "/e"})
        self.assertEqual(P.app_data_dir("/h", "linux"), "/h/.local/share/sb/apps")
        with mock.patch.dict(os.environ, {"XDG_DATA_HOME": "/x"}):   # an explicit XDG_DATA_HOME wins
            self.assertEqual(P.app_data_dir("/h", "darwin"), "/x/sb/apps")

    def test_apply_launch(self):
        pol = load({"name": "t", "env": {"set": {"X": "1"}},
                    "launch": {"command": "/a", "args": ["--x"], "env": {"Y": "2"}}})
        p2, argv = P.apply_launch(pol, ["--more"])
        self.assertEqual(argv, ["/a", "--x", "--more"])
        self.assertEqual(p2.env.set, {"X": "1", "Y": "2"})
        with self.assertRaises(P.PolicyError):
            P.apply_launch(load({"name": "n"}))

    def test_app_data_dirs(self):
        pol = load({"name": "t", "path": [{"path": "$APP_DATA/a/b", "mode": "rw"},
                                          {"path": "$APP_DATA/ro", "mode": "ro"},
                                          {"path": "/elsewhere", "mode": "rw"}]})
        root = pol.app_data
        self.assertEqual(P.app_data_dirs(pol), [root, root + "/a/b"])
        self.assertEqual(P.app_data_dirs(load({"name": "n"})), [])


class Snapshot(unittest.TestCase):
    def test_round_trip_and_fork_diff(self):
        pol = load({"name": "t", "mach_register": ["a."], "unix_socket_bind": ["/s"],
                    "seatbelt_features": ["gpu", "keychain"],
                    "launch": {"command": "/a", "args": ["--x=$APP_DATA/q"], "env": {"E": "1"}}})
        text = tomlw.dumps(instance.policy_to_dict(pol))
        import tomllib
        back = load(tomllib.loads(text))
        for attr in ("mach_register", "unix_socket_bind", "seatbelt_features", "launch"):
            self.assertEqual(getattr(back, attr), getattr(pol, attr), attr)
        self.assertEqual(P.policy_hash(back), P.policy_hash(pol))
        from sb import forkrebase
        old = load({"name": "t"})
        lines = forkrebase.diff_policies(old, pol)
        for label in ("mach_register", "unix_socket_bind", "seatbelt_features", "launch"):
            self.assertTrue(any(l.startswith(f"~ {label}:") for l in lines), (label, lines))
        self.assertEqual(forkrebase.diff_policies(pol, back), [])

    def test_unset_fields_not_in_snapshot(self):
        d = instance.policy_to_dict(load({"name": "t"}))
        for k in ("mach_register", "unix_socket_bind", "seatbelt_features", "launch"):
            self.assertNotIn(k, d)


class BackendChecks(unittest.TestCase):
    def setUp(self):
        self.pol = load({"name": "t", "mach_register": ["a."], "unix_socket_bind": ["/s"],
                         "seatbelt_features": ["gpu"]})

    def test_bwrap_and_srt_report_mach_error(self):
        for be in ("bwrap", "srt", "auto"):
            codes = {i.code: i.severity for i in explain.check_backend(self.pol, be)}
            self.assertEqual(codes.get("mach"), "error", be)
            self.assertEqual(codes.get("unix_socket"), "error", be)
            self.assertEqual(codes.get("seatbelt_features"), "warn", be)

    def test_seatbelt_has_no_such_issues(self):
        codes = {i.code for i in explain.check_backend(self.pol, "seatbelt")}
        self.assertFalse(codes & {"mach", "unix_socket", "seatbelt_features"})

    def test_bwrap_backend_fails_closed(self):
        with self.assertRaises(BackendError) as cm:
            BwrapBackend("/bin/true").build_command(self.pol, ["true"], env=ENV)
        self.assertIn("mach_register", str(cm.exception))

    def test_auto_on_darwin_accepts_it(self):
        self.assertEqual(backends.resolve_name("auto", self.pol, platform="darwin",
                                               probes=backends.Probes(which=lambda n: "/x")),
                         "seatbelt")


@unittest.skipUnless(sys.platform == "darwin", "app templates are macOS-only")
class AppTemplates(unittest.TestCase):
    def setUp(self):
        self.home = os.path.realpath(tempfile.mkdtemp(prefix="sbapp-"))
        self.addCleanup(shutil.rmtree, self.home, True)
        # the data root follows XDG_DATA_HOME (what run_cli sets too): never the real ~/Library
        p = mock.patch.dict(os.environ, {"XDG_DATA_HOME": os.path.join(self.home, "xdg")})
        p.start()
        self.addCleanup(p.stop)

    def test_templates_load(self):
        want = {"chrome": ("com.google.Chrome.", "--user-data-dir="),
                "brave": ("com.brave.Browser.", "--user-data-dir="),
                "edge": ("com.microsoft.edgemac.", "--user-data-dir="),
                "firefox": ("org.mozilla.machname.", None)}
        for name, (mach, flag) in want.items():
            with self.subTest(name):
                pol = templates.load(name, home=self.home, cwd=self.home)
                self.assertIn(mach, pol.mach_register)
                self.assertEqual(pol.root, "allowlist")
                self.assertEqual(pol.backend, "auto")
                self.assertEqual(pol.net.mode, "full")
                self.assertTrue(pol.launch.command.startswith("/Applications/"))
                self.assertIn(os.path.join(self.home, "xdg/sb/apps"),
                              " ".join(pol.launch.args))
                self.assertIn("gpu", pol.seatbelt_features)
                self.assertTrue(any(r.path.startswith(pol.app_data) and r.mode == "rw" for r in pol.rules))
                self.assertEqual(explain.check_backend(pol, "seatbelt"), [
                    i for i in explain.check_backend(pol, "seatbelt") if i.code == "seccomp"])
        chrome = templates.load("chrome", home=self.home)
        self.assertEqual(chrome.launch.args[0], "--no-sandbox")
        self.assertIn("com.google.Chrome.", chrome.mach_register)
        ff = templates.load("firefox", home=self.home)
        self.assertEqual(ff.launch.args[:2], ("-no-remote", "-profile"))
        self.assertEqual(ff.launch.env["MOZ_DISABLE_CONTENT_SANDBOX"], "1")

    def run_cli(self, argv, **kw):
        env = {"HOME": self.home, "PATH": "/usr/bin:/bin", "TERM": "dumb", "PYTHONPATH": ROOT,
               "XDG_DATA_HOME": os.path.join(self.home, "xdg"),
               "XDG_CONFIG_HOME": os.path.join(self.home, "xdgc")}
        return subprocess.run([sys.executable, "-m", "sb", *argv], env=env, cwd=self.home,
                              capture_output=True, text=True, timeout=120, **kw)

    def test_dry_run_and_show_have_no_side_effects(self):
        r = self.run_cli(["run", "-t", "chrome", "--dry-run", "--", "--incognito"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("'/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'", r.stdout)
        self.assertIn("--no-sandbox", r.stdout)
        self.assertIn(f"--user-data-dir={self.home}/xdg/sb/apps/chrome", r.stdout)
        self.assertTrue(r.stdout.rstrip().endswith("--incognito"))   # trailing args appended
        self.assertIn('(global-name-prefix "com.google.Chrome.")', r.stdout)
        r2 = self.run_cli(["policy", "-t", "firefox", "--show", "seatbelt"])
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertIn("MOZ_DISABLE_CONTENT_SANDBOX=1", r2.stdout)
        self.assertIn("-no-remote", r2.stdout)
        self.assertEqual(os.listdir(self.home), [])   # nothing created: no app data, profiles or xdg dirs

    def test_policy_text_and_json(self):
        r = self.run_cli(["policy", "-t", "chrome"])
        self.assertIn("mach register: com.google.Chrome.", r.stdout)
        self.assertIn("launch:", r.stdout)
        import json
        j = json.loads(self.run_cli(["policy", "-t", "chrome", "--json"]).stdout)
        self.assertEqual(j["mach_register"], ["com.google.Chrome."])
        self.assertEqual(j["launch"]["args"][0], "--no-sandbox")

    def test_check_bwrap_errors(self):
        r = self.run_cli(["policy", "-t", "chrome", "--check", "--backend", "bwrap"])
        self.assertEqual(r.returncode, 1)
        self.assertIn("[mach]", r.stdout)

    def test_prepare_app_data_creates_0700(self):
        pol = templates.load("chrome", home=self.home)
        made = runner.prepare_app_data(pol)
        chrome = os.path.join(self.home, "xdg/sb/apps/chrome")
        self.assertIn(chrome, made)
        self.assertEqual(stat.S_IMODE(os.stat(chrome).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.stat(pol.app_data).st_mode), 0o700)
        self.assertEqual(runner.prepare_app_data(pol), [])   # idempotent

    def test_no_launch_flag_and_missing_command(self):
        r = self.run_cli(["run", "-t", "base"])
        self.assertEqual(r.returncode, 2)
        self.assertIn("no command given", r.stderr)
        r = self.run_cli(["run", "-t", "chrome", "--no-launch", "--dry-run", "--", "/bin/echo", "hi"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("--no-sandbox", r.stdout)
        self.assertIn("/bin/echo", r.stdout)


def _sandbox_ok() -> bool:
    return sys.platform == "darwin" and os.path.exists("/usr/bin/sandbox-exec")


REGISTER = textwrap.dedent("""
    import ctypes, sys
    libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
    libc.mach_task_self.restype = ctypes.c_uint
    port = ctypes.c_uint()
    libc.mach_port_allocate.argtypes = [ctypes.c_uint, ctypes.c_uint, ctypes.POINTER(ctypes.c_uint)]
    libc.mach_port_allocate(libc.mach_task_self(), 1, ctypes.byref(port))        # RECEIVE right
    libc.mach_port_insert_right.argtypes = [ctypes.c_uint] * 4
    libc.mach_port_insert_right(libc.mach_task_self(), port.value, port.value, 20)   # MAKE_SEND
    bp = ctypes.c_uint.in_dll(libc, "bootstrap_port").value
    libc.bootstrap_register.argtypes = [ctypes.c_uint, ctypes.c_char_p, ctypes.c_uint]
    print(libc.bootstrap_register(bp, sys.argv[1].encode(), port.value))
""")
BIND = textwrap.dedent("""
    import socket, sys
    s = socket.socket(socket.AF_UNIX)
    try:
        s.bind(sys.argv[1]); print("ok")
    except OSError as e:
        print("fail", e.errno)
""")


@unittest.skipUnless(_sandbox_ok(), "needs macOS sandbox-exec")
class RealSandbox(unittest.TestCase):
    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp(dir="/var/tmp", prefix="sbmach-"))
        self.addCleanup(shutil.rmtree, self.d, True)
        for n, src in (("reg.py", REGISTER), ("bind.py", BIND)):
            with open(os.path.join(self.d, n), "w") as f:
                f.write(src)

    def sbrun(self, tpl: dict, cmd):
        tpl = {"name": "real", "backend": "seatbelt", "root": "permissive",
               "workspace": {"path": self.d, "mode": "rw"}, **tpl}
        path = os.path.join(self.d, "t.toml")
        with open(path, "w") as f:
            f.write(tomlw.dumps(tpl))
        env = {"HOME": self.d, "PATH": "/usr/bin:/bin", "TERM": "dumb", "PYTHONPATH": ROOT,
               "XDG_DATA_HOME": os.path.join(self.d, "xdg")}
        return subprocess.run([sys.executable, "-m", "sb", "run", "-t", path, "--"] + cmd,
                              env=env, cwd=self.d, capture_output=True, text=True, timeout=120)

    def register(self, tpl, name):
        r = self.sbrun(tpl, ["/usr/bin/python3", os.path.join(self.d, "reg.py"), name])
        return r.stdout.strip() or r.stderr

    def test_mach_register_prefix_and_exact(self):
        tag = f"com.sbtest{os.getpid()}"
        self.assertEqual(self.register({}, f"{tag}.denied"), "1100")
        self.assertEqual(self.register({"mach_register": [f"{tag}."]}, f"{tag}.a"), "0")
        self.assertEqual(self.register({"mach_register": [f"{tag}."]}, f"{tag}x.a"), "1100")
        # exact name: only that one
        self.assertEqual(self.register({"mach_register": [f"{tag}.exact"]}, f"{tag}.exact"), "0")
        self.assertEqual(self.register({"mach_register": [f"{tag}.exact"]}, f"{tag}.exact2"), "1100")

    def test_unix_socket_bind(self):
        sock = os.path.join(self.d, "s.sock")
        cmd = ["/usr/bin/python3", os.path.join(self.d, "bind.py"), sock]
        self.assertTrue(self.sbrun({}, cmd).stdout.startswith("fail"))
        self.assertEqual(self.sbrun({"unix_socket_bind": [self.d]}, cmd).stdout.strip(), "ok")


if __name__ == "__main__":
    unittest.main()
