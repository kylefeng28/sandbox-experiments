import ctypes
import os
import plistlib
import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

CLI = Path(__file__).resolve().with_name("belt")
belt = runpy.run_path(str(CLI))


class Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()
        self.root = self.home / 'Projects/hello "世界"'
        self.root.mkdir(parents=True)
        env = patch.dict(os.environ, HOME=str(self.home), SECRET="do not inherit")
        env.start()
        self.addCleanup(env.stop)

    def cli(self, *args, ok=True):
        result = subprocess.run(
            [CLI, "-w", self.root, *args], text=True, capture_output=True, check=False
        )
        self.assertEqual(result.returncode == 0, ok, result.stderr)
        return result.stdout

    def test_paths(self):
        first, second = self.home / "a", self.home / "b"
        first.write_text('[paths]\nread=["~/sdk"]\nwrite=["~/cache"]\n')
        second.write_text('[paths]\nread=["~/tools"]\ndeny=[".env"]')
        policy = self.cli("-c", first, "-c", second, "profile")
        for name in ["sdk", "tools", "cache"]:
            self.assertIn(f'(subpath "{self.home}/{name}")', policy)
        self.assertIn(r"hello \"世界\"/.env", policy.split("(deny file-read*")[-1])
        self.assertNotIn(f'(subpath "{self.root.parent}")', policy)
        self.assertNotIn(".ssh", policy)

    def test_invalid(self):
        file = self.home / "bad"
        for data in [
            "paths.writ = []",
            "paths.read = [1]",
            'paths.write = [".."]',
            'paths.read = ["a\\nb"]',
            "run.build = 1",
        ]:
            file.write_text(data)
            self.cli("-c", file, "profile", ok=False)

    def test_reject_broad_roots(self):
        for root in [self.home, self.root.parent, Path("/")]:
            self.cli("-w", root, "profile", ok=False)

    def test_layers(self):
        file = self.home / "override"
        file.write_text(
            'network.mode="off"\nrun.scope="my-app"\nipc.private=false\n'
            "features.logging=false\nfeatures.keychain=false"
        )
        config = belt["settings"]([CLI.parent / "examples/proxy.toml", file])
        policy = belt["profile"](config, self.root, self.home / "state", self.home / "tmp")
        self.assertNotIn("network-outbound", policy)
        self.assertNotIn("network-bind", policy)
        self.assertEqual(config["run"]["scope"], "my-app")

    def test_mac_services(self):
        defaults = self.cli("profile")
        restricted = self.cli("-c", CLI.parent / "examples/restricted.toml", "profile")
        for name in [
            "com.apple.securityd.xpc",
            "com.apple.CoreAuthentication.agent.libxpc",
            "systemkeychaincheck.socket",
            "com.apple.AppleDatabaseChanged",
            "/Library/Keychains/System.keychain",
            "se_SecurityMessages",
            "com.apple.pasteboard.1",
            "com.apple.CFPasteboardClient",
            "com.apple.logd",
            "com.apple.analyticsd.messagetracer",
        ]:
            self.assertIn(name, defaults)
            self.assertNotIn(name, restricted)
        self.assertNotIn('(subpath "/Library/Keychains")', defaults)
        self.assertNotIn("(allow mach-register)", defaults)
        for kind in ("CACHE", "TEMP"):
            path = belt["darwin_dir"](kind)
            self.assertIn(f'(subpath "{path}")', defaults)
            self.assertNotIn(f'(subpath "{path.parent}")', defaults)
            self.assertNotIn(f'(subpath "{path}")', restricted)

    def test_git_discovery(self):
        outer = self.home / ".git"
        repo = self.root.parent / ".git"
        outer.mkdir()
        repo.mkdir()
        nested = self.root / "src/lib"
        nested.mkdir(parents=True)
        policy = self.cli("-w", nested, "profile")
        self.assertIn(f'(subpath "{repo}")', policy)
        self.assertNotIn(f'(subpath "{outer}")', policy)
        grant = f'(subpath "{repo.parent}")'
        self.assertIn(
            f"(allow file-read-data file-read-metadata file-test-existence\n  {grant})", policy
        )
        self.assertEqual(policy.count(grant), 1)
        override = self.home / "git.toml"
        override.write_text("features.git_write=true")
        writable = self.cli("-w", nested, "-c", override, "profile")
        self.assertIn(f"(allow file-write-data\n  {grant})", writable)
        policy = self.cli("-c", CLI.parent / "examples/restricted.toml", "profile")
        self.assertNotIn(f'(subpath "{repo}")', policy)
        self.assertNotIn(grant, policy)
        self.assertIn('/.git"', policy.split("(deny file-read*")[-1])
        (self.root / ".git").symlink_to(outer)
        self.assertIsNone(belt["nearest_git"](nested))

    def test_home_git_does_not_expand_workspace(self):
        (self.home / ".git").mkdir()
        self.assertIsNone(belt["nearest_git"](self.root))

    def test_notifications_and_file_events(self):
        override = self.home / "notifications.toml"
        override.write_text("features.notifications=false")
        disabled = self.cli("-c", override, "profile")
        override.write_text("features.logging=false\nfeatures.keychain=false")
        enabled = self.cli("-c", override, "profile")
        defaults = self.cli("profile")
        restricted = self.cli("-c", CLI.parent / "examples/restricted.toml", "profile")
        prefs = self.home / "Library/Preferences/com.apple.LaunchServices"
        grants = [
            '(global-name "com.apple.system.notification_center")',
            '(global-name "com.apple.distributed_notifications@Uv3")',
            '(global-name "com.apple.distributed_notifications@1v3")',
            '(global-name "com.apple.usernoted.daemon_client")',
            '(global-name "com.apple.usernotifications.usernotificationservice")',
            '(global-name "com.apple.CoreServices.coreservicesd")',
            '(global-name "com.apple.lsd.mapdb")',
            '(global-name "com.apple.lsd.modifydb")',
            '(global-name "com.apple.coreservices.quarantine-resolver")',
            '(allow mach-lookup (xpc-service-name "com.apple.hiservices-xpcservice"))',
            '(allow ipc-posix-shm-read-data (ipc-posix-name "apple.shm.notification_center"))',
            f'(allow file-read* (literal "{prefs}/com.apple.LaunchServices.plist"))',
            f'(allow file-read* (literal "{prefs}/com.apple.launchservices.secure.plist"))',
        ]
        for grant in grants:
            self.assertIn(grant, defaults)
            self.assertIn(grant, enabled)
            self.assertNotIn(grant, disabled)
            self.assertNotIn(grant, restricted)
        self.assertNotIn(f'(subpath "{prefs}")', defaults)
        for policy in (enabled, disabled, restricted):
            self.assertIn('(global-name "com.apple.FSEvents")', policy)

    def test_user_config(self):
        user = self.home / ".agent-seatbelt/config.toml"
        user.parent.mkdir(mode=0o700)
        user.write_text('paths.read=["~/.agents","~/dotfiles"]\nfeatures.clipboard=false')
        extra = self.home / "app.toml"
        extra.write_text('paths.read=["~/sdk"]\nfeatures.clipboard=true')
        policy = self.cli("-c", extra, "profile")
        for path in (".agents", "dotfiles", "sdk"):
            self.assertIn(f'(subpath "{self.home}/{path}")', policy)
        self.assertIn("com.apple.pasteboard.1", policy)
        self.assertNotIn("com.apple.pasteboard.1", self.cli("profile"))
        self.assertNotIn("/dotfiles", self.cli("--no-user-config", "profile"))
        user.chmod(0o666)
        self.cli("profile", ok=False)
        self.cli("santa")

    def test_launch(self):
        for agent, flag in [("codex", "on-request"), ("claude", "--settings")]:
            with (
                patch.object(sys, "argv", ["belt", "-a", agent, "run", "--", "a b"]),
                patch("os.chdir"),
                patch("os.execve") as execute,
            ):
                belt["main"]()
                binary, argv, env = execute.call_args.args
                self.assertEqual(binary, "/usr/bin/sandbox-exec")
                self.assertEqual(argv[3], agent)
                self.assertIn(flag, argv)
                self.assertEqual(argv[-1], "a b")
                self.assertNotIn("SECRET", env)
                tmp = Path(env["TMPDIR"])
                self.addCleanup(tmp.rmdir)
                self.assertTrue(tmp.is_dir())
                for key in ("XDG_CACHE_HOME", "XDG_CONFIG_HOME", "CARGO_HOME", "UV_CACHE_DIR"):
                    self.assertTrue(Path(env[key]).is_dir())
                if agent == "codex":
                    self.assertIn("--no-daemon", argv)
                    self.assertTrue(Path(env["CODEX_HOME"]).is_dir())
                else:
                    self.assertTrue(Path(env["CLAUDE_CONFIG_DIR"]).is_dir())
                    self.assertEqual(Path(env["CLAUDE_CODE_TMPDIR"]), tmp)

    def test_auth_opt_in(self):
        config = belt["settings"]([])
        config["run"]["agent"] = "codex"
        state = self.home / "store/job"
        source = self.home / ".codex/auth.json"
        source.parent.mkdir()
        source.write_bytes(b"fixture")
        dest = state / "codex/auth.json"
        belt["prepare_state"](config, state)
        self.assertFalse(dest.exists())
        config["codex"]["copy_auth"] = True
        belt["prepare_state"](config, state)
        self.assertEqual(dest.read_bytes(), b"fixture")
        self.assertEqual(dest.stat().st_mode & 0o777, 0o600)
        dest.write_bytes(b"refreshed")
        belt["prepare_state"](config, state)
        self.assertEqual(dest.read_bytes(), b"refreshed")
        self.assertEqual(source.read_bytes(), b"fixture")

    def test_herdr_codex_files(self):
        source = self.home / ".codex"
        source.mkdir()
        for name in ("auth.json", "config.toml"):
            (source / name).write_text(name)
        for auth in (True, False):
            for settings in (True, False):
                config = belt["settings"]([CLI.parent / "examples/herdr.toml"])
                config["codex"].update(copy_auth=auth, copy_config=settings)
                state = self.home / "store" / f"lab-{auth}-{settings}"
                belt["prepare_state"](config, state)
                env = belt["environment"](config, state, self.home / "tmp")
                dest = Path(env["CODEX_HOME"])
                self.assertEqual(dest, state / "codex")
                for name, enabled in [("auth.json", auth), ("config.toml", settings)]:
                    file = dest / name
                    self.assertEqual(file.exists(), enabled)
                    if enabled:
                        self.assertEqual(file.read_text(), name)
                        self.assertEqual(file.stat().st_mode & 0o777, 0o600)

    def test_unsafe_state(self):
        config = belt["settings"]([])
        config["run"]["agent"] = "codex"
        config["codex"]["copy_auth"] = True
        state = self.home / "store/job"
        state.parent.mkdir(mode=0o700)
        state.mkdir()
        (state / "codex").symlink_to(self.root)
        with self.assertRaisesRegex(ValueError, "unsafe state"):
            belt["prepare_state"](config, state)
        (self.root / "auth.json").symlink_to(self.home / "elsewhere")
        with self.assertRaisesRegex(ValueError, r"auth\.json symlink"):
            belt["seed_codex_file"](self.root, "auth.json")

    def test_home_listing(self):
        policy = self.cli("profile")
        for name in [".", ".config", "Library", ".local"]:
            self.assertIn(f'(vnode-type DIRECTORY) (literal "{self.home / name}")', policy)
        self.assertNotIn(f'(literal "{self.home}/Documents")', policy)
        file = self.home / "config"
        file.write_text('paths.list_home=false\npaths.list=["~/tools"]')
        policy = self.cli("-c", file, "profile")
        self.assertNotIn(f'(subpath "{self.home}")', policy)
        self.assertIn(f'(vnode-type DIRECTORY) (literal "{self.home}/tools")', policy)

    def test_resolver_access(self):
        for mode in ("outbound", "off", "proxy"):
            with self.subTest(mode=mode):
                config = belt["settings"]([])
                config["network"]["mode"] = mode
                policy = belt["profile"](config, self.root, self.home / "state", self.home / "tmp")
                self.assertIn('(allow system-info (info-type "vfs.disk-space"))', policy)
                self.assertEqual("net.link.addr" in policy, mode == "outbound")
                self.assertEqual("mDNSResponder" in policy, mode == "outbound")
                if mode == "outbound":
                    self.assertIn(
                        '(allow network-outbound (literal "/private/var/run/mDNSResponder"))',
                        policy,
                    )
                self.assertNotIn('(subpath "/private/var/run")', policy)

    def test_herdr_lab(self):
        examples = CLI.parent / "examples"
        service = "com.apple.coreservices.launchservicesd"
        self.assertNotIn(service, self.cli("--no-user-config", "profile"))
        profile = examples / "herdr.toml"
        config = belt["settings"]([profile])
        defaults = belt["settings"]([])
        self.assertEqual(config["features"], defaults["features"] | {"launchservices": True})
        self.assertTrue(config["paths"]["list_home"])
        self.assertTrue(config["ipc"]["multiplexers"])
        policy = self.cli("--no-user-config", "-c", profile, "profile")
        self.assertIn("com.apple.securityd.xpc", policy)
        self.assertIn("com.apple.pasteboard.1", policy)
        self.assertIn('(remote ip', self.cli("--no-user-config", "-c", profile,
                                            "-c", examples / "online.toml", "profile"))
        self.assertIn(service, policy)
        self.assertNotIn("com.apple.windowserver.active", policy)
        self.assertEqual("(remote ip" in policy, config["network"]["mode"] == "outbound")
        offline = self.cli("--no-user-config", "-c", profile, "-c", examples / "offline.toml", "profile")
        self.assertNotIn("(remote ip", offline)
        self.assertIn("Herdr Core.app", policy)

    def test_ipc(self):
        config = belt["settings"](
            [CLI.parent / "examples/mux.toml", CLI.parent / "examples/proxy.toml"]
        )
        tmp = self.home / "tmp"
        config["ipc"]["connect"] = ["/private/tmp/bridge.sock"]
        policy = belt["profile"](config, self.root, self.home / "state", tmp)
        env = belt["environment"](config, self.home / "state", tmp)
        self.assertIn('(remote tcp "localhost:8080")', policy)
        self.assertNotIn("(remote ip", policy)
        self.assertIn('(remote unix-socket (literal "/private/tmp/bridge.sock"))', policy)
        self.assertNotIn('(subpath "/private/tmp")', policy)
        self.assertEqual(env["HC_SOCKET"], str(tmp / "hc.sock"))
        self.assertEqual(env["TMUX_TMPDIR"], str(tmp))
        self.assertEqual(env["HERDR_SOCKET_PATH"], str(tmp / "herdr.sock"))
        self.assertEqual(env["HTTPS_PROXY"], "http://127.0.0.1:8080")

    def test_santa(self):
        examples = CLI.parent / "examples"

        def rules(*args):
            return plistlib.loads(self.cli("-c", examples / "santa.toml", *args, "santa").encode())[
                "WatchItems"
            ]

        self.assertTrue(rules()["Private"]["Options"]["AuditOnly"])
        items = rules("-c", examples / "enforce.toml")
        for rule in items.values():
            self.assertFalse(rule["Options"]["AuditOnly"])
            self.assertEqual(rule["Processes"], [])
        self.assertFalse(items["Private"]["Options"]["AllowReadAccess"])
        for name in [".ssh", ".aws", ".netrc", ".gnupg"]:
            self.assertIn(
                {"Path": str(self.home / name), "IsPrefix": True}, items["Private"]["Paths"]
            )
        self.assertTrue(items["ReadOnly"]["Options"]["AllowReadAccess"])
        self.assertEqual(
            items["ReadOnly"]["Paths"],
            [
                {"Path": str(self.home / ".ssh" / name), "IsPrefix": False}
                for name in ["config", "*.pub"]
            ],
        )

    def test_santa_conflict(self):
        file = self.home / "policy"
        file.write_text('santa.read = ["~/.ssh"]')
        self.cli("-c", file, "santa", ok=False)

    def test_mobileconfig(self):
        profile = plistlib.loads(self.cli("mobileconfig").encode())
        self.assertEqual(profile["PayloadScope"], "System")
        (payload,) = profile["PayloadContent"]
        self.assertEqual(payload["PayloadType"], "com.northpolesec.santa")
        self.assertEqual(payload["FileAccessPolicy"], plistlib.loads(self.cli("santa").encode()))

    @unittest.skipUnless(sys.platform == "darwin", "macOS compiler")
    def test_compile(self):
        lib = ctypes.CDLL("/usr/lib/libsandbox.dylib")
        lib.sandbox_compile_string.restype = ctypes.c_void_p
        error = ctypes.c_char_p()
        for file in [None, *(CLI.parent / "examples").glob("*.toml")]:
            args = ["-c", file] if file else []
            policy = self.cli(*args, "profile")
            compiled = lib.sandbox_compile_string(policy.encode(), None, ctypes.byref(error))
            self.assertTrue(compiled, error.value)
            lib.sandbox_free_profile(ctypes.c_void_p(compiled))
