# Agent Seatbelt

Run one process tree in macOS Seatbelt, generate a Santa file access policy for all processes, or use both. Requires Python 3.11+ and macOS with `/usr/bin/sandbox-exec` for launches. No shell setup or package installation.

## First run

1. From a regular macOS Terminal in this directory, run `python3 smoke.py`. It creates a disposable workspace and tests child processes, read/write denials, a symlink, local sockets, TCP and a tmux pane if installed. If `sandbox_apply` fails, check that the terminal is outside another sandbox. Never treat a failed test as evidence of isolation.
2. Pick a specific project. Inspect the policy with `./belt -w ~/Projects/my-app profile`.
3. Run one command. Options for belt go **before** the action. Everything after `run --` goes to the command or agent.

```sh
./belt -w ~/Projects/my-app run -- /bin/sh
./belt -w ~/Projects/my-app -a claude run
./belt -w ~/Projects/my-app -c examples/codex.toml -c examples/mux.toml run
./belt -w ~/Projects/my-app -c examples/offline.toml run -- cargo test --offline
```

The current directory is the default workspace. Keep the launcher, Python installation, PATH and trusted TOML files outside agent-writable directories. No project configuration is loaded automatically. The runner uses exec, so exit codes and the terminal pass through. A launch failure never retries without Seatbelt.

## Everyday and restricted runs

Use `./belt -a codex run` or `./belt -a claude run` for everyday work. All six integrations below are **on by default for every command and its children**. Turn individual features off in TOML, or run with all six disabled and no personal grants.

```sh
./belt --no-user-config -c examples/restricted.toml -a codex run
```

| Feature | What it shares with the host |
| --- | --- |
| `keychain` | SecurityServer, securityd, CoreAuthentication, Keychain status metadata and the system check socket, plus security notifications. Apps can request credentials. [macOS may prompt](https://support.apple.com/en-gb/guide/mac-help/kychn002/26/mac/26). No raw user Keychain directory grant. |
| `git` | Read access to the entire nearest enclosing working tree, including sibling files and untracked secrets. Its `.git` stays writable, including the index, config and hooks. Discovery stops before your home directory. An external Git directory referenced by a worktree file needs an explicit `paths.write` grant. |
| `darwin_cache` | Read/write access to your shared Darwin cache and temp trees, discovered with `getconf DARWIN_USER_CACHE_DIR` and `getconf DARWIN_USER_TEMP_DIR`. This supports `xcrun_db-*` and exposes other apps’ temporary files to reads and changes. `TMPDIR` stays private. |
| `logging` | Mach lookups for logd, system logger, analyticsd and its message tracer, plus the syslog socket. |
| `notifications` | System, distributed and user notification services, HIServices, notification shared memory and CoreServices. Includes access to the LaunchServices map and modification endpoints, the quarantine resolver and read-only access to two LaunchServices preference files. Independent of logging and Keychain. |
| `clipboard` | Read and replace the system pasteboard through the pasteboard service and local client. Clipboard contents can include secrets. |

When you launch from a subdirectory, `features.git_write = true` also grants `file-write-data` across the enclosing repository. This allows edits to existing files. For creation, deletion and atomic replacements throughout the repo, select the repository root with `-w`. Explicit read-only and deny rules still take precedence.

Every profile allows lookup of `com.apple.FSEvents` for file watchers such as Node’s `fs.watch`. File access rules still apply.

The [restricted example](examples/restricted.toml) also turns off home listing and denies the workspace’s own `.git`. Network access is independent. Add `-c examples/offline.toml` before the action to block direct IP and temp execution too. Disabling a service leaves credentials already stored in agent state or supplied through environment variables available.

### Personal defaults

`run` and `profile` automatically load `~/.agent-seatbelt/config.toml` before explicit `-c` files. Use a regular file owned by you with mode 0600. For example, to grant read-only access to two local trees, use the following TOML.

```toml
[paths]
read = ["~/.agents", "~/dotfiles"]
```

Use `--no-user-config` to skip this file. Santa generation only uses explicit configuration files.

**Agent presets** select the outer sandbox for the entire process tree. Codex runs without its shared daemon using `--no-daemon --sandbox danger-full-access --ask-for-approval on-request`. This leaves approval requests available. It does **not** prompt for every command. Claude gets `--settings '{"sandbox":{"enabled":false}}'` with its permission settings left alone. Organization policy can override these options. Generic commands receive no flags. See [Codex permissions](https://developers.openai.com/codex/cli/reference/) and [Claude settings](https://code.claude.com/docs/en/settings).

## Policy model

| Resource | Default |
| --- | --- |
| Project | Read, write and execute, including hidden files, Git metadata and build outputs |
| Toolchains | Read and execute system paths, Homebrew, Xcode, mise installs, local bins and selected agent packages. See `SYSTEM` in [belt](belt) |
| Personal files | Denied by default, including other projects, Downloads, Documents, SSH, AWS, home Library and most dotfiles. Home metadata and selected directory names are visible by default |
| State | Writable `~/.agent-seatbelt/<agent>-<hash>` keyed by canonical workspace and optional scope |
| Temp and IPC | A fresh mode 0700 `/private/tmp/belt-…` per launch. Preview uses a different random name. Left for OS cleanup so detached processes can keep working |

Before launch, belt creates the state directories, including XDG directories, `CODEX_HOME` or `CLAUDE_CONFIG_DIR` for presets and build caches for Cargo, uv, pip, npm and Bun. Rustup toolchains are read-only. Install missing toolchains outside the sandbox. Claude uses `CLAUDE_CODE_TMPDIR` under this launch’s private temp root so its `claude-<uid>` directory stays isolated. Agent sign-in and cache warmup may be needed per project. The runner retains HOME, PATH, user, shell, locale and terminal variables. Add only required credentials to `run.env`. Every child can see them.

## Reuse a Codex login

```sh
./belt -w ~/Projects/my-app -a codex --copy-codex-auth run
```

This opt-in copies `~/.codex/auth.json` once into the selected workspace’s **persistent** Codex home with mode 0600. It leaves an existing copy alone so token refreshes survive. There is no sync back. A file-based login is required. Skip this flag for Keychain-only logins.

**Every command in that sandbox can read the copied credentials.** Use only trusted projects and configs. Omitting the flag later keeps the existing login. Use a separate `run.scope` for a fresh home. The original auth file receives no read grant.

## TOML reference

Repeat `-c` in order. Lists append, later scalar values replace earlier ones and `-a` overrides `run.agent`. Unknown fields and wrong types fail. Omit any section. This example shows defaults.

```toml
[run]
agent = "generic"       # generic, codex, claude
scope = ""              # use a distinct name per generic app for separate state
env = []                # e.g. ["ANTHROPIC_API_KEY"]
build = true            # redirect build caches
codex_home = false      # provide CODEX_HOME for a command such as Herdr

[codex]
copy_auth = false        # same as --copy-codex-auth when true
copy_config = false      # same as --copy-codex-config when true

[features]
keychain = true
git = true
git_write = false       # edit existing files across the enclosing repo
notifications = true
darwin_cache = true
logging = true
clipboard = true
launchservices = false  # allow AppKit registration for Herdr Core

[paths]
list_home = true         # home metadata and four exact directory listings
list = []                # extra directory names to enumerate, e.g. ["~/SDK"]
read = []               # read and execute, e.g. ["~/SDK", ".git/hooks"]
write = []              # read, write and execute, e.g. ["~/build-cache"]
deny = []               # e.g. [".env", "secrets"]

[ipc]
private = true          # bind and connect under this launch's TMPDIR
multiplexers = false    # set tmux and Herdr overrides
connect = []            # trusted external Unix socket filenames only

[network]
mode = "outbound"       # outbound, proxy, off
port = 8080             # local HTTP proxy when mode = "proxy"

[exec]
no_tmp = false

[santa]
audit = true
ssh = true
protect = []            # additional protected prefixes
read = []               # additional read-only prefixes
```

Seatbelt paths are literal files or directory trees. Use workspace-relative paths, `~/` or canonical absolute paths. Use `/private/tmp` for `/tmp`. No globs, shell expansion or `..`. Only the workspace is resolved automatically. Specify real targets for symlinks. Read-only rules override writes and denies override both. Explicit paths and the workspace grant access even inside otherwise private directories.

Metadata permits stat and existence checks for known paths under HOME. Directory enumeration also requires a data read on the directory. By default belt grants that on exactly `~`, `~/.config`, `~/Library` and `~/.local`. This reveals entry names, including hidden names. It grants no child file reads or recursive listing. Set `paths.list_home = false` to remove both defaults. Use `paths.list` for individual additional directories. These grants are independent of the workspace and toolchain rules.

## Diagnose a launch denial

In a regular macOS Terminal, try `./belt -a codex run -- --version` to check executable access, then `./belt -a codex run` to exercise interactive startup. The runner allows the inherited terminal device and keeps other terminal devices restricted.

If the error persists, run this immediately after the failure outside the sandbox. Check the operation and path before adding grants. Some startup probes are optional. Redact private paths before sharing logs.

```sh
/usr/bin/log show --last 2m --style compact --predicate 'eventMessage CONTAINS[c] "Sandbox:" AND eventMessage CONTAINS[c] "deny" AND eventMessage CONTAINS[c] "codex"'
```

## Herdr Core lab

Run `/path/to/agent-seatbelt/herdr-lab --single --machine` from your project
in a regular macOS Terminal. Both Herdr Core and Codex start in the directory
you invoked the launcher from. Use `-w DIR` or `--workspace DIR` to select
a different project. Relative paths resolve from your current directory.

Without `--single`, **both labs can edit the same project**. Each launch
creates separate Herdr Core servers, private sockets and fresh Codex homes
under `~/.agent-seatbelt/generic-<hash>/codex`. To isolate project edits,
launch separately from different worktrees. Existing cores keep their original
workspace and permissions. Use `herdr-lab list` to check the workspace.

Like belt, the launcher loads `~/.agent-seatbelt/config.toml` before the
Herdr profile. Use `--no-user-config` to skip your personal settings.
The standalone [Herdr profile](examples/herdr.toml) inherits Keychain, Git,
Darwin cache, logging, notifications, clipboard and home directory listings
from belt. It also enables LaunchServices and private multiplexer sockets.
Add future Herdr grants there. The launcher uses a lab-local `$XDG_CONFIG_HOME/git/config` for global Git settings.
Host Git identity, aliases and credential helpers are not imported.

Each server runs a terminal denial check before starting Codex. Use the
printed attach commands to inspect the sign-in screens. Ctrl+backslash
detaches. The lab copies credentials only if enabled by a flag or your configuration. It does not launch the GUI.

Use `./herdr-lab --copy-codex-auth --copy-codex-config` to seed both new
homes. Each flag works independently. The first copies `~/.codex/auth.json`
and the second copies `~/.codex/config.toml` verbatim. Neither follows a
source file symlink or overwrites an existing copy. Missing requested files
stop startup. Each lab stores its copies under `~/.agent-seatbelt` after
exit. Every process in that lab can read them. Review config for secrets,
hooks and external tools before copying it. Referenced files are not copied.
For a single networked Codex session, run
`./herdr-lab --single --online --copy-codex-auth`. Add
`--copy-codex-config` if needed. The Herdr profile currently inherits outbound IP access
including localhost. The online option explicitly selects this mode even if
the profile is later switched offline. Existing sessions retain their original policy.

| Command | Effect |
| --- | --- |
| `./herdr-lab list` | Show running sandboxed cores, newest first, including older lab launches. LIVE counts running terminals. |
| `./herdr-lab machine ID` | Register an existing core in the default host Herdr GUI. |
| `./herdr-lab attach ID` | Open the named Codex terminal. Detach with Ctrl+backslash. |
| `./herdr-lab stop ID` | Stop one server. With live terminals, type its ID to confirm. |
| `./herdr-lab stop-empty` | Stop cores with zero live terminals, skipping unknown status. |

For automatic registration, launch with `./herdr-lab --single --online --machine`.
The host adds `sandbox-<lowercase-id>` via `hc machine add --via` after the lab starts.
For example, `./herdr-lab machine OpEkkw-b` registers `sandbox-opekkw-b`.
Existing registrations for the same core keep their names.
New lab terminals get machine-local labels `herdr.space=herdr-lab` and
`herdr.tab=codex-a` or `herdr.tab=codex-b`. For an older lab, rerun
`./herdr-lab machine ID` to fill in missing labels on its named Codex
terminal without restarting it. This preserves existing space and tab IDs.
Herdr may create a new space or tab and enable keep when it adopts a pane. The GUI can
control every terminal on that core. The connection checks for the private
socket before running the command supplied by hc. Registration persists
after shutdown. Use `hc machine rm sandbox-<lowercase-id>` to forget a registration
without stopping the server. Substitute the actual name for an existing alias.

Use the full case-sensitive ID from the first column. Discovery checks the
running core's working directory, open state lock, sandbox status and private
socket. Stale files and stopped servers are omitted. Stopping a core leaves
its workspace and state, including copied credentials, on disk.

The example assumes the Herdr Core app bundle location in
`examples/herdr.toml`. It enables the LaunchServices daemon lookup for
AppKit registration for every process in the profile. A launchd startup
warning is expected when hc falls back to starting directly. The server
may exit with the launching app. Use a live socket only, since a host
client could otherwise start a replacement server outside Seatbelt.

## IPC and network

- **Subagents** inherit the profile and can use pipes and sockets under `$TMPDIR`. No general socket access to the workspace, shared temp directories or host session managers.
- **tmux and Herdr** start inside the sandbox. Try `./belt -c examples/mux.toml run -- tmux new-session` or `./belt -c examples/mux.toml run -- herdr`. A preset agent can also launch them. Each invocation sets a fresh `TMUX_TMPDIR` and [Herdr socket](https://github.com/herdrdev/herdr/blob/master/src/server/socket_paths.rs). Use clients from the same launch. New panes inherit the server's restrictions. An explicit tmux socket argument grants no extra kernel permissions.
- **Browser bridges** can use `ipc.connect = ["/private/tmp/my-bridge/actual.sock"]` for an existing trusted socket. Update this when the endpoint changes. This grants the bridge's capabilities to every child. Never add host tmux, Herdr, Docker or other shell-capable sockets. Browser discovery, native messaging registration and GUI automation are outside this runner.
- **IP** defaults to outbound connections including localhost. Only outbound mode adds access to network interface addresses and the macOS DNS resolver socket. Use `examples/proxy.toml` to limit direct outbound TCP to a local proxy port and set HTTP(S) proxy variables. Supply your own trusted proxy and configure filtering there. Use `network.mode = "off"` for no direct IP connections. Neither mode filters inherited descriptors or requests relayed by trusted services. Disk space queries are allowed in every mode.
- **Temp execution** in `examples/offline.toml` denies direct execution and executable mappings in private tmp, var/tmp and the Darwin user temp directory. This can break native extensions, build probes and projects located there. Interpreters can still read scripts. Keep builds in the workspace.

## Santa independently

1. Check `santactl status`. Santa's Endpoint Security extension and Full Disk Access must be working. Generate an **audit** profile for the current home directory, without sudo.

   ```sh
   ./belt -c examples/santa.toml mobileconfig > audit.mobileconfig
   plutil -lint audit.mobileconfig
   ```

2. Review the profile and deploy it through your macOS profile management workflow. For an existing Santa deployment, use `./belt -c examples/santa.toml santa > faa.plist` and merge the rules into your managed policy. Inline `FileAccessPolicy` takes priority over `FileAccessPolicyPlist`. Check for global overrides. Generation alone changes no system settings.
3. Review Santa events for SSH, Git, backups and credential tools. The example covers `~/.ssh`, `~/.aws`, `~/.gnupg` and `~/.netrc`. The more specific SSH config and top-level public key rules permit reads only. Santa expands globs periodically. A new public key can stay blocked until refresh. Use canonical paths and avoid overlapping custom rules.
4. After reviewing impact, generate the enforcing replacement with `./belt -c examples/santa.toml -c examples/enforce.toml mobileconfig > enforce.mobileconfig`. Deploy it in place of the audit profile. **No process exceptions** means even your own SSH client loses private key access. Reapply the audit profile to return to logging. Both profiles use the same identifier.

See Santa's [FAA matching and audit guidance](https://northpole.security/docs/santa/features/faa), [configuration keys](https://northpole.security/docs/santa/configuration/keys) and [profile deployment](https://northpole.security/docs/santa/deployment/profile-configuration).

## Verification and limits

`python3 -m unittest -v` checks launch arguments, config layering, policy generation and Santa output. On macOS it also compiles profiles with Apple's private Seatbelt compiler. Run `python3 smoke.py` separately for kernel enforcement. Seatbelt syntax and permitted services can change between macOS versions. Test your actual toolchain before trusting a new profile.

Processes in one launch share all grants. Separate workspaces and scopes isolate paths and caches, while shared writable files can influence later runs. Review project changes, especially hooks and scripts, before executing them outside the sandbox. Other unsandboxed processes running as your user can still access these files unless a separate policy such as Santa restricts them.
