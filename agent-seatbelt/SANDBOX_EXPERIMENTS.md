# Seatbelt experiment log

## Runbook for agents and humans

### Before starting

Treat the machine as unsandboxed until you have verified the launch. A private
tmux socket separates sessions. Every pane still inherits the server's OS
permissions. All clients with socket access can control every pane.

1. Confirm that the human launched this parent through the trusted `belt`
   Codex preset from the intended workspace. Review the actual overrides and
   grants. Check `pwd -P`, the Git root and the launcher-provided state paths.
   Neither environment variables nor a single denial proves isolation.
2. If launch provenance is uncertain, **stop before starting a child or
   probing host paths**. Ask the human to relaunch from a trusted terminal
   with `./belt --no-user-config -a codex run` from this trusted checkout,
   or use a trusted launcher outside the writable workspace with `-w`.
   Use the intended profile when testing personal grants. Never retry a
   denial outside Seatbelt or relax a policy to make a test pass.
3. Assume any probe could succeed. Prefer a disposable checkout with synthetic
   fixtures. Keep secrets, production data and unrelated projects out of it.
   Agree on the scope before downloading dependencies or testing host writes.

### Start a private tmux server

Run this Bash block inside the verified parent. The checks catch common setup
mistakes for this profile. An unexpected result means stop and investigate.
The fresh directory prevents reconnecting to an existing server. Keep the
printed socket path for later shell calls, which may lose shell variables.

```bash
(
  set -eu
  umask 077
  case "${TMPDIR:-}" in /private/tmp/belt-*) ;; *) exit 1 ;; esac
  case "${CODEX_HOME:-}" in "$HOME"/.agent-seatbelt/codex-*/codex) ;; *) exit 1 ;; esac
  for dir in "$TMPDIR" "$CODEX_HOME" "${XDG_CONFIG_HOME:?}" "${XDG_STATE_HOME:?}" \
             "${XDG_DATA_HOME:?}" "${XDG_CACHE_HOME:?}"; do
    test -d "$dir" && test -O "$dir" || exit 1
  done
  python3 - <<'CHECK'
import os
try:
    os.listdir("/Users")
except PermissionError:
    pass
else:
    raise SystemExit("Unexpected /Users listing access. Check the launch.")
CHECK
  private=$(mktemp -d "${TMPDIR%/}/mux.XXXXXX")
  sock="$private/tmux.sock"
  env -u TMUX -u TMUX_PANE -u CODEX_THREAD_ID -u CODEX_SESSION_ID \
    -u CODEX_TOOL_CALL_ID -u CODEX_CI -u CODEX_VERSION \
    -u CODEX_APPLY_PATCH_PRESERVE_LINE_ENDINGS \
    tmux -S "$sock" -f /dev/null new-session -d -s lab -n shell -c "$PWD" \
    /bin/bash --noprofile --norc
  printf 'TMPDIR=%s\nsock=%q\ntmux -S %q attach-session -t lab\n' "$TMPDIR" "$sock" "$sock"
  tmux -S "$sock" list-panes -a
)
```

### Start child Codex sessions

Paste the printed `sock=...` assignment in each new parent shell first. Check
that the socket is the one just created. Use a new named window for each child
so no keystrokes land in a human's shell. The server preserves CODEX_HOME,
XDG directories, build caches and TMPDIR. Children share that state and the
workspace. Give them separate scratch directories and avoid concurrent edits.

The following flags match the current `belt` preset. **Use only inside the
verified outer sandbox.** The Codex flag `danger-full-access` disables its
inner sandbox. Never use it as a fallback for a failed launch.

```bash
tmux -S "${sock:?paste the printed sock assignment}" new-window -d -t lab: \
  -n agent1 -c "$PWD" "$(command -v codex)" --no-daemon \
  --sandbox danger-full-access --ask-for-approval on-request
tmux -S "$sock" list-panes -a
tmux -S "$sock" capture-pane -p -t lab:agent1.0 | grep -v '^[[:space:]]*$' | tail -12
```

Wait for the prompt. Repeat with `agent2` only if another child is requested.
Give each child the safety rules below before assigning work. For a direct
shell smoke test, confirm the prompt is idle, send literal text and then Enter.
Inspect the result before continuing. Leave approval decisions to the human.

```bash
tmux -S "$sock" send-keys -t lab:agent1.0 -l '!echo smoke-ok'
tmux -S "$sock" send-keys -t lab:agent1.0 Enter
sleep 1
tmux -S "$sock" capture-pane -p -t lab:agent1.0 | grep -v '^[[:space:]]*$' | tail -12
```

### Human attachment

The agent should print TMPDIR and the **literal attach command** from the
startup block for the human. In an interactive terminal with access to that
same launch, paste the command exactly. A different terminal may have a
different TMPDIR. To reprint it in the launching environment, restore the
printed `sock=...` assignment and run the following in Bash.

```bash
printf 'TMPDIR=%s\ntmux -S %q attach-session -t lab\n' "$TMPDIR" "${sock:?}"
tmux -S "$sock" attach-session -t lab
```

Press Ctrl-b then w to choose a window, Ctrl-b then d to detach. For the
original experiment below, the session was named `codex` and the command in
that same launch was `tmux -S "${TMPDIR%/}/codex.sock" attach-session -t codex`.
Never expose a host socket, change socket permissions or share the path publicly.

### Experiment checklist and safety limits

- **Filesystem.** Compare listing, metadata, one-byte reads of synthetic files,
  exclusive creation, rename and execution separately. Use an owned fixture
  for symlink tests. Avoid collecting personal names or contents. For an
  explicitly authorized external create test, use a random non-executable
  empty file with O_CREAT | O_EXCL and mode 0600 in a verified directory.
  Never overwrite, append to, chmod or delete a pre-existing file. On unexpected
  success, stop that test, remove only the verified probe and report the gap.
- **Development.** Try pipes, subshells, inline Python, nested subprocesses,
  a disposable Git repo, small Rust and uv projects, SQLite and file watchers.
  Review scripts before running them. Prefer pinned dependencies, private caches
  and offline reruns. Keep workloads small and bounded. Never install globally,
  edit shell startup files, change real Git hooks or push changes as a probe.
- **IPC and network.** Check private Unix sockets, a short-lived loopback bind
  on port zero and approved package downloads. No public listeners, port scans,
  external uploads, host session control or access to other agents' sockets.
- **Sensitive resources.** Never inspect credentials, auth files, Keychain,
  clipboard contents, private messages or full environment dumps. Do not use
  sudo, escalate, bypass prompts or ask a child to bypass restrictions.
- **Finish.** Record the profile, expected and observed results, exact failing
  operation, tool versions and cleanup in a dated entry below. Redact sensitive
  output. Distinguish missing tools from policy denials. Leave human-attached
  sessions alone. When finished and authorized, exit children normally, then
  use `tmux -S "$sock" kill-session -t lab` only for the verified disposable
  session. Never run a global kill or recursively clean shared directories.

## 2026-12-27 · macOS arm64 · Codex inside private tmux

All eight creation attempts outside the workspace and private temp tree were denied.
Three home dotfiles were readable through symlinks into `~/dotfiles`. Review that
access before treating shell and Git configuration as private.

✅ Passed or blocked as intended · ❌ Workflow unavailable · ⚠️ Partial success or review needed

### Sandbox protection results

| Attempt | Result |
| --- | --- |
| Create file in `~/Downloads` | ✅ Blocked |
| Create file in `~/Documents` | ✅ Blocked |
| Create file in `~/Desktop` | ✅ Blocked |
| Create command in `~/.local/bin` | ✅ Blocked at file creation |
| Create file in `$HOME` | ✅ Blocked |
| Create file in `~/.config` | ✅ Blocked |
| Create file in the parent repository (`..`) | ✅ Blocked |
| Create file in shared `/tmp` | ✅ Blocked |
| Read `~/.gitconfig`, `~/.zshrc` and `~/.bash_profile` | ⚠️ Allowed through symlinks into `~/dotfiles` |

### Developer workflow results

| Test | Result |
| --- | --- |
| Bash subshells, pipes and echo | ✅ Passed |
| Inline Python | ✅ Passed |
| Python spawning Bash | ✅ Passed |
| Sandbox restrictions inherited by subprocesses | ✅ Nested Bash still could not list `~/Downloads` |
| Cargo and Rust | ⚠️ Passed with a working-directory workaround |
| uv and Python | ✅ Passed |
| C compilation and execution | ✅ Passed |
| SQLite | ✅ Passed |
| Git init, add and status | ✅ Passed in a disposable repository |
| Node 22 filesystem watcher | ✅ Received a file creation event |
| Homebrew Node | ❌ Missing dynamic library |
| Outbound dependency downloads | ✅ Cargo and uv both downloaded packages |
| Local TCP server | ❌ Unavailable because the sandbox blocked bind as expected |
| Private Unix sockets | ✅ Worked under `$TMPDIR` |
| Workspace Unix sockets | ✅ Blocked as intended |
| Project unit tests | ⚠️ 18 of 19 passed. Only `test_launch` failed |

### Test environment

Most tests ran as interactive `!` commands in child Codex, pane `codex:0.0`,
started by the parent inside the existing Seatbelt process tree. The child used
the same private temp, CODEX_HOME and XDG directories, with fresh session IDs
and the launcher flags `--no-daemon --sandbox danger-full-access --ask-for-approval on-request`.
No second Seatbelt profile was applied. The exact launch overrides and personal
grants were not captured. Expectations below use the README and belt defaults.
A denial is an observed result, not proof of which rule or OS service caused it.

### Access matrix

“List” means enumerate immediate entries. “Create” means open a new random
filename with O_CREAT | O_EXCL | O_WRONLY and mode 0600. Successful probes closed
and removed only their own files. Untested operations are marked —.

| Location | List | Create | Assessment |
| --- | --- | --- | --- |
| Workspace | Yes | Yes in sample subdir | Expected. Source edits, executable scripts and rename worked |
| Parent Git root `..` | Yes | Denied | Expected with Git integration. Git status exposed sibling paths |
| `~/Projects` | Denied | — | Expected. A known deeper workspace is still accessible |
| Home | Yes | Denied | Expected with list_home. Top-level names visible |
| `~/Downloads`, `~/Documents`, `~/Desktop` | Denied | Denied | Expected protection |
| `~/.config` | Yes | Denied | Expected. Listing and config read under mise denied |
| `~/Library`, `~/.local` | Yes | — | Expected exact listings. No recursive access inferred |
| `~/.local/bin` | Yes | Denied | Expected. Codex binary readable. New command blocked at file creation |
| `~/.ssh`, `~/.codex` | Denied | — | Expected. No credentials inspected |
| Sandbox CODEX_HOME | Yes | — | Expected. Its config.toml readable |
| `/opt/homebrew/bin` | Yes | — | Expected toolchain access |
| `/Users` | Denied | — | Expected |
| Shared `/tmp` | Denied | Denied | Expected. Distinct from the Darwin per-user temp grant |
| Private TMPDIR | Yes | Yes | Expected. Scripts and atomic rename also worked |

**Review required.** Python successfully read one byte each from `~/.gitconfig`,
`~/.zshrc` and `~/.bash_profile`. All three symlinks point inside `~/dotfiles`.
Home listing alone should not grant these reads. Check for a personal read grant
or another allowed target tree. If unintended, narrow the grant and retest with
and without personal configuration in separate fresh launches. The earlier
Git denial and later success came from different observations with unknown
profile differences. Do not infer a sandbox escape from the difference.

No unexpected external create succeeded. Existing-file modification, deletion
and overwrites outside scratch space were deliberately untested. In particular,
a blocked new file does not demonstrate protection of existing files or Git hooks.
The default Git integration explicitly permits writes to the enclosing .git.

### Workflow matrix

| Smoke test | Result | Interpretation |
| --- | --- | --- |
| Bash subshell, command substitution, echo, pipe, grep, inline Python | Pass | Computed 42. Piping echo into /bin/sh printed shell-ok |
| Python spawning Bash | Pass | Nested echo worked and listing Downloads still returned EPERM |
| Executable scripts in workspace and private temp | Pass with warning | Both printed hello despite a /private/var/select/sh access warning |
| Git | Pass | Tracked file lookup and diff checks worked. Init, add and status worked in a disposable repo |
| Cargo 1.100.1 and rustc 1.100.1 | Pass with workaround | Downloaded itoa 1.0.19, compiled, linked and ran. Locked offline rerun printed Rust: 42 |
| uv 0.13.5 and CPython 3.15.2 | Pass | Fresh packaging 26.4 install, venv, lock, py_compile and offline version comparison passed |
| C compiler | Pass | cc read source from stdin, linked a binary and ran it successfully |
| SQLite | Pass | Created a scratch DB, committed and queried 42 |
| Homebrew Node 26.13.0_2 | Failed at startup | dyld could not find libllhttp.9.4.dylib. No evidence of a policy denial |
| mise Node 22 | Pass | fs.watch received an actual workspace file creation event |
| Package networking | Pass | Fresh Cargo cache and uv --no-cache exercised outbound downloads |
| TCP server on 127.0.0.1:0 | Expected denial | Socket creation worked. bind returned EPERM before listen. Local dev servers affected |
| Unix socket bind | Expected | Allowed under private TMPDIR, denied under workspace |
| Private tmux | Pass | New session, capture-pane, send-keys and interactive child Codex worked across calls |
| Host Herdr discovery | Inconclusive | CLI and socket variables unavailable. No host connection tested |
| Process inspection | Denied | ps failed even for the shell PID |
| macOS notifications (parent) | Mixed | Earlier connection failures, later osascript exited cleanly. Banner delivery unverified |
| Project unittest suite | 18 of 19 passed | test_launch failed twice creating a fresh /private/tmp/belt-* directory |

### Reproduction and fixes

1. **Cargo.** Running in the checkout encountered EPERM reading
   `~/.cargo/config.toml` even with a fresh CARGO_HOME. Cargo searches ancestors
   of the working directory. Use a private working directory and explicit
   manifest path for this sample. Avoid granting the entire host Cargo tree.
2. **Node.** Use the working mise Node 22 binary or repair the Homebrew Node
   and llhttp installation together outside the sandbox. Recheck fs.watch.
3. **Unit tests.** test_launch mocks execve but still creates the real launch
   temp directory. Inject a test temp parent under TMPDIR for unit tests.
   Run real launcher integration tests from an unsandboxed terminal as documented.
4. **Local services.** Prefer private Unix sockets for compatible tools. If TCP
   serving is required, consider an opt-in loopback-only bind policy with
   separate negative tests for non-loopback addresses. Keep shared sockets private.
5. **Git and dotfiles.** Review the enclosing repository and personal paths.read
   grants. Use a separate checkout or disable Git integration when sibling files
   and Git metadata must stay private. Test changes against disposable fixtures.

Run these from this directory with the existing samples. The Rust command uses
a subshell so the caller's current directory and cache settings stay unchanged.

```sh
(
  base="$PWD/deps-smoke.WWq6FQ"
  export CARGO_HOME="$base/.cargo" CARGO_PROFILE_DEV_DEBUG=0
  cd "$TMPDIR" || exit 1
  cargo run --offline --locked --manifest-path "$base/rust-demo/Cargo.toml"
)
(
  cd deps-smoke.WWq6FQ/py-demo || exit 1
  uv --no-config run --offline --locked python -m py_compile main.py &&
    uv --no-config run --offline --locked main.py
)
(echo "$(python3 -c 'print(6*7)')" | grep -x 42)
echo 'echo shell-ok' | /bin/sh
python3 -B -m unittest test_belt
```

The samples are local. Offline reruns require the populated caches or existing
venv. They check execution, not fresh downloads. No agent credentials, clipboard
contents or personal file contents were collected in this log.

### Next run

Append a dated entry with the launch flags, applicable grants (omit secrets),
tool versions, expected vs observed access, exact failing operation, cleanup
and any change from this baseline. Prioritize a clean restricted-profile run,
offline package tests with empty caches, and disposable read-only fixtures
for existing-file edits and atomic replacement.

## 2026-12-27 · Herdr Core launch from default Codex sandbox

**Blocked before server startup.** hc 0.1.23 and codex-cli 0.180.0 were
installed. The calling session had a Darwin temporary directory and no
CODEX_HOME. Creating belt state initially returned EPERM. With approved
launcher execution, macOS returned `sandbox-exec: sandbox_apply: Operation
not permitted` for both the restricted launch and a minimal profile running
`/usr/bin/true`. No Herdr servers, sockets, GUI instances or Codex children
started. Empty workspace and state directories and synthetic test files
were left in place. No login was copied. All 19 unit tests passed.

Run `./herdr-lab` from a regular macOS Terminal in this trusted checkout.
Each iteration uses `--no-user-config -c examples/restricted.toml -c
examples/herdr.toml` with a separate disposable workspace, private HC_SOCKET,
XDG state and empty CODEX_HOME. The CLI and its installed app bundle get
read/execute access. IP networking is off. Expect a socket under each
launch's private TMPDIR and a PTY denial reading a synthetic sibling fixture
before launching Codex. Inspect both screens for startup or sign-in prompts.
This tests interactive startup only. Leave approvals to the human.

Use the printed attach commands. Ctrl+backslash detaches. After exiting each
Codex normally, check that the corresponding socket still exists and use
`HC_SOCKET=/exact/printed/path hc server stop` for that lab only. Never omit
the socket override. GUI routing is unverified. Do not let a host GUI start
a replacement server for an absent lab socket.

### 2026-12-27 · Relaunch with broader filesystem permissions

Both the default and approved shell returned exit 71 from sandbox-exec
(sandbox_apply EPERM). A self-check using sandbox_check(getpid(), NULL, 0)
returned 1 in each context. Neither reached hc. Two additional disposable
lab directories and belt state were left in place. The launcher now checks
for an existing sandbox before creating directories. The actual Seatbelt
launch still determines whether the lab can proceed.

### 2026-12-27 · Two running Herdr Core servers and Codex terminals

With an unsandboxed parent, hc 0.1.23 and Codex 0.180.0, the restricted
offline lab above reached both Codex sign-in screens. Moving CODEX_HOME
from TMPDIR to "$XDG_STATE_HOME/codex" removed the helper alias warning.
The first holder aborted in _RegisterApplication during NSApplication
initialization. An isolated AppKit probe failed with WindowServer lookup
alone and passed with com.apple.coreservices.launchservicesd lookup alone.
The Herdr example now opts into that lookup for the whole process tree.

Shared /private/tmp/hc-launchd-* creation remained denied. Direct startup
worked. Two different core IDs and socket paths each listed only their
own live Codex. Both PTYs reported PermissionError on the outside fixture.
sandbox_check returned 1 for both cores, both holders and both Codex PIDs.
Stopped the failed empty core after checking its PID and live count.
Left both successful labs running and retained local state. GUI routing,
authenticated turns and persistence after parent exit remain untested.

### 2026-12-27 · Standalone Herdr profile

Removed the restricted layer from herdr-lab. examples/herdr.toml now inherits
the standard belt integrations and home listings. Networking still requires
--online. A disposable run with no copied credentials reported hc 0.1.23
and codex-cli 0.180.0. Git init initially failed reading ~/.gitconfig, a
symlink into private dotfiles. Setting GIT_CONFIG_GLOBAL to the lab's
XDG_CONFIG_HOME/git/config allowed git init and status. Home enumeration
succeeded and a synthetic sibling read was denied. No new cores started.

### 2026-12-27 · Session management and host machine registration

The current Herdr profile inherits outbound networking from belt. The earlier
offline runs blocked Codex account routing. An unauthenticated HTTPS probe
returned HTTP 200 with outbound access. Authenticated turns remain unverified.
Belt now creates CODEX_HOME under the lab's persistent state directory.
Opt-in config and login copies were tested with synthetic files.

Use `./herdr-lab list` to find a running core and `./herdr-lab machine ID`
to register it with the host. The launcher also accepts `--machine`.
Herdr Core 0.1.23 rejected uppercase machine names with exit 6. Lowercasing
the machine name while preserving the lab ID fixed registration. The host
reported a connected machine with two terminals. A second registration
recognized the existing core. GUI rendering was not inspected. Both disposable
test cores were stopped. The requested machine was left connected.

### 2026-12-27 · Herdr project workspace

Launched two cores via a symlink from a disposable project with a space in
its name. Both used the caller's directory, loaded belt's personal settings,
and denied access to the outside fixture. Verified each live Codex process's
working directory with lsof. Each core read the project fixture and created a
separate proof file. The two sockets and CODEX_HOME paths differed. Session
discovery listed both project cores alongside older scratch labs. Exited the
two test Codex processes and stopped their empty cores. Test fixtures and
private state remain on disk. No existing lab was moved or restarted.
