# Linux sandbox recipes for developer workstations

Companion to the [security proposal](SECURITY-PROPOSAL.md). Pick the smallest boundary that fits the task.

| I want to… | Starting point | What persists |
|---|---|---|
| Run a local ELF executable without exposing my account | [Bubblewrap](#1-a-disposable-root-for-one-binary) | Only output passed to the caller |
| Review a file in Neovim | [Disposable editor](#2-neovim-without-your-real-home) | Nothing unless you opt into a separate writable directory |
| Open shells that share a confined environment | [Private tmux server](#3-tmux-with-a-private-server) | Nothing after the worker exits |
| Limit a CLI to one input and output directory | [Landrun](#4-landrun-for-a-small-filesystem-policy) | Real writes in the output directory |
| Browse without exposing personal folders | [Chrome on Wayland](#5-chrome-on-wayland) | Flatpak app data and any separately granted access |
| Run native Chrome, VS Code or IntelliJ IDEA | [Desktop launchers](#7-native-chrome-vs-code-and-intellij-idea) | IDE edits to a staged copy. Disposable app home. |
| Run Codex, Claude Code or Herdr | [Agent and terminal boundaries](#8-codex-claude-code-and-herdr) | Depends on controller storage. Herdr example uses private state. |
| Select audio, camera, GPU, USB or IPC permissions | [Device and socket matrix](#device-and-socket-permissions) | External services can retain effects after exit. |
| Prevent execution from a download inbox | [fapolicyd](#6-fapolicyd-for-a-download-inbox) | System policy if an administrator installs it |

**Use a disposable VM for suspected malware.** These examples share the kernel. Do not assume syscall filtering, CPU, memory or disk quotas, or comprehensive protection from terminal and kernel bugs. Use an updated system, an unprivileged account and a trusted shell outside the project. Never run the launchers with sudo. Use an isolated VM without host shares if the required namespaces are unavailable.

## What belongs in an application home?

The [XDG specification](https://specifications.freedesktop.org/basedir/latest/) defines locations. Setting the variables only changes conventions. Enforce access with mounts or kernel policy.

| Variable | Normal default | Example contents | Recommended handling |
|---|---|---|---|
| `XDG_CONFIG_HOME` | `~/.config` | Neovim Lua configuration, browser preferences | Start empty. Mount a reviewed app-specific configuration read-only if needed. Configuration can execute code. |
| `XDG_DATA_HOME` | `~/.local/share` | Plugins, dictionaries, app databases | Separate immutable plugins from writable data. Never expose every app’s data. |
| `XDG_STATE_HOME` | `~/.local/state` | History, undo files, sessions | Private per task. State can contain deleted secrets. |
| `XDG_CACHE_HOME` | `~/.cache` | Indexes, generated code, thumbnails | Disposable or partitioned by application and trust level. |
| `XDG_RUNTIME_DIR` | No fixed default, often `/run/user/$UID` | Agent sockets, display and bus connections | Private mode 0700 directory. Share only individually required sockets. |

## 1. A disposable root for one binary

Use Bash on a 64-bit merged-/usr Linux distribution with [bubblewrap](https://manpages.debian.org/trixie/bubblewrap/bwrap.1.en.html). The following functions are for the same shell. They construct a fresh mount tree. No host home, host temporary directory, project, network interface from the host, or entire host root is bound in.

```bash
sandbox_base() {
    local name target
    box=(/usr/bin/bwrap --unshare-all --unshare-user --disable-userns
         --die-with-parent --new-session --cap-drop ALL --clearenv
         --ro-bind /usr/lib /usr/lib
         --dir /usr/bin --symlink usr/bin /bin
         --tmpfs /tmp --tmpfs /home/task --tmpfs /work
         --perms 0700 --tmpfs /run/task
         --setenv HOME /home/task --setenv PATH /usr/bin
         --setenv XDG_CONFIG_HOME /home/task/.config
         --setenv XDG_DATA_HOME /home/task/.local/share
         --setenv XDG_STATE_HOME /home/task/.local/state
         --setenv XDG_CACHE_HOME /home/task/.cache
         --setenv XDG_RUNTIME_DIR /run/task
         --setenv TMPDIR /tmp --setenv LANG C.UTF-8 --chdir /work)
    if [[ -d /usr/lib64 && ! -L /usr/lib64 ]]; then
        box+=(--ro-bind /usr/lib64 /usr/lib64)
    fi
    for name in lib lib64; do
        [[ -e /$name ]] || continue
        target=$(/usr/bin/readlink -e "/$name") || return 1
        case "$target" in
            /usr/lib|/usr/lib64) box+=(--symlink "$target" "/$name") ;;
            *) printf 'Unexpected library layout: %s\n' "$target" >&2
               return 1 ;;
        esac
    done
}

sandbox_binary() {
    local -a box
    local program=$1
    shift
    [[ -f $program && -x $program && ! -L $program ]] || return 1
    sandbox_base || return 1
    /usr/bin/timeout --kill-after=2s 15s "${box[@]}" --ro-bind "$program" /app --remount-ro / -- /app "$@"
}
```

Start with trusted probes. Expect a version string, a listing containing only the synthetic root and an error for the final lookup.

```bash
sandbox_binary /usr/bin/printf 'libc works\n'
sandbox_binary /usr/bin/ls -la /
sandbox_binary /usr/bin/ls /home/task/.ssh
```

For a single executable staged in a trusted directory, supply a fixed absolute path. Keep its output off the terminal. This example discards it. In a dedicated test environment, capture it in a size-limited log and escape control characters before display.

The function includes a 15-second timeout. The following subshell also sets a file size limit for regular files and disables core dumps.

```bash
(
    ulimit -c 0
    ulimit -f 8192
    sandbox_binary "$HOME/Downloads/sample" </dev/null >/dev/null 2>&1
)
```

The program and its ELF interpreter must be executable on their source mounts. A missing ELF loader often looks like a missing binary. Check architecture and interpreter paths with trusted tooling in an analysis VM. Never run [ldd on an untrusted binary](https://man7.org/linux/man-pages/man1/ldd.1.html). The example exposes installed libraries, including executable helpers under those trees. For tighter control, substitute a verified minimal runtime image. It omits the host loader cache, NSS configuration, locale archives outside the bound trees, certificates and application-specific libraries. Static executables may need none of the library binds.

**Optional resources** go into the array before `--remount-ro /`. Add only the item a particular program needs.

| Option | Effect and caveat |
|---|---|
| `--proc /proc --remount-ro /proc` | Mount a fresh procfs for the new PID namespace. Some global kernel information remains visible. Never bind the host’s /proc. |
| `--dev /dev` | Create a small synthetic device tree with standard devices and PTYs. Useful for shells. Never bind the host’s entire /dev. |
| `--dev-bind /dev/null /dev/null` | Expose a single writable sink if an application opens it itself. A read-only filesystem does not disable device operations. |
| `--ro-bind /absolute/path/input /work/input` | Share exactly one regular file. The host can still change it. Use a stable snapshot for repeatability. |

The root remount is nonrecursive. Private tmpfs mounts stay writable and disappear on exit. They consume real memory and potentially swap. A read-only device directory cannot make an arbitrary device safe. Omit devices for batch work where possible. Run from a clean supervisor with no extra descriptors, no sensitive stdin and no credentials in arguments. The examples rely on [bubblewrap’s security model](https://github.com/containers/bubblewrap/blob/main/SECURITY.md) and trusted source paths.

## 2. Neovim without your real home

For interactive tools extend the base with system programs, shared resources, a private procfs and synthetic devices. This exposes considerably more software to the task. Check for private content under /usr/share or custom system tools. Use a trusted terminal with a matching terminfo entry.

```bash
sandbox_terminal() {
    sandbox_base || return 1
    box+=(--ro-bind /usr/bin /usr/bin --ro-bind /usr/share /usr/share
          --proc /proc --remount-ro /proc --dev /dev
          --setenv TERM "${TERM:-xterm-256color}" --setenv SHELL /bin/sh)
}

sandbox_review() {
    local -a box
    [[ -f $1 && ! -L $1 ]] || return 1
    sandbox_terminal || return 1
    "${box[@]}" --ro-bind "$1" /work/input --remount-ro / -- \
        /usr/bin/nvim --clean -i NONE -n -R --cmd 'set nomodeline' /work/input
}
sandbox_review "$PWD/README.md"
```

[Neovim startup options](https://neovim.io/doc/user/starting/) suppress user initialization, ShaDa and swap here. The read-only bind enforces the input policy even if a command overrides editor read-only mode. Plugins and language servers need separate review. A child shell can still read everything visible in the box.

For editing, create a **new private directory** containing a copy of one ordinary file. This example preserves changes in that directory. It does not overwrite the original. The cache directory here is also writable by the app. Use this pattern only with a trusted regular input file.

```bash
sandbox_edit_copy() {
    local -a box
    local stage
    [[ -f $1 && ! -L $1 ]] || return 1
    sandbox_terminal || return 1
    stage=$(/usr/bin/mktemp -d /tmp/nvim-task.XXXXXXXX) || return 1
    printf 'Review changes in %s/work\n' "$stage"
    mkdir -m 700 "$stage/work" "$stage/cache" || return 1
    cp -- "$1" "$stage/work/input" || return 1
    "${box[@]}" --bind "$stage/work" /work \
        --bind "$stage/cache" /home/task/.cache/nvim --remount-ro / -- \
        /usr/bin/nvim --clean -i NONE -n --cmd 'set nomodeline' /work/input
}
sandbox_edit_copy "$PWD/README.md"
```

Treat everything in the returned directory as untrusted, including symlinks. Review changes before importing, then retire the temporary directory. To persist per-app state, bind a separate private directory to `/home/task/.local/state/nvim`. Never share it with your normal editor. For custom configuration mount a reviewed directory read-only at `/home/task/.config/nvim` and replace `--clean` with explicit initialization. Recheck any additional plugin or provider requirements.

## 3. tmux with a private server

[tmux](https://man.openbsd.org/man1/tmux.1) runs commands in its server. A sandboxed client attached to your regular server would delegate work to a process outside the sandbox. Start a new server inside the boundary and keep its socket there.

```bash
sandbox_tmux() {
    local -a box
    sandbox_terminal || return 1
    "${box[@]}" --ro-bind /etc/passwd /etc/passwd --remount-ro / -- \
        /usr/bin/tmux -f /dev/null -S /run/task/tmux.sock new-session /bin/sh
}
sandbox_tmux
```

Inside a pane, check the socket and scratch directories. Expect a private socket, successful scratch writes and no host home directories under /home.

```bash
test -S /run/task/tmux.sock && printf 'Private server socket present\n'
touch "$XDG_RUNTIME_DIR/probe" /work/probe
ls -la /home
```

The passwd file supplies account lookup and exposes local account names and home paths. Substitute a generated single-user passwd file for greater privacy. No host tmux socket, SSH agent, configuration or project is mounted. Use this as a foreground session. Exit the last shell to finish. Do not expect detached sessions to survive teardown. All panes share the same authority, and terminal output can still reach the host terminal emulator.

## 4. Landrun for a small filesystem policy

[Landrun](https://github.com/Zouuup/landrun) applies [Landlock](https://docs.kernel.org/userspace-api/landlock.html) to the process and its descendants without building a new filesystem. It is useful for restricting writes by an ordinary CLI. Paths can still be visible to metadata queries. The host process tree, device environment and inherited descriptors require separate consideration.

Check `landrun --help` against the upstream flags below. Try this with synthetic files on a merged-/usr host. Only the trusted test shell and system libraries get execute access. The source file is read-only, and a sibling file must be inaccessible.

```bash
landrun_example() (
    umask 077
    local stage
    stage=$(mktemp -d /tmp/landrun.XXXXXXXX) || exit 1
    printf 'Temporary test directory: %s\n' "$stage"
    cd "$stage" || exit 1
    mkdir out || exit 1
    printf 'allowed\n' >input
    printf 'private\n' >other
    landrun --rox /usr/bin/bash --rox /usr/lib \
        --ro "$stage/input" --rw "$stage/out" \
        --env "HOME=$stage/out" --env "TMPDIR=$stage/out" \
        -- /usr/bin/bash --noprofile --norc -ec '
            read -r line <input
            printf "%s\n" "$line" >out/result
            if read -r secret <other; then exit 41; fi
            if printf bad >>input; then exit 42; fi
        ' || exit 1
    grep -qx allowed out/result && grep -qx allowed input
)
landrun_example
```

Expect two permission errors and a successful final comparison. Some systems need a separate `--rox /usr/lib64` if that directory exists separately. Add only verified runtime paths. For an application replace the shell grant with its actual executable. Use `--ro` for its dedicated config, `--rw` for private cache and data directories, and explicitly set matching XDG variables. Create the directories first and avoid commas in paths with this CLI.

Read startup warnings. TCP mediation requires ABI 4, abstract socket and signal scoping ABI 6. Check your exact kernel and Landrun release for pathname socket and UDP coverage. Older combinations can leave DNS or other communication available. Avoid `--best-effort`. A successful filesystem test proves nothing about egress. Use a network namespace when offline operation is required. Do not use automatic library discovery on unknown executables.

## 5. Chrome on Wayland

A normal browsing session needs connectivity and a display. It does not need direct access to your Documents directory. A browser’s own renderer sandbox protects sites from each other. A second boundary around the whole browser can limit damage if the browser process itself is compromised.

This example targets a recent Flatpak and the [Flathub Google Chrome package](https://github.com/flathub/com.google.Chrome/blob/master/com.google.Chrome.yaml). **Use a fresh test account with no existing Chrome profile or portal grants.** Close existing instances first so a launch cannot hand off to an already running browser. Review the installed manifest and overrides. Package defaults can include broad device and folder access.

```bash
flatpak info --show-permissions com.google.Chrome
flatpak override --user --show com.google.Chrome
flatpak override --system --show com.google.Chrome
flatpak permission-show com.google.Chrome
```

Run with one-off restrictions on a Wayland desktop. This variant keeps networking and requests software rendering. It gives up audio, printing, smart cards and direct GPU acceleration. Inspect the effective permissions before launching.

```bash
chrome_limits=(
    --nofilesystem=host:reset --nodevice=all --unshare=ipc
    --nosocket=x11 --nosocket=fallback-x11 --socket=wayland
    --nosocket=pulseaudio --nosocket=cups --nosocket=pcsc
    --no-talk-name=org.freedesktop.secrets
    --no-system-talk-name=org.bluez
)
flatpak run "${chrome_limits[@]}" --command=cat com.google.Chrome /.flatpak-info
flatpak run "${chrome_limits[@]}" com.google.Chrome \
    --ozone-platform=wayland --disable-gpu --no-first-run
```

Check [Flatpak’s command reference](https://docs.flatpak.org/en/latest/flatpak-command-reference.html) and [sandbox permissions](https://docs.flatpak.org/en/latest/sandbox-permissions.html). Stop if any option is unsupported, the effective context includes unexpected access, or startup fails. Check `chrome://sandbox` for renderer sandbox status and `chrome://version` for the profile path. Never fix launch failures with `--no-sandbox`.

- `host:reset` clears inherited filesystem grants. App-private storage under `~/.var/app/com.google.Chrome` persists. Existing portal grants, permitted D-Bus services, desktop integration and the network are separate channels. The package may require additional integration on your desktop.
- Use a synthetic canary in Documents to test direct reads from the same Flatpak context. A [file chooser portal](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.FileChooser.html) may still grant a selected file. Do not select the canary during the denial test.
- A networked browser can reach local services. Use an isolated VM for stronger separation. Avoid entering real credentials or storing passwords in this test profile, especially with keyring access withheld.

## 6. fapolicyd for a download inbox

This is a host-wide rule example for **a disposable VM with recovery access**. It complements task isolation. It cannot provide a fake root, scope network access or automatically confine every descendant. Use the [rules manual](https://manpages.debian.org/unstable/fapolicyd/fapolicyd.rules.5.en.html) for your installed release.

Suppose a dedicated inbox is `/srv/review-inbox/`. Deny direct execution and file opens by two specific interpreters. The Python path shown is specific to the test host. Replace both interpreter paths with the resolved executables on that VM before validating. Never point this example at a system directory.

```text
deny perm=execute all : dir=/srv/review-inbox/
deny perm=open exe=/usr/bin/bash : dir=/srv/review-inbox/
deny perm=open exe=/usr/bin/python3.14 : dir=/srv/review-inbox/
```

Save the three lines in a scratch file called `inbox.rules`. On releases with the following [CLI](https://manpages.debian.org/unstable/fapolicyd/fapolicyd-cli.8.en.html) feature, parse it without installing or activating anything.

```bash
readlink -e /usr/bin/bash
readlink -e /usr/bin/python3
fapolicyd-cli --check-rules ./inbox.rules
```

For a VM trial start from a working policy and snapshot. Check monitored filesystems and first-match ordering. Have the administrator place the fragment in `/etc/fapolicyd/rules.d/` before conflicting allow rules, inspect the complete generated policy and use the distribution’s [fagenrules workflow](https://manpages.debian.org/testing/fapolicyd/fagenrules.8.en.html). Verify the active order with `fapolicyd-cli --list`. Restore the snapshot after testing.

| Test with harmless fixtures | Expected result |
|---|---|
| Direct launch of a known-good executable in the inbox | Denied if the rule is reached on a monitored filesystem |
| Bash reading a script from that directory | Denied when the actual interpreter matches |
| Same fixtures in a control directory | Existing policy still decides. Confirm a working baseline before attributing denials. |
| A different interpreter, a stream, or a copy outside the inbox | These rules alone provide no guarantee |

Prefer a dedicated inbox with a minimal ingestion service if you need a durable boundary. A permissive reader can copy content elsewhere. A permitted interpreter can evaluate in-memory input. The task running the result still needs confinement.

## 7. Native Chrome, VS Code and IntelliJ IDEA

**Sandbox the whole application before it opens the project.** Use a fresh, unprivileged test account and a Wayland session. The following offline starting profiles reuse `sandbox_base` and `sandbox_terminal` from sections 1 and 2. They assume system-managed installations, a trusted launcher and a standard Wayland socket basename. They do not support every distro, packaging layout or compositor.

| Mode | Host paths shared beyond the terminal base | What remains private |
|---|---|---|
| Chrome | Chrome install, display socket, fonts and account lookup | Browser profile and downloads. No network in the bubblewrap example. |
| VS Code | Editor installation, display, sanitized project copy | Extension directory, settings, command state, local sockets |
| IntelliJ IDEA | IDE and bundled runtime, display, sanitized project copy | IDE indexes, plugins, Gradle home and Maven state |

Create a private test directory with a synthetic project. Later replace this fixture only with an inspected **disposable copy**. Exclude secrets, Git administrative files, special files, nested mounts and control sockets. Writable binds modify the copy immediately.

```bash
desktop_fixture() {
    review_dir=$(/usr/bin/mktemp -d /tmp/ide-review.XXXXXXXX) || return 1
    printf 'Sandbox fixture\n' >"$review_dir/README.md" || return 1
    printf 'Review directory: %s\n' "$review_dir"
}

sandbox_desktop() {
    local display=${WAYLAND_DISPLAY:-wayland-0} path option
    local -a options=()
    [[ $display != */* && -n ${XDG_RUNTIME_DIR:-} ]] || return 1
    path=$XDG_RUNTIME_DIR/$display
    [[ -S $path ]] || return 1
    sandbox_terminal || return 1
    # Chrome and Electron may need user namespaces for their own sandbox.
    for option in "${box[@]}"; do
        if [[ $option == --disable-userns && $1 != idea ]]; then continue; fi
        options+=("$option")
    done
    box=("${options[@]}" --ro-bind "$path" /run/task/wayland-0
         --setenv WAYLAND_DISPLAY wayland-0 --setenv XDG_SESSION_TYPE wayland
         --ro-bind-data 3 /etc/passwd --ro-bind /etc/fonts /etc/fonts)
}

sandbox_desktop_app() {
    local -a box
    local app=$1 project=${2:-}
    sandbox_desktop "$app" || return 1
    if [[ $app != chrome ]]; then
        [[ -d $project && ! -L $project && $project =~ ^/tmp/ide-review[.][a-zA-Z0-9]+$ ]] || return 1
        box+=(--bind "$project" /work)
    fi
    case $app in
        chrome)
            box+=(--ro-bind /opt/google/chrome /opt/google/chrome
                  --remount-ro / -- /opt/google/chrome/chrome
                  --ozone-platform=wayland --user-data-dir=/home/task/browser
                  --no-first-run --disable-gpu chrome://sandbox) ;;
        code)
            box+=(--remount-ro / -- /usr/share/code/code
                  --ozone-platform=wayland --disable-gpu --new-window
                  --user-data-dir=/home/task/code-data
                  --extensions-dir=/home/task/extensions --disable-extensions /work) ;;
        idea)
            box+=(--ro-bind /opt/idea /opt/idea
                  --setenv GRADLE_USER_HOME /home/task/gradle
                  --remount-ro / -- /opt/idea/bin/idea.sh
                  dontReopenProjects disableNonBundledPlugins /work) ;;
        *) return 2 ;;
    esac
    "${box[@]}" 3<<<"task:x:$UID:$(/usr/bin/id -g):Task:/home/task:/bin/sh"
}
```

Run one at a time from the shell where you defined the functions. A failed launch is a reason to inspect the missing resource. Never disable Chromium sandboxing, remove namespace isolation globally or mount the entire desktop runtime directory to make the example work.

```bash
sandbox_desktop_app chrome
desktop_fixture && sandbox_desktop_app code "$review_dir"
desktop_fixture && sandbox_desktop_app idea "$review_dir"
```

The Chrome and VS Code profiles intentionally allow nested user namespaces, increasing kernel exposure relative to the batch profile. The outer network namespace stays isolated. A generated passwd entry points runtimes that ignore HOME at /home/task. System fonts, locale data, graphics libraries, runtime helpers and a machine ID may be needed. Provide a private identifier when required. Treat the compositor as trusted and use a nested compositor or VM when desktop interaction itself is sensitive.

### Native Chrome with networking through Firejail

Use the installed [Google Chrome profile](https://github.com/netblue30/firejail/blob/master/etc/profile-a-l/google-chrome.profile) and read its [Chromium includes](https://github.com/netblue30/firejail/blob/master/etc/profile-a-l/chromium-common.profile) and local overrides. The upstream profile explicitly permits some personal browser paths. For this test use a fresh account without a browser login, close other instances and launch from a clean session without forwarded credentials.

```bash
firejail --profile=/etc/firejail/google-chrome.profile \
    --private --private-tmp --nosound --novideo --no3d --noinput \
    --dbus-user=none --dbus-system=none --x11=none \
    /usr/bin/google-chrome-stable --ozone-platform=wayland \
    --disable-gpu --no-first-run --user-data-dir=/tmp/browser-test chrome://sandbox
```

This variant assumes that exact profile and binary exist. Firejail packaging and profile combinations vary. Inspect launch diagnostics for ignored settings, conflicting private directories and missing Wayland access. Check `firejail --list`, `chrome://sandbox` and `chrome://version`. Verify with a harmless marker outside the private home. A separate [user data directory](https://chromium.googlesource.com/chromium/src/+/HEAD/docs/user_data_dir.md) helps prevent reuse of another instance but provides no filesystem confinement by itself. This example retains the host network, including localhost and potentially abstract sockets. Never assume that an isolated browser profile also isolates internal services.

### VS Code extensions and child processes

Select [Restricted Mode](https://code.visualstudio.com/docs/editing/workspaces/workspace-trust) when prompted. The [CLI flags](https://code.visualstudio.com/docs/configure/command-line) give this instance its own data and extension directories. Use the actual Electron executable from your installation. A launcher in /usr/bin may resolve outside the visible tree.

To test one reviewed extension, prepare its unpacked extension directory outside the project, mount it read-only at `/home/task/extensions` and remove `--disable-extensions` only for this instance. Verify activation in **Developer → Show Running Extensions**. Some extensions need writable private storage or separately staged language servers. Keep extension upgrades in a separate maintenance session.

The [extension host can run external processes](https://code.visualstudio.com/docs/configure/extensions/extension-runtime-security). Test a harmless task and language server as well as the terminal. Confirm each can see /work but cannot read a host canary or reach a host agent socket. An extension using Remote SSH, a Docker API, an existing IDE server or a host-side tool can move execution elsewhere. Apply the boundary where that process runs.

### IntelliJ IDEA and build daemons

Use a [Wayland-capable JetBrains Runtime](https://support.jetbrains.com/hc/en-us/articles/40248905603986-Linux-how-to-turn-on-off-native-Wayland-mode) and adjust the install root. The [launcher options](https://www.jetbrains.com/help/idea/working-with-the-ide-features-from-command-line.html) suppress reopening previous projects and loading downloaded plugins. Choose **Preview in Safe Mode**. [Safe Mode](https://www.jetbrains.com/help/idea/project-security.html) prevents normal project import. Never mark a parent folder containing arbitrary checkouts as trusted.

For an actual build, create another copy, mount a reviewed JDK and dependency store, and keep the Gradle daemon, Maven repository, annotation processors and test JVMs inside that worker. Avoid sharing ~/.gradle, ~/.m2, IDE Toolbox credentials or existing daemon sockets. Separate [IDE settings, plugins, system caches and logs](https://www.jetbrains.com/help/idea/directories-used-by-the-ide-to-store-settings-caches-plugins-and-logs.html) if persistence is needed. A plugin inside the IDE JVM can see what that JVM sees. Offline licensing or first-run setup may require a prepared test image.

## 8. Codex, Claude Code and Herdr

| Goal | Starting point | Remaining exposure |
|---|---|---|
| Read a project with Codex | Dedicated checkout and read-only mode inside an isolated account or VM | Visible files may enter the model context |
| Run Claude Code build commands | Require its Bash sandbox and isolate the entire client separately | Hooks, excluded commands and other tool implementations need their own review |
| Give an agent a build worker | Keep the authenticated controller outside. Give the worker selected input and no credentials. | Returning tool output is an outbound channel |
| Coordinate terminals with Herdr | Private server and socket per trust level | Clients with socket access can affect other panes on that server |

### Agent settings and an independent worker

Start in a disposable account with a sanitized project and separate task credentials. For [Codex](https://developers.openai.com/codex/agent-approvals-security/) use one of these invocations. Review effective permissions in the client before allowing tools.

```bash
codex --sandbox read-only --ask-for-approval on-request
codex --sandbox workspace-write --ask-for-approval on-request
```

Read-only limits writes. It does not guarantee confidentiality of everything outside the checkout. Approval requests can expand authority. Restrict the client’s own filesystem view as well. Never place model tokens in the worker environment.

For [Claude Code](https://code.claude.com/docs/en/sandbox-admin-config) the following is a partial settings example for a compatible version. Keep the enforced policy outside the checkout. Check sandbox dependencies, the effective rules, exclusions and network policy separately.

```json
{
  "sandbox": {
    "enabled": true,
    "failIfUnavailable": true,
    "allowUnsandboxedCommands": false,
    "autoAllowBashIfSandboxed": false
  }
}
```

Use [`/sandbox` in Claude Code](https://code.claude.com/docs/en/sandboxing) to inspect the status. Check direct file tools, hooks, plugins, MCP servers and browser integrations independently. A Bash policy cannot establish that all of them run within the same boundary.

For a separate offline test worker, start with the repository’s [sb](sb/README.md) on a sanitized copy. Inspect the policy first. This is a manual example of the worker side. It does not redirect either agent’s tools automatically.

```bash
sb policy -t untrusted --show bwrap
sb run -t untrusted --net none --workspace "${review_dir:?Select a disposable project copy}" -- /bin/sh -c 'pwd && ls'
```

Set `review_dir` to a fresh inspected copy first. To integrate this design, the trusted controller must send all untrusted commands to the worker and separately enforce file and network actions. Check [the local harness notes](sb/docs/HARNESS.md) before using `sb` agent templates. The convenience profiles can expose mounted credentials to every child and enable full networking. An overlay protects writes but allows reads. Avoid mounting both agents’ account directories together.

### Herdr in its own process and socket namespace

Use the shared terminal functions. Confirm the executable is a trusted standalone build at the indicated path. Start from an ordinary terminal outside an existing Herdr pane. The private runtime, home, temporary directories and network namespace separate it from ordinary host sessions. This example omits agent credentials and networking.

```bash
sandbox_herdr() {
    local -a box
    sandbox_terminal || return 1
    "${box[@]}" --ro-bind /etc/passwd /etc/passwd \
        --ro-bind "$HOME/.local/bin/herdr" /herdr \
        --remount-ro / -- /herdr --session review
}
sandbox_herdr
```

In a pane, inspect `HERDR_SOCKET_PATH` and run `/herdr status server`. Confirm that no existing host session appears. The tested build put its socket under /home/task/.config/herdr/sessions/review/herdr.sock. Persisting that directory or sharing it between workers could reconnect a client to an existing server. Expect server state to disappear after the sandbox exits. Use a separate inspected project copy at /work if needed.

The [Herdr CLI](https://herdr.dev/tui/docs/cli-reference/) uses a [control socket](https://herdr.dev/tui/docs/socket-api/) passed to panes. Hiding the environment variable alone leaves a reachable socket discoverable. Give untrusted agent commands a second boundary with no server socket. Never share a server between those commands and an administrative shell. For remote sessions also isolate the remote server, and avoid forwarded SSH agents.

## Device and socket permissions

**A read-only socket mount still permits two-way communication.** The filesystem flag protects the mount. The server decides what requests it honors. This matters for recording, display capture, D-Bus, SSH signing and container management. A device node can also accept powerful driver commands through an open descriptor.

The following are **individual policy fragments**, not a profile to enable wholesale. Start without devices or desktop services. In Bash, let `r=${XDG_RUNTIME_DIR:?}` denote the host’s runtime directory, often /run/user/1000. The bubblewrap examples use /run/task inside the worker, matching the launchers above. Insert mounts after the private /dev and runtime mounts and before the final root remount. The server socket must exist on the host. Landrun uses host paths directly. Use a terminal with a trusted PATH and only reviewed environment variables. A Landrun client may also need `--env XDG_RUNTIME_DIR` and `--env WAYLAND_DISPLAY` for discovery. Pass only the variables the client requires. Replace illustrative device numbers with verified local ones.

| Feature | Bubblewrap grant or omission | Firejail restriction or choice | Landlock / Landrun equivalent and limit |
|---|---|---|---|
| Wayland | `--ro-bind "$r/$WAYLAND_DISPLAY" /run/task/wayland-0 --setenv WAYLAND_DISPLAY wayland-0` for a basename | Use a Wayland-aware profile. For a headless worker hide the compositor socket and unset the display variables. | `--unix "$r/$WAYLAND_DISPLAY"` for that socket. No filtering of compositor protocols. |
| X11 | Prefer no mount. Legacy display :0 needs the corresponding /tmp/.X11-unix/X0 socket, DISPLAY and scoped authorization. | `--x11=none` or a separate nested X server. This flag can refuse startup if an abstract X11 socket remains reachable. | Pathname rules alone miss abstract X11 sockets. Keep abstract socket scoping enabled. |
| Native PipeWire audio | `--ro-bind "$r/pipewire-0" /run/task/pipewire-0` | `--nosound`. Verify native PipeWire and portal routes separately. | `--unix "$r/pipewire-0"` allows a connection. The audio server controls sources and sinks. |
| PulseAudio or pipewire-pulse | `--ro-bind "$r/pulse/native" /run/task/pulse/native` if needed. Authentication may also be required. | `--nosound`. A private /tmp alone can leave audio sockets accessible. | `--unix "$r/pulse/native"` can expose both playback and capture. |
| Direct ALSA | Example playback node `--dev-bind /dev/snd/pcmC0D0p /dev/snd/pcmC0D0p`. Omit capture and control nodes by default. | `--nosound` and verify /dev/snd is inaccessible. | `--rw /dev/snd/pcmC0D0p` for the playback example. Omit broad /dev grants. |
| Camera | Prefer a portal. Direct V4L2 example `--dev-bind /dev/video0 /dev/video0` | `--novideo` for direct devices. Check mediated streams too. | Direct example `--rw /dev/video0`. Withhold camera service access independently. |
| Screen or window capture | Prefer a selected portal stream. Do not share the full bus and media socket just for capture. | Restrict the desktop bus and compositor. `--novideo` alone cannot prevent screen capture. | No per-window filtering. A broker can pass a selected stream descriptor. |
| Intel or AMD GPU rendering | `--dev-bind /dev/dri/renderD128 /dev/dri/renderD128` for one render node. The whole /dev/dri tree also exposes other nodes. | `--no3d` to disable 3D acceleration. Confirm device visibility. | `--rw /dev/dri/renderD128` allows device operations. It does not validate GPU commands. |
| NVIDIA graphics or compute | Bind selected GPU and required control nodes individually. See below. | Use `--no3d` and explicitly hide residual NVIDIA nodes for CPU-only tasks. | Limit device opens and ioctls. Driver libraries and control nodes may be shared across GPUs. |
| USB peripherals | Prefer the USB portal. For one known test device use `--dev-bind /dev/bus/usb/001/004 /dev/bus/usb/001/004`. | `--blacklist=/dev/bus/usb` blocks that path. Check class drivers separately. | Direct example `--rw /dev/bus/usb/001/004`. Numbers can be reused. |
| Serial boards and HID | Example `--dev-bind /dev/ttyACM0 /dev/ttyACM0`. Avoid sharing all hidraw or input devices. | `--noinput`, `--nou2f` and explicit path restrictions as appropriate. | `--rw /dev/ttyACM0` for one board. Review keyboards and authenticators separately. |
| D-Bus, notifications and portals | Expose a filtered proxy socket and set DBUS_SESSION_BUS_ADDRESS to it. Omit the system bus by default. | `--dbus-user=none --dbus-system=none` for tasks needing neither. | `--unix` on a full bus cannot filter service names or methods. |
| SSH agent, GPG, Docker and other automation sockets | Omit host runtime directories, control sockets and related environment variables. | Hide the actual socket paths. Private home alone misses sockets elsewhere. | Deny pathname and abstract socket access. Close inherited connections before launching. |
| Localhost and network | Keep `--unshare-net` or `--unshare-all`. A private loopback is separate from the host. | `--net=none` for offline tasks. Test DNS and proxy sockets too. | Port restrictions do not identify the destination host. TCP and UDP support depend on the kernel ABI. |

### Sound without a microphone

**Sharing the standard audio socket alone cannot promise playback-only access.** A [native PipeWire connection](https://docs.pipewire.org/page_native_protocol.html) and the [PulseAudio compatibility server](https://docs.pipewire.org/page_module_protocol_pulse.html) are distinct routes. Many clients need only one. A desktop client using an audio server usually needs no direct /dev/snd access. On a conventional host with matching paths the native mount could be `--ro-bind /run/user/1000/pipewire-0 /run/user/1000/pipewire-0`. For the examples here use the mapping to /run/task instead.

- For simple notifications, have a trusted helper play one of a few predefined sounds. The worker receives no general audio connection.
- For sustained playback, use an independently restricted audio server or a [WirePlumber access policy](https://pipewire.pages.freedesktop.org/wireplumber/daemon/configuration/access.html) that limits the client to appropriate playback objects and links. Authenticate the client independently of self-declared application names. Test microphone, monitor sources that capture desktop output, and virtual devices. Block alternate PulseAudio and ALSA paths.
- Direct ALSA PCM devices distinguish playback (p) and capture (c). Hardware, mixing and control requirements vary. A playback-only node can be narrower than sharing /dev/snd but may be busy or unable to provide desktop mixing. Avoid granting extra nodes just to suppress warnings.

### Displays, capture and hardware

[Wayland](https://wayland.freedesktop.org/docs/html/apb.html) typically uses one display socket. Avoid sharing the entire runtime directory or an inherited WAYLAND_SOCKET file descriptor. Clipboard, drag and drop, input and capture depend on compositor policy. [Traditional X11](https://www.x.org/Development/Documentation/Security/) clients on a shared display can have broad access to other windows. A read-only X socket is no substitute for a nested display.

For [camera](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.Camera.html) and [screen sharing](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.ScreenCast.html), supported clients can receive restricted [PipeWire connections from a portal](https://docs.pipewire.org/page_portal.html). The [V4L2 capture interface](https://docs.kernel.org/userspace-api/media/v4l/dev-capture.html) can expose multiple nodes per camera. Check the actual device before granting it. Keep direct device and media-server access closed when relying on that policy. Use [xdg-dbus-proxy](https://github.com/flatpak/xdg-dbus-proxy) or a maintained desktop sandbox to restrict bus destinations. Verify the portal recognizes the application’s sandbox identity. A raw bubblewrap invocation does not automatically supply Flatpak integration.

For hardware acceleration prefer [DRM render nodes](https://docs.kernel.org/gpu/drm-uapi.html#render-nodes) over display-control nodes. With NVIDIA, inspect [driver capabilities](https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/latest/docker-specialized.html) and [device discovery](https://github.com/NVIDIA/nvidia-container-toolkit/blob/main/pkg/nvcdi/common-nvml.go). The following lines are independent examples inside a Bash function constructing `box`. Select only the ones needed. They are not a complete driver installation.

```bash
box+=(--dev-bind /dev/nvidia0 /dev/nvidia0)
box+=(--dev-bind /dev/nvidiactl /dev/nvidiactl)
# Some display paths need modesetting. Some compute paths need unified memory.
box+=(--dev-bind /dev/nvidia-modeset /dev/nvidia-modeset)
box+=(--dev-bind /dev/nvidia-uvm /dev/nvidia-uvm)
```

Match the user-space libraries to the driver. Some setups also need a DRM render node, ICD files or selected driver metadata. For complex configurations inspect the [NVIDIA Container Device Interface](https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/latest/cdi-support.html) rather than copying a host’s entire device tree. For USB, prefer the [USB portal](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.Usb.html) where supported. Reconfirm device identity after reconnecting. A security key, mounted storage, serial port and webcam can each be exposed through a separate interface even if the raw USB bus is hidden.

### How to read and test the table

- **Bubblewrap** exposes resources already available to the caller. It does not override host ACLs or grant hardware ownership. Use `--dev-bind` for a device and ordinary binds for filesystem sockets. A client handed an already connected descriptor may need no visible pathname at all.
- **Firejail** options modify an installed profile. Check the [command manual](https://manpages.debian.org/testing/firejail/firejail.1.en.html) and [profile rules](https://manpages.debian.org/testing/firejail/firejail-profile.5.en.html) for your version. In particular, `--private-dev` can still expose sound, graphics, video and HID devices. `--private-tmp` can retain X11 and audio connections.
- **Landlock** is a kernel mechanism. [Landrun](https://github.com/Zouuup/landrun) is one frontend. The [kernel ABI](https://docs.kernel.org/userspace-api/landlock.html) added device ioctl control in ABI 5, abstract socket scoping in ABI 6 and pathname socket resolution in ABI 9. Landrun’s `--unix` examples require that last feature and a version exposing the option. Ordinary file read access is not equivalent. In the [upstream Landrun rules](https://github.com/Zouuup/landrun/blob/main/internal/sandbox/sandbox.go), `--rw` includes device ioctl permission on supported kernels. This grants a class of operations, with exceptions. It cannot restrict a device to one particular driver command. Never grant `--rw /dev` to fix one denied operation.
- **Test the feature and its neighbor.** Play a test tone while verifying a synthetic capture source and desktop monitor are unavailable. Verify the intended render node works while display-control nodes are inaccessible. Check one disposable USB peripheral without attaching security keys. Test a child process too. Use a clean test session with synthetic media and no private conversations or personal devices. A missing command, absent hardware or broken driver is an inconclusive test.

## Verification record

On x86-64 CachyOS with bubblewrap 0.13.1, trusted probes loaded libc, wrote private temporary files, failed to write the root and saw no host home, procfs or devices in the batch profile. Headless Neovim checked the read-only input and wrote a separate staged copy. A private tmux server created and listed a session and shut down. The foreground tmux shell and Neovim review mode also ran in a pseudo-terminal with a synthetic file. These smoke tests cover one host. They do not establish desktop compatibility or resistance to hostile code. The fapolicyd fragment was checked for syntax only. Landrun and Flatpak Chrome require testing on a host with those packages.

All three desktop launcher bases resolved the synthetic user, mounted a test Unix socket at the expected Wayland path and kept the host bus absent. Herdr 0.9.5 started in a pseudo-terminal and reported a running private review server from inside the same bubblewrap environment. These checks did not exercise a real compositor, agent login, extension, device, IDE, browser or Firejail policy. Treat those examples as starting profiles for a disposable test system.
