# Linux sandbox recipes for developer workstations

Companion to the [security proposal](SECURITY-PROPOSAL.md). Pick the smallest boundary that fits the task.

| I want to… | Starting point | What persists |
|---|---|---|
| Run a local ELF executable without exposing my account | [Bubblewrap](#1-a-disposable-root-for-one-binary) | Only output passed to the caller |
| Review a file in Neovim | [Disposable editor](#2-neovim-without-your-real-home) | Nothing unless you opt into a separate writable directory |
| Open shells that share a confined environment | [Private tmux server](#3-tmux-with-a-private-server) | Nothing after the worker exits |
| Limit a CLI to one input and output directory | [Landrun](#4-landrun-for-a-small-filesystem-policy) | Real writes in the output directory |
| Browse without exposing personal folders | [Chrome on Wayland](#5-chrome-on-wayland) | Flatpak app data and any separately granted access |
| Prevent execution from a download inbox | [fapolicyd](#6-fapolicyd-for-a-download-inbox) | System policy if an administrator installs it |

**Use a disposable VM for suspected malware.** These examples share the kernel. They do not provide a syscall filter, CPU, memory or disk quotas, or comprehensive protection from terminal and kernel bugs. Use an updated system, an unprivileged account and a trusted shell outside the project. Never run the launchers with sudo. Use an isolated VM without host shares if the required namespaces are unavailable.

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

## Verification record

On x86-64 CachyOS with bubblewrap 0.13.1, trusted probes loaded libc, wrote private temporary files, failed to write the root and saw no host home, procfs or devices in the batch profile. Headless Neovim checked the read-only input and wrote a separate staged copy. A private tmux server created and listed a session and shut down. The foreground tmux shell and Neovim review mode also ran in a pseudo-terminal with a synthetic file. These smoke tests cover one host. They do not establish desktop compatibility or resistance to hostile code. The fapolicyd fragment was checked for syntax only. Landrun and Flatpak Chrome require testing on a host with those packages.
