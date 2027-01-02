# wxguard

Catch accidental `curl | sh`, inline commands and newly written scripts before a
wrapped interpreter runs them. This experiment assumes a cooperative user, a
trusted environment and trusted tool binaries. **A PATH wrapper is bypassable.**
The optional OS policies cover a dedicated inbox only.

## Platform support

Linux and macOS are first-class targets. Both use Bash launchers, isolated
system Python, the same trust stores and the same checks on script bytes.

| Feature | Linux | macOS (Darwin) |
| --- | --- | --- |
| Local desktop approval | Optional `/usr/bin/zenity` under X11 or Wayland | Native critical alert via `/usr/bin/osascript` for the console user |
| SSH or headless approval | Foreground `/dev/tty`, 60-second timeout | Same |
| Quarantine | `user.quarantine` via Python xattrs | `com.apple.quarantine` via libc |
| Download origin | `user.xdg.origin.url` as UTF-8 | `com.apple.metadata:kMDItemWhereFroms` as a binary plist |
| Parent executable and start time | procfs `exe`, `stat` and boot ID | libproc `proc_pidpath` and `proc_pidinfo` |
| Editor rules and session grants | JSON Git rules, private files and `flock` | Same |
| Direct anonymous pipe identity | procfs `/proc/self/fd/<fd>` | Sorted endpoint handles via [libproc `proc_pidfdinfo()`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/proc_info.h) |
| Pipeline approval socket | Abstract Unix socket first, filesystem Unix socket fallback | Filesystem Unix socket |
| Peer UID check | `SO_PEERCRED` for either socket type | [`getpeereid()`](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man3/getpeereid.3.html) |
| Optional inbox enforcement | fapolicyd rules for execution and interpreter opens | Santa File Access Policy for listed processes |

## Try it in a disposable shell

1. Run the tests as a regular user from this directory. They use loopback HTTP,
   a temporary installation and, when available, a temporary GnuPG signing key.

   ```bash
   /usr/bin/python3 -B test.py -v
   ```

2. Install into a fresh directory. Requires Bash and /usr/bin/python3 ≥ 3.9
   (on macOS check the Command Line Tools). On Debian/Ubuntu install
   `python3 bash curl wget` plus the runtimes and verifiers you need first.

   ```bash
   ./install.sh
   wx="$HOME/.local/lib/wxguard"
   ls -l "$wx/real"
   ```

3. Inspect the paths above. The installer captures absolute tool locations from
   the current PATH. Use a clean PATH without other wrappers. Enable only for
   this session, preferably in an empty test directory.

   ```bash
   export PATH="$wx/bin:$PATH"
   hash -r
   export WXGUARD_DENY=1
   printf 'echo blocked\n' | sh
   bash -c 'echo blocked'
   printf 'echo reviewed\n' > demo.sh
   sh demo.sh
   ```

   All three execution attempts should exit 126. The last also attempts to
   quarantine the file. Check with `xattr -l demo.sh` on macOS or
   `getfattr -d demo.sh` on Linux (package `attr`).

4. Review demo.sh, run the commands below and choose Always (or type `a`) at the first prompt.
   The Bash/Zsh hooks will reuse the saved file approval.

   ```bash
   unset WXGUARD_DENY
   sh demo.sh
   wxguard show demo.sh
   builtin source "$wx/hooks.sh"
   . ./demo.sh
   ```

   Both runs should print `reviewed`. Edit the file or move it to another path
   and approval is required again. Exit this shell to disable the wrappers
   and hooks. Installation makes no startup-file edits. To uninstall, remove
   only the dedicated installation directory after saving any policy you need.

For an administrator-owned test installation use
`sudo ./install.sh /opt/wxguard` and set `wx=/opt/wxguard` instead. This selects
only /usr/bin and /bin, excluding user-managed Homebrew tools. Never run this
experiment as a privileged command filter. A user-writable install offers no
protection from that user.

## Update an existing installation

From this checkout, rerun the installer with the same prefix.

```bash
./install.sh
"$HOME/.local/lib/wxguard/bin/wxguard" doctor
```

For a custom prefix use `./install.sh /absolute/path/to/wxguard`. For the
administrator-owned prefix use `sudo ./install.sh /opt/wxguard`.

The installer refreshes wrappers, hooks and Python modules. It preserves
`policy/rules.json`, allowlists, keys and existing `real/` symlinks, including
broken links that may need manual repair. Missing policy files get empty
defaults. Missing tool links are discovered on PATH, skipping this installation's
wrappers. Check for other wrappers on PATH before updating. The installer
refuses unrelated directories. Reload the hooks in shells that already sourced
them, or start a new shell.

## Inspect the installation and preview execution

```bash
wxguard doctor
wxguard show ./demo.sh
wxguard exec sh ./demo.sh
```

The installed `bin/wxguard` runs `/usr/bin/python3 -IS "$wx/guard.py" "$@"`.
The tool wrappers insert `exec TOOL` before the original arguments. Only
the third example above requests execution. Use `wxguard --help` for usage.

- **doctor** reports the prefix, PATH selection, broken tool links, policy
  entry counts, key files, verifier availability, inbox and rule paths.
  It queries systemd for fapolicyd on Linux or lists matching Santa system
  extensions on macOS. Exit 1 flags broken wrappers or required policy
  stores, including malformed entries. Optional verifiers, PATH precedence
  and OS integration are informational. A zero exit does not certify key
  contents, shell alias resolution or active rule enforcement.
- **show FILE** checks a regular file without prompting, marking or executing
  it. It reports the quarantine and origin attributes, SHA-256, hash match
  and detached signature status. A verified signature identifies the trusted
  Minisign public key file or OpenPGP signer fingerprint. Public keys live
  in the policy directory, separate from the script. Exit 0 means ALLOW,
  1 means ASK or DENY, and 126 means inspection failed. A mark alone never
  decides trust. Execution checks the bytes again.
- **exec TOOL ...** applies the same checks as the installed wrapper. Use it
  explicitly when another executable takes precedence on PATH.

## Diagnose repeated prompts

```bash
wxguard explain sh -c 'git -C /path/to/project status --porcelain'
wxguard explain python3 ./build.py
WXGUARD_AUDIT=1 nvim
tail -f "${XDG_STATE_HOME:-$HOME/.local/state}/wxguard/audit.jsonl"
```

`explain TOOL ...` uses the wrapper's argument parser and trust checks without
running the requested tool, marking files, prompting or saving approvals.
For interpreter stdin it consumes redirected input through EOF. Downloads
report DEFER without network access. Exit 0 means ALLOW, 1 means ASK, DENY
or DEFER, and 126 means inspection failed. Inline prompts label the command
and escape the first 400 bytes in both interfaces.

Prompts and `explain` show the immediate parent executable and PID. An
intermediate shell or helper can be the parent. Check the actual path in
the audit log before writing policy. If identity is unavailable, wxguard
still performs ordinary content checks.

Audit mode keeps enforcement active. It appends JSON Lines to the file above,
including the parent path, PID, start identity, arguments and approval events.
Correlate records by PID and time. Run `tail` in a second terminal after the first wrapper invocation.
The log directory is private and the file is mode 0600. Logging failures
produce a warning. **Arguments can contain secrets.** Simple HTTP(S) query
strings and fragments are stripped, but inline commands, paths and other
arguments can still expose private data. Use audit mode briefly and remove
the log when finished. It does not record script file bodies or stdin.

### Concurrent prompts

When identical requests from the same parent process overlap, a single
prompt covers the requests already waiting. This includes **Allow once**
and denial. Later requests need their own decision. Matching includes the
command arguments, environment, working directory, input digest, prompt
type and installation. Different command text still needs separate approval.
The wrappers use a locked file in a private directory under `$TMPDIR` (default
`/tmp`). They unlink it before publishing the result to waiting wrappers.
If the state directory or parent identity is unavailable, prompts stay separate.

### Structured Git approvals

New installations start with an empty array in `$wx/policy/rules.json`.
For example, after confirming the actual paths in your log, use this rule
to allow a narrow set of commands across projects.

```json
[
  {
    "name": "Neovim gutter",
    "parent": "/usr/bin/nvim",
    "runtime": "sh",
    "executable": "/usr/bin/git",
    "subcommands": ["ls-files", "diff", "gitgutter-diff"]
  }
]
```

See [examples/rules.json](examples/rules.json) for Linux and macOS examples.
Adjust paths for your installation, including Homebrew versioned paths.
Use the actual parent binary path and resolved Git executable. A script or
interpreter that hosts multiple programs is a broad trust choice.

```bash
wxguard doctor
wxguard explain --parent /usr/bin/nvim sh -c 'git -C /tmp/project ls-files -v --error-unmatch --full-name -z -- guard.py'
wxguard explain --parent /usr/bin/nvim sh -c 'git -C /tmp/project push'
```

`--parent` simulates a path only for inspection. Rules match the immediate
parent path, runtime (`sh`, `bash` or `zsh`), resolved Git path and subcommand
exactly. Omit `subcommands` to allow all operations supported by wxguard's
Git parser for that parent, shell and executable. This still excludes
commands such as `push`, unknown options and arbitrary shell syntax.
Use an explicit list to keep the scope fixed across upgrades. An empty list,
`null` or an unknown subcommand is invalid.

The rule file must be a single-link regular file owned by your user
or root without group or other write permission. Invalid rules disable the
whole rule file and are reported by `doctor`. Remove a rule to revoke it.
Saved rules apply with `WXGUARD_DENY=1`, just like existing hash approvals.

The usual form is a single `-c` argument containing
`git -C /absolute/directory [--no-pager] subcommand [options] [-- paths]`.
Quoted spaces and absolute Git paths work. The supported operations
and flags are enumerated in [wxgit.py](wxgit.py), including `diff -U0 -- file`,
`status --porcelain`, `ls-files -z` and `rev-parse --show-toplevel`.
Except for the specific GitGutter form below, shell operators, expansions,
unknown options and extra shell arguments fall back to ordinary content checks.

Matching commands run Git directly with the parsed arguments. wxguard
disables the pager, optional locks, hooks and filesystem monitor and requests
no external diff or text conversion for diff. **Trust the repositories and
Git environment involved.** Git configuration and filters can still run code.
These rules cover all project directories and plugins of the specified parent.
Use an exact hash instead when that scope is too broad.

### Vim GitGutter in Neovim

GitGutter uses several operations for one refresh. The example above covers
the tracked-file lookup (`ls-files`), rename lookup (`diff`) and index-to-buffer
comparison (`gitgutter-diff`). An omitted `subcommands` field covers all three.
A session approval for one operation leaves the others independent.

wxguard recognizes the plugin's default two-part `show --textconv` and
`diff` command with changing temporary filenames. For a rule or session
match it reads the raw index blob and supplies it to `git diff --no-index`
on stdin. It never runs the compound shell string or writes to its redirection
target. The buffer must be an owned regular file in a private directory
under `$TMPDIR` or `/tmp`. Files with custom text converters can display
different changes. Custom diff arguments, other Git bases and standalone
`git show` still require normal approval.

Neovim can merge stderr with Git's output. For recognized requests, use
`WXGUARD_AUDIT=1` to see approval decisions without adding messages to
captured Git output. Fixed helper commands such as `exit 0` and the plugin's
Git version probe can still prompt separately. Review them individually.

### Allow one Git operation for an editor session

When an unapproved command fits the Git grammar above, choose **Session**
in Zenity, **More options → Session** in the macOS alert, or **s** at the
terminal. No permanent rule is required. For example, approving a session
for `sh -c 'git -C /repo diff -- file.py'` covers supported `diff` requests
for other files and projects from that same editor process. It leaves
`git status`, other shells and other editor instances subject to their own
checks. **Always** still saves the exact inline bytes across runtimes.

Session grants include the parent executable, PID and process start identity,
shell, resolved Git binary and subcommand. Requests for the same operation
wait for the first prompt, then check the session grant before asking again.
They use a private state directory under `$TMPDIR` or `/tmp`. Closing the
parent ends the grant immediately. Later sessions reclaim files for exited
parents. Root and `WXGUARD_DENY=1` ignore session grants. If the parent
cannot be identified or state cannot be opened, the session option is omitted.

Run `explain` from the actual parent to check an active session. Simulating
a parent path only tests permanent rules. Session grants follow the same
Git restrictions and repository trust assumptions as permanent rules.

## Disable checks for one trusted command

```bash
wxguard off -- bash ./build.sh --verbose
wxguard off make test
```

`off` sets `WXGUARD_OFF=1` in the command's environment and replaces itself
with that command. Descendants that inherit the variable skip wrapper checks,
download tagging and Bash/Zsh source hooks. A child that clears its environment
loses the override. Long-lived children can keep it after the command returns.
The calling shell and other pipeline stages are unaffected. To cover a whole
trusted pipeline, run it inside `wxguard off bash -c '...'`.

Only use this for a command whose entire process tree you trust. There is no
prompt and no saved policy change. Root and `WXGUARD_DENY=1` take precedence
over the override. OS enforcement is independent.

## What gets checked

| Input | Behavior |
| --- | --- |
| curl / GNU wget to a named file | Stream directly to a private file beside the destination. After success, set quarantine and origin, then publish by hard link without replacing existing paths. Fail closed on tagging or link errors. |
| Download to regular stdout (`>`) | Warn and tag the open descriptor before releasing bytes. Prefer `curl -o file`, `curl -O` or `wget -O file`. The shell may already have truncated or followed a symlink. Append redirection can mislabel existing content. |
| Download to a pipe | Warn, buffer and request permission before releasing unknown bytes. Terminal output passes through, including possible control sequences. |
| Interpreter stdin | Warn on pipes. Buffer non-TTY code through EOF, check it and replay via stdin. With an explicit script or command, stdin is data and passes through. |
| Inline code or regular script | Check even without an xattr. Unknown files owned by the caller with one link get a best-effort quarantine mark. Inline and piped bytes have no persistent file to tag. |

### Interactive approval

Prompts show an escaped 400-byte preview and SHA-256. A preview cannot
establish safety. Both interfaces deny on timeout after 60 seconds.
`wxguard doctor` reports the selected interface.

- `WXGUARD_PROMPT=auto` (default) uses a native critical alert via
  `/usr/bin/osascript` on macOS when your user owns `/dev/console`.
  Return selects **Allow once**, Escape cancels, and **Always allow** is
  available only for requests that can be saved.
- On Linux, auto mode uses Zenity on a local desktop with DISPLAY or
  WAYLAND_DISPLAY and executable `/usr/bin/zenity`. Install the optional
  `zenity` package for this. Approval runs as your user and
  grants no additional privileges. A cancelled or failed dialog denies
  the request without asking again.
- SSH sessions (including X forwarding) and systems without a local GUI
  use `/dev/tty`. Use `ssh -t` for an interactive remote command. Without a
  controlling terminal, unknown code is blocked. The terminal must belong
  to the foreground process group and have canonical input and echo enabled.
  This avoids reading from a background job or a raw terminal owned by an
  editor. In tmux the check applies to the pane's terminal. If a job loses
  the foreground while waiting, approval fails. Retry in a foreground shell.
- Force either interface with `WXGUARD_PROMPT=gui` or `WXGUARD_PROMPT=tty`.
  Root and `WXGUARD_DENY=1` disable both. **Set WXGUARD_DENY=1 in automation**,
  especially for processes sharing a foreground group with another reader.

For pipelines use
`set -o pipefail` in Bash/Zsh to notice upstream denial when the receiver
sees an empty stream. Approvals preserve quarantine marks.

When the wrappers recognize a direct pipeline, the prompt and subsequent
decisions use one label. Here is the start of a terminal prompt.

```text
wxguard[curl | sh]: Approval required
  Downloaded content will be executed directly by sh.
  Source: 'https://example.org/install.sh'
  SHA-256: …
```

The digest and escaped preview cover the downloaded bytes. If the wrappers
cannot coordinate, each labels its own warnings with `wxguard[curl]` or
`wxguard[sh]`. A changed stream gets a separate interpreter check.
Terminal labels use yellow for warnings, red for blocks and green for saved
approvals. A bold cyan **Approval required** prompt asks for a decision.
Redirected logs stay plain. Set `NO_COLOR=1` to disable styling everywhere.

At a terminal enter **y** for one run, **a** or **always** to save and run, or press
**Enter** to deny. Download release alone offers only once or deny. Saving
requires a writable, single-link regular policy file owned by your user with
no group or other write access. If saving fails, execution is denied. Choose
`y` on a new attempt for a one-time override on an admin-owned installation.

macOS stores `com.apple.quarantine` and a binary plist in
`com.apple.metadata:kMDItemWhereFroms`. Linux stores `user.quarantine=1` and
`user.xdg.origin.url`. Origin means requested URL without query or fragment,
not final redirect target. Paths can still contain secrets. These attributes
are mutable hints. Linux does not enforce this custom mark by default.
[Gatekeeper](https://support.apple.com/guide/security/sec5599b66df/web)
does not mediate every interpreter read. Windows MOTW is outside this prototype.

### How `curl | bash` works in two Bash sketches

The installed wrappers use [guard.py](guard.py). These abbreviated examples
show the separate terminal checks used when the wrappers cannot coordinate.
They omit option parsing, trust verification internals and prompt formatting.

**Bash checks where the code comes from.** This sketch handles
`bash script.sh [args...]`, `producer | bash`, `bash < script.sh` and a plain
interactive `bash`. With a script argument, stdin is data for that script.

```bash
#!/bin/bash
set -eu

has_quarantine() {
    case $(uname -s) in
        Darwin) xattr -p com.apple.quarantine "$1" >/dev/null 2>&1 ;;
        Linux)  getfattr -n user.quarantine -- "$1" >/dev/null 2>&1 ;;
        *)      return 1 ;;
    esac
}

ask_to_run() {
    [[ ${WXGUARD_DENY:-0} != 1 ]] || exit 126
    # Show an escaped preview and ask on /dev/tty. Deny by default.
    preview_and_prompt "$@" </dev/tty >/dev/tty || exit 126
}

if (( $# > 0 )); then
    # 1. Named script. Keep the original path for trust and the copy for execution.
    script=$1
    shift
    buf=$(mktemp)
    trap 'rm -f "$buf"' EXIT
    cat < "$script" > "$buf"
    if has_quarantine "$script"; then
        echo 'wxguard[bash]: quarantine present' >&2
    fi
    if ! approved_path_and_hash "$script" "$buf" && ! verified_signature "$script" "$buf"; then
        ask_to_run "$buf" "$script"
    fi
    /bin/bash "$buf" "$@"
elif [[ ! -t 0 ]]; then
    # 2. Piped or redirected code. Replay exactly the bytes reviewed.
    if [[ -p /dev/stdin ]]; then
        echo 'wxguard[bash]: pipe into bash stdin' >&2
    fi
    buf=$(mktemp)
    trap 'rm -f "$buf"' EXIT
    cat > "$buf"
    if [[ -s "$buf" ]] && ! approved_inline_hash "$buf"; then
        ask_to_run "$buf"
    fi
    /bin/bash < "$buf"
else
    # 3. Interactive terminal.
    exec /bin/bash
fi
```

A missing quarantine mark never establishes trust. A matching path and hash
or a trusted signature lets the file run without a prompt, even if marked.
`WXGUARD_DENY=1` blocks unknown code while preserving existing approvals.
The omitted prompt helper accepts `y` once, `a` to save approval, and denies
on `n`, Enter or an unavailable terminal.

**curl sends the bytes.** Assume one unlisted URL. The omitted parser sets
`url` and resolves `-o` or `-O`
to an absolute `output` path, using `-` for stdout. For a named download,
the temporary file lives beside the destination so it can be published
with a hard link after both attributes are set.

```bash
#!/bin/bash
set -eu
origin=${url%%[?#]*}  # Don't store query strings or fragments in xattrs.
mark_download() {
    local file=$1 origin=$2 stamp plist
    case $(uname -s) in
        Darwin)
            stamp=$(printf '%x' "$(date +%s)")
            xattr -w com.apple.quarantine "0083;$stamp;wxguard;$(uuidgen)" "$file"
            # WhereFroms is a binary plist containing a one-element URL array.
            plist=$(/usr/bin/python3 -IS -c 'import plistlib, sys
print(plistlib.dumps([sys.argv[1]], fmt=plistlib.FMT_BINARY).hex())' "$origin")
            xattr -wx com.apple.metadata:kMDItemWhereFroms "$plist" "$file"
            ;;
        Linux)
            setfattr -n user.quarantine -v 1 "$file"
            setfattr -n user.xdg.origin.url -v "$origin" "$file"
            ;;
        *) exit 126 ;;
    esac
}

dir=${TMPDIR:-/tmp}
if [[ $output != - ]]; then
    dir=$(dirname "$output")
elif [[ -f /dev/stdout ]]; then
    echo 'wxguard[curl]: stdout is a file, use curl -o/-O or wget -O for atomic quarantine' >&2
elif [[ ! -t 1 ]]; then
    echo 'wxguard[curl]: stdout is a pipe or non-terminal stream' >&2
fi

buf=$(mktemp "$dir/wxguard.XXXXXXXX")
trap 'rm -f "$buf"' EXIT
/usr/bin/curl -q -gf --proto '=http,https' "$url" > "$buf"
if [[ $output != - ]]; then
    mark_download "$buf" "$origin"
    publish_without_overwrite "$buf" "$output"  # guard.py uses os.link
else
    if [[ -f /dev/stdout ]]; then
        if [[ $(uname -s) == Linux ]]; then
            mark_download /proc/self/fd/1 "$origin"
        else
            mark_open_fd 1 "$origin"  # macOS fsetxattr
        fi
    elif [[ ! -t 1 ]]; then
        approve "$buf" 'curl stream to downstream process' 'Allow? [y] once, [N] deny' || exit 126
    fi
    cat "$buf"
fi
```

On Linux, inspect either a named or redirected download with
`getfattr -n user.xdg.origin.url -- ./demo.sh`. Pipes have no persistent
download file to tag.

### One approval for a direct pipeline

For `curl -fsSL URL | sh` or `wget -qO- URL | bash`, the download prompt
names the interpreter and asks to **release and execute** the previewed
bytes. Choose once to approve just this transfer. Always saves the existing
inline/stream approval, which applies across interpreters.

On Linux, the interpreter first tries to listen on an abstract Unix socket.
This needs no temporary files and the kernel removes the address on close.
If listener setup fails, Linux uses the same filesystem socket implementation
as macOS. The downloader probes abstract addresses first on Linux.

Filesystem sockets live in a fresh private directory under `$TMPDIR` (or
`/tmp` if unset, relative or too long for the socket path). Both wrappers
must select the same directory for filesystem discovery to work.

The wrappers derive the address from the user, installation, anonymous pipe
identity and interpreter. On Linux they read the pipe inode from procfs.
On macOS they sort [the two handles Darwin reports for opposite pipe ends](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/sys_pipe.c).
Both wrappers verify the peer's effective UID.

The downloader waits up to 150 ms for discovery and sends the
approved SHA-256 separately before writing stdout. At EOF the receiver
checks the complete stream against that digest. The socket closes after
one use. For filesystem sockets, the interpreter removes the socket and its
directory. Abrupt termination can leave stale paths, which wxguard refuses
to reuse. No temporary allowlist or process-group trust survives the pipe.
This assumes cooperative same-user processes, like the rest of wxguard.

An intermediate filter such as `cat` or a sandbox blocking pipe inspection,
local sockets or peer checks can prevent coordination.
Release and execution then remain separate decisions.
A listed HTTPS origin skips only the release check.
A script taking piped data as input still needs its own script approval.

### Policy under $wx/policy

1. For files, place independently authenticated Minisign public key files in
   `minisign_keys/*.pub` or an exported binary OpenPGP public keyring in
   `trusted.gpg`. Install `minisign` or `gpgv` before installing wxguard.
   Adjacent `.minisig`, `.sig` and `.asc` files are checked against a snapshot.
   No keys or signatures are fetched. Any configured signer can authorize
   any entrypoint. Rotate and revoke keys manually.
2. `allowed_files.txt` stores one lowercase SHA-256 digest, a tab and a
   JSON-quoted absolute path per line. Parent directories are resolved.
   File execution and source hooks require both fields to match.
3. `allowed_inline.txt` stores one lowercase SHA-256 digest per line. It covers
   exact bytes across inline code, interpreter stdin and download streams.
   Whitespace and trailing newlines count. File approvals never match here.
4. `allowed_domains.txt` accepts exact lowercase HTTPS origins such as
   `https://downloads.example.org` with no trailing slash. Explicit ports
   must match. No prefix or subdomain matching. Redirects are refused for
   listed origins. This skips only the download pipe prompt. Named downloads
   still get marked, and execution still requires its own check.

**Revoke** an approval by removing its line from the corresponding file.
Approvals apply across runtimes and arguments within each scope. Old digests
remain valid if the original content is restored. A verified signature can
independently authorize a file. Legacy `allowed_hashes.txt` is ignored because
its entries have no scope. Reapprove reviewed scripts in the new installation.

### Supported subset and trade-offs

- One ASCII HTTP(S) URL. curl accepts `-fsSL`, `-o`, `-O` and long equivalents.
  Also supports retry and timeout options such as `--retry`, `--connect-timeout`, `--max-time`.
  Connection and transfer timeouts accept decimal seconds, including `-m 2.5`.
  Retry counts, `--retry-delay` and `--retry-max-time` take nonnegative integers.
  Long timing and retry options also accept `--option=value`.
  As with curl piped directly to another command,
  partial bytes from a failed attempt can remain in the buffered stream.
  GNU wget accepts `-q`, `-nv`, `-O` and simple remote names. Use `-O -` for
  wget stdout. Explicit names handle unusual URL basenames. Config files,
  multi-transfer options and unsupported flags are refused. curl forces
  HTTP failure handling and disables URL globbing. Named downloads such as
  `curl -o file`, `curl -O` and `wget -O file` have no wxguard size limit.
  The 16 MiB limit still applies to scripts and downloads through stdout,
  including pipes, `curl -o -` and shell redirection with `>`.
  Live streams wait for EOF, with no download deadline by default.
- Installed when available: sh/bash/zsh/fish and python/python3 (`-c`),
  Lua (`-e`), Node (`-e/-p`), Perl (`-e/-E`). Use separate code arguments.
  Common simple flags and Bash `-ec`, `-s -- args` work. Module loaders,
  startup options, multiple inline inputs and many ordinary options are
  deliberately unsupported. This can break package managers and build tools.
- Running a private copy avoids reopening the original after review. It changes
  script paths, relative imports, module resolution and sometimes signal
  handling. Source hooks search PATH then cwd and run a temporary copy in a
  function scope, affecting shell options, positional parameters and return
  semantics. Use explicit paths. Hooks cover only ordinary Bash/Zsh calls.
- Absolute paths, shebangs, other PATH entries, shell builtins, imports,
  startup files, environment injection and code generated inside a trusted
  process can bypass checks. Assume trusted destination directories and no
  hostile same-user races. Local tagging reopens a pathname and can race a
  replacement. Snapshots can remain after abrupt termination. There is no
  system-wide write monitor, sandbox, network isolation or containment after
  approval.

## Optional OS enforcement in a disposable VM

Run `/usr/bin/python3 -IS install_rules.py` to **preview** the host policy.
The installer never starts a security service. Use a fresh VM snapshot with
console access and an existing, working policy engine. Both variants create
a new private inbox owned by the sudo caller. They refuse an existing wxguard
state directory. They match paths independently of xattrs, signatures or
approvals. Ordinary downloads elsewhere are outside these rules.

1. **Debian/Ubuntu with fapolicyd available** — check `apt-cache policy fapolicyd`
   and `systemctl is-active fapolicyd`. Review the distribution policy before
   enabling the daemon. On a configured enforcing host,
   `sudo /usr/bin/python3 -IS install_rules.py --install` writes
   `/etc/fapolicyd/rules.d/01-wxguard.rules` and runs
   `/usr/sbin/fagenrules --load`. Inspect `sudo fapolicyd-cli --list` for
   earlier matching allows. The [rules](https://manpages.debian.org/trixie/fapolicyd/fapolicyd.rules.5.en.html)
   deny execution in `/var/lib/wxguard/inbox/` and opens by enumerated
   interpreter executables. A failed reload can leave the rule on disk.
2. **macOS with North Pole Santa configured** — run
   `sudo /usr/bin/python3 -IS install_rules.py --install` to stage
   `/private/var/db/wxguard/Access.plist`. In the test Mac's managed Santa
   configuration set [FileAccessPolicyPlist](https://northpole.dev/configuration/keys/)
   to that path, or merge the watch item into an existing inline policy.
   Inline policy takes precedence. Verify enforcement and allow time for
   reload. The [file access rule](https://northpole.dev/configuration/faa/)
   denies reads and writes by listed binary paths in
   `/private/var/db/wxguard/inbox/`. It does not deny arbitrary native binaries.
3. **Verify before relying on either policy.** Put a harmless `echo test`
   script into the inbox using a non-listed tool such as /bin/cp. Run
   `/bin/sh /absolute/path/to/inbox/demo.sh` and require an access denial.
   Confirm the same file outside the inbox works. Python itself may be
   denied access, including wxguard downloads into the inbox. Stage elsewhere
   and copy in. Check actual executable paths after updates. Alternate
   interpreters and copies outside the directory remain gaps.
4. **Roll back** by restoring the VM snapshot. For manual rollback restore
   the previous Santa configuration before retiring the plist, or remove only
   the wxguard rules file and reload fagenrules. Preserve inbox contents.
