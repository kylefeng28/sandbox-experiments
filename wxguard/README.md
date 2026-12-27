# wxguard

Catch accidental `curl | sh`, inline commands and newly written scripts before a
wrapped interpreter runs them. This experiment assumes a cooperative user, a
trusted environment and trusted tool binaries. **A PATH wrapper is bypassable.**
The optional OS policies cover a dedicated inbox only.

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

4. Review demo.sh, run the commands below and enter `a` at the first prompt.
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
experiment as a privileged command filter. Both installs refuse existing
directories. A user-writable install offers no protection from that user.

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

For an older installation, start a shell without the old wrappers on PATH
and run `./install.sh "$HOME/.local/lib/wxguard-cli"` from this directory.
Use `"$HOME/.local/lib/wxguard-cli/bin/wxguard" doctor` to inspect the new
prefix. It starts with empty policy stores. Review any keys and allowlists
before migrating them. Update the wrappers and guard.py together.

## What gets checked

| Input | Behavior |
| --- | --- |
| curl / GNU wget to a named file | Buffer successful transfer, set quarantine and origin on a private file, publish by hard link without replacing existing paths. Fail closed on tagging or link errors. |
| Download to regular stdout (`>`) | Warn and tag the open descriptor before releasing bytes. Prefer `curl -o file`, `curl -O` or `wget -O file`. The shell may already have truncated or followed a symlink. Append redirection can mislabel existing content. |
| Download to a pipe | Warn, buffer and request permission before releasing unknown bytes. Terminal output passes through, including possible control sequences. |
| Interpreter stdin | Warn on pipes. Buffer non-TTY code through EOF, check it and replay via stdin. With an explicit script or command, stdin is data and passes through. |
| Inline code or regular script | Check even without an xattr. Unknown files owned by the caller with one link get a best-effort quarantine mark. Inline and piped bytes have no persistent file to tag. |

A wrapped pipeline can ask twice, for release and execution. Prompts use
/dev/tty, show an escaped 400-byte preview and SHA-256, and default to denial.
A preview cannot establish safety. Root, missing controlling terminal or
`WXGUARD_DENY=1` disables prompts. **Set the variable in automation**
even when a controlling terminal exists. Use `set -o pipefail` in Bash/Zsh to
notice upstream denial when the receiver sees an empty stream. Approvals
preserve quarantine marks.

Each wrapper labels its own messages on stderr. In `curl | sh`, look for
`wxguard[curl]` on download warnings and `wxguard[sh]` on execution warnings.
Terminal labels use yellow for warnings, red for blocks and green for saved
approvals. A bold cyan **Approval required** prompt asks for a decision.
Redirected logs stay plain. Set `NO_COLOR=1` to disable styling everywhere.

Enter **y** for one run, **a** or **always** to save and run, or press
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
  GNU wget accepts `-q`, `-nv`, `-O` and simple remote names. Use `-O -` for
  wget stdout. Explicit names handle unusual URL basenames. Config files,
  multi-transfer options and unsupported flags are refused. curl forces
  HTTP failure handling and disables URL globbing. Inputs are limited to
  16 MiB each. Live streams wait for EOF, with no download deadline.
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
