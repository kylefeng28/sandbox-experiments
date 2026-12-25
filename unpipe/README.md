# unpipe

`curl … | bash` runs whatever the server sends you, with your privileges, before you can look at it.
`unpipe` fetches the script but **never executes it** (unless you explicitly choose the shell fallback below). It parses the shell, answers the questions
installers ask about your machine (OS, arch, distro, libc, which tools exist), and reduces the script to
the thing it actually does: a short, reviewable list of actions. Optionally it then performs
those actions itself, natively, with guardrails.

```
$ unpipe --plan "curl -fsSL https://example.com/install.sh | sh -s -- -y"
unpipe plan for https://example.com/install.sh
  host:    linux/amd64 distro=debian pkg=apt
  script:  sha256 88bc…
  risk:    MEDIUM   executable: yes

What it actually does on this machine:
   1. [low]     create scratch directory $UNPIPE_TMP/tmp1
   2. [medium]  download https://github.com/acme/tool/releases/latest/download/tool_linux_amd64.tar.gz -> $UNPIPE_TMP/tmp1/tool.tgz
   3. [low]     extract $UNPIPE_TMP/tmp1/tool.tgz into $UNPIPE_TMP/tmp1
   4. [low]     copy $UNPIPE_TMP/tmp1/tool -> $HOME/.local/bin/tool (mode 755)
   5. [medium]  add to ~/.bashrc: export PATH="$HOME/.local/bin:$PATH"
```

## Usage

```sh
uv run unpipe <url | file | - | "curl … | sh -s -- args">   # plan, then (on a terminal) ask whether to run it
curl -fsSL https://example.com/install.sh | uv run unpipe    # same, script read from stdin; the prompt uses /dev/tty
uv run unpipe --plan <same>                                  # analyze only; nothing is executed
uv run unpipe --run  <same>                                  # plan, confirm (or -y), then do it natively
```

Flags go straight after the command (`uv run unpipe --plan URL`); a leading `--` (`uv run unpipe -- --plan URL`) is accepted too.
Without `uv`: `PYTHONPATH=src python3 -m unpipe …`. Python ≥ 3.10, no third-party dependencies.

## Flags

Analysis:

- `--plan` analyze only; nothing is executed
- `--run` show the plan, confirm (unless `-y`), then execute it natively
- `--json` print the plan as JSON (implies `--plan`)
- `--arg VALUE` pass an argument to the script, e.g. `--arg=-y` (repeatable)
- `--os`, `--arch`, `--distro` analyze for another machine
- `--allow-insecure` permit insecure http

Execution:

- `-y`, `--yes` skip the confirmation prompt
- `--dry-run` walk through the plan without changing anything
- `--pin URL=SHA256` require a download to match a checksum
- `--allow-path DIR` permit writes under another directory
- `--modify-shell` allow appending to shell rc files
- `--allow-exec` allow running a binary the script downloaded
- `--allow-insecure` permit insecure http downloads (alias `--allow-http`)

With no mode flag unpipe shows the plan and, if it can talk to a terminal (stdout is a tty and stdin or `/dev/tty` is
available, so it works for `curl … | unpipe`), asks `Run this plan? [y/N]`. Otherwise (CI, redirected output) it only prints
the plan. `--plan` and `--run` are mutually exclusive; `--run` never skips the prompt unless `-y` is given.

**Reviewing the script.** If there is no earlier version of the script to compare with (first time seen, or it came from
stdin) unpipe asks `Show the script (N lines) before going on? [y/N]` and opens it, syntax colored, in a pager. When it changed
since you last ran it, the diff prompt (see *History*) opens a colored diff in the pager, as `yay` does for AUR packages.
The pager is `$UNPIPE_PAGER`, else `$PAGER`, else `less` (run with `LESS=FRX` unless you set `LESS`); colors respect `NO_COLOR`.
Off a terminal the text is printed plain.

**Plans with blockers.** unpipe never silently drops or guesses a step. If the plan has blockers it does not run the guardrailed
plan; instead it says so and asks `Run the original script in a shell anyway? [y/N]`. Yes runs the *original* script with
`sh`/`bash` (per its shebang) exactly as `curl | sh` would: **no guardrails**, full access to your account, the script's
exit status is returned. `-y` deliberately does not answer this question, `--dry-run` never falls back, and with no terminal
to ask on it refuses (exit 3). A shell run is recorded in the history as a run (`ok`/`failed`).

## How it works

| module | job |
| --- | --- |
| `fetch.py` | Load the script from a URL / file / stdin, or pull the URL and `-s -- args` out of a pasted one-liner. https only, 5 MiB cap. |
| `shparse.py` | Side-effect-free bash parser → AST (pipelines, `if`/`case`/loops, functions, heredocs, `[[ ]]`, arrays, `$(( ))`, …). Unsupported syntax raises, it never guesses. |
| `hostinfo.py` | Platform / arch / distro / libc / package manager / installed tools. Overridable to plan for another machine. |
| `interp.py` | Abstract interpreter. Resolves `uname`, `/etc/os-release`, `command -v`, string tests, `case`, functions, `shift`/arg loops against `HostInfo`; records every side effect as an `Action` instead of doing it. |
| `commands/` | Intent handlers, one module per tool family: `network` (curl, wget), `extract` (tar, unzip, zstd/gzip/xz/bzip2 incl. pipes into tar), `textparsing` (head, tail, cut, tr, grep, **sed**, **awk**), `shell` (mkdir, rm, touch, mktemp, **find**), `fileops` (cp, mv, ln, install, chmod), `packages` (apt, pacman, dnf/yum, zypper, apk, brew), `verify` (gpg, apt-key, sha256sum), `posix` (see below). To add a command, write `h_foo(st, c)` and list it in that module's `HANDLERS`. |
| `sedlib.py` / `awklib.py` | Pure sed and awk subset engines (no processes). They evaluate filters on known text, and `sedlib` also applies `sed -i` edits natively. |
| `actions.py` | The IR: `Download`, `Extract`, `FileOp`, `PackageInstall`, `WriteFile`, `ShellRcEdit`, … each with a risk level. |
| `executor.py`, `pkgmgr.py`, `github.py` | Performs actions with plain Python (no shell). Package managers get an argv built from validated names; GitHub release downloads are checked against the digest GitHub published. |
| `parsing/` | Pluggable parser backends behind one interface (see below), plus shellcheck linting and cross-checking. |
| `render.py`, `cli.py` | Report and CLI. |

### What it will not do for you

Anything it can't map to a known action becomes a **blocker**, and running refuses the whole plan before
touching anything:

* `eval`, `source`, `sh -c`, `curl | sh` inside the script, interpreters (`python -c`, `perl`, …)
* unknown commands, sed/awk programs that run commands or write files (`w`, `e`, `system()`, `print > f`, `-f`), `curl` that *uploads* data, `tar -I prog`
* values that depend on a live response (`VERSION=$(curl …/latest)`) or an unknowable probe → marked `[conditional]`
* executing something the script downloaded (`RunBinary`): refused unless `--allow-exec`
* editing `~/.bashrc` & co: skipped unless `--modify-shell` (the line is printed so you can add it yourself)

### Decompression, keys and `install`

* `curl … | zstd -d | tar -x`, `zstd -dc f | tar -x`, `tar --zstd`, `tar -I zstd` and the gzip/xz/bz2 equivalents are
  planned as `Decompress` + `Extract`. zstd uses Python 3.14's stdlib module if present, otherwise the `zstd` binary.
  Output is size-capped (4 GiB) and partial files are removed on failure.
* `gpg --dearmor` is done in pure Python (no gpg needed). `--import` and `--verify` run `gpg` with an argv we build.
  A verify is *assumed* to pass when planning; the executor aborts the run if it doesn't, so a script's
  "verification failed, continue anyway" branch is never taken. Keyserver fetches and `apt-key add` are blockers.
* Key files may be written to `/usr/share/keyrings` and `/etc/apt/keyrings` (you still need the permissions).
  Repository definitions such as `/etc/apt/sources.list.d` are deliberately **not** allowed without `--allow-path`.
* `install -m MODE src dest` / `-D` / `-d` / `-t` is one `FileOp(install)`: parents created, mode applied, file replaced atomically
  (never written through a symlink); directories are refused, like the real `install`.

### Executor guardrails

https only (redirects too); writes/removes confined to `$HOME`, the scratch dir, `/usr/local`, `/opt`
(plus `--allow-path`); `$HOME` itself can't be removed; tar extracted with the `data` filter, zip
members path-checked and symlinks refused; downloads capped at 1 GiB, sha256 printed, `--pin` enforced,
GitHub's published digest verified when available; package manager must match the host's.

## Honest limitations

* This is static analysis of a dynamic language. It is a reviewer's aid and a guard, **not a sandbox**.
  Read the plan.
* Real-world installers are dynamic. Tried on `aws`, `rustup`, `mise`, `claude`, `opencode`, `kiro`,
  `codex`, `herdr`, `hermes`: all parse and none comes out silently clean, but most end up with `[conditional]` steps
  (version looked up at run time, `od`/ELF probes, `jq` over a manifest) and so are *plan-only*. That is the
  intended failure mode: you see what it would do and what it can't vouch for.
* Not yet: resolving "latest version" lookups at run time, `cosign`/`minisign` verification, following nested
  scripts (`--follow`), associative arrays. Indexed arrays (`a=(…)`, `a+=(…)`, `"${a[@]}"`,
  `${#a[@]}`, `${a[N]}`) are supported.

## Development

```sh
uv run python -m unittest discover -s tests -t .
```


## POSIX / coreutils tools

`commands/posix.py` (pure logic in `commands/posixtext.py`) handles the standard tools installers lean on. Text filters run
**only on known stdin text**; with file operands, unknown/tainted (`⟦…⟧`) input or a flag that isn't modelled the result stays
unresolved. Nothing is guessed, and nothing is executed.

* filters: `fold` (-w -s -b), `column -t` (-s -o), `fmt` (only single-line paragraphs), `expand`/`unexpand` (-t N, -a),
  `rev`, `tac`, `nl` (-b -n -w -s -v -i), `sort` (-u -n -r -V -f -b -k -t; refuses when C and locale collation could
  disagree), `uniq` (-c -d -u -i), `wc` (-l -w -c -m; GNU/macOS padding), `paste` (-s -d, `-` operands), `join`
  (pure function; files are never read), `base64` (encode/decode, -w), `md5sum`/`sha1sum`/`sha224sum`/`sha384sum`/`sha512sum`/`b2sum`
  of stdin, `xxd -p`/`-r -p`, `od -An -tx1`, and full `printf` (`%s %b %d %i %u %x %X %o %c`, widths, reused formats) and `echo -e`.
* pure helpers: `basename` (-a -s, SUFFIX), `dirname`, `realpath -s`, `seq`, `expr` (arithmetic, comparisons, `|` `&`, `length`, `substr`).
* read-only inspectors (`ls`, `stat`, `du`, `df`, `file`, `readlink`, `realpath`, `date`, `hostname`, `uname`, `id`, `whoami`, `getconf`,
  `nproc`, `printenv`, `tput`, `stty`, `clear`, `sleep`, `umask`, `ulimit`, `trap`, `wait`, `read`, `getopts`): LOW; the paths they
  read are recorded in `State.reads`. `date -s` / `date MMDD…` and `hostname NAME` are blockers (they change the system).
* `rmdir` of a scratch dir is a no-op; elsewhere, and `chown`/`chgrp`, `md5sum -c` and friends are blockers (not performed natively).
  `touch` risk now follows the destination like redirects do.

## sed, awk and find

* `sed` / `awk` on known text are evaluated by unpipe's own engines, so `v=$(echo "$tag" | sed 's/^v//')` stays resolved.
  sed supports `s` (flags `g p i N`), `y d p q =`, addresses (`N`, `$`, `/re/`, ranges, `!`), BRE and `-E`.
  awk supports fields, `NR`/`NF`, patterns, `-F`/`-v`, `printf`, simple arithmetic and `substr/length/tolower/toupper`.
  Unsupported syntax leaves the value unresolved (so anything depending on it is marked conditional); it is not executed.
* `sed -i[SUFFIX] script file` becomes an `edit-file` action: applied natively (atomic replace, mode kept, optional backup,
  path confined to the allowed roots, symlinks refused).
* `find` that only searches is harmless. `-delete`, `-exec rm -rf {} +` and `-exec chmod MODE {} +` with
  `-name/-iname/-type/-mindepth/-maxdepth/-mtime +N` become a `find-apply` action: symlinks are not followed and every match is
  validated against the allowed roots before anything is changed. Any other `-exec`, or an unsupported predicate on a destructive
  find, is an `Unknown` blocker.

## Wrapped commands

Commands that run another command are unwrapped, and the inner command is analyzed exactly as if it stood alone
(`src/unpipe/commands/wrappers.py`): `env` (`-i`, `-u`, `-C`, `-S`, `NAME=val`), `nice`, `nohup`, `time`, `timeout`,
`command`, `exec`, `builtin`, `setsid`, `stdbuf`, `ionice`, `flock FILE cmd` (the lock file shows up as a write),
`xargs` (its arguments come from stdin at run time, so what it does is *conditional* and blocks execution) and
`sudo`/`doas` (everything the inner command does is marked privileged and raised to HIGH). The outer command inherits
the inner one's risk; an unknown inner command is an Unknown blocker. `env` or `sudo -v` with no command is benign.
An option unpipe doesn't understand (`flock -c 'string'`, `sudo -s`, `time -o FILE`, `xargs -a FILE`, ...) makes the
command an Unknown rather than being guessed at.

`find` is read-only unless it has `-delete` or `-exec`/`-execdir`/`-ok`/`-okdir`. `-exec rm`/`chmod MODE` on `{}` stay
the native `FindApply` action; any other `-exec CMD {} ;|+` analyzes `CMD` (with `{}` as an unknown file) through the
same dispatch, conditionally, so `-exec stat {} +` is read-only and an unknown command is a blocker.

## Output redirection

`cmd > file` for a command unpipe doesn't specially handle is graded by the destination instead of being a flat "unknown":
if the command's output is computable (e.g. `head`/`sed`/`awk` on known text) it becomes a native `write-file`; otherwise it is an
`Unknown` blocker whose risk comes from the path: `/tmp`, `/var/tmp`, scratch dir -> LOW; under `$HOME` -> MEDIUM; anything else,
a path containing `..`, or a path whose start is unresolved -> HIGH. A partly unknown path is judged by its known directory
prefix (`$HOME/.local/share/<unknown>` is MEDIUM). `> /dev/null` is ignored.

## Parsers

The interpreter consumes one AST (defined in `shparse.py`); *backends* in `parsing/` produce it:

| Backend | What it is | Status |
|---|---|---|
| `builtin` (default) | our own lexer/parser for the bash subset installers use | zero dependencies; parses all 9 sample installers |
| `bashlex` | adapter over the [`bashlex`](https://pypi.org/project/bashlex/) package (`pip install bashlex`, or the `bashlex` extra) | structure comes from bashlex, but each word is re-lexed by our word lexer so quoting semantics match. bashlex itself rejects `[[ ]]`, `(( ))`, `case`, `$#`, quoted heredoc delimiters and more, so it parses **none** of the 9 sample installers; failures fail closed |
| shellcheck | **not a backend**: it emits diagnostics, not a syntax tree | used as an independent syntax check (SC1xxx errors) |

`--parser bashlex` selects a backend; bashlex is an optional extra, so run it as `uv run --extra bashlex unpipe --parser bashlex …`
(or `uv sync --extra bashlex` once). Without it installed, unpipe says so and exits 2. `--cross-check` (**on by default**; `--no-cross-check` to skip, `-v` to see its notes) parses the script with every other available parser and asks shellcheck
whether it is syntactically valid; any structural disagreement, or a validity disagreement with shellcheck, adds an `Unknown`
blocker, because "we parsed it differently from bash" is the failure that matters for a tool like this. A second parser that merely
can't handle the script is only a note on stderr. Shellcheck agrees with the built-in parser's accept/reject verdict on all 9 samples.

Adding a backend: implement `parse(src) -> shparse.Seq`, register it in `parsing.FACTORIES`, and the interpreter (including nested
`$(...)` bodies), `--parser` and `--cross-check` pick it up. `tests/test_parsing.py` compares the skeletons of every parser on shared
snippets; its bashlex and shellcheck tests are skipped when those aren't installed.

## Verification steps

Checksum and signature checks are first-class plan steps, shown with *where each ingredient comes from*:

```
 7. [low]     verify sha256 of $HOME/tool
      expected sha256: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08      <- exact digest when statically known
      file comes from: https://dl.example/rel/tool
 9. [low]     verify sha256 of $HOME/.claude/downloads/claude-⟦version⟧-⟦platform⟧
      expected sha256: ⟦checksum⟧  (runtime value)
      expected value comes from: $checksum, derived from the response of https://downloads.claude.ai/.../⟦version⟧/manifest.json
10. [medium]  import PGP key $UNPIPE_TMP/tmp1/aws-cli.key into $UNPIPE_TMP/tmp1/gpghome
      key comes from: literal in the script
      key fingerprint: FB5DB77FD5C118B80511ADA8A6310ACC4672475C
11. [low]     verify PGP signature … of …
      signature comes from: https://…/awscli.zip.sig     signed file comes from: https://…/awscli.zip
      trusted key fingerprint: FB5DB77F…
```

* Recognised forms: `sha256sum -c FILE`, `echo "$sum  $file" | sha256sum -c -`, and the comparison idiom
  `[ "$(sha256sum f | cut -d' ' -f1)" = "$expected" ]` (also `shasum -a 256`, also inside functions / `if`).
  Like `gpg --verify` it is *assumed to pass* when planning; the executor aborts the run if it doesn't.
* If the expected digest is a runtime value (from a downloaded manifest, a `jq`/regex extraction, ...) the plan names the variable
  and the URL it was derived from; such a step is conditional, so the plan is a blocker rather than a silent "trust me".
* A key embedded in the script has its fingerprint computed at plan time (needs `gpg` on the machine; nothing is imported).
  At run time the executor logs the key fingerprint, the signer (`good signature from …`, `signed by key …`), and for checksums
  both the expected and the actual digest, and it refuses a signature made by a different key than the one the plan showed.

## Obfuscated and assembled commands

Unpipe checks how a command name was built. One or two plain assignments keep the underlying
command's usual risk. For example, `manager=apt` followed by `install="$manager -qq install"`
and `$install widget` produces a package install action. Unresolved commands still block execution.
Printing a variable or using ANSI colors in a log message does not by itself trigger this warning.

Unpipe reports a **CRITICAL** blocker when it detects any of these patterns in a command name
or text interpreted by `eval` or a shell:

* Three or more linked variable assignments, counting the initial definition.
* Fragments joined inside the executable name, such as `"${start}${finish}"`. Appending flags
  after a space or putting a directory variable before a literal filename does not count.
* Numeric escapes or decoder output, such as `xxd -r` or `base64 --decode`, carried into the command.

The report shows each original assignment once and lists its resolved commands underneath in order.
Repeated identical commands have a count. For example,
if `tool` was decoded from octal escapes to `echo`, the report can show

```text
[CRITICAL] found obfuscated/assembled command:
      obfuscated: result=$(printf '%s' hello | "${tool}" "$value")
      deobfuscated: echo ⟦value⟧
```

The expanded line is a display of arguments. Missing quoted variables and unresolved values
appear as `⟦name⟧`. The JSON action `assembled-command` includes both `obfuscated` and
`deobfuscated` in full. The normal action analysis continues alongside this warning.

## Piped shell payloads

A pipeline into a shell such as `sh`, `bash`, or `/bin/zsh` is **CRITICAL** and blocks native execution,
including through `env` and `sudo`. The unsafe fallback requires typing `run anyway`.

Use `unpipe --plan suspect.txt` on a saved script. The report previews up to 4,096 characters of
piped text, escapes terminal controls and marks unresolved fragments. For example, the literal
`printf '\143\165\162\154'` decodes to `curl`. The analyzer also understands hex and Unicode
escapes (`\xHH`, `\uHHHH`, `\UHHHHHHHH`). When the input comes from a download, the plan shows
the source URL without fetching the payload.

For known shell input up to 65,536 characters, unpipe inspects one layer and lists up to 20 possible
actions separately from executable steps. Shell dialects and runtime values can change the result.
`--json` includes the full recovered `payload` (null for unknown input), `partial`, `shell`, and `findings`.
Treat reports as sensitive because decoded text may contain credentials.

## Hidden and lookalike characters

Before parsing (so it also works on scripts that don't parse), unpipe scans the raw text for characters that make
what you read differ from what runs ("Trojan Source", CVE-2021-42574). Each finding is reported as `line:col`, the
code point and Unicode name, and the surrounding line with hidden characters shown as `<U+202E RLO>`; unpipe never
echoes such characters to your terminal.

| Severity | What |
|---|---|
| **CRITICAL** (a new top risk level) | BIDI controls (U+202A-202E, U+2066-2069, U+200E/F, U+061C), zero-width and other format characters (U+200B-D, U+2060, U+00AD, a BOM anywhere but the first byte), U+2028/9, NUL/ESC/other C0, DEL and C1 controls, unassigned/private code points. Anywhere, comments included. Never executable, always a blocker; the confirmed shell fallback prints a loud warning and needs you to type `run anyway`. |
| HIGH | printable non-ASCII in a command name, URL, path or variable name (homoglyphs), non-ASCII spaces in code, a bare `\r`. Blocks execution. |
| MEDIUM | a quoted word mixing Latin with Cyrillic/Greek lookalikes, non-ASCII spaces in prose, a BOM at the start of the file. |
| LOW | visible non-ASCII (accents, emoji) in comments, heredoc text or string text. |

The findings appear in `--plan` and `--json` as `suspicious-text` actions (with a `findings` list). The scan is in
`src/unpipe/textscan.py`.

## History and change detection

unpipe remembers every script it sees, keyed by its source (the URL, or the file's absolute path, or `--as ID`), so it can tell
you when an installer changed. For each source it stores each distinct version (by sha256) with first/last seen, run dates
(`ok`/`failed`), and the script text, as **data that is never executed**. Default location: `$UNPIPE_STATE_DIR`, else
`$XDG_STATE_HOME/unpipe`, else `~/.local/state/unpipe` (mode 700).

When the sha256 differs from the version you last *ran* (or, if you never ran one, the most recently seen different version),
unpipe always prints a summary of what changed **in what the script does**, then offers the text diff:

```
history: THE SCRIPT HAS CHANGED since you last ran it on 2026-11-17
         sha256 f6d9f3bb -> 2c5506d1
what changed in what the script does (old version re-analyzed on this machine):
  risk:          HIGH (unchanged)
  verification:  0 -> 3 checksum/signature checks          (or "... (FEWER CHECKS THAN BEFORE)")
  download hosts: +downloads.claude.ai -old-bucket.example.invalid
  steps:         10 -> 18
  script text:   +3 -5 lines
  steps changed (same step, different details):
    ~ download https://[old-bucket.example.invalid -> downloads.claude.ai]/claude-code-releases/latest -> <captured>
  steps added:
    + verify sha256 of $HOME/.claude/downloads/claude-⟦version⟧-⟦platform⟧  [conditional]
      expected value comes from: $checksum, derived from the response of https://downloads.claude.ai/.../manifest.json
Show the full text diff against that version? [y/N]
```

* The old script is **re-analyzed with the current host and the current unpipe**, so the two plans are directly comparable
  (the summary compares parsed steps, not text). A cosmetic edit says "what it does is unchanged".
* On a terminal it asks before showing the text diff, which opens colored in a pager; `--diff` always shows it (plain when not
  on a terminal); otherwise it hints.
* Flags: `--history` (list recorded versions for a source), `--no-history`, `--history-dir DIR`, `--as ID`, `--diff`.
  `--json` includes a `history` object with the same summary. Scripts read from stdin aren't tracked.
* Only `--run`/an accepted prompt that actually executes counts as a run (`--plan` and `--dry-run` don't); failed runs are
  recorded as `failed` and don't become the comparison baseline.
* A corrupt or unwritable history never blocks the run (it prints `history disabled` and carries on). At most 100 versions per
  source are kept.

Try it offline with the bundled synthetic older versions of the mise, rustup and claude installers: see `examples/README.md`
(`examples/seed_history.py` pretends you ran them last month).

## Examples

`examples/scripts/` has small sample installers (benign, distro-branching, wrappers, sensitive paths, known-text resolution,
hostile, and a generator for Trojan-Source ones) with the verdict each should get; see `examples/scripts/README.md`.

## File and network inventory

Besides the step list, unpipe derives an inventory from the plan (`src/unpipe/inventory.py`, pure, nothing is run):
what the script **reads**, **creates/writes**, **modifies** (sed -i, appends, chmod, keyring imports), **removes** and
which **directories** it creates, the **network** requests it makes (downloads, piped streams, refused uploads such as
`curl -d`), the **executables it installs**, and the **sensitive** paths it touches. A compact summary is shown under
the plan whenever it is non-empty; `--inventory` shows every path (also with `--plan`), and `--json` has an
`inventory` object.

- Paths are shown symbolically (`$HOME/.local/bin/x`, `$UNPIPE_TMP/...`) and, in the full view, expanded
  (`/home/me/.local/bin/x`; the scratch dir is `<scratch>`). A partly unresolved path keeps its known prefix and the
  `⟦marker⟧` for the rest (`[partly unresolved]`).
- **Installed executables**: files written by `install -m755`, `chmod +x`, a copy/move of something already executable,
  or (marked *inferred*) a file copied/linked/extracted into a bin directory, since copies and tar keep the source mode.
  Each one says whether its directory is on `PATH` (a standard system dir or one in the current `$PATH`), is a
  conventional user bin dir (`~/.local/bin`, `~/.cargo/bin`, `~/bin`, ... usually on PATH once your profile adds it) or
  is merely named `bin`.
- **Sensitive** categories: `shell-rc`, `ssh`, `credentials`, `autostart` (systemd units, cron, XDG autostart, launchd),
  `system` (`/etc`, `/usr`, `/var`, ...), `dotfile` (`$HOME/.something`), `privileged` (done with sudo),
  `unresolved-path` (the destination is not known) and `path-traversal` (`..`). Scratch-only paths are never flagged.
