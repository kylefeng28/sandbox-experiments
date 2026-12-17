# unpipe
unpipe: safer alternative to curl + bash

`unpipe` reads a `curl ... | bash` installer script without running it, works out what it
would do on this machine, and lets you review that plan before running it.

It parses the script, answers the questions installers ask about your machine
(OS, arch, distro, libc, installed tools, etc), and reduces the script to a reviewable list of actions.
If you ask it to, it then performs those actions itself, natively, with guardrails.

```sh
uv run unpipe https://example.com/install.sh
# or
curl -fsSL https://example.com/install.sh | uv run unpipe
```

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
- `--allow-insecure` permit insecure http downloads

## How it works

- `fetch.py` loads a script from URL, file, or stdin
- `shparse.py` parses the bash subset used by installers into an AST. Unsupported syntax raises `ParseError` rather than guessing.
- `hostinfo.py` detects platform, arch, distro, libc, package manager and tools.
- `interp.py` walks the AST against `HostInfo`, resolving probes, tests, loops,
  functions and `case` branches, and records side effects as `Action`s. Anything undecidable is marked conditional.
- `commands/` maps known tools to actions: `network` (curl, wget), `extract`
  (tar, unzip), `shell` (mkdir, rm, touch, mktemp), `fileops` (cp, mv, ln,
  install, chmod), `packages` (apt, pacman, dnf/yum, zypper, apk, brew), and
  `verify` (sha256sum).
- `actions.py` is the action model. `executor.py` carries out actions using
  guardrails, avoiding running in a shell directly. `pkgmgr.py`, `github.py`,
  `render.py` and `cli.py` support that.

Anything unpipe cannot map to a known action becomes a blocker, and a plan with
blockers is refused before it touches anything.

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
  scripts (`--follow`), `sha256sum`-and-compare flows, associative arrays. Indexed arrays (`a=(…)`, `a+=(…)`, `"${a[@]}"`,
  `${#a[@]}`, `${a[N]}`) are supported.

## Development

```sh
uv run python -m unittest discover -s tests -t .
```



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

## Output redirection

`cmd > file` for a command unpipe doesn't specially handle is graded by the destination instead of being a flat "unknown":
if the command's output is computable (e.g. `head`/`sed`/`awk` on known text) it becomes a native `write-file`; otherwise it is an
`Unknown` blocker whose risk comes from the path: `/tmp`, `/var/tmp`, scratch dir -> LOW; under `$HOME` -> MEDIUM; anything else,
a path containing `..`, or a path whose start is unresolved -> HIGH. A partly unknown path is judged by its known directory
prefix (`$HOME/.local/share/<unknown>` is MEDIUM). `> /dev/null` is ignored.
