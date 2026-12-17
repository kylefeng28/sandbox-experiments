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

## Development

```sh
uv run python -m unittest discover -s tests -t .
```
