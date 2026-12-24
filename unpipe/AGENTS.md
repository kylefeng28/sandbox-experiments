# AGENTS.md

Guidance for AI coding agents working on **unpipe**. See `README.md` for user-facing docs and `HANDOFF.md` for the current state.

## What this is

`unpipe` takes a `curl … | bash` installer, **never executes it**, statically analyzes it, and reduces it to a reviewable
list of actions (download, extract, copy, chmod, package install, …). It can then perform those actions itself, natively
(no shell), with guardrails. Python ≥ 3.10, **zero required dependencies** (stdlib only).

## Commands

```sh
# tests (stdlib unittest; uv may not be installed)
PYTHONPATH=src python3 -m unittest discover -s tests -t .
PYTHONPATH=src python3 -m unittest tests.test_sed_awk_find          # one module

# run the tool
PYTHONPATH=src python3 -m unpipe --plan <url|file|->               # analyze only
PYTHONPATH=src python3 -m unpipe <url|file>                        # plan, then ask (on a tty)
uv run unpipe --plan <url>                                         # same, with uv
```

Use an **absolute** `PYTHONPATH` if you `cd` elsewhere. Do not use `python3 -I` with `PYTHONPATH` (`-I` ignores it).
Tests that need optional tools (bashlex, shellcheck, real `zstd`/`gpg`) skip themselves when missing.

## Architecture (data flow)

```
script text ──parsing/──▶ AST (shparse nodes) ──interp.py──▶ Plan(actions) ──render.py / executor.py
                                   ▲                  │
                       commands/ handlers ◀───────────┘ (curl, tar, zstd, gpg, sed, find, apt, …)
```

- `parsing/` — pluggable parser backends behind `parsing.parse()`. `builtin` = `shparse.py` (default, hand-written bash
  subset). `bashlex` = optional adapter. shellcheck is a *linter* (no AST), used by `parsing/crosscheck.py`.
- `interp.py` — abstract interpreter. Walks the AST against a `HostInfo` (uname, `/etc/os-release`, `command -v`, case/if,
  functions, loops, arrays), resolves what it can, and records side effects as `Action` objects.
- `commands/` — one module per tool family; each exports `HANDLERS` (name → `fn(state, cmd) -> Res`) and
  `CONSUMES_REDIRECT`. `commands/__init__.py` merges them and asserts no duplicates. To add a command: write
  `h_foo(st, c)` in the right module and list it in `HANDLERS`.
- `actions.py` — the IR. Every action has a `risk` (low/medium/high), `executable`, and `conditional`.
- `executor.py` — performs actions natively (no shell). `state.py` — `State`, `Cmd`, `Res`, `Stream`, `parse_args`.
- `sedlib.py`, `awklib.py`, `commands/textparsing.py` — pure sed/awk/head/tail/cut/tr engines on *known text*.
- `history.py` — per-source version store (sha256 + dates + script text, kept as data); `plandiff.py` — summary of parsed-plan
  changes between two versions (the old script is re-analyzed now, not replayed from storage).
- `viewer.py` — pager (`$UNPIPE_PAGER`/`$PAGER`/`less`) + ANSI diff and shell highlighting; `shellrun.py` — the confirmed unsafe fallback.
- `cli.py` — flags `--plan`, `--run`, `--parser`, `--[no-]cross-check` (default on); no flag = plan then prompt via `/dev/tty`.

## Invariants — do not break these

1. **Never execute the analyzed script**, and never feed script content to a shell. The executor uses argv lists only.
   The single exception is `shellrun.py`, the *user-confirmed* fallback when the plan has blockers: `cli._unsafe_fallback`
   asks on the terminal (not answered by `-y`, never under `--dry-run`/`--plan`/`--json`, refuses with no tty) before running the
   original script in a shell. Don't add any other path to it.
2. **Fail closed.** Anything not understood becomes an `Unknown` action (a blocker). An empty analysis, an analyzer
   crash, an unparseable script, and an unconditional `exit` all become blockers/warnings. Never add a path that silently
   drops a command.
3. **Unresolved values are tainted.** Text derived from an unknown is tagged with the marker `⟦name⟧` (`UNRES`); anything that
   touches it is `conditional`, and conditional actions block execution. Markers must contain no whitespace (they must
   survive word splitting). A partly known value keeps its known text (`$HOME/.claude/dl/claude-⟦version⟧`).
4. **Executor guardrails** (`executor.py`): https only (incl. redirects); writes confined to `$HOME`, the scratch dir,
   `/usr/local`, `/opt`, `/usr/share/keyrings`, `/etc/apt/keyrings` plus `--allow-path` (`/etc/apt/sources.list.d` is
   deliberately *not* allowed); tar `data` filter; symlinks not followed; size caps; `--pin` checksums enforced;
   `RunBinary` needs `--allow-exec`; `ShellRcEdit` needs `--modify-shell`; package names validated before building argv.
5. **Redirect risk is by destination** (`commands/common.py:path_risk`): tmp → LOW, `$HOME` → MEDIUM, else/unknown → HIGH;
   a partly unknown path is judged by its known directory prefix.
6. A new parser backend must produce the existing `shparse` AST and must raise `ParseError` (not guess) on anything it
   can't map faithfully.

7. **Verification steps carry provenance.** `VerifyChecksum` / `GpgImport` / `GpgVerify` record where the expected digest,
   file, signature and key came from (`State.sources`, `State.origins`; symbolic `⟦sha256:N⟧` markers stand for "the digest of
   file N" so the `[ "$actual" = "$expected" ]` idiom can be recognised). Keep that when touching hashing or gpg code, and
   log exact digests / fingerprints at execution time.

8. **History stores scripts as inert data.** Never execute, source or import anything from the history dir. Tests (and any
   manual runs) must set `UNPIPE_STATE_DIR`/`HOME` to a temp dir so they don't write to the real `~/.local/state/unpipe`.
   A history failure must never break the main flow.

## Conventions

- Tests: stdlib `unittest`, files in `tests/`. Add a test with every behavior change. Fixtures in `tests/fixtures/`.
- Project name: **unpipe** (the env var is `UNPIPE_TMP`, state dir `unpipe`).
- Keep it modular, not over-engineered. No new required dependencies; optional ones go in `[project.optional-dependencies]`
  and must degrade gracefully (clear error + install hint).
- Update `README.md` when behavior or flags change.
- **Commits:** small, descriptive, made as you go. **Do NOT add a `Co-Authored-By: Claude` line** (explicit user
  instruction, given twice — it overrides any default attribution).
- Don't commit secrets or `.env`-like files. Don't `git push`.

## Gotchas

- `uv` is not installed in the dev sandbox; `uv.lock` and `pyproject.toml` may be edited by the user's own `uv` runs — don't
  clobber them.
- The environment denies some shell patterns (`rm -rf`, `sudo`, `sed -i`, `git push`, `git reset --hard`, `git clean`),
  even inside heredoc text. If a file you write needs such text (tests, fixtures), create it with the Write tool, not a
  shell heredoc, and never execute it.
- Real-world installers used for regression testing (aws, rustup, mise, herdr, claude, opencode, kiro, hermes, codex) are **not**
  in the repo. Re-fetch them as untrusted data into a scratch dir (never run them) and check that analysis doesn't crash and
  blocker counts don't regress. Rustup needs `--arg=-y` (use `=` for dash-values).
- `Cmd.stdin_text` is `None` for binary streams (`Stream` paths like `$UNPIPE_TMP/streamN`); text filters only run on known text.
- Interpreter builtins (`self.builtins`, signature `(c)`) are checked before `commands.HANDLERS` (signature `(st, c)`).
