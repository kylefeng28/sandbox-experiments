# Handoff

Historical notes from the original implementation. See `README.md` for current features.

## What exists (chronological)

1. Scaffold + host detection (`hostinfo.py`), bash-subset parser (`shparse.py`), action IR, abstract interpreter,
   executor, package-manager delegation, GitHub release helpers, fetch, renderer, CLI.
2. Hardening against real installers: arrays, `[[ ]]`, `(( ))`, taint markers `⟦…⟧`, fail-closed warnings.
3. zstd/gzip/xz/bzip2 (incl. piped into `tar`), gpg (`--dearmor`, `--import`, `--verify`), head/tail/cut/tr, `install`.
   Executed natively (real `zstd`/`gpg` used in tests).
4. `commands.py` → `commands/` package (network, extract, textparsing, shell, fileops, packages, verify).
5. `sedlib.py` (BRE/ERE → Python regex; `s y d p q =`, addresses, ranges) with `sed -i` → `EditFile` action;
   `awklib.py` subset; `find` → `FindApply` action (`-delete`, `-exec rm -rf {} +`, `-exec chmod MODE {} +`).
6. Redirections graded by destination path; computable output written natively as `WriteFile`; `> /dev/null` ignored.
7. Assignment keeps partly-known values (fixes `$PWD/⟦binary_path⟧`); path-risk uses the known directory prefix.
8. CLI redesigned: `--plan` / `--run` flags (no subcommands); no flag = plan then prompt on `/dev/tty`; piped scripts read
   from stdin; leading `--` (from `uv run unpipe -- …`) is accepted.
11. History/change detection: `history.py` + `plandiff.py`, CLI flags `--history/--no-history/--history-dir/--as/--diff`,
    synthetic older samples + seeding script in `examples/`.
12. Colored diff / script shown in a pager (`viewer.py`); no previous version → offer to show the script; plans with blockers
    now offer (never assume) running the original script in a shell (`shellrun.py`, `cli._unsafe_fallback`) instead of refusing outright.
10. Verification provenance: checksum/gpg steps show exact digests, key fingerprints and the URL/variable/manifest each value
    comes from; executor logs digests, fingerprints and signers and enforces the planned key. `--cross-check` is now the default.
9. `parsing/` package: `Backend` interface, `builtin`, optional `bashlex` adapter (words re-lexed with our lexer),
   shellcheck as linter, `--parser`, `--cross-check` (disagreement → `Unknown` blocker).

## Findings worth knowing

- **bashlex parses none of the 9 real installers** (no `[[ ]]`, `(( ))`, `case`, `$#`, quoted heredoc delimiters). It is only a
  second opinion on simple scripts. Where it parses, its structure matches ours.
- **shellcheck has no AST output**; it can only validate syntax. It agrees with our accept/reject verdict on all 9.
- If a stronger second parser is wanted, **tree-sitter-bash** is the realistic candidate: write a backend module that maps
  its CST to `shparse` nodes (re-lex words with `shparse.lex_word` as the bashlex adapter does) and register in
  `parsing.FACTORIES`.

## Known limitations / next steps

- Blockers remaining on real installers come from runtime lookups: "latest version" fetches (`$(curl …)` values), ELF probes
  via `od` (rustup `_bitness`), `jq` over a downloaded manifest, `sha256sum`-and-compare flows, cosign/minisign.
  Ideas: resolve a fetched value at plan time on request (`--resolve-latest`), model `jq` on known JSON, `od`/ELF probes.
- Nested script following (`NestedScript`, `--follow`) is not implemented; such scripts are blockers.
- sed lacks hold space, `a/i/c`, `{}`, `N/D/P`, `\U\L`; awk lacks arrays and user functions. Unsupported forms leave the value
  unresolved (filters) or become a blocker (`sed -i`).
- Compound-command redirections (`{ …; } > file`) are parsed but ignored by the built-in parser.
- `head -c N` on a binary stream redirected to a file is an `Unknown` (graded by path). A native `FileOp` copy with a byte
  limit would make claude.ai's install flow executable once `size` is known.
- Windows/macOS-specific package paths (brew) are modeled but only lightly tested.
- Possible cleanup: `render.py` still prints the header `unpipe plan for …` even in run mode.

## How to verify your work

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -t .
# optional backends: install bashlex (+ shellcheck on PATH) and the skipped tests run
```

Regression check on real installers: fetch them into a scratch dir (untrusted data, never executed), run
`python3 -m unpipe --plan FILE` on each, and confirm no tracebacks / `internal analyzer error`, and that blocker counts
(grep for `unrecognized`/`conditional`) don't grow. Reference counts at last run: aws 5, claude 11, codex 40, herdr 9,
hermes 114, kiro 11, mise 6, opencode 3, rustup 5 (with `--arg=-y`).
