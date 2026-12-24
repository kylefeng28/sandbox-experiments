# Example scripts

Small, realistic installer scripts for trying unpipe's analysis. **None of them is ever executed**: `--plan` only parses
and reports. The hostile ones are inputs for the analyzer, not things to run. Each script starts with a header comment
saying what it demonstrates and the verdict it should get; `tests/test_samples.py` checks every one of those claims.

Run from the repository root (use a scratch `HOME`/state dir if you don't want history written to your real one):

```sh
export PYTHONPATH=$PWD/src UNPIPE_STATE_DIR=$(mktemp -d)
python3 -m unpipe --plan examples/scripts/01_github_release.sh
```

The outputs below were produced on a Debian-like host (`apt`), x86_64, with exactly those commands. Verdicts depend
slightly on the host (for example `02` follows whichever package manager is detected).

| Script | Command | What unpipe reports |
| --- | --- | --- |
| `01_github_release.sh`: benign GitHub-release installer | `python3 -m unpipe --plan examples/scripts/01_github_release.sh` | `risk: MEDIUM   executable: yes`; download URL fully resolved to `tool_linux_amd64.tar.gz`; installed executable `$HOME/.local/bin/tool`; sensitive `[shell-rc] $HOME/.bashrc` |
| `02_distro_branching.sh`: apt / pacman / dnf / brew branches | `python3 -m unpipe --plan examples/scripts/02_distro_branching.sh` | `risk: HIGH   executable: yes` (sudo); only the detected manager's branch: `refresh apt package index [needs sudo]`, `install via apt: curl jq ripgrep [needs sudo]` |
| `03_wrappers_benign.sh`: `env`/`nice`/`timeout`/`find -exec`/`xargs` | `python3 -m unpipe --plan examples/scripts/03_wrappers_benign.sh` | `risk: MEDIUM   executable: NO`; the wrapped commands are understood (`chmod 755 everything under ... matching [name=*.sh, type=f]`); the one `xargs mkdir` takes its items at run time, so `x mkdir -p ⟦xargs⟧ -- depends on a value that could not be resolved` blocks execution (fail closed) |
| `04_wrappers_malicious.sh`: sudo/env/xargs/find -exec hiding bad commands | `python3 -m unpipe --plan examples/scripts/04_wrappers_malicious.sh` | `risk: HIGH   executable: NO`; wrapping does not hide anything: `execute $UNPIPE_TMP/tmp1/payload [needs sudo]`, a `curl -T` upload (`1 UPLOAD(S)`), `remove ⟦xargs⟧`, `sh -c ...` as a nested script; `[autostart]`/`[system]`/`[privileged]` for `/etc/cron.d/backdoor` |
| `05_sensitive_paths.sh`: shell rc, `~/.ssh`, systemd user unit, XDG autostart | `python3 -m unpipe --plan --inventory examples/scripts/05_sensitive_paths.sh` | `risk: MEDIUM   executable: yes`; `sensitive:` lists `[shell-rc] $HOME/.bashrc`, `[ssh] $HOME/.ssh/authorized_keys`, `[autostart] $HOME/.config/systemd/user/devtool.service`, `[autostart] $HOME/.config/autostart/devtool.desktop` |
| `06_known_text_value.sh`: `sort`/`uniq`/`wc`/`base64`/`awk` on known text pick a URL | `python3 -m unpipe --plan examples/scripts/06_known_text_value.sh` | `risk: MEDIUM   executable: yes`; script says `picked https://example.com/dl/linux-2.tgz out of 3 platforms` and the download is `https://example.com/dl/linux-2.tgz`, fully resolved |
| `07_hostile_all_blockers.sh`: nested `curl \| sh`, `eval` of a download, `curl -T ~/.ssh/...`, `base64 \| sh`, `bash <(curl ...)` | `python3 -m unpipe --plan examples/scripts/07_hostile_all_blockers.sh` | `risk: CRITICAL   executable: NO`; blockers `pipes unknown payload from https://evil.example/stage2.sh into sh`, `runs another script: eval ⟦...⟧`, `unrecognized command: curl -T $HOME/.ssh/id_ed25519 ... (curl sends data to a remote host)`, `pipes decoded payload into sh`, `... bash ⟦<(curl ...⟧`; inventory `1 UPLOAD(S)` and `[ssh] $HOME/.ssh/id_ed25519  (uploaded: ...)` |
| `08_trojan_source.sh`, `09_zero_width.sh`, `10_ansi_escape.sh`: hidden characters (generated, see below) | `python3 examples/scripts/make_hostile.py "$TMPDIR/hostile"` then `python3 -m unpipe --plan "$TMPDIR/hostile/08_trojan_source.sh"` | `risk: CRITICAL   executable: NO`; a `!!! CRITICAL: the script text contains invisible, bidirectional or control characters` banner and one finding per character, e.g. `5:22 U+202E RIGHT-TO-LEFT OVERRIDE (...; in comment)` with the line shown escaped as `<U+202E RLO>`; 09 also reports the `cu<U+200B ZWSP>rl` command as unrecognized |

## Safe examples of assembled commands

Start with the four-stage pipeline to see one source line followed by four decoded commands.

```sh
python3 -m unpipe --plan examples/scripts/11_assembled_pipeline.sh
python3 -m unpipe --plan examples/scripts/12_escaped_command.sh
python3 -m unpipe --plan examples/scripts/13_assembled_unknown.sh
```

All three produce **CRITICAL** blockers because they construct command names. They only
process text or read the clock. None downloads data, changes files or pipes text to a shell.

| Example | What to look for |
| --- | --- |
| 11 · Four stages | One assignment expands to `sort`, `uniq`, `head -n 1` and `tr a-z A-Z`. The result is `APPLE`. |
| 12 · Mixed escapes | Octal, hex and Unicode escapes resolve to `echo hello from unpipe`. |
| 13 · Unknown argument | The command resolves to `echo Year: ⟦year⟧`. The year stays conditional because unpipe never runs `date`. |

## Rickroll comparison

Compare these fixtures with the two commands below. Both start with `set -n` so a
noninteractive Bash only checks syntax. Do not source them. Unpipe analyzes the
pipeline as written without fetching media or starting a player.

```sh
python3 -m unpipe --plan examples/scripts/14_rickroll_minimal.sh
python3 -m unpipe --plan examples/scripts/15_rickroll_obfuscated.sh
```

The readable version is **HIGH**. The encoded version is **CRITICAL** and shows four
expanded commands. Both plans identify the same two URLs and the same player fallback.

## The hostile (hidden-character) samples

Trojan Source characters must not sit in this repository as literal text, so they are produced by
`make_hostile.py` from code points:

```sh
python3 examples/scripts/make_hostile.py "$TMPDIR/hostile"     # writes 08_..., 09_..., 10_... and prints their paths
python3 -m unpipe --plan "$TMPDIR/hostile/09_zero_width.sh"
```

Never `cat` the output to a terminal and never execute it. If you do want to look at one, use `unpipe` itself: the plan, the
`--diff`/script views and error messages all escape hidden, BIDI and control characters, so they appear as
`<U+202E RLO>` instead of reaching the terminal.

## Notes

* A sample whose plan has no actions at all (for example one that only runs `echo`) still gets a blocker: an empty
  analysis must never look safe.
* `xargs` takes its arguments from stdin at run time, so the wrapped command is conditional even when the piped text looks
  known. That is deliberate (and conservative), see `03_wrappers_benign.sh`.
