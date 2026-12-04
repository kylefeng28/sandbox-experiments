# shellgen roadmap

One commit per item.

## Features

- [x] Per-step change tracking: `cfg = write_file(...)`, `with if_changed(cfg):`
- [x] `write_root_file(mode=, validate=, expand=)`
- [x] `group()`: package groups selectable when the script runs
- [x] `on_host()`: per-host overrides
- [x] `config_if_desktop()`
- [x] `kde_shortcut()`
- [x] `kde_config(notify=True)`
- [x] `git_clone()`
- [x] `download()`
- [x] `append_line()`
- [ ] `add_user_to_group()`
- [ ] `log()`

## Later

- Custom-command KDE shortcuts. `setup-kde.sh` calls `set-kde-shortcut-custom.sh`,
  which is not in the checked-out dotfiles, so there is nothing to port yet.
- Retry follow-up steps that failed on an earlier run. Change tracking only
  lasts for one run, so a failed `daemon-reload` is not retried.
- `apt` and `dnf` modules.
- `user_install` force-reinstall flag.
- Importing one DSL file from another.

## Known issues

- A compile error (such as an unknown step type) is raised inside `atexit`, so
  the process still exits with status 0.
- `python -m shellgen --help`, or a missing input file, can still run the
  `atexit` hook; `--help` prints an empty script after the usage text.
- `var()` values and `die_message` strings are not escaped.
- A leftover `shellgen/` directory at the repo root (only `__pycache__`) shadows
  the package for plain `python3`. Delete it, and run through `uv run`.
