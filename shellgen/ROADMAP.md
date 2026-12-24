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
- [x] `add_user_to_group()`
- [x] `log()`
- [x] `shellgen.text`: `ini()` and pipeline blocks
- [x] `shellgen.text`: `marked()`, `lines()`, `between()`, `head()`

## Later

- Custom-command KDE shortcuts. `setup-kde.sh` calls `set-kde-shortcut-custom.sh`,
  which is not in the checked-out dotfiles, so there is nothing to port yet.
- Retry follow-up steps that failed on an earlier run. Change tracking only
  lasts for one run, so a failed `daemon-reload` is not retried.
- `apt` and `dnf` modules.
- `user_install` force-reinstall flag.
- Importing one DSL file from another. It would register the `atexit` hook twice.
- `kde_config_if_desktop()` shorthand.
- Coloured `section()` output.

## Known issues

- Paths, names and `kde_config` values are placed in double quotes unescaped, so
  one containing `"` produces a broken script.
