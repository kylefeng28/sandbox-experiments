# shellgen Design Document

## Overview

shellgen is a Python DSL that compiles to idempotent bash setup scripts. You write Python using a small set of DSL functions; at process exit an `atexit` handler compiles the accumulated steps to a single bash script on stdout (or a file with `-o`).

The compiled scripts are designed to be safe to re-run: config helpers like `kde_config` and `write_file` check for existing values before writing and only set `CHANGED=true` when they actually change something.

## Current API

| Function | Description |
|---|---|
| `script(description, shebang)` | Set script-level metadata (call once at top) |
| `var(name, value)` | Emit a top-level bash variable assignment |
| `section(title)` | Emit a section banner and `echo "title..."` |
| `echo(message)` | Emit a plain `echo` |
| `require_commands(*commands)` | Preflight: die if any command is missing from PATH |
| `require_systemd_unit(unit, message)` | Preflight: die if systemd user unit not found |
| `kde_config(file, group, key, value)` | Idempotently set a KDE/Qt config key via `kwriteconfig6`; sets `CHANGED=true` |
| `write_file(path, content, content_var=)` | Write a file idempotently (skips if content matches); sets `CHANGED=true` |
| `run(command, die_message=)` | Run a command; `die` if it fails |
| `mkdir(path, mode=)` | `mkdir -p` a directory; optionally `chmod` it |
| `raw(bash)` | Emit a verbatim bash block |

## Known Bugs

- **`run_if_changed` not implemented**: `examples/kde-rdp.py` calls `run_if_changed()` but this function does not exist in `shellgen.py`. Running the example raises `NameError`.
- **Wrong module name in kde-setup.py**: `examples/kde-setup.py` does `from scriptgen import *` — the module is named `shellgen`, not `scriptgen`. This is a typo that causes an `ImportError`.
- **`script()` silently ignores extra kwargs**: `examples/kde-rdp.py` and `examples/kde-setup.py` pass `idempotent_note=` and `source_prelude=` to `script()`, but the function signature does not accept these parameters. Python silently ignores them (they are captured by `**kwargs` — actually they would raise `TypeError`). The fix is either to add the params or use `**kwargs`.

## Proposed Additions / Changes

### `shell(cmd)`

Emit a command directly without a `|| die` guard. Intended for pipelines, complex redirects, and other constructs where appending `|| die` would be syntactically wrong or semantically misleading. Unlike `run()`, `shell()` always executes even in dry-run mode (see `dry_run` below), since it is typically used for read-only inspection or plumbing that must always happen.

```python
shell('curl -fsSL https://example.com/install.sh | sh')
shell('some-cmd 2>&1 | tee /tmp/log')
```

### `chmod(path, mode)`

Standalone `chmod` step. Currently `chmod` is only available as an optional second argument to `mkdir`. This makes it available as a top-level idempotent step.

```python
chmod("$KEY_FILE", "600")
chmod("$CERT_FILE", "644")
```

### `var(name, value, export=False)`

Add an `export` keyword argument. When `export=True`, the compiler emits `export NAME="value"` instead of `NAME="value"`.

```python
var("PATH", "$PATH:$HOME/.local/bin", export=True)
```

### `systemctl` singleton

A module-level singleton `systemctl` with methods for common `systemctl` operations. Avoids repeating `run("systemctl ...")` boilerplate and handles `--user` and `--now` flags uniformly.

```python
systemctl.enable("sshd.service")
systemctl.enable("sddm.service", now=False)
systemctl.enable("krdpserver.service", user=True)
systemctl.start("sshd.service")
systemctl.stop("krdpserver.service", user=True)
systemctl.restart("sshd.service", user=True)
systemctl.disable("old.service")
systemctl.daemon_reload(user=True)
```

### `script(dry_run=False)`

When `dry_run=True`, the compiler emits a `getopts`-based `-n` flag parser near the top of the script. Any `run()` DSL calls are then wrapped so that in dry-run mode they print `[dry-run] <message>` instead of executing. `shell()` is intentionally unaffected (always runs).

```bash
# Usage: ./setup.sh -n   # dry-run
```

### `if_changed()` context manager

A context manager that wraps a block of steps in `if $CHANGED; then ... fi`. Useful for running follow-up steps (daemon-reload, service restart) only when something actually changed upstream.

```python
with if_changed():
    run("systemctl --user daemon-reload")
```

### `run_if_changed(cmd, die_message=)`

Sugar for the common pattern of `with if_changed(): run(cmd)`. Already referenced in `examples/kde-rdp.py`.

```python
run_if_changed("systemctl --user daemon-reload",
               die_message="systemctl --user daemon-reload failed")
```

### `write_root_file(path, content, content_var=)`

Like `write_file` but uses `sudo tee` for system paths. Idempotent: compares existing file content before writing. Sets `CHANGED=true` on write. Creates parent directories with `sudo mkdir -p`.

```python
write_root_file("/etc/sudoers.d/myapp", "%wheel ALL=(ALL) NOPASSWD: /usr/bin/myapp")
```

### `user_install(name, cmd, check_cmd=None)`

Run a curl-based installer guarded by `have <name>`. Skips silently if the tool is already installed. The install command is run via `bash -c`, so pipelines work. Emits a `have` bash helper that checks PATH plus common user-level bin directories.

```python
user_install("rustup", "curl --proto '=https' -sSf https://sh.rustup.rs | sh -s -- -y")
user_install("mise", "curl -fsSL https://mise.run | sh")
```

### `append_line(path, line)`

Idempotently append a line to a file. Checks with `grep -qxF` before appending. Sets `CHANGED=true` when the line is added.

```python
append_line("$HOME/.bashrc", 'eval "$(mise activate bash)"')
```

### `config_if_desktop(desktop_file, package)` context manager

Wraps a block of steps. If `desktop_file` is not found in `/usr/share/applications`, emits a warning and skips the block. Useful for per-app config that only applies when the app is installed.

```python
with config_if_desktop("fcitx5-wayland-launcher.desktop", "fcitx5"):
    kde_config("kwinrc", "Wayland", "InputMethod", "$FCITX_LAUNCHER")
```

### `kde_config_if_desktop(desktop_file, package, file, group, key, value)`

Shorthand for a single `kde_config` call inside `config_if_desktop`.

```python
kde_config_if_desktop(
    "fcitx5-wayland-launcher.desktop", "fcitx5",
    "kwinrc", "Wayland", "InputMethod", "$FCITX_LAUNCHER",
)
```

### `section()` — colored output

Consider emitting colored output for `section()` banners using ANSI escape codes:

```bash
printf '\033[1;34m==> %s\033[0m\n' "Section title"
```

### `log(message)`

A colored step announcement matching arch-script style:

```bash
printf '\033[1;32m  -> %s\033[0m\n' "message"
```

## Module system

Each module in `shellgen/` owns its bash snippets, step compiler, and Python
DSL functions in one file. Modules call `register()` once at import time:

```python
from shellgen._core import _state, register

_HELPER_FOO = "foo() { ...; mark_changed; }"  # call mark_changed on a change

def _compile(step, compiler):
    if step["type"] != "foo":
        return None
    # compiler.flag() lets if_changed(handle) track this particular step
    return [f'{compiler.flag(step)}foo "{step["arg"]}"']

register(
    helpers={"foo": _HELPER_FOO},
    helper_deps={"foo": ["die", "mark_changed"]},
    step_helper_needs={"foo": ["foo"]},
    step_compiler=_compile,
    changed_setters={"foo"},  # if foo can change something
)

def foo(arg: str):
    return _state.add({"type": "foo", "arg": arg})  # handle for if_changed()
```

The `step_compiler` function takes `(step: dict, compiler: _Compiler)` and
returns `list[str] | None`. Return `None` to pass the step to the next
registered compiler.

Built-in modules:
- `shellgen/kde.py` — `kde_config()`
- `shellgen/systemctl.py` — `systemctl` singleton

Planned:
- `shellgen/arch.py` — `pacman()`, `aur()`

Both KDE and systemctl are re-exported from `shellgen/__init__.py` so
`from shellgen import *` picks them up automatically.

## Deferred

- **Multi-file DSL imports**: Importing one DSL file from another would
  double-fire atexit. A `library_mode()` call or `__shellgen_library__ = True`
  sentinel in the imported file could suppress it.
- **Testing**: pytest cases that compile a DSL string and assert on output
  lines. Would catch regressions like the past `run_if_changed`/`scriptgen` bugs.
- **`append_line(path, line)`**: Idempotent line append (grep-then-append).
- **`config_if_desktop(desktop, package)`**: Context manager that skips a block
  if the given `.desktop` file is not installed in `/usr/share/applications`.
