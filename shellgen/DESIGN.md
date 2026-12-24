# shellgen Design Document

## Overview

shellgen is a Python DSL that compiles to idempotent bash setup scripts. A DSL
file calls functions that record steps; at process exit an `atexit` handler
compiles them into one bash script on stdout, or into a file with `-o`.

Nothing is written if the DSL file raises, calls `sys.exit()` with a failure, or
declares nothing. A compile error exits with status 1. In all of these cases an
older `-o` output file is left as it was.

## Layout

| File | Contents |
|---|---|
| `src/shellgen/_core.py` | Engine, `register()`, base DSL and its bash helpers |
| `src/shellgen/kde.py` | `kde_config`, `config_if_desktop`, `kde_shortcut` |
| `src/shellgen/systemctl.py` | `systemctl` singleton |
| `src/shellgen/arch.py` | `pacman`, `aur` |
| `src/shellgen/fetch.py` | `git_clone`, `download` |
| `src/shellgen/users.py` | `add_user_to_group` |
| `src/shellgen/text/pipeline.py` | Level-1 blocks: `cat`, `grep`, `sed`, `cut`, `head`, `tail`, `awk` |
| `src/shellgen/text/ini.py` | `ini(file).section(name).key(name)` |
| `src/shellgen/text/region.py` | `between`, `marked` |
| `src/shellgen/text/lines.py` | `lines(file).matching(regex)` |
| `src/shellgen/__main__.py` | Runner: `python -m shellgen file.py [-o out.sh]` |

`from shellgen import *` exports all of them except `shellgen.text`, which is
imported explicitly. The API is listed in
[README.md](README.md).

## Behaviour

### Generated script

Order: shebang, `set -euo pipefail`, argument parsing, helpers, `HOST_NAME`,
variables, change flags, steps. Only the helpers that the steps need are emitted.

### Change tracking

Helpers that change something call `mark_changed`, which sets `CHANGED=true`.

- `with if_changed():` runs if anything earlier in the script changed.
- `with if_changed(a, b):` runs if the steps behind those handles changed. Their
  calls are prefixed with `CHANGE_FLAG=_changed_N`, which `mark_changed` also sets.

These steps return handles: `write_file`, `write_root_file`, `append_line`,
`kde_config`, `git_clone`, `download`, `add_user_to_group`, and the `replace`,
`delete` and `ini` editing methods in `shellgen.text`. Package installs,
`user_install`, `kde_shortcut` and `raw` do not.

Flags last for one run. A follow-up that fails is not retried on the next run.

### Dry run

`script(dry_run=True)` adds `-n`. File, config, fetch and group-membership helpers
still compare with the current state and report only pending changes. Other
mutating steps are replaced by a message. `raw()` and `shell()` always execute.
Reading root-only files may still need `sudo`.

### Groups and hosts

`with group("name"):` blocks are chosen by script arguments (`./out.sh -n base dev`).
With no arguments the default groups run. `with on_host("a", "b"):` compares
against `$HOSTNAME`.

### Quoting

| Input | `$VAR`, `${...}`, `$(...)` | Quotes, backticks |
|---|---|---|
| `echo`, `log`, `section`, die messages | expand | literal |
| `var` values | expand | quotes literal, backticks run |
| `write_file`, `append_line` content | literal | literal |
| `write_root_file(expand=True)` | expand | literal |
| `ini` section, key and value | literal in values; avoid `$` and `"` in `set` section and key names | literal |

### Privileges

System units, `write_root_file`, `pacman` and group changes use `sudo`. User
units (`user=True`) and `aur` do not.

## Module system

Each module owns its bash snippets, step compiler and DSL functions in one file.
It calls `register()` once at import time:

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

- `step_compiler` takes `(step, compiler)` and returns `list[str]`, or `None` to
  pass the step on.
- A helper that can change something must honour `$DRY_RUN` itself. A step that
  only acts, without tracking changes, registers `dry_run_labels` instead.
- Block steps use the `block()` context manager and compile their children with
  `compiler._step()`.

## Tests

`uv run pytest` executes generated scripts with a temporary `HOME` and a `PATH`
holding fake system commands. They have not been run on real Linux by the suite.

Planned work and known issues are in [ROADMAP.md](ROADMAP.md).
