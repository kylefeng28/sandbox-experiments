# shellgen

Generate idempotent bash setup scripts using a Python DSL.

## Usage

```bash
# Run a DSL file directly (atexit compiles and writes)
uv run python examples/kde-rdp.py                  # stdout
uv run python examples/kde-rdp.py -o out.sh        # file + chmod +x

# Via the runner
uv run python -m shellgen examples/kde-rdp.py -o out.sh
```

## Tests

```bash
uv run pytest
```

See [ROADMAP.md](ROADMAP.md) for planned work and known issues.

## DSL API

```python
from shellgen import *

script("description", dry_run=False)       # dry_run adds -n (raw/shell still run)
var("NAME", "value", export=False)         # top-level bash variable
section("title")                           # banner + echo
echo("message")                            # plain echo
log("message")                             # coloured ==> announcement
require_commands("cmd1", "cmd2")           # preflight: die if missing
require_systemd_unit("unit", message="")   # preflight: die if unit absent
write_file(path, content, content_var="")  # idempotent file write
write_root_file(path, content, ...)        # same, via sudo tee
write_root_file(path, content, mode="0440", validate="visudo -csf", expand=True)
append_line(path, line)                    # append once
user_install("name", "curl ... | sh")      # curl installer guarded by have()
run("cmd", die_message="...")              # cmd || die; dry-run aware
shell("cmd | pipeline")                    # emit as-is, no die guard
chmod(path, mode)                          # standalone chmod
mkdir(path, mode="")                       # mkdir -p + optional chmod
raw("bash block")                          # verbatim escape hatch
with if_changed(): ...                     # block gated on $CHANGED
cfg = write_file(...)                      # file and config steps return a handle
with if_changed(cfg): ...                  # react to specific steps only
run_if_changed("cmd")                      # shorthand for the above
with group("desktop", default=True): ...   # chosen at run time: ./out.sh [-n] [group ...]
with on_host("laptop", "tower"): ...       # only on these machines
```

### KDE module

```python
from shellgen import *   # kde_config is re-exported by default
kde_config(file, group, key, value)        # idempotent kwriteconfig6
kde_config(file, group, key, value, notify=True)  # also notify running apps
with config_if_desktop("x.desktop", "pkg"): ...  # skip with a warning if not installed
kde_shortcut("kitty.desktop", "_launch", "Meta+Return")  # global shortcut
```

### fetch module

```python
git_clone(url, dest, depth=None)           # skipped if dest exists
download(url, dest, mode="")               # curl, skipped if dest exists
```

### users module

```python
add_user_to_group("docker", user="")       # defaults to whoever runs the script
```

### text package

Not part of `from shellgen import *`; import what you need from `shellgen.text`.

```python
from shellgen.text import cat, grep, sed, cut, tail, awk

(cat("/etc/pacman.conf")
 | sed().between(r"^\[options\]", r"^\[").quiet().sub(r"^ParallelDownloads *= *", "", "p")
 | tail(1)
).into("JOBS")
(grep("^Exec=", "$HOME/app.desktop") | cut(delim="=", fields="2-")).into("EXEC")
awk("$2 == mp {print $4}", vars={"mp": "/"}, file="/etc/fstab").into("OPTS")
```

`into()` stops the script if any command in the pipeline fails. Paths expand
`$HOME`; patterns and programs do not.

`ini` edits INI-like files: systemd units, `.desktop` files, `pacman.conf`.

```python
from shellgen.text import ini

opts = ini("/etc/pacman.conf", root=True).section("options")
opts.key("Color").uncomment()              # exactly one commented line
opts.key("ParallelDownloads").set("10")    # adds key or section if missing
opts.key("CheckSpace").comment()
opts.key("XferCommand").delete()
opts.key("ParallelDownloads").get(into="JOBS")
```

The file must be readable without `sudo`.

### systemctl module

```python
from shellgen import *   # systemctl is re-exported by default
systemctl.enable("sshd.service")
systemctl.enable("sddm.service", now=False)        # no --now
systemctl.enable("krdpserver.service", user=True)  # --user
systemctl.start("unit")
systemctl.stop("unit")
systemctl.restart("unit")
systemctl.disable("unit")
systemctl.daemon_reload(user=True)
```

## Module system

Modules live in `shellgen/` and each owns its bash snippets, Python DSL
functions, and step compiler in one file. They register with the core engine
via `register()`:

```python
# shellgen/myfedora.py
from shellgen._core import _state, register

_HELPER_DNF = """
dnf_install() { sudo dnf install -y --setopt=assume_yes=true "$@"; }
"""

def _compile(step, compiler):
    if step["type"] != "dnf":
        return None
    pkgs = " ".join(f'"{p}"' for p in step["pkgs"])
    return [f"sudo dnf install -y {pkgs}"]

register(
    helpers={"dnf_install": _HELPER_DNF},
    step_helper_needs={"dnf": ["dnf_install"]},
    step_compiler=_compile,
)

def dnf(*pkgs):
    _state.add({"type": "dnf", "pkgs": list(pkgs)})
```

Then import it alongside shellgen in your DSL file:

```python
from shellgen import *
from shellgen.myfedora import dnf
```

Or add it to `shellgen/__init__.py` to make it available via `from shellgen import *`.

## Example

```python
#!/usr/bin/env python3
from shellgen import *

script("Configure KDE Plasma desktop")

var("CONFIG_DIR", "${XDG_CONFIG_HOME:-$HOME/.config}")

section("Preflight")
require_commands("kwriteconfig6")

section("Caps/Escape remap")
kde_config("kxkbrc", "Layout", "Options", "caps:escape_shifted_capslock,compose:ralt")
kde_config("kxkbrc", "Layout", "ResetOldOptions", "true")
kde_config("kxkbrc", "Layout", "Use", "true")

section("fcitx5 profile")
write_file("$CONFIG_DIR/fcitx5/profile", """\
[Groups/0]
Name=Default
DefaultIM=keyboard-us
""")

section("Enable sshd")
systemctl.enable("sshd.service")
```
