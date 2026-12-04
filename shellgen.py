#!/usr/bin/env python3
"""
shellgen - Python DSL that compiles to idempotent bash setup scripts
"""

from __future__ import annotations

import atexit
import contextlib
import sys
from pathlib import Path
from typing import Any, Generator

# -- Bash helper snippets ------------------------------------------------------
_SEPARATOR = """\
# ----------------------------------------------------------------------"""

_HEADER_SHEBANG = "!/usr/bin/env bash"
_HEADER_STRICT_MODE = "set -euo pipefail"
_HEADER_HELPERS = """\
# --- Helpers ----------------------------------------------------------"""

_HELPER_DIE = """\
die() {
  echo "error: $*" >&2
  exit 1
}"""

_HELPER_KDE_CONFIG = """\
# kde_config <file> <group> <key> <value>
# Idempotently sets a KDE/Qt config key via kwriteconfig6.
kde_config() {
  local file="$1" group="$2" key="$3" value="$4" current=""
  if command -v kreadconfig6 >/dev/null 2>&1; then
    current="$(kreadconfig6 --file "$file" --group "$group" --key "$key" 2>/dev/null || true)"
    if [[ "$current" == "$value" ]]; then
      echo "  $file: $group/$key already set"
      return 0
    fi
  fi
  kwriteconfig6 --file "$file" --group "$group" --key "$key" "$value" \\
    || die "could not set $group/$key in $file"
  echo "  $file: set $group/$key"
  CHANGED=true
}"""

_HELPER_WRITE_FILE = """\
# write_file <path> <content>
# Writes file only if content differs; sets CHANGED=true when it writes.
write_file() {
  local path="$1" content="$2"
  if [[ -f "$path" && "$(<"$path")" == "$content" ]]; then
    echo "  $path: already up to date"
    return 0
  fi
  mkdir -p "$(dirname "$path")"
  printf '%s\\n' "$content" > "$path" || die "could not write $path"
  echo "  wrote $path"
  CHANGED=true
}"""

_HELPER_HAVE = """\
# have <cmd>: true if cmd is on PATH or in common user-level bin dirs
have() {
  local PATH="$PATH:$HOME/.local/bin:$HOME/.cargo/bin:$HOME/.mise/shims:$HOME/.opencode/bin"
  command -v "$1" >/dev/null 2>&1
}"""

_HELPER_WRITE_ROOT_FILE = """\
# write_root_file <path> <content>
# Writes a system file via sudo tee, only if content differs; sets CHANGED=true.
write_root_file() {
  local path="$1" content="$2"
  if [[ -f "$path" ]] && [[ "$(cat "$path" 2>/dev/null)" == "$content" ]]; then
    echo "  up to date: $path"
    return
  fi
  sudo mkdir -p "$(dirname "$path")"
  printf '%s\\n' "$content" | sudo tee "$path" >/dev/null \\
    || die "could not write $path"
  echo "  wrote $path"
  CHANGED=true
}"""

_HELPERS: dict[str, str] = {
    "die":              _HELPER_DIE,
    "have":             _HELPER_HAVE,
    "kde_config":       _HELPER_KDE_CONFIG,
    "write_file":       _HELPER_WRITE_FILE,
    "write_root_file":  _HELPER_WRITE_ROOT_FILE,
}

_HELPER_DEPS: dict[str, list[str]] = {
    "kde_config":       ["die"],
    "write_config":     ["die"],
    "write_root_file":  ["die"],
}
_STEP_HELPER_NEEDS: dict[str, list[str]] = {
    "require_commands":    ["die"],
    "require_systemd_unit": ["die"],
    "kde_config":          ["kde_config"],
    "write_file":          ["write_file"],
    "run":                 ["die"],
    "systemctl":           ["die"],
    "if_changed":          [],
    "write_root_file":     ["write_root_file"],
    "user_install":        ["have", "die"],
}


# -- Global accumulator --------------------------------------------------------

class _State:
    def __init__(self) -> None:
        self.meta: dict[str, Any] = {}
        self.variables: list[tuple[str, str]] = []
        self.steps: list[dict[str, Any]] = []
        self._stack: list[list[dict]] = []  # context-manager nesting

    def _target(self) -> list[dict]:
        return self._stack[-1] if self._stack else self.steps

    def add(self, step: dict) -> None:
        self._target().append(step)


_state = _State()


# -- Utility -------------------------------------------------------------------

def _bash_dollar_quote(s: str) -> str:
    """Encode a string as a bash $'...' literal (no variable expansion)."""
    table = {"\n": "\\n", "\r": "\\r", "\t": "\\t", "\\": "\\\\", "'": "\\'"}
    return "$'" + "".join(table.get(c, c) for c in s) + "'"


def _section_banner(title: str, width: int = 72) -> str:
    dashes = "-" * max(0, width - len(title) - 7)
    return f"# --- {title} {dashes}"


def _indent(lines: list[str], n: int = 2) -> list[str]:
    pad = " " * n
    return [pad + l if l.strip() else l for l in lines]


# -- DSL functions (the public API) --------------------------------------------

def script(
    description: str = "",
    shebang: str = "#!/usr/bin/env bash",
    dry_run: bool = False,
    **_ignored: Any,
) -> None:
    """Set script-level metadata (call once at the top).

    dry_run=True emits a getopts -n flag parser; run() calls become dry-run
    aware. Unknown keyword arguments are silently ignored for forward-
    compatibility (e.g. idempotent_note, source_prelude used in some examples).
    """
    _state.meta.update(
        description=description,
        shebang=shebang,
        dry_run=dry_run,
    )


def var(name: str, value: str, export: bool = False) -> None:
    """Declare a top-level bash variable. Pass export=True to emit 'export NAME=...'."""
    _state.variables.append({"name": name, "value": value, "export": export})


def section(title: str) -> None:
    """Emit a section banner and an echo."""
    _state.add({"type": "section", "title": title})


def echo(message: str) -> None:
    """Emit a plain echo."""
    _state.add({"type": "echo", "message": message})


def require_commands(*commands: str) -> None:
    """Preflight: die if any of the given commands are not on PATH."""
    _state.add({"type": "require_commands", "commands": list(commands)})


def require_systemd_unit(unit: str, message: str = "") -> None:
    """Preflight: die if the given systemd user unit is not found."""
    _state.add({"type": "require_systemd_unit", "unit": unit,
                 "message": message or f"{unit} not found"})


def kde_config(file: str, group: str, key: str, value: str) -> None:
    """Idempotently set a KDE/Qt config key via kwriteconfig6."""
    _state.add({"type": "kde_config", "file": file,
                 "group": group, "key": key, "value": value})


def write_file(path: str, content: str, *, content_var: str = "") -> None:
    """Write a config file idempotently (skips write if content matches)."""
    _state.add({"type": "write_file", "path": path,
                 "content": content, "content_var": content_var})


def write_root_file(path: str, content: str, *, content_var: str = "") -> None:
    """Write a system file idempotently via sudo tee (sets CHANGED=true on write)."""
    _state.add({"type": "write_root_file", "path": path,
                 "content": content, "content_var": content_var})


def user_install(name: str, cmd: str, check_cmd: str = "") -> None:
    """Install a user-level tool via cmd, skipping if already installed (via have()).

    check_cmd defaults to name. The install cmd is run via bash -c, so pipelines work.
    Example:
        user_install("rustup", "curl --proto '=https' -sSf https://sh.rustup.rs | sh -s -- -y")
        user_install("mise", "curl -fsSL https://mise.run | sh")
    """
    _state.add({"type": "user_install", "name": name, "cmd": cmd,
                 "check_cmd": check_cmd or name})


def run(command: str, *, die_message: str = "command failed") -> None:
    """Run a command; die with a message if it fails."""
    _state.add({"type": "run", "command": command, "die_message": die_message})

def shell(cmd: str) -> None:
    """Emit a command directly without a || die guard.

    Use for pipelines, complex redirects, and other constructs where appending
    || die would be syntactically wrong. Unlike run(), shell() always executes
    even when dry_run mode is active.
    """
    _state.add({"type": "shell", "cmd": cmd})

def chmod(path: str, mode: str) -> None:
    """Emit a standalone chmod step."""
    _state.add({"type": "chmod", "path": path, "mode": mode})

def mkdir(path: str, mode: str = "") -> None:
    """Create a directory (mkdir -p), optionally chmod it."""
    _state.add({"type": "mkdir", "path": path, "mode": mode})


def raw(bash: str) -> None:
    """Emit a verbatim bash block."""
    _state.add({"type": "raw", "bash": bash})


@contextlib.contextmanager
def if_changed() -> Generator[None, None, None]:
    """Context manager: wrap steps in 'if $CHANGED; then ... fi'.

    Use to run follow-up actions (daemon-reload, service restart) only when
    something actually changed in earlier steps.

    Example:
        with if_changed():
            run("systemctl --user daemon-reload")
    """
    _state._stack.append([])
    try:
        yield
    finally:
        children = _state._stack.pop()
        _state.add({"type": "if_changed", "steps": children})


def run_if_changed(cmd: str, die_message: str = "command failed") -> None:
    """Sugar for: with if_changed(): run(cmd)."""
    with if_changed():
        run(cmd, die_message=die_message)


class _Systemctl:
    """Singleton DSL object for systemd unit management.

    Usage:
        systemctl.enable("sshd.service")
        systemctl.enable("sddm.service", now=False)       # no --now
        systemctl.enable("krdpserver.service", user=True)  # --user
        systemctl.start("sshd.service")
        systemctl.stop("krdpserver.service", user=True)
        systemctl.daemon_reload(user=True)
    """

    def _emit(self, action: str, unit: str, user: bool, **kwargs: Any) -> None:
        _state.add({"type": "systemctl", "action": action, "unit": unit,
                    "user": user, **kwargs})

    def enable(self, unit: str, user: bool = False, now: bool = True) -> None:
        self._emit("enable", unit, user, now=now)

    def disable(self, unit: str, user: bool = False) -> None:
        self._emit("disable", unit, user)

    def start(self, unit: str, user: bool = False) -> None:
        self._emit("start", unit, user)

    def stop(self, unit: str, user: bool = False) -> None:
        self._emit("stop", unit, user)

    def restart(self, unit: str, user: bool = False) -> None:
        self._emit("restart", unit, user)

    def daemon_reload(self, user: bool = False) -> None:
        self._emit("daemon-reload", "", user)


systemctl = _Systemctl()


# -- Compiler ------------------------------------------------------------------

class _Compiler:
    def __init__(self, state: _State) -> None:
        self.state = state
        self._helpers: set[str] = set()
        self._needs_changed = False

    def _need(self, *helpers: str) -> None:
        for h in helpers:
            if h not in self._helpers:
                self._helpers.add(h)
                for dep in _HELPER_DEPS.get(h, []):
                    self._helpers.add(dep)

    def _scan(self, steps: list[dict]) -> None:
        _CHANGED_SETTERS = {"kde_config", "write_file", "write_root_file", "if_changed"}
        for step in steps:
            t = step.get("type", "")
            for h in _STEP_HELPER_NEEDS.get(t, []):
                self._need(h)
            if t in _CHANGED_SETTERS:
                self._needs_changed = True
            if t == "if_changed":
                self._scan(step.get("steps", []))

    def _step(self, step: dict) -> list[str]:
        t = step["type"]
        lines: list[str] = []

        if t == "section":
            title = step["title"]
            lines += ["", _section_banner(title), "", f'echo "{title}..."', ""]

        elif t == "echo":
            lines.append(f'echo "{step["message"]}"')

        elif t == "require_commands":
            cmds = " ".join(step["commands"])
            lines += [
                f"for _cmd in {cmds}; do",
                '  command -v "$_cmd" >/dev/null 2>&1 || die "$_cmd not found"',
                "done",
            ]

        elif t == "require_systemd_unit":
            unit, msg = step["unit"], step["message"]
            lines += [
                f'systemctl --user cat "{unit}" >/dev/null 2>&1 \\',
                f'  || die "{msg}"',
            ]

        elif t == "kde_config":
            f, g, k, v = step["file"], step["group"], step["key"], step["value"]
            lines.append(f'kde_config {f} {g} {k} "{v}"')

        elif t == "write_file":
            path = step["path"]
            content = step["content"].rstrip("\n")
            cvar = step.get("content_var") or f"_content_{abs(hash(path)) % 10000:04d}"
            lines += [
                f"{cvar}={_bash_dollar_quote(content)}",
                f'write_file "{path}" "${{{cvar}}}"',
            ]

        elif t == "write_root_file":
            path = step["path"]
            content = step["content"].rstrip("\n")
            cvar = step.get("content_var") or f"_rcontent_{abs(hash(path)) % 10000:04d}"
            lines += [
                f"{cvar}={_bash_dollar_quote(content)}",
                f'write_root_file "{path}" "${{{cvar}}}"',
            ]

        elif t == "user_install":
            name = step["name"]
            check_cmd = step["check_cmd"]
            cmd_quoted = _bash_dollar_quote(step["cmd"])
            lines += [
                f'if have "{check_cmd}"; then',
                f'  echo "  already installed: {name}"',
                f"else",
                f'  echo "Installing {name}..."',
                f"  bash -c {cmd_quoted} \\",
                f'    || die "could not install {name}"',
                f"fi",
            ]

        elif t == "run":
            cmd = step["command"].strip()
            msg = step["die_message"]
            cmd_lines = cmd.splitlines()
            if self.state.meta.get("dry_run"):
                if len(cmd_lines) == 1:
                    run_body = [f"{cmd} \\", f'  || die "{msg}"']
                else:
                    run_body = cmd_lines[:-1] + [cmd_lines[-1] + " \\",
                                                  f'  || die "{msg}"']
                lines += ["if ! $DRY_RUN; then"]
                lines += _indent(run_body, 2)
                lines += [f'else', f'  echo "[dry-run] {msg}"', "fi"]
            else:
                if len(cmd_lines) == 1:
                    lines += [f"{cmd} \\", f'  || die "{msg}"']
                else:
                    lines += cmd_lines[:-1]
                    lines += [cmd_lines[-1] + " \\", f'  || die "{msg}"']

        elif t == "mkdir":
            lines.append(f'mkdir -p "{step["path"]}"')
            if step.get("mode"):
                lines.append(f'chmod {step["mode"]} "{step["path"]}"')

        elif t == "systemctl":
            action = step["action"]
            unit = step["unit"]
            user_flag = " --user" if step["user"] else ""
            now_flag = " --now" if action == "enable" and step.get("now") else ""
            unit_arg = f' "{unit}"' if unit else ""
            msg = f"systemctl {action} {unit}".strip() if unit else f"systemctl {action}"
            lines += [
                f"systemctl{user_flag} {action}{now_flag}{unit_arg} \\",
                f'  || die "{msg} failed"',
            ]

        elif t == "if_changed":
            lines += ["if $CHANGED; then"]
            for child in step["steps"]:
                lines += _indent(self._step(child), 2)
            lines += ["fi"]

        elif t == "shell":
            lines.append(step["cmd"].rstrip())

        elif t == "chmod":
            lines.append(f'chmod {step["mode"]} "{step["path"]}"')

        elif t == "raw":
            lines.append(step["bash"].rstrip())

        else:
            raise ValueError(f"Unknown step type: {t!r}")

        return lines

    def compile(self) -> str:
        self._scan(self.state.steps)

        meta = self.state.meta
        out: list[str] = []

        out.append(meta.get("shebang", _HEADER_SHEBANG))
        if desc := meta.get("description", ""):
            out.append("")
            out.append(f"# {desc}")
        out.append("")
        out.append(_HEADER_STRICT_MODE)
        out.append("")

        if meta.get("dry_run"):
            out += [
                "DRY_RUN=false",
                'while getopts ":n" opt; do',
                '  case "$opt" in',
                "    n) DRY_RUN=true ;;",
                "  esac",
                "done",
                "shift $((OPTIND - 1))",
                "",
            ]

        if self._helpers:
            out.append(_HEADER_HELPERS)
            out.append("")
            ranks = { k: i for i, k in enumerate(_HELPERS) }
            for h in sorted(self._helpers, key=ranks.get):
                out.append(_HELPERS[h])
                out.append("")
            out.append(_SEPARATOR)
            out.append("")

        if self.state.variables:
            for v in self.state.variables:
                prefix = "export " if v.get("export") else ""
                out.append(f'{prefix}{v["name"]}="{v["value"]}"')
            out.append("")

        if self._needs_changed:
            out.append("CHANGED=false")
            out.append("")

        for step in self.state.steps:
            out += self._step(step)

        # Collapse consecutive blank lines
        result: list[str] = []
        prev_blank = False
        for line in out:
            blank = not line.strip()
            if blank and prev_blank:
                continue
            result.append(line)
            prev_blank = blank

        return "\n".join(result).rstrip() + "\n"


# -- Exit handler --------------------------------------------------------------

def _emit() -> None:
    result = _Compiler(_state).compile()
    argv = sys.argv[1:]
    if "-o" in argv:
        idx = argv.index("-o")
        if idx + 1 < len(argv):
            p = Path(argv[idx + 1])
            p.write_text(result)
            p.chmod(p.stat().st_mode | 0o111)
            print(f"wrote {p}", file=sys.stderr)
            return
    sys.stdout.write(result)


# Only register the atexit handler when a DSL file is being run directly
# (not when shellgen itself is the __main__ module in runner mode)
if __name__ != "__main__":
    atexit.register(_emit)


# -- Runner mode: python shellgen.py <dsl-file.py> [-o out.sh] ---------------

if __name__ == "__main__":
    import argparse
    import importlib.util

    parser = argparse.ArgumentParser(
        description="Run a shellgen DSL file and compile it to bash."
    )
    parser.add_argument("dsl", help="DSL .py file to compile")
    parser.add_argument("-o", "--output", help="Output .sh file (default: stdout)")
    args = parser.parse_args()

    dsl_path = Path(args.dsl)
    if not dsl_path.exists():
        sys.exit(f"error: {dsl_path} not found")

    # Inject -o into argv so the atexit handler in the loaded module sees it
    sys.argv = [str(dsl_path)]
    if args.output:
        sys.argv += ["-o", args.output]

    spec = importlib.util.spec_from_file_location("_dsl", dsl_path)
    mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
