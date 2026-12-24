#!/usr/bin/env python3
"""shellgen core engine, base DSL functions, and module registration API."""

from __future__ import annotations

import contextlib
import hashlib
import re
from typing import Any, Callable, Generator

# ── Module registration ───────────────────────────────────────────────────────
#
# Each module calls register() once at import time to contribute:
#   helpers          - bash function snippets keyed by name
#   helper_deps      - which helpers each helper itself depends on
#   step_helper_needs - which helpers each step type requires
#   step_compiler    - fn(step, compiler) → list[str] | None
#   changed_setters  - step types whose helper calls mark_changed; their compiler
#                      must prefix that call with compiler.flag(step)
#   dry_run_labels   - step types to skip under -n, with a fn(step) → description

_helpers: dict[str, str] = {}
_helper_deps: dict[str, list[str]] = {}
_step_helper_needs: dict[str, list[str]] = {}
_step_compilers: list[Callable] = []
_changed_setters: set[str] = set()
_dry_run_labels: dict[str, Callable] = {}


def register(
    *,
    helpers: dict[str, str] | None = None,
    helper_deps: dict[str, list[str]] | None = None,
    step_helper_needs: dict[str, list[str]] | None = None,
    step_compiler: Callable | None = None,
    changed_setters: set[str] | None = None,
    dry_run_labels: dict[str, Callable] | None = None,
) -> None:
    """Register a module's contributions with the shellgen compiler.

    Call this once at module import time. All arguments are optional.

    helpers
        Bash helper function snippets, keyed by helper name. Names must be
        unique across all modules; the helper is emitted only when needed.
    helper_deps
        Other helpers that each helper depends on (resolved transitively).
    step_helper_needs
        Which helpers each step type requires to be emitted.
    step_compiler
        Callable(step: dict, compiler: _Compiler) → list[str] | None.
        Return a list of bash lines for the step, or None to pass through
        to the next registered compiler (or raise ValueError if none match).
    changed_setters
        Step types that may change something. Their bash helper must report it
        by calling ``mark_changed`` (list it in helper_deps), and the step
        compiler must prefix the helper call with ``compiler.flag(step)``.
    dry_run_labels
        Mutating step types, each with a Callable(step) → str. In dry-run mode
        the step is skipped and the description printed instead. Leave out step
        types whose bash helper checks $DRY_RUN itself.
    """
    if helpers:
        _helpers.update(helpers)
    if helper_deps:
        _helper_deps.update(helper_deps)
    if step_helper_needs:
        _step_helper_needs.update(step_helper_needs)
    if step_compiler is not None:
        _step_compilers.append(step_compiler)
    if changed_setters:
        _changed_setters.update(changed_setters)
    if dry_run_labels:
        _dry_run_labels.update(dry_run_labels)


# ── Global step accumulator ───────────────────────────────────────────────────

class _State:
    def __init__(self) -> None:
        self.meta: dict[str, Any] = {}
        self.variables: list[dict] = []
        self.steps: list[dict[str, Any]] = []
        self._stack: list[list[dict]] = []  # context-manager nesting

    def _target(self) -> list[dict]:
        return self._stack[-1] if self._stack else self.steps

    def add(self, step: dict) -> Change | None:
        """Append a step. Steps that can change something return a handle."""
        self._target().append(step)
        return Change(step) if step["type"] in _changed_setters else None


class Change:
    """Handle to one step's outcome, for use as if_changed(handle)."""

    def __init__(self, step: dict) -> None:
        self.step = step


_state = _State()


def step(data: dict) -> Change | None:
    """Add a step dict to the current script. Convenience for module authors."""
    return _state.add(data)


# ── Utilities ─────────────────────────────────────────────────────────────────

def _bash_dollar_quote(s: str) -> str:
    """Encode a string as a bash $'...' literal (no variable expansion)."""
    table = {"\n": "\\n", "\r": "\\r", "\t": "\\t", "\\": "\\\\", "'": "\\'"}
    return "$'" + "".join(table.get(c, c) for c in s) + "'"


def _escape_outside_substitutions(s: str, escape: Callable[[str, int], tuple[str, int]]) -> str:
    """Apply escape() to the text of a double-quoted bash string, leaving the
    inside of $(...) and ${...} alone: quotes there are already valid bash.

    escape(s, i) returns the replacement for s[i:] and how much it consumed.
    """
    out: list[str] = []
    stack: list[str] = []  # closing characters of the constructs we are inside
    i = 0
    while i < len(s):
        top = stack[-1] if stack else ""
        pair = s[i:i + 2]
        if top and s[i] == "\\":
            text, used = pair, 2
        elif pair in ("$(", "${") and (i == 0 or s[i - 1] != "\\" or top):
            stack.append(")" if pair == "$(" else "}")
            text, used = pair, 2
        elif not top:
            text, used = escape(s, i)
        else:
            text, used = s[i], 1
            if s[i] == top:
                stack.pop()
            elif s[i] == '"':
                stack.append('"')
            elif s[i] == "(" and top == ")":
                stack.append(")")
            elif s[i] == "'" and top == ")" and (end := s.find("'", i + 1)) != -1:
                text, used = s[i:end + 1], end + 1 - i
        out.append(text)
        i += used
    if stack:
        raise ValueError(f"unterminated $( or ${{ in {s!r}")
    return "".join(out)


def _escape_message(s: str) -> str:
    """Escape display text: quotes, backslashes and backticks are literal,
    while $VAR, ${...} and $(...) still expand.
    """
    def literal(text: str, i: int) -> tuple[str, int]:
        c = text[i]
        return ("\\" + c if c in '\\"`' else c), 1

    return _escape_outside_substitutions(s, literal)


def _escape_value(s: str) -> str:
    """Escape a var() value, which is bash: only keep it from ending the string.

    Backslash escapes and backticks keep their bash meaning.
    """
    def keep_open(text: str, i: int) -> tuple[str, int]:
        if text[i] == "\\":
            return (text[i:i + 2], 2) if i + 1 < len(text) else ("\\\\", 1)
        return ('\\"' if text[i] == '"' else text[i]), 1

    return _escape_outside_substitutions(s, keep_open)


def _content_var(prefix: str, path: str) -> str:
    # hash() is randomised per process; output must not change between compiles
    return f"{prefix}_{hashlib.sha1(path.encode()).hexdigest()[:8]}"


def _section_banner(title: str, width: int = 72) -> str:
    dashes = "-" * max(0, width - len(title) - 7)
    return f"# --- {title} {dashes}"


def indent(lines: list[str], n: int = 2) -> list[str]:
    """Indent non-blank lines by n spaces. Available to module step compilers."""
    pad = " " * n
    return [pad + l if l.strip() else l for l in lines]


# ── Core bash helpers ─────────────────────────────────────────────────────────

_HELPER_DIE = """\
die() {
  echo "error: $*" >&2
  exit 1
}"""

_HELPER_MARK_CHANGED = """\
# mark_changed: record that something changed. A caller tracking one step names
# its flag variable in CHANGE_FLAG for the duration of that call.
mark_changed() {
  CHANGED=true
  if [[ -n "${CHANGE_FLAG:-}" ]]; then printf -v "$CHANGE_FLAG" true; fi
}"""

_HELPER_LOG = """\
# log <message>: highlighted step announcement
log() { printf '\\033[1;34m==>\\033[0m %s\\n' "$*"; }"""

_HELPER_WRITE_FILE = """\
# write_file <path> <content>
# Writes file only if content differs; sets CHANGED=true when it writes.
write_file() {
  local path="$1" content="$2"
  if [[ -f "$path" && "$(<"$path")" == "$content" ]]; then
    echo "  $path: already up to date"
    return 0
  fi
  if $DRY_RUN; then
    echo "[dry-run] write $path"
    mark_changed
    return 0
  fi
  mkdir -p "$(dirname "$path")"
  printf '%s\\n' "$content" > "$path" || die "could not write $path"
  echo "  wrote $path"
  mark_changed
}"""

_HELPER_WRITE_ROOT_FILE = """\
# write_root_file <path> <content> [mode] [validate-command]
# Writes a system file via sudo tee, only if content or mode differs; sets CHANGED=true.
# The validate command gets a temporary copy as its last argument before install.
write_root_file() {
  local path="$1" content="$2" mode="${3:-}" validate="${4:-}"
  local found=false current="" tmp check
  # Some targets (e.g. in /etc/sudoers.d) are only visible to root.
  if [[ -r "$path" ]]; then
    found=true current="$(cat "$path")"
  elif sudo test -f "$path"; then
    found=true current="$(sudo cat "$path")"
  fi
  if $found && [[ "$current" == "$content" ]] \\
    && { [[ -z "$mode" ]] || [[ -n "$(sudo find "$path" -prune -perm "$mode")" ]]; }; then
    echo "  up to date: $path"
    return
  fi
  if $DRY_RUN; then
    echo "[dry-run] write $path (sudo)"
    mark_changed
    return 0
  fi
  if [[ -n "$validate" ]]; then
    tmp="$(mktemp)"
    printf '%s\\n' "$content" > "$tmp"
    read -ra check <<< "$validate"
    sudo "${check[@]}" "$tmp" || { rm -f "$tmp"; die "validation failed; $path not changed"; }
    rm -f "$tmp"
  fi
  sudo mkdir -p "$(dirname "$path")"
  printf '%s\\n' "$content" | sudo tee "$path" >/dev/null \\
    || die "could not write $path"
  if [[ -n "$mode" ]]; then
    sudo chmod "$mode" "$path" || die "could not chmod $path"
  fi
  echo "  wrote $path"
  mark_changed
}"""

_HELPER_APPEND_LINE = """\
# append_line <path> <line>
# Appends line unless the file already has it exactly; sets CHANGED=true when it appends.
append_line() {
  local path="$1" line="$2"
  if [[ -f "$path" ]] && grep -qxF -- "$line" "$path"; then
    echo "  $path: line already present"
    return 0
  fi
  if $DRY_RUN; then
    echo "[dry-run] append to $path: $line"
    mark_changed
    return 0
  fi
  mkdir -p "$(dirname "$path")"
  # Don't glue onto a last line that has no newline
  if [[ -s "$path" && -n "$(tail -c 1 "$path")" ]]; then echo >> "$path"; fi
  printf '%s\\n' "$line" >> "$path" || die "could not append to $path"
  echo "  appended to $path"
  mark_changed
}"""

_HELPER_HAVE = """\
# have <cmd>: true if cmd is on PATH or in common user-level bin dirs
have() {
  local PATH="$PATH:$HOME/.local/bin:$HOME/.cargo/bin:$HOME/.mise/shims:$HOME/.opencode/bin"
  command -v "$1" >/dev/null 2>&1
}"""

register(
    helpers={
        "die":             _HELPER_DIE,
        "mark_changed":    _HELPER_MARK_CHANGED,
        "have":            _HELPER_HAVE,
        "log":             _HELPER_LOG,
        "write_file":      _HELPER_WRITE_FILE,
        "write_root_file": _HELPER_WRITE_ROOT_FILE,
        "append_line":     _HELPER_APPEND_LINE,
    },
    helper_deps={
        "write_file":      ["die", "mark_changed"],
        "write_root_file": ["die", "mark_changed"],
        "append_line":     ["die", "mark_changed"],
    },
    step_helper_needs={
        "require_commands":     ["die"],
        "require_systemd_unit": ["die"],
        "write_file":           ["write_file"],
        "write_root_file":      ["write_root_file"],
        "append_line":          ["append_line"],
        "log":                  ["log"],
        "run":                  ["die"],
        "user_install":         ["have", "die"],
        "if_changed":           [],
    },
    changed_setters={"write_file", "write_root_file", "append_line"},
    dry_run_labels={
        "run": lambda s: (s["command"].strip() if s["die_message"] == "command failed"
                          else s["die_message"]),
        "mkdir": lambda s: f'mkdir {s["path"]}',
        "chmod": lambda s: f'chmod {s["mode"]} {s["path"]}',
        "user_install": lambda s: f'install {s["name"]}',
    },
)


# ── Base DSL functions ────────────────────────────────────────────────────────

def script(
    description: str = "",
    shebang: str = "#!/usr/bin/env bash",
    dry_run: bool = False,
    **_ignored: Any,
) -> None:
    """Set script-level metadata (call once at the top).

    dry_run=True adds a -n flag to the generated script, under which mutating
    steps only report what they would do. raw() and shell() are opaque to
    shellgen and always execute; check $DRY_RUN inside them. Unknown kwargs are silently ignored
    so that old calls passing idempotent_note= or source_prelude= still work.
    """
    _state.meta.update(description=description, shebang=shebang, dry_run=dry_run)


def var(name: str, value: str, export: bool = False) -> None:
    """Declare a top-level bash variable. export=True emits 'export NAME=...'."""
    _state.variables.append({"name": name, "value": value, "export": export})


def section(title: str) -> None:
    """Emit a section banner comment and an echo."""
    _state.add({"type": "section", "title": title})


def echo(message: str) -> None:
    """Emit a plain echo."""
    _state.add({"type": "echo", "message": message})


def log(message: str) -> None:
    """Announce a step with a coloured ==> prefix. $VAR expands."""
    _state.add({"type": "log", "message": message})


def require_commands(*commands: str) -> None:
    """Preflight: die if any of the given commands are not on PATH."""
    _state.add({"type": "require_commands", "commands": list(commands)})


def require_systemd_unit(unit: str, message: str = "") -> None:
    """Preflight: die if the given systemd user unit is not found."""
    _state.add({"type": "require_systemd_unit", "unit": unit,
                 "message": message or f"{unit} not found"})


def write_file(path: str, content: str, *, content_var: str = "") -> Change:
    """Write a config file idempotently (skips write if content matches)."""
    return _state.add({"type": "write_file", "path": path,
                       "content": content, "content_var": content_var})


def write_root_file(
    path: str,
    content: str,
    *,
    content_var: str = "",
    mode: str = "",
    validate: str = "",
    expand: bool = False,
) -> Change:
    """Write a system file idempotently via sudo tee (sets CHANGED=true on write).

    mode      permissions to enforce, e.g. "0440"
    validate  command run with sudo on a temporary copy; nothing is installed
              if it fails, e.g. "visudo -csf"
    expand    expand $VAR (and $(...)) in content when the script runs
    """
    return _state.add({"type": "write_root_file", "path": path, "content": content,
                       "content_var": content_var, "mode": mode,
                       "validate": validate, "expand": expand})


def append_line(path: str, line: str) -> Change:
    """Append one literal line to a file unless it is already there."""
    if "\n" in line:
        raise ValueError("append_line() takes a single line")
    return _state.add({"type": "append_line", "path": path, "line": line})


def user_install(name: str, cmd: str, check_cmd: str = "") -> None:
    """Install a user-level tool, skipping if already installed (via have()).

    The install command is run via bash -c so pipelines work. check_cmd
    defaults to name.

    Example:
        user_install("mise", "curl -fsSL https://mise.run | sh")
        user_install("rustup", "curl -sSf https://sh.rustup.rs | sh -s -- -y",
                     check_cmd="rustup")
    """
    _state.add({"type": "user_install", "name": name, "cmd": cmd,
                 "check_cmd": check_cmd or name})


def run(command: str, *, die_message: str = "command failed") -> None:
    """Run a command; die with a message if it fails.

    When the script is compiled with dry_run=True, -n mode prints instead of
    executing.
    """
    _state.add({"type": "run", "command": command, "die_message": die_message})


def shell(cmd: str) -> None:
    """Emit a command without a die guard.

    For pipelines, complex redirects, and other constructs that cannot have
    || die appended. Unlike run(), shell() always executes even in dry-run mode.
    """
    _state.add({"type": "shell", "cmd": cmd})


def chmod(path: str, mode: str) -> None:
    """Emit a standalone chmod."""
    _state.add({"type": "chmod", "path": path, "mode": mode})


def mkdir(path: str, mode: str = "") -> None:
    """Create a directory (mkdir -p), optionally chmod it."""
    _state.add({"type": "mkdir", "path": path, "mode": mode})


def raw(bash: str) -> None:
    """Emit a verbatim bash block (the escape hatch)."""
    _state.add({"type": "raw", "bash": bash})


@contextlib.contextmanager
def block(data: dict) -> Generator[None, None, None]:
    """Collect the steps in a with-body into data["steps"]. For module authors."""
    _state._stack.append([])
    try:
        yield
    finally:
        data["steps"] = _state._stack.pop()
        _state.add(data)


def if_changed(*changes: Change) -> contextlib.AbstractContextManager:
    """Context manager: run steps only if something changed.

    With no arguments, any earlier change in the script counts. Pass handles to
    react to those steps only.

    Example:
        unit = write_file("$HOME/.config/systemd/user/x.service", UNIT)
        with if_changed(unit):
            systemctl.daemon_reload(user=True)
    """
    for change in changes:
        if not isinstance(change, Change):
            raise TypeError(f"if_changed() takes handles from steps that can change, not {change!r}")
    return block({"type": "if_changed", "watch": [c.step for c in changes]})


def group(name: str, *, default: bool = True) -> contextlib.AbstractContextManager:
    """Context manager: steps that run only when this group is selected.

    The generated script takes group names as arguments (after -n, if any).
    With no arguments, the default groups run.

    Example:
        with group("desktop"):
            pacman("sddm")
        with group("games", default=False):
            pacman("steam")
    """
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_-]*", name):
        raise ValueError(f"invalid group name: {name!r}")
    return block({"type": "group", "name": name, "default": default})


def on_host(*names: str) -> contextlib.AbstractContextManager:
    """Context manager: steps that run only on the named machines.

    Example:
        with on_host("laptop"):
            pacman("brightnessctl")
    """
    if not names or not all(re.fullmatch(r"[A-Za-z0-9._-]+", n) for n in names):
        raise ValueError(f"on_host() needs one or more host names, got {names!r}")
    return block({"type": "on_host", "names": list(names)})


def run_if_changed(cmd: str, die_message: str = "command failed") -> None:
    """Sugar for: with if_changed(): run(cmd)."""
    with if_changed():
        run(cmd, die_message=die_message)


# ── Compiler ──────────────────────────────────────────────────────────────────

_SEPARATOR = "# " + "-" * 70
_HEADER_STRICT_MODE = "set -euo pipefail"
_HEADER_HELPERS = "# --- Helpers ----------------------------------------------------------"


class _Compiler:
    def __init__(self, state: _State) -> None:
        self.state = state
        self._needed: set[str] = set()
        self._needs_changed = False
        self._tracked: dict[int, str] = {}  # id(step) → bash flag variable
        self._groups: dict[str, bool] = {}  # group name → selected by default
        self._needs_host = False

    def _need(self, *helpers: str) -> None:
        for h in helpers:
            if h not in self._needed:
                self._needed.add(h)
                for dep in _helper_deps.get(h, []):
                    self._need(dep)

    def _scan(self, steps: list[dict]) -> None:
        for s in steps:
            t = s.get("type", "")
            for h in _step_helper_needs.get(t, []):
                self._need(h)
            if t in _changed_setters:
                self._needs_changed = True
            if t == "if_changed":
                self._needs_changed = True
                for watched in s["watch"]:
                    self._tracked.setdefault(id(watched), f"_changed_{len(self._tracked) + 1}")
            if t == "group":
                self._groups[s["name"]] = s["default"] or self._groups.get(s["name"], False)
            if t == "on_host":
                self._needs_host = True
            self._scan(s.get("steps", []))

    def flag(self, s: dict) -> str:
        """Prefix for a step's helper call: names its flag if if_changed() watches it."""
        name = self._tracked.get(id(s))
        return f"CHANGE_FLAG={name} " if name else ""

    def _step(self, s: dict) -> list[str]:
        lines = self._guarded_step(s)
        # Without the prefix the flag would stay false and its block never run.
        if (prefix := self.flag(s)) and not any(prefix in line for line in lines):
            raise ValueError(f"{s['type']!r} step compiler ignored compiler.flag()")
        return lines

    def _guarded_step(self, s: dict) -> list[str]:
        lines = self._compile_step(s)
        label = _dry_run_labels.get(s["type"])
        if label and self.state.meta.get("dry_run"):
            message = _bash_dollar_quote(f"[dry-run] {label(s)}")
            return ["if ! $DRY_RUN; then", *indent(lines), "else", f"  echo {message}", "fi"]
        return lines

    def _compile_step(self, s: dict) -> list[str]:
        t = s["type"]
        lines = self._builtin_step(s)
        if lines is not None:
            return lines
        for fn in _step_compilers:
            lines = fn(s, self)
            if lines is not None:
                return lines
        raise ValueError(f"Unknown step type: {t!r}")

    def _conditional(self, condition: str, steps: list[dict]) -> list[str]:
        body: list[str] = []
        for child in steps:
            body += indent(self._step(child), 2)
        # bash rejects an if with no commands, so drop an empty block entirely
        if not any(l.strip() and not l.lstrip().startswith("#") for b in body for l in b.splitlines()):
            return []
        return [f"if {condition}; then", *body, "fi"]

    def _group_selection(self) -> list[str]:
        names = " ".join(self._groups)
        defaults = " ".join(n for n, on in self._groups.items() if on)
        lines = [
            'for _group in "$@"; do',
            '  case "$_group" in',
            f"    {'|'.join(self._groups)}) ;;",
            f'    *) echo "unknown group: $_group (known: {names})" >&2; exit 1 ;;',
            "  esac",
            "done",
        ]
        if defaults:
            lines.append(f"(($#)) || set -- {defaults}")
        return [*lines, 'SELECTED_GROUPS=" $* "', ""]

    def _builtin_step(self, s: dict) -> list[str] | None:  # noqa: C901
        t = s["type"]
        lines: list[str] = []

        if t == "section":
            title = s["title"]
            lines += ["", _section_banner(title), "", f'echo "{_escape_message(title)}..."', ""]

        elif t == "echo":
            lines.append(f'echo "{_escape_message(s["message"])}"')

        elif t == "log":
            lines.append(f'log "{_escape_message(s["message"])}"')

        elif t == "require_commands":
            cmds = " ".join(s["commands"])
            lines += [
                f"for _cmd in {cmds}; do",
                '  command -v "$_cmd" >/dev/null 2>&1 || die "$_cmd not found"',
                "done",
            ]

        elif t == "require_systemd_unit":
            unit, msg = s["unit"], s["message"]
            lines += [
                f'systemctl --user cat "{unit}" >/dev/null 2>&1 \\',
                f'  || die "{_escape_message(msg)}"',
            ]

        elif t == "write_file":
            path = s["path"]
            content = s["content"].rstrip("\n")
            cvar = s.get("content_var") or _content_var("_content", path)
            lines += [
                f"{cvar}={_bash_dollar_quote(content)}",
                f'{self.flag(s)}write_file "{path}" "${{{cvar}}}"',
            ]

        elif t == "write_root_file":
            path = s["path"]
            content = s["content"].rstrip("\n")
            cvar = s.get("content_var") or _content_var("_rcontent", path)
            if s["expand"]:
                # double-quoted: $ stays live, quotes and backticks are literal
                value = f'"{_escape_message(content)}"'
            else:
                value = _bash_dollar_quote(content)
            call = f'{self.flag(s)}write_root_file "{path}" "${{{cvar}}}"'
            if s["mode"] or s["validate"]:
                call += f' "{s["mode"]}"'
            if s["validate"]:
                call += f" {_bash_dollar_quote(s['validate'])}"
            lines += [f"{cvar}={value}", call]

        elif t == "append_line":
            lines.append(f'{self.flag(s)}append_line "{s["path"]}" {_bash_dollar_quote(s["line"])}')

        elif t == "user_install":
            name = s["name"]
            check_cmd = s["check_cmd"]
            cmd_q = _bash_dollar_quote(s["cmd"])
            lines += [
                f'if have "{check_cmd}"; then',
                f'  echo "  already installed: {name}"',
                "else",
                f'  echo "Installing {name}..."',
                f"  bash -c {cmd_q} \\",
                f'    || die "could not install {name}"',
                "fi",
            ]

        elif t == "run":
            cmd = s["command"].strip()
            msg = _escape_message(s["die_message"])
            cmd_lines = cmd.splitlines()
            if len(cmd_lines) == 1:
                run_body = [f"{cmd} \\", f'  || die "{msg}"']
            else:
                run_body = cmd_lines[:-1] + [cmd_lines[-1] + " \\", f'  || die "{msg}"']
            lines += run_body

        elif t == "shell":
            lines.append(s["cmd"].rstrip())

        elif t == "chmod":
            lines.append(f'chmod {s["mode"]} "{s["path"]}"')

        elif t == "mkdir":
            lines.append(f'mkdir -p "{s["path"]}"')
            if s.get("mode"):
                lines.append(f'chmod {s["mode"]} "{s["path"]}"')

        elif t == "raw":
            lines.append(s["bash"].rstrip())

        elif t == "if_changed":
            flags = [self._tracked[id(w)] for w in s["watch"]] or ["CHANGED"]
            lines += self._conditional(" || ".join(f"${f}" for f in flags), s["steps"])

        elif t == "on_host":
            condition = " || ".join(f'"$HOST_NAME" == "{n}"' for n in s["names"])
            lines += self._conditional(f"[[ {condition} ]]", s["steps"])

        elif t == "group":
            lines += self._conditional(f'[[ "$SELECTED_GROUPS" == *" {s["name"]} "* ]]', s["steps"])

        else:
            return None  # let registered module compilers try

        return lines

    def compile(self) -> str:
        self._scan(self.state.steps)

        meta = self.state.meta
        out: list[str] = []

        out.append(meta.get("shebang", "#!/usr/bin/env bash"))
        if desc := meta.get("description", ""):
            out += ["", f"# {desc}"]
        out += ["", _HEADER_STRICT_MODE, ""]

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

        if self._groups:
            out += self._group_selection()

        if self._needed:
            out += [_HEADER_HELPERS, ""]
            ranks = {k: i for i, k in enumerate(_helpers)}
            for h in sorted(self._needed, key=lambda k: ranks.get(k, 999)):
                out += [_helpers[h], ""]
            out += [_SEPARATOR, ""]

        if self._needs_host:
            out += ['HOST_NAME="${HOSTNAME:-$(uname -n)}"', ""]

        if self.state.variables:
            for v in self.state.variables:
                prefix = "export " if v.get("export") else ""
                out.append(f'{prefix}{v["name"]}="{_escape_value(v["value"])}"')
            out.append("")

        if self._needs_changed:
            out.append("CHANGED=false")
            out += [f"{flag}=false" for flag in self._tracked.values()]
            # Helpers read $DRY_RUN; never inherit it from the environment.
            if not meta.get("dry_run"):
                out.append("DRY_RUN=false")
            out.append("")

        for s in self.state.steps:
            out += self._step(s)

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


# ── Emit ──────────────────────────────────────────────────────────────────────

import os
import sys
import traceback
from pathlib import Path


_failed = False


def _watch_for_failure() -> None:
    """Remember whether the DSL script is dying, since atexit runs either way."""
    original_hook, original_exit = sys.excepthook, sys.exit

    def excepthook(*args):
        global _failed
        _failed = True
        original_hook(*args)

    # SystemExit never reaches excepthook, so sys.exit() is wrapped as well.
    def exit_(status=None):
        global _failed
        if status not in (None, 0):
            _failed = True
        original_exit(status)

    sys.excepthook, sys.exit = excepthook, exit_


def _emit() -> None:
    # Importing shellgen registers this hook, so --help and a missing input file
    # get here too. With nothing declared there is no script to write.
    if not (_state.meta or _state.variables or _state.steps):
        return
    if _failed:
        print("shellgen: DSL script failed; nothing written", file=sys.stderr)
        return
    try:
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
    except Exception:
        # An exception raised inside atexit leaves the exit status at 0.
        traceback.print_exc()
        sys.stdout.flush()
        sys.stderr.flush()
        os._exit(1)
