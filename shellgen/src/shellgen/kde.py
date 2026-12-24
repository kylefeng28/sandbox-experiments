"""shellgen KDE/Plasma module.

Provides kde_config() for idempotently setting KDE/Qt config keys.
"""

from shellgen._core import _state, block, indent, register

# ── Bash helper ───────────────────────────────────────────────────────────────

_HELPER_KDE_CONFIG = """\
# kde_config <file> <group> <key> <value> [--notify]
# Idempotently sets a KDE/Qt config key via kwriteconfig6.
# --notify tells running applications that the key changed.
kde_config() {
  local file="$1" group="$2" key="$3" value="$4" notify="${5:-}" current=""
  if command -v kreadconfig6 >/dev/null 2>&1; then
    current="$(kreadconfig6 --file "$file" --group "$group" --key "$key" 2>/dev/null || true)"
    if [[ "$current" == "$value" ]]; then
      echo "  $file: $group/$key already set"
      return 0
    fi
  fi
  if $DRY_RUN; then
    echo "[dry-run] set $group/$key in $file"
    mark_changed
    return 0
  fi
  kwriteconfig6 --file "$file" --group "$group" --key "$key" "$value" ${notify:+"$notify"} \\
    || die "could not set $group/$key in $file"
  echo "  $file: set $group/$key"
  mark_changed
}"""


_HELPER_KDE_SHORTCUT = """\
# kde_shortcut <desktop-file> <action> <qt-keycode>
# Binds a global shortcut through KGlobalAccel.
kde_shortcut() {
  local desktop="$1" action="$2" keycode="$3"
  # Convert kitty.desktop -> /component/kitty_desktop
  local comp_obj="/component/${desktop//./_}"
  local path="" dir name friendly action_friendly action_id result

  # Find the .desktop file to extract its friendly Name= for KGlobalAccel
  for dir in "${XDG_DATA_HOME:-$HOME/.local/share}/applications" /usr/local/share/applications /usr/share/applications; do
    if [[ -f "$dir/$desktop" ]]; then
      path="$dir/$desktop"
      break
    fi
  done

  friendly="${desktop%.desktop}"
  action_friendly="$action"
  if [[ "$action" == _launch ]]; then action_friendly="Launch"; fi
  if [[ -n "$path" ]]; then
    name="$(grep -m1 '^Name=' "$path" | cut -d'=' -f2- || true)"
    if [[ -n "$name" ]]; then friendly="$name"; fi
    # Other actions are named in their [Desktop Action <action>] section
    if [[ "$action" != _launch ]]; then
      name="$(awk -v sect="[Desktop Action $action]" '
        $0 == sect { in_sect=1; next }
        /^\\[/ { in_sect=0 }
        in_sect && /^Name=/ { sub(/^Name=/, ""); print; exit }
      ' "$path")"
      if [[ -n "$name" ]]; then action_friendly="$name"; fi
    fi
  fi
  action_id="['$desktop', '$action', '$friendly', '$action_friendly']"

  # Ensure component/action is registered if not yet present in allComponents
  if ! gdbus call --session --dest org.kde.kglobalaccel --object-path /kglobalaccel \\
       --method org.kde.KGlobalAccel.allComponents | grep -q "'$comp_obj'"; then
    gdbus call --session --dest org.kde.kglobalaccel --object-path /kglobalaccel \\
      --method org.kde.KGlobalAccel.doRegister "$action_id" >/dev/null \\
      || die "could not register $desktop with KGlobalAccel"
  fi

  result="$(gdbus call --session --dest org.kde.kglobalaccel --object-path /kglobalaccel \\
    --method org.kde.KGlobalAccel.setShortcutKeys \\
    "$action_id" "[([$keycode, 0, 0, 0],)]" 4)" \\
    || die "could not set the shortcut for $desktop"
  [[ "$result" == "([([$keycode, 0, 0, 0],)],)" ]] \\
    || die "unexpected result binding $desktop: $result"
  echo "  bound $desktop $action"
}"""


# ── Key codes ─────────────────────────────────────────────────────────────────

_MODIFIERS = {
    "shift": 0x02000000, "ctrl": 0x04000000, "control": 0x04000000,
    "alt": 0x08000000, "meta": 0x10000000, "super": 0x10000000, "win": 0x10000000,
}
_KEYS = {
    "return": 0x01000004, "enter": 0x01000004, "esc": 0x01000000, "escape": 0x01000000,
    "tab": 0x01000001, "backspace": 0x01000003, "delete": 0x01000007, "del": 0x01000007,
    "home": 0x01000010, "end": 0x01000011, "left": 0x01000012, "up": 0x01000013,
    "right": 0x01000014, "down": 0x01000015, "space": 0x20,
    **{c: ord(c.upper()) for c in "abcdefghijklmnopqrstuvwxyz0123456789"},
    **{f"f{n}": 0x01000030 + n - 1 for n in range(1, 13)},
}


def _qt_keycode(shortcut: str) -> int:
    """Turn "Meta+Return" into the integer Qt uses for it."""
    parts = shortcut.lower().split("+")
    *modifiers, key = parts
    if key not in _KEYS or any(m not in _MODIFIERS for m in modifiers):
        raise ValueError(f"unsupported shortcut: {shortcut!r}")
    code = _KEYS[key]
    for m in modifiers:
        code |= _MODIFIERS[m]
    return code


# ── Step compiler ─────────────────────────────────────────────────────────────

def _compile(s: dict, compiler) -> list[str] | None:
    t = s["type"]
    if t == "kde_config":
        f, g, k, v = s["file"], s["group"], s["key"], s["value"]
        notify = " --notify" if s["notify"] else ""
        return [f'{compiler.flag(s)}kde_config "{f}" "{g}" "{k}" "{v}"{notify}']
    if t == "kde_shortcut":
        return [f'kde_shortcut "{s["desktop_file"]}" "{s["action"]}" {s["keycode"]}  # {s["shortcut"]}']
    if t == "config_if_desktop":
        path = f'{s["apps_dir"]}/{s["desktop_file"]}'
        body: list[str] = []
        for child in s["steps"]:
            body += indent(compiler._step(child))
        return [
            f'if [[ -f "{path}" ]]; then',
            *(body or ["  :"]),
            "else",
            f'  echo "  warning: {path} not found (install {s["package"]}); skipping" >&2',
            "fi",
        ]
    return None


# ── Registration ──────────────────────────────────────────────────────────────

register(
    helpers={"kde_config": _HELPER_KDE_CONFIG, "kde_shortcut": _HELPER_KDE_SHORTCUT},
    helper_deps={"kde_config": ["die", "mark_changed"], "kde_shortcut": ["die"]},
    step_helper_needs={"kde_config": ["kde_config"], "kde_shortcut": ["kde_shortcut"]},
    step_compiler=_compile,
    changed_setters={"kde_config"},
    dry_run_labels={
        "kde_shortcut": lambda s: f'bind {s["shortcut"]} to {s["desktop_file"]}',
    },
)


# ── DSL functions ─────────────────────────────────────────────────────────────

def config_if_desktop(desktop_file: str, package: str,
                      *, apps_dir: str = "/usr/share/applications"):
    """Context manager: run steps only if an application's .desktop file exists.

    Otherwise the script warns, naming the package to install.
    """
    return block({"type": "config_if_desktop", "desktop_file": desktop_file,
                  "package": package, "apps_dir": apps_dir})


def kde_shortcut(desktop_file: str, action: str, shortcut: str) -> None:
    """Bind a global shortcut to an application action.

    Example:
        kde_shortcut("kitty.desktop", "_launch", "Meta+Return")
    """
    if any(c in desktop_file + action for c in "'\"$`\\"):
        raise ValueError(f"invalid desktop file or action: {desktop_file!r} {action!r}")
    _state.add({"type": "kde_shortcut", "desktop_file": desktop_file, "action": action,
                "shortcut": shortcut, "keycode": _qt_keycode(shortcut)})


def kde_config(file: str, group: str, key: str, value: str, *, notify: bool = False):
    """Idempotently set a KDE/Qt config key via kwriteconfig6.

    notify=True passes --notify so running applications pick up the change.
    Returns a handle usable with if_changed().
    """
    return _state.add({"type": "kde_config", "file": file, "group": group,
                       "key": key, "value": value, "notify": notify})
