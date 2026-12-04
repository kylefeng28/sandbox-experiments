"""shellgen KDE/Plasma module.

Provides kde_config() for idempotently setting KDE/Qt config keys.
"""

from shellgen._core import _state, register

# ── Bash helper ───────────────────────────────────────────────────────────────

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
  if $DRY_RUN; then
    echo "[dry-run] set $group/$key in $file"
    CHANGED=true
    return 0
  fi
  kwriteconfig6 --file "$file" --group "$group" --key "$key" "$value" \\
    || die "could not set $group/$key in $file"
  echo "  $file: set $group/$key"
  CHANGED=true
}"""


# ── Step compiler ─────────────────────────────────────────────────────────────

def _compile(s: dict, compiler) -> list[str] | None:
    t = s["type"]
    if t == "kde_config":
        f, g, k, v = s["file"], s["group"], s["key"], s["value"]
        return [f'kde_config "{f}" "{g}" "{k}" "{v}"']
    return None


# ── Registration ──────────────────────────────────────────────────────────────

register(
    helpers={"kde_config": _HELPER_KDE_CONFIG},
    helper_deps={"kde_config": ["die"]},
    step_helper_needs={"kde_config": ["kde_config"]},
    step_compiler=_compile,
    changed_setters={"kde_config"},
)


# ── DSL functions ─────────────────────────────────────────────────────────────

def kde_config(file: str, group: str, key: str, value: str):
    """Idempotently set a KDE/Qt config key via kwriteconfig6.

    Returns a handle usable with if_changed().
    """
    return _state.add({"type": "kde_config", "file": file,
                       "group": group, "key": key, "value": value})
