"""shellgen users module.

Provides add_user_to_group() for idempotent group membership.
"""

import re

from shellgen._core import _state, register

# ── Bash helper ───────────────────────────────────────────────────────────────

_HELPER_ADD_USER_TO_GROUP = """\
# add_user_to_group <group> [user]
# Adds user (default: the current one) to group; sets CHANGED=true when it does.
add_user_to_group() {
  local group="$1" user="${2:-${SUDO_USER:-$(id -un)}}"
  if [[ " $(id -nG "$user") " == *" $group "* ]]; then
    echo "  $user: already in group $group"
    return 0
  fi
  if $DRY_RUN; then
    echo "[dry-run] add $user to group $group"
    mark_changed
    return 0
  fi
  sudo usermod -aG "$group" "$user" || die "could not add $user to group $group"
  echo "  added $user to group $group (log in again to apply)"
  mark_changed
}"""


# ── Step compiler ─────────────────────────────────────────────────────────────

def _compile(s: dict, compiler) -> list[str] | None:
    if s["type"] == "add_user_to_group":
        user = f' "{s["user"]}"' if s["user"] else ""
        return [f'{compiler.flag(s)}add_user_to_group "{s["group"]}"{user}']
    return None


# ── Registration ──────────────────────────────────────────────────────────────

register(
    helpers={"add_user_to_group": _HELPER_ADD_USER_TO_GROUP},
    helper_deps={"add_user_to_group": ["die", "mark_changed"]},
    step_helper_needs={"add_user_to_group": ["add_user_to_group"]},
    step_compiler=_compile,
    changed_setters={"add_user_to_group"},
)


# ── DSL functions ─────────────────────────────────────────────────────────────

def add_user_to_group(group: str, user: str = ""):
    """Add a user to a Unix group. user defaults to whoever runs the script.

    Returns a handle usable with if_changed().
    """
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_-]*", group):
        raise ValueError(f"invalid group name: {group!r}")
    return _state.add({"type": "add_user_to_group", "group": group, "user": user})
