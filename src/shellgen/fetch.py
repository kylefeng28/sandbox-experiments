"""shellgen fetch module.

Provides git_clone() for fetching things that are skipped once present.
"""

from shellgen._core import _state, register

# ── Bash helpers ──────────────────────────────────────────────────────────────

_HELPER_GIT_CLONE = """\
# git_clone <url> <dest> [depth]
# Clones unless dest already exists; sets CHANGED=true when it clones.
git_clone() {
  local url="$1" dest="$2" depth="${3:-}"
  if [[ -e "$dest" ]]; then
    echo "  $dest: already present"
    return 0
  fi
  if $DRY_RUN; then
    echo "[dry-run] clone $url into $dest"
    CHANGED=true
    return 0
  fi
  git clone ${depth:+--depth "$depth"} -- "$url" "$dest" || die "could not clone $url"
  CHANGED=true
}"""


# ── Step compiler ─────────────────────────────────────────────────────────────

def _compile(s: dict, compiler) -> list[str] | None:
    if s["type"] == "git_clone":
        depth = f' {s["depth"]}' if s["depth"] else ""
        return [f'git_clone "{s["url"]}" "{s["dest"]}"{depth}']
    return None


# ── Registration ──────────────────────────────────────────────────────────────

register(
    helpers={"git_clone": _HELPER_GIT_CLONE},
    helper_deps={"git_clone": ["die"]},
    step_helper_needs={"git_clone": ["git_clone"]},
    step_compiler=_compile,
    changed_setters={"git_clone"},
)


# ── DSL functions ─────────────────────────────────────────────────────────────

def git_clone(url: str, dest: str, *, depth: int | None = None):
    """Clone a repository unless dest already exists (it is not updated).

    Returns a handle usable with if_changed().
    """
    return _state.add({"type": "git_clone", "url": url, "dest": dest, "depth": depth})
