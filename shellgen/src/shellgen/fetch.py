"""shellgen fetch module.

Provides git_clone() and download() for fetching things that are skipped once
present.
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
    mark_changed
    return 0
  fi
  git clone ${depth:+--depth "$depth"} -- "$url" "$dest" || die "could not clone $url"
  mark_changed
}"""


_HELPER_DOWNLOAD = """\
# download <url> <dest> [mode]
# Downloads unless dest already exists; sets CHANGED=true when it downloads.
download() {
  local url="$1" dest="$2" mode="${3:-}"
  if [[ -e "$dest" ]]; then
    echo "  $dest: already present"
    return 0
  fi
  if $DRY_RUN; then
    echo "[dry-run] download $url to $dest"
    mark_changed
    return 0
  fi
  mkdir -p "$(dirname "$dest")"
  # Download beside dest first so a partial file never counts as present
  curl -fsSL -o "$dest.part" "$url" || { rm -f "$dest.part"; die "could not download $url"; }
  if [[ -n "$mode" ]]; then chmod "$mode" "$dest.part"; fi
  mv "$dest.part" "$dest"
  echo "  downloaded $dest"
  mark_changed
}"""


# ── Step compiler ─────────────────────────────────────────────────────────────

def _compile(s: dict, compiler) -> list[str] | None:
    if s["type"] == "git_clone":
        depth = f' {s["depth"]}' if s["depth"] else ""
        return [f'{compiler.flag(s)}git_clone "{s["url"]}" "{s["dest"]}"{depth}']
    if s["type"] == "download":
        mode = f' "{s["mode"]}"' if s["mode"] else ""
        return [f'{compiler.flag(s)}download "{s["url"]}" "{s["dest"]}"{mode}']
    return None


# ── Registration ──────────────────────────────────────────────────────────────

register(
    helpers={"git_clone": _HELPER_GIT_CLONE, "download": _HELPER_DOWNLOAD},
    helper_deps={"git_clone": ["die", "mark_changed"], "download": ["die", "mark_changed"]},
    step_helper_needs={"git_clone": ["git_clone"], "download": ["download"]},
    step_compiler=_compile,
    changed_setters={"git_clone", "download"},
)


# ── DSL functions ─────────────────────────────────────────────────────────────

def git_clone(url: str, dest: str, *, depth: int | None = None):
    """Clone a repository unless dest already exists (it is not updated).

    Returns a handle usable with if_changed().
    """
    return _state.add({"type": "git_clone", "url": url, "dest": dest, "depth": depth})


def download(url: str, dest: str, *, mode: str = ""):
    """Download a file with curl unless dest already exists.

    Returns a handle usable with if_changed().
    """
    return _state.add({"type": "download", "url": url, "dest": dest, "mode": mode})
