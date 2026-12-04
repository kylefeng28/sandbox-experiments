"""shellgen Arch Linux module.

Provides pacman() and aur() for idempotent package installation.
"""

from shellgen._core import _state, register

# ── Bash helpers ──────────────────────────────────────────────────────────────

_HELPER_AUR_HELPER = """\
# _aur_helper: print path to paru or yay, die if neither is installed
_aur_helper() {
  command -v paru 2>/dev/null || command -v yay 2>/dev/null \\
    || die "no AUR helper found (install paru or yay)"
}"""


# ── Step compiler ─────────────────────────────────────────────────────────────

def _compile(s: dict, compiler) -> list[str] | None:
    t = s["type"]

    if t == "pacman":
        pkgs = s["pkgs"]
        if len(pkgs) == 1:
            return [f'sudo pacman -S --needed --noconfirm "{pkgs[0]}"']
        pkg_lines = [f'  "{p}" \\' for p in pkgs[:-1]] + [f'  "{pkgs[-1]}"']
        return ["sudo pacman -S --needed --noconfirm \\"] + pkg_lines

    if t == "aur":
        pkgs = s["pkgs"]
        if len(pkgs) == 1:
            return [f'"$(_aur_helper)" -S --needed --noconfirm "{pkgs[0]}"']
        pkg_lines = [f'  "{p}" \\' for p in pkgs[:-1]] + [f'  "{pkgs[-1]}"']
        return ['"$(_aur_helper)" -S --needed --noconfirm \\'] + pkg_lines

    return None


# ── Registration ──────────────────────────────────────────────────────────────

register(
    helpers={"_aur_helper": _HELPER_AUR_HELPER},
    helper_deps={"_aur_helper": ["die"]},
    step_helper_needs={
        "pacman": ["die"],
        "aur":    ["_aur_helper"],
    },
    step_compiler=_compile,
    dry_run_labels={
        "pacman": lambda s: "pacman install " + " ".join(s["pkgs"]),
        "aur":    lambda s: "aur install " + " ".join(s["pkgs"]),
    },
)


# ── DSL functions ─────────────────────────────────────────────────────────────

def pacman(*pkgs: str) -> None:
    """Install packages via pacman -S --needed (idempotent)."""
    if pkgs:  # an empty list, e.g. pacman(*extras), is a no-op
        _state.add({"type": "pacman", "pkgs": list(pkgs)})


def aur(*pkgs: str) -> None:
    """Install AUR packages via paru or yay -S --needed (idempotent)."""
    if pkgs:  # an empty list, e.g. pacman(*extras), is a no-op
        _state.add({"type": "aur", "pkgs": list(pkgs)})
