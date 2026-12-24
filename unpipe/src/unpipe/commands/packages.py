from __future__ import annotations

import re

from .. import actions as A
from ..state import Cmd, Res, State, has_flag, parse_args
from .common import unknown

PKG_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._:@-]*$")


def _pkg(st: State, c: Cmd, mgr: str, pkgs: list, update_only: bool = False) -> Res:
    for p in pkgs:
        if not PKG_NAME.match(p):
            return unknown(st, c, f"{mgr} package {p!r} is not a plain repository package (URL, path or third-party tap)")
    st.add(A.PackageInstall(manager=mgr, packages=pkgs, update_only=update_only))
    return Res("", 0)


def h_apt(st: State, c: Cmd) -> Res:
    flags, pos = parse_args(c.argv[1:], {"-o", "--option", "-t", "-c"})
    sub, rest = (pos[0], pos[1:]) if pos else ("", [])
    if sub == "update":
        return _pkg(st, c, "apt", [], True)
    if sub == "install":
        return _pkg(st, c, "apt", rest)
    return unknown(st, c, f"apt subcommand {sub!r}")


def h_pacman(st: State, c: Cmd) -> Res:
    flags, pos = parse_args(c.argv[1:], set())
    letters = "".join(f[1:] for f, _ in flags if not f.startswith("--"))
    if "S" not in letters or any(x in letters for x in "RUQ"):
        return unknown(st, c, "unsupported pacman operation")
    if "u" in letters:
        st.warn("script performs a full system upgrade (pacman -Su)")
    if not pos:
        return _pkg(st, c, "pacman", [], True) if "y" in letters else unknown(st, c, "pacman -S without packages")
    if "y" in letters:
        _pkg(st, c, "pacman", [], True)
    return _pkg(st, c, "pacman", pos)


def h_dnf(st: State, c: Cmd) -> Res:
    flags, pos = parse_args(c.argv[1:], {"-c", "--config", "--setopt", "--enablerepo", "--disablerepo"})
    sub, rest = (pos[0], pos[1:]) if pos else ("", [])
    mgr = c.argv[0] if c.argv[0] in ("dnf", "yum") else "dnf"
    if sub in ("makecache", "check-update"):
        return _pkg(st, c, mgr, [], True)
    if sub in ("install", "in"):
        return _pkg(st, c, mgr, rest)
    return unknown(st, c, f"{mgr} subcommand {sub!r}")


def h_zypper(st: State, c: Cmd) -> Res:
    flags, pos = parse_args(c.argv[1:], set())
    sub, rest = (pos[0], pos[1:]) if pos else ("", [])
    if sub in ("ref", "refresh"):
        return _pkg(st, c, "zypper", [], True)
    if sub in ("in", "install"):
        return _pkg(st, c, "zypper", rest)
    return unknown(st, c, f"zypper subcommand {sub!r}")


def h_apk(st: State, c: Cmd) -> Res:
    flags, pos = parse_args(c.argv[1:], {"-X", "--repository"})
    sub, rest = (pos[0], pos[1:]) if pos else ("", [])
    if has_flag(flags, "-X", "--repository"):
        return unknown(st, c, "apk with a custom repository")
    if sub == "update":
        return _pkg(st, c, "apk", [], True)
    if sub == "add":
        return _pkg(st, c, "apk", rest)
    return unknown(st, c, f"apk subcommand {sub!r}")


def h_brew(st: State, c: Cmd) -> Res:
    flags, pos = parse_args(c.argv[1:], set())
    sub, rest = (pos[0], pos[1:]) if pos else ("", [])
    if has_flag(flags, "--cask", "--casks"):
        return unknown(st, c, "brew cask installs are not supported")
    if sub == "update":
        return _pkg(st, c, "brew", [], True)
    if sub == "install":
        return _pkg(st, c, "brew", rest)
    return unknown(st, c, f"brew subcommand {sub!r}")


HANDLERS = {"apt-get": h_apt, "apt": h_apt, "pacman": h_pacman, "dnf": h_dnf, "yum": h_dnf,
            "zypper": h_zypper, "apk": h_apk, "brew": h_brew}
CONSUMES_REDIRECT: set = set()
