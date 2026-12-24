"""Delegate package installs to the host's package manager.

argv is built here from validated names -- never from script text and never via a shell.
"""

from __future__ import annotations

import os
import re
import shutil

NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._:@-]*$")

_INSTALL = {
    "apt": ["apt-get", "install", "-y"],
    "pacman": ["pacman", "-S", "--noconfirm", "--needed"],
    "dnf": ["dnf", "install", "-y"],
    "yum": ["yum", "install", "-y"],
    "zypper": ["zypper", "--non-interactive", "install"],
    "apk": ["apk", "add"],
    "brew": ["brew", "install"],
}
_UPDATE = {
    "apt": ["apt-get", "update"],
    "pacman": ["pacman", "-Sy"],
    "dnf": ["dnf", "makecache"],
    "yum": ["yum", "makecache"],
    "zypper": ["zypper", "--non-interactive", "refresh"],
    "apk": ["apk", "update"],
    "brew": ["brew", "update"],
}


def build_argv(manager: str, packages: list, update_only: bool, as_root: bool, privileged: bool) -> list:
    table = _UPDATE if update_only else _INSTALL
    if manager not in table:
        raise ValueError(f"unsupported package manager: {manager}")
    for p in packages:
        if not NAME.match(p):
            raise ValueError(f"refusing suspicious package name: {p!r}")
    argv = list(table[manager]) + ([] if update_only else list(packages))
    # Homebrew refuses to run as root; everything else needs it for system installs.
    if manager != "brew" and not as_root:
        sudo = shutil.which("sudo") or shutil.which("doas")
        if not sudo:
            raise RuntimeError("need root to run the package manager and no sudo/doas found")
        argv = [os.path.basename(sudo)] + argv
    return argv
