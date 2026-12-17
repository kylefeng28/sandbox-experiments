from __future__ import annotations

import os
import platform
import shutil
from dataclasses import dataclass, field, replace

_DISTRO_PM = {
    "debian": "apt", "ubuntu": "apt",
    "arch": "pacman",
    "fedora": "dnf", "rhel": "dnf", "centos": "dnf", "rocky": "dnf",
    "opensuse": "zypper", "suse": "zypper", "sles": "zypper",
    "alpine": "apk",
}

_PM_BINARIES = ["apt", "pacman", "dnf", "yum", "zypper", "apk", "brew"]

_ARCH_CANON = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}


@dataclass(frozen=True)
class HostInfo:
    kernel: str = "Linux"
    machine: str = "x86_64"
    os_release: dict = field(default_factory=dict)
    uid: int = 1000
    libc: str | None = "gnu"
    pkg_manager: str | None = None
    tools: frozenset | None = None

    @property
    def os(self) -> str:
        return self.kernel.lower()

    @property
    def arch(self) -> str:
        """Canonical Go-style arch: amd64 / arm64 (else the raw machine string)."""
        return _ARCH_CANON.get(self.machine, self.machine)

    @property
    def distro(self) -> str:
        return self.os_release.get("ID", "macos" if self.os == "darwin" else "unknown")

    @property
    def is_root(self) -> bool:
        return self.uid == 0

    def has_tool(self, name: str) -> bool:
        if self.tools is not None:
            return name in self.tools
        return shutil.which(name) is not None

    def with_overrides(self, os_: str | None = None, arch: str | None = None,
                       distro: str | None = None) -> HostInfo:
        h = self
        if os_:
            h = replace(h, kernel={"linux": "Linux", "darwin": "Darwin", "macos": "Darwin"}.get(os_.lower(), os_))
        if arch:
            h = replace(h, machine=_ARCH_CANON.get(arch, arch))
        if distro:
            h = replace(h, os_release={**h.os_release, "ID": distro})
        if distro == "alpine":
            h = replace(h, libc="musl")
        if h.os == "darwin":
            h = replace(h, pkg_manager="brew", libc=None, os_release={} if not distro else h.os_release)
        elif distro and distro in _DISTRO_PM:
            h = replace(h, pkg_manager=_DISTRO_PM[distro])
        return h


def parse_os_release(text: str) -> dict:
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        out[k] = v.strip().strip("\"'")
    return out


def _pm_from_release(rel: dict) -> str | None:
    for ident in [rel.get("ID", ""), *rel.get("ID_LIKE", "").split()]:
        if ident in _DISTRO_PM:
            return _DISTRO_PM[ident]
    return None


def detect() -> HostInfo:
    kernel, machine = platform.system(), platform.machine()
    rel: dict = {}
    if kernel == "Linux":
        try:
            with open("/etc/os-release", encoding="utf-8") as f:
                rel = parse_os_release(f.read())
        except OSError:
            pass
    libc = None if kernel == "Darwin" else ("gnu" if platform.libc_ver()[0] == "glibc" else
                                           "musl" if rel.get("ID") == "alpine" or os.path.exists("/lib/ld-musl-" + machine + ".so.1") else "gnu")
    pm = "brew" if kernel == "Darwin" else _pm_from_release(rel)
    if pm is None:
        pm = next((name for name in _PM_BINARIES if shutil.which(name)), None)
    return HostInfo(kernel=kernel, machine=machine, os_release=rel, uid=os.getuid(), pkg_manager=pm, libc=libc)
