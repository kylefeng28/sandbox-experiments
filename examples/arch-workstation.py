#!/usr/bin/env python3
"""Arch workstation: package groups, services, sudo and SDDM config.

A port of dotfiles/setup_arch_linux.sh. Groups are chosen when the script runs:
    uv run python examples/arch-workstation.py -o arch.sh
    ./arch.sh              # all groups
    ./arch.sh base dev     # just these
"""

from shellgen import *

PACKAGES = {
    "base": ["fish", "jq", "neovim", "ripgrep", "fd", "tmux", "wget", "atuin",
             "openssh", "tailscale", "kitty"],
    "dev": ["git", "base-devel", "glab", "github-cli"],
    "desktop": ["sddm", "krdp", "polkit-kde-agent", "kwallet-pam", "ksshaskpass",
                "fcitx5-qt", "fcitx5-configtool", "fcitx5-rime", "fcitx5-mozc"],
}
SERVICES = ["sshd.service", "tailscaled.service"]

script("Arch Linux workstation setup", dry_run=True)
require_commands("pacman", "sudo", "systemctl")

for name, packages in PACKAGES.items():
    with group(name):
        section(f"Packages: {name}")
        pacman(*packages)

with group("aur"):
    section("AUR packages")
    aur("brave-bin")

with group("base"):
    section("Services")
    for unit in SERVICES:
        systemctl.enable(unit)

# Per-host extras (the equivalent of dotfiles/hosts/<hostname>/setup.sh)
with on_host("my-laptop"):
    pacman("brightnessctl")

section("sudo password feedback")
# Validate a temporary copy first; a broken sudoers file can lock you out of sudo.
write_root_file(
    "/etc/sudoers.d/00-pwfeedback",
    "# Show asterisks\nDefaults pwfeedback",
    mode="0440",
    validate="visudo -csf",
)

var("AUTOLOGIN_USER", "${SUDO_USER:-${USER:-$(logname)}}")

with group("desktop"):
    section("Display manager")
    # No --now: starting a display manager would kill the current session.
    systemctl.enable("sddm.service", now=False)

    section("SDDM autologin")
    write_root_file(
        "/etc/sddm.conf.d/10-autologin.conf",
        "[Autologin]\nUser=$AUTOLOGIN_USER\nSession=plasma",
        expand=True,
    )

    section("Lock screen on start")
    write_root_file("/etc/xdg/kscreenlockerrc", "[Daemon]\nLockOnStart=true")
