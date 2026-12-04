#!/usr/bin/env python3
"""Arch workstation: package groups, services, sudo and SDDM config.

A port of dotfiles/setup_arch_linux.sh. Groups are chosen at compile time:
    uv run python examples/arch-workstation.py -o arch.sh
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

# No dry_run=True here: -n currently only guards run() steps.
script("Arch Linux workstation setup")
require_commands("pacman", "sudo", "systemctl")

for group, packages in PACKAGES.items():
    section(f"Packages: {group}")
    pacman(*packages)

section("AUR packages")
aur("brave-bin")

section("Services")
for unit in SERVICES:
    systemctl.enable(unit)
# No --now: starting a display manager would kill the current session.
systemctl.enable("sddm.service", now=False)

section("sudo password feedback")
# Validate a temporary copy first; a broken sudoers file can lock you out of sudo.
write_root_file(
    "/etc/sudoers.d/00-pwfeedback",
    "# Show asterisks\nDefaults pwfeedback",
    mode="0440",
    validate="visudo -csf",
)

section("SDDM autologin")
var("AUTOLOGIN_USER", "${SUDO_USER:-${USER:-$(logname)}}")
write_root_file(
    "/etc/sddm.conf.d/10-autologin.conf",
    "[Autologin]\nUser=$AUTOLOGIN_USER\nSession=plasma",
    expand=True,
)

section("Lock screen on start")
write_root_file("/etc/xdg/kscreenlockerrc", "[Daemon]\nLockOnStart=true")
