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
# systemctl.enable() does not add sudo, so system units go through run().
for unit in SERVICES:
    run(f"sudo systemctl enable --now {unit}", die_message=f"could not enable {unit}")
# No --now: starting a display manager would kill the current session.
run("sudo systemctl enable sddm.service", die_message="could not enable sddm")

section("sudo password feedback")
# Validate a temporary copy first; a broken sudoers file can lock you out of sudo.
raw("""\
_sudoers_tmp="$(mktemp)"
printf '%s\\n' '# Show asterisks' 'Defaults pwfeedback' > "$_sudoers_tmp"
sudo visudo -csf "$_sudoers_tmp" || die "invalid sudoers snippet"
sudo install -m 0440 "$_sudoers_tmp" /etc/sudoers.d/00-pwfeedback
rm -f "$_sudoers_tmp\"""")

section("Lock screen on start")
write_root_file("/etc/xdg/kscreenlockerrc", "[Daemon]\nLockOnStart=true")
