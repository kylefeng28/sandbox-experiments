#!/usr/bin/env python3
"""System tuning: inotify limits, zram swap, journal size, periodic TRIM."""

from shellgen import *

script("System tuning for a development machine")
require_commands("sudo", "systemctl", "pacman")

section("Packages")
pacman("zram-generator")

section("Kernel parameters")
write_root_file(
    "/etc/sysctl.d/99-dev.conf",
    "fs.inotify.max_user_watches=524288\nvm.swappiness=180\nvm.page-cluster=0",
    content_var="_sysctl",
)

section("zram swap")
write_root_file(
    "/etc/systemd/zram-generator.conf",
    "[zram0]\nzram-size = min(ram / 2, 8192)\ncompression-algorithm = zstd",
    content_var="_zram",
)

section("Journal size limit")
write_root_file(
    "/etc/systemd/journald.conf.d/size.conf",
    "[Journal]\nSystemMaxUse=500M",
    content_var="_journald",
)

# CHANGED is script-wide, so any of the writes above triggers all of these.
section("Apply changes")
with if_changed():
    run("sudo sysctl --system", die_message="sysctl failed")
    run("sudo systemctl daemon-reload", die_message="daemon-reload failed")
    run("sudo systemctl start systemd-zram-setup@zram0.service", die_message="zram failed")
    run("sudo systemctl restart systemd-journald.service", die_message="journald restart failed")

section("Periodic TRIM")
run("sudo systemctl enable --now fstrim.timer", die_message="could not enable fstrim.timer")
