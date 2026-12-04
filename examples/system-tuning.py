#!/usr/bin/env python3
"""System tuning: inotify limits, zram swap, journal size, periodic TRIM."""

from shellgen import *

script("System tuning for a development machine")
require_commands("sudo", "systemctl", "pacman")

section("Packages")
pacman("zram-generator")

section("Kernel parameters")
sysctl = write_root_file(
    "/etc/sysctl.d/99-dev.conf",
    "fs.inotify.max_user_watches=524288\nvm.swappiness=180\nvm.page-cluster=0",
    content_var="_sysctl",
)

section("zram swap")
zram = write_root_file(
    "/etc/systemd/zram-generator.conf",
    "[zram0]\nzram-size = min(ram / 2, 8192)\ncompression-algorithm = zstd",
    content_var="_zram",
)

section("Journal size limit")
journald = write_root_file(
    "/etc/systemd/journald.conf.d/size.conf",
    "[Journal]\nSystemMaxUse=500M",
    content_var="_journald",
)

section("Apply changes")
with if_changed(sysctl):
    run("sudo sysctl --system", die_message="sysctl failed")
with if_changed(zram):
    systemctl.daemon_reload()
    systemctl.start("systemd-zram-setup@zram0.service")
with if_changed(journald):
    systemctl.restart("systemd-journald.service")

section("Periodic TRIM")
systemctl.enable("fstrim.timer")
