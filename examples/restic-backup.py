#!/usr/bin/env python3
"""Daily restic backup of $HOME using a systemd user timer.

Before the first backup, create ~/.config/restic/env containing
RESTIC_REPOSITORY and RESTIC_PASSWORD_FILE, then run `restic init`.
"""

from shellgen import *

SERVICE = """\
[Unit]
Description=restic backup of home directory

[Service]
Type=oneshot
EnvironmentFile=%h/.config/restic/env
ExecStart=/usr/bin/restic backup %h --exclude-caches --exclude=%h/.cache
ExecStartPost=/usr/bin/restic forget --keep-daily 7 --keep-weekly 4 --keep-monthly 6 --prune
"""

TIMER = """\
[Unit]
Description=Daily restic backup

[Timer]
OnCalendar=daily
Persistent=true
RandomizedDelaySec=30m

[Install]
WantedBy=timers.target
"""

script("restic backup timer")
var("UNIT_DIR", "${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user")

section("Install restic")
pacman("restic")

section("Units")
mkdir("$HOME/.config/restic", mode="700")
write_file("$UNIT_DIR/restic-backup.service", SERVICE, content_var="_service")
write_file("$UNIT_DIR/restic-backup.timer", TIMER, content_var="_timer")

with if_changed():
    systemctl.daemon_reload(user=True)

section("Enable timer")
systemctl.enable("restic-backup.timer", user=True)
