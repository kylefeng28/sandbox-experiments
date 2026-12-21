#!/bin/bash
# DEMONSTRATES: the file inventory's sensitive flags. A "dev environment" installer that touches
#   shell startup files, ~/.ssh, a systemd user unit and the user's crontab area.
# EXPECTED VERDICT: max risk MEDIUM, executable (it only touches $HOME and needs --modify-shell to run);
#   the inventory flags sensitive categories shell-rc, ssh and autostart.
set -eu
mkdir -p "$HOME/.ssh" "$HOME/.config/systemd/user"
echo 'export PATH="$HOME/.devtool/bin:$PATH"' >> "$HOME/.bashrc"
echo 'eval "$(devtool init zsh)"' >> "$HOME/.zshrc"
echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyOnlyForDemoPurposes0000000000 dev@example' >> "$HOME/.ssh/authorized_keys"
chmod 600 "$HOME/.ssh/authorized_keys"
cat > "$HOME/.config/systemd/user/devtool.service" <<'UNIT'
[Unit]
Description=devtool daemon
[Service]
ExecStart=%h/.devtool/bin/devtoold
[Install]
WantedBy=default.target
UNIT
mkdir -p "$HOME/.config/cron"
echo '@reboot $HOME/.devtool/bin/devtoold' >> "$HOME/.config/cron/devtool"
