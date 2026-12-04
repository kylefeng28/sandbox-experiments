## shellgen

Generate shell scripts using a Python DSL.

Useful for generating setup scripts, e.g. for setting up dotfiles on a new computer.

## Example
```python
#!/usr/bin/env python3
from shellgen import *

script(
    description     = "Configure KDE Plasma desktop settings",
)

var("CONFIG_DIR",    "${XDG_CONFIG_HOME:-$HOME/.config}")
var("KRDP_UNIT",     "app-org.kde.krdpserver.service")
var("KEY_DIR",       "${XDG_DATA_HOME:-$HOME/.local/share}/krdpserver")
var("KEY_FILE",      "$KEY_DIR/krdp.key")
var("CERT_FILE",     "$KEY_DIR/krdp.crt")

# --- Preflight checks -------------------------------------------------

section("Preflight checks")
require_commands("kwriteconfig6", "systemctl")

# --- Caps/Escape remap ------------------------------------------------

section("Caps/Escape remap")
kde_config("kxkbrc", "Layout", "Options",          "caps:escape_capslock,compose:ralt")
kde_config("kxkbrc", "Layout", "ResetOldOptions",  "true")
kde_config("kxkbrc", "Layout", "Use",              "true")

# --- fcitx5 profile ---------------------------------------------------

section("fcitx5 profile")
mkdir("$CONFIG_DIR/fcitx5")
write_file(
    "$CONFIG_DIR/fcitx5/profile",
    content_var="_fcitx_profile",
    content="""\
[Groups/0]
Name=Default
Default Layout=us
DefaultIM=keyboard-us

[Groups/0/Items/0]
Name=keyboard-us
Layout=

[Groups/0/Items/1]
Name=rime
Layout=

[GroupOrder]
0=Default
""",
)

# --- Reload -----------------------------------------------------------

section("Reload")
run("qdbus6 org.kde.KWin /KWin reconfigure",
    die_message="could not reconfigure KWin; log out and back in for the new settings")

# --- krdpserver config ------------------------------------------------
section("krdpserver config")
require_systemd_unit(
    "$KRDP_UNIT",
    message="$KRDP_UNIT not found (is the krdp package installed and a systemd user session running?)",
)

kde_config("krdpserverrc", "General", "Certificate",    "$CERT_FILE")
kde_config("krdpserverrc", "General", "CertificateKey", "$KEY_FILE")

# --- Enable krdp service-----------------------------------------------

section("Enable krdp service")
run('systemctl --user enable "$KRDP_UNIT"',
    die_message="could not enable $KRDP_UNIT (is a systemd user session running?)")
```

```bash
#!/usr/bin/env bash
set -euo pipefail

# --- Helpers ----------------------------------------------------------

die() {
  echo "error: $*" >&2
  exit 1
}

# kde_config <file> <group> <key> <value>
# Idempotently sets a KDE/Qt config key via kwriteconfig6.
kde_config() {
  local file="$1" group="$2" key="$3" value="$4" current=""
  if command -v kreadconfig6 >/dev/null 2>&1; then
    current="$(kreadconfig6 --file "$file" --group "$group" --key "$key" 2>/dev/null || true)"
    if [[ "$current" == "$value" ]]; then
      echo "  $file: $group/$key already set"
      return 0
    fi
  fi
  kwriteconfig6 --file "$file" --group "$group" --key "$key" "$value" \
    || die "could not set $group/$key in $file"
  echo "  $file: set $group/$key"
  CHANGED=true
}

CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}"
KRDP_UNIT="app-org.kde.krdpserver.service"
KEY_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/krdpserver"
KEY_FILE="$KEY_DIR/krdp.key"
CERT_FILE="$KEY_DIR/krdp.crt"

# --- Preflight checks -------------------------------------------------

echo "Preflight checks..."

for _cmd in kwriteconfig6 systemctl; do
  command -v "$_cmd" >/dev/null 2>&1 || die "$_cmd not found"
done

# --- Caps/Escape remap ------------------------------------------------

echo "Caps/Escape remap..."

kde_config kxkbrc Layout Options "caps:escape_capslock,compose:ralt"
kde_config kxkbrc Layout ResetOldOptions "true"
kde_config kxkbrc Layout Use "true"

# --- fcitx5 profile ---------------------------------------------------

echo "fcitx5 profile..."

mkdir -p "$CONFIG_DIR/fcitx5"
_fcitx_profile=$'[Groups/0]\nName=Default\nDefault Layout=us\nDefaultIM=keyboard-us\n\n[Groups/0/Items/0]\nName=keyboard-us\nLayout=\n\n[Groups/0/Items/1]\nName=rime\n\nLayout=\n\n[GroupOrder]\n0=Default'
write_config_file "$CONFIG_DIR/fcitx5/profile" "${_fcitx_profile}"

# --- Reload -----------------------------------------------------------

echo "Reload..."

qdbus6 org.kde.KWin /KWin reconfigure \
  || die "could not reconfigure KWin; log out and back in for the new settings"
echo "Done."

# --- krdpserver config ------------------------------------------------

echo "krdpserver config..."

systemctl --user cat "$KRDP_UNIT" >/dev/null 2>&1 \
  || die "$KRDP_UNIT not found (is the krdp package installed and a systemd user session running?)"

kde_config krdpserverrc General Certificate "$CERT_FILE"
kde_config krdpserverrc General CertificateKey "$KEY_FILE"

# --- Enable krdp service ----------------------------------------------

echo "Enable krdp service..."

systemctl --user enable "$KRDP_UNIT" \
  || die "could not enable $KRDP_UNIT (is a systemd user session running?)"
```
