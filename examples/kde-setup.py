#!/usr/bin/env python3
# Compile: python kde-setup.py -o kde-setup.sh
import sys, os; sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from shellgen import *

script(
    description     = "Configure KDE Plasma desktop settings",
    idempotent_note = "Safe to re-run: existing settings are left unchanged",
    source_prelude  = True,
)

var("CONFIG_DIR",      "${XDG_CONFIG_HOME:-$HOME/.config}")
var("APPS",            "/usr/share/applications")
var("FCITX_LAUNCHER", "$APPS/fcitx5-wayland-launcher.desktop")

# --- Preflight ----------------------------------------------------------------

section("Preflight checks")
require_commands("kwriteconfig6")

# --- Keyboard shortcuts -------------------------------------------------------

section("Keyboard shortcuts")
run(
    '"$(dirname "${BASH_SOURCE[0]}")/set-kde-shortcut.sh" kitty.desktop _launch "Meta+Return"',
    die_message="could not set kitty shortcut",
)

# --- Virtual keyboard (fcitx5) ------------------------------------------------

section("Virtual keyboard")
kde_config("kwinrc", "Wayland", "InputMethod", "$FCITX_LAUNCHER")

# --- fcitx5 input method profile ----------------------------------------------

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

[Groups/0/Items/2]
Name=mozc
Layout=

[GroupOrder]
0=Default
""",
)

# --- Caps/Escape remap --------------------------------------------------------

section("Caps/Escape remap")
kde_config("kxkbrc", "Layout", "Options",          "caps:escape_shifted_capslock,compose:ralt")
kde_config("kxkbrc", "Layout", "ResetOldOptions",  "true")
kde_config("kxkbrc", "Layout", "Use",              "true")

# --- Reload -------------------------------------------------------------------

section("Reload")
run("qdbus6 org.kde.KWin /KWin reconfigure",
    die_message="could not reconfigure KWin; log out and back in for the new settings")

echo("Done.")
