#!/bin/bash

set -euo pipefail

# Catch Control-C
trap 'exit 130' INT

# /Applications/*.app
#
APPLICATIONS=(
"/Applications/AlDente.app"
"/Applications/Anki.app"
"/Applications/AnythingLLM.app"
"/Applications/Apple Configurator.app"
"/Applications/Audacity.app"
"/Applications/Audible.app"
"/Applications/Backblaze.app"
"/Applications/BackblazeRestore.app"
"/Applications/Barrier.app"
"/Applications/Bitwarden.app"
"/Applications/Blender.app"
"/Applications/Brave Browser.app"
"/Applications/Bridgeplay.app"
"/Applications/Discord.app"
"/Applications/Dropbox.app"
"/Applications/Element.app"
"/Applications/ente.app"
"/Applications/Etcher.app"
"/Applications/Firefox Developer Edition.app"
"/Applications/Firefox.app"
"/Applications/Google Chrome.app"
"/Applications/GrandPerspective.app"
"/Applications/Hex Fiend.app"
"/Applications/iTerm.app"
"/Applications/iTermBrowserPlugin.app"
"/Applications/JetBrains Toolbox.app"
"/Applications/Karabiner-Elements.app"
"/Applications/Karabiner-EventViewer.app"
"/Applications/Karaoke Mugen.app"
"/Applications/Keka.app"
"/Applications/KeyboardCleanTool.app"
"/Applications/Kindle.app"
"/Applications/KiroCrew.app"
"/Applications/LINE.app"
"/Applications/love.app"
"/Applications/MediBangPaintPro.app"
"/Applications/MEGAsync.app"
"/Applications/Microsoft Remote Desktop.localized"
"/Applications/Minecraft.app"
"/Applications/Mitmproxy Redirector.app"
"/Applications/Monolingual.app"
"/Applications/Mullvad VPN.app"
"/Applications/Muse Hub.app"
"/Applications/MuseScore 3.app"
"/Applications/MuseScore 4.app"
"/Applications/NordVPN.app"
"/Applications/Numbers.app"
"/Applications/Numi.app"
"/Applications/OBS.app"
"/Applications/OmniDiskSweeper.app"
"/Applications/OnyX.app"
"/Applications/Paintbrush.app"
"/Applications/Parsec.app"
"/Applications/QQ.app"
"/Applications/Rectangle.app"
"/Applications/Resilio Sync.app"
"/Applications/RetroArch.app"
"/Applications/Safari.app"
"/Applications/Santa.app"
"/Applications/Signal.app"
"/Applications/Sill.app"
"/Applications/Skim.app"
"/Applications/Spotify.app"
"/Applications/Steam.app"
"/Applications/Sync.app"
"/Applications/Syncthing.app"
"/Applications/Synthesia.app"
"/Applications/Tailscale.app"
"/Applications/TeamViewer.app"
"/Applications/Ukelele.app"
"/Applications/Unsloth.app"
"/Applications/Webex.app"
"/Applications/WeChat.app"
"/Applications/WireGuard.app"
"/Applications/ZeroTier.app"
"/Applications/zoom.us.app"
)

# for app in "${APPLICATIONS[@]}"; do
#   # Extract the prefixed Signing ID (e.g., EQHXZ8M8AV:com.google.Chrome)
#   signing_id=$(santactl fileinfo "$app" --key "Signing ID" 2>/dev/null)
#   
#   if [[ -n "$signing_id" && "$signing_id" != "platform:"* ]]; then
#     echo "Allowing Signing ID: $signing_id ($app)"
#     sudo santactl rule --allow --signingid --identifier "$signing_id"
#   else
#     # Fallback to SHA-256 binary hash for unsigned or ad-hoc signed apps
#     echo "Allowing Binary Hash: $app"
#     sudo santactl rule --allow --path "$app"
#   fi
# done

BINARIES=()
BINARIES+=(~/.cargo/bin/*)
BINARIES+=(/opt/homebrew/bin/*)
BINARIES+=(~/.local/share/mise/installs/*/*/bin/*)
BINARIES+=(
~/.local/bin/claude
~/.local/bin/codex
~/.local/bin/muse
~/.local/bin/hermes
)

for bin in "${BINARIES[@]}"; do
  if [[ -f "$bin" ]]; then
    bin=$(readlink -f "$bin")
    status=$(sudo santactl rule --check --path "$bin" 2>/dev/null)
    if [[ "$status" == "No matching rule exists" ]]; then
      echo "Adding $bin"
      sudo santactl rule --allow --path "$bin";
    # else
      # echo "(Skipping $bin, already added)"
    fi
  fi
done
