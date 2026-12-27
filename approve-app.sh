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

sudo santactl rule --compiler --path /usr/bin/ld
sudo santactl rule --compiler --path /usr/bin/codesign
sudo santactl rule --compiler --path ~/.cargo/bin/cargo
sudo santactl rule --compiler --path ~/.cargo/bin/rustc
sudo santactl rule --compiler --path (realpath ~/.cargo/bin/cargo)
sudo santactl rule --compiler --path /opt/homebrew/bin/cargo
sudo santactl rule --compiler --path /opt/homebrew/bin/rustc
sudo santactl rule --compiler --path (realpath /opt/homebrew/bin/cargo)

santactl fileinfo --key Rule "$(rustup which rustc)"

# Resolve the active rustup toolchain paths for rustc and cargo
sudo santactl rule --compiler --path "$(rustup which rustc)"
sudo santactl rule --compiler --path "$(rustup which cargo)"

# Cover the system linker and ad-hoc signer (critical on Apple Silicon)
sudo santactl rule --compiler --path /usr/bin/ld
sudo santactl rule --compiler --path /usr/bin/codesign

# Check the actual ld / codesign binaries being invoked: /usr/bin/ld and /usr/bin/codesign are macOS xcrun shims that dispatch to the real binaries inside Xcode or Command Line Tools. Depending on your Santa version, marking the shim isn't always enough. Add compiler rules to the resolved paths directly:b
sudo santactl rule --compiler --path "$(xcrun --find ld)"
sudo santactl rule --compiler --path "$(xcrun --find codesign)"
