#!/usr/bin/env python3
"""User-level tools and shell plugins, no root needed.

Combines dotfiles/setup_user_packages.sh, setup-fish.sh and setup-tmux.sh.
"""

from shellgen import *

# name -> (install command, command that proves it is installed)
TOOLS = {
    "rustup": ("curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y", "rustup"),
    "mise": ("curl -fsSL https://mise.run | sh", "mise"),
    "claude": ("curl -fsSL https://claude.ai/install.sh | bash", "claude"),
}

script("User-level developer tools")
require_commands("curl", "git", "fish")

section("Installers")
for name, (command, check) in TOOLS.items():
    user_install(name, command, check_cmd=check)

section("fisher")
raw("""\
if [[ ! -f "$HOME/.config/fish/functions/fisher.fish" ]]; then
  curl -fsSLo "$HOME/.config/fish/functions/fisher.fish" --create-dirs https://git.io/fisher \\
    || die "could not download fisher"
fi""")
run("fish -c 'fisher update'", die_message="fisher update failed")

section("tmux plugin manager")
raw("""\
if [[ ! -d "$HOME/.tmux/plugins/tpm" ]]; then
  git clone https://github.com/tmux-plugins/tpm "$HOME/.tmux/plugins/tpm" \\
    || die "could not clone tpm"
fi""")
echo("Run tmux and press prefix+I to install plugins.")
