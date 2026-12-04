#!/usr/bin/env python3
"""Key-only SSH, with guards against locking yourself out."""

from shellgen import *

script("Harden sshd")
require_commands("sudo", "sshd", "systemctl")

section("Check that key login is possible")
raw('[[ -s "$HOME/.ssh/authorized_keys" ]] || die "add a key to ~/.ssh/authorized_keys first"')
# require_commands() above pulls in die(), which this raw() block relies on.

section("sshd drop-in")
# 00- prefix: sshd keeps the first value it reads for each option.
write_root_file(
    "/etc/ssh/sshd_config.d/00-hardening.conf",
    "PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no",
    content_var="_sshd",
)

with if_changed():
    run("sudo sshd -t", die_message="sshd config is invalid; not reloading")
    run("sudo systemctl reload sshd.service", die_message="could not reload sshd")
