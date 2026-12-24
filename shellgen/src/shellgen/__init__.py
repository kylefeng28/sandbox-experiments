"""shellgen - Python DSL that compiles to idempotent bash setup scripts.

Usage in a DSL file::

    from shellgen import *

    script("Set up KDE desktop")
    var("CONFIG_DIR", "${XDG_CONFIG_HOME:-$HOME/.config}")
    section("KDE config")
    kde_config("kxkbrc", "Layout", "Options", "caps:escape_shifted_capslock")
    systemctl.enable("sshd.service")

Compile::

    python myscript.py -o myscript.sh   # direct
    python -m shellgen myscript.py -o myscript.sh  # via runner
"""

import atexit

from shellgen._core import (
    # registration API (for module authors)
    register,
    step,
    indent,
    block,
    Change,
    # DSL functions
    script,
    var,
    section,
    echo,
    log,
    require_commands,
    require_systemd_unit,
    write_file,
    write_root_file,
    append_line,
    user_install,
    run,
    shell,
    chmod,
    mkdir,
    raw,
    if_changed,
    run_if_changed,
    group,
    on_host,
    # internals needed by __main__
    _emit,
    _watch_for_failure,
)

from shellgen.kde import kde_config, config_if_desktop, kde_shortcut
from shellgen.systemctl import systemctl
from shellgen.arch import pacman, aur
from shellgen.fetch import git_clone, download
from shellgen.users import add_user_to_group

_watch_for_failure()
atexit.register(_emit)
