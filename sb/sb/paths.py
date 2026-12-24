"""Where sb keeps its own state (the one place that knows).

The data root, :func:`data_home`:

* ``$XDG_DATA_HOME/sb`` when ``XDG_DATA_HOME`` is set in the environment, on
  every platform (tests and users relocate all sb state with it);
* otherwise ``~/Library/Application Support/sb`` on macOS and
  ``~/.local/share/sb`` elsewhere.

Everything lives below it: ``instances/<name>`` (see :mod:`sb.instance`),
``profiles/`` (saved seatbelt profiles) and ``apps/`` (``$APP_DATA``).

Migration (macOS only): releases before this one used ``~/.local/share/sb``
there.  sb never moves data on its own.  If ``XDG_DATA_HOME`` is unset, the new
root has no ``instances`` directory and ``~/.local/share/sb/instances`` exists,
:func:`instances_root` keeps using the legacy directory and prints a one-line
notice on stderr (once per process); ``sb doctor`` reports it too.  To migrate
by hand: ``mv ~/.local/share/sb/instances "$HOME/Library/Application Support/sb/"``.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Mapping, Optional


def _platform(platform: Optional[str]) -> str:
    return platform or ("darwin" if sys.platform == "darwin" else "linux")


def data_home(home: Optional[str] = None, platform: Optional[str] = None,
              environ: Optional[Mapping[str, str]] = None) -> Path:
    """The sb data root (see the module docstring).  ``home`` / ``platform`` /
    ``environ`` default to the real ones; they exist for tests and for policy
    loading, which expands tokens against an explicit home."""
    env = os.environ if environ is None else environ
    xdg = env.get("XDG_DATA_HOME")
    if xdg:
        return Path(xdg) / "sb"
    home = home or os.path.expanduser("~")
    if _platform(platform) == "darwin":
        return Path(home) / "Library" / "Application Support" / "sb"
    return Path(home) / ".local" / "share" / "sb"


def legacy_data_home(home: Optional[str] = None) -> Path:
    """The pre-unification root on macOS (``~/.local/share/sb``)."""
    return Path(home or os.path.expanduser("~")) / ".local" / "share" / "sb"


def legacy_instances_dir(home: Optional[str] = None, platform: Optional[str] = None,
                         environ: Optional[Mapping[str, str]] = None) -> Optional[Path]:
    """The legacy instances directory when it must still be used, else ``None``:
    macOS, ``XDG_DATA_HOME`` unset, no ``instances`` under the new root, and the
    legacy one exists."""
    env = os.environ if environ is None else environ
    if _platform(platform) != "darwin" or env.get("XDG_DATA_HOME"):
        return None
    if (data_home(home, platform, env) / "instances").exists():
        return None
    old = legacy_data_home(home) / "instances"
    return old if old.is_dir() else None


_notified = False


def instances_root() -> Path:
    """``<data_home>/instances``, or the legacy directory (with a one-line stderr
    notice per process) when :func:`legacy_instances_dir` says so."""
    global _notified
    old = legacy_instances_dir()
    if old is not None:
        if not _notified:
            _notified = True
            print(f"sb: using legacy instances dir {old}; to migrate: "
                  f"mv '{old}' '{data_home()}/'", file=sys.stderr)
        return old
    return data_home() / "instances"


def profiles_dir() -> Path:
    return data_home() / "profiles"


def apps_dir(home: Optional[str] = None, platform: Optional[str] = None) -> Path:
    """What ``$APP_DATA`` expands to."""
    return data_home(home, platform) / "apps"
