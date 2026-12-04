"""shellgen systemctl module.

Provides a ``systemctl`` singleton for enabling, starting, stopping,
and reloading systemd units.
"""

from shellgen._core import _state, register

# ── Step compiler ─────────────────────────────────────────────────────────────

def _compile(s: dict, compiler) -> list[str] | None:
    if s["type"] != "systemctl":
        return None

    action = s["action"]
    unit   = s["unit"]
    user   = " --user" if s["user"] else ""
    sudo   = "" if s["user"] else "sudo "   # system units need root
    now    = " --now" if action == "enable" and s.get("now") else ""
    arg    = f' "{unit}"' if unit else ""
    label  = f"systemctl {action} {unit}".strip() if unit else f"systemctl {action}"
    return [
        f"{sudo}systemctl{user} {action}{now}{arg} \\",
        f'  || die "{label} failed"',
    ]


# ── Registration ──────────────────────────────────────────────────────────────

register(
    step_helper_needs={"systemctl": ["die"]},
    step_compiler=_compile,
    dry_run_labels={
        "systemctl": lambda s: f'systemctl {s["action"]} {s["unit"]}'.strip(),
    },
)


# ── DSL object ────────────────────────────────────────────────────────────────

class _Systemctl:
    """Singleton DSL object for systemd unit management.

    System units (the default) are run with sudo; user=True units are not.

    Usage::

        systemctl.enable("sshd.service")
        systemctl.enable("sddm.service", now=False)        # no --now
        systemctl.enable("krdpserver.service", user=True)  # --user
        systemctl.start("sshd.service")
        systemctl.stop("krdpserver.service", user=True)
        systemctl.daemon_reload(user=True)
    """

    def _emit(self, action: str, unit: str, user: bool, **kwargs) -> None:
        _state.add({"type": "systemctl", "action": action,
                    "unit": unit, "user": user, **kwargs})

    def enable(self, unit: str, user: bool = False, now: bool = True) -> None:
        """Enable a unit (--now by default). Pass now=False for display managers etc."""
        self._emit("enable", unit, user, now=now)

    def disable(self, unit: str, user: bool = False) -> None:
        self._emit("disable", unit, user)

    def start(self, unit: str, user: bool = False) -> None:
        self._emit("start", unit, user)

    def stop(self, unit: str, user: bool = False) -> None:
        self._emit("stop", unit, user)

    def restart(self, unit: str, user: bool = False) -> None:
        self._emit("restart", unit, user)

    def daemon_reload(self, user: bool = False) -> None:
        self._emit("daemon-reload", "", user)


systemctl = _Systemctl()
