import pytest

from shellgen import *


@pytest.mark.parametrize("call, expected", [
    (lambda: systemctl.enable("a.service", user=True), "--user enable --now a.service"),
    (lambda: systemctl.enable("a.service", user=True, now=False), "--user enable a.service"),
    (lambda: systemctl.disable("a.service", user=True), "--user disable a.service"),
    (lambda: systemctl.start("a.service", user=True), "--user start a.service"),
    (lambda: systemctl.stop("a.service", user=True), "--user stop a.service"),
    (lambda: systemctl.restart("a.service", user=True), "--user restart a.service"),
    (lambda: systemctl.daemon_reload(user=True), "--user daemon-reload"),
])
def test_user_unit_commands(sandbox, compile_script, call, expected):
    call()
    result = sandbox.run(compile_script())
    assert result.returncode == 0, result.stderr
    assert sandbox.calls("systemctl") == [f"systemctl {expected}"]


def test_failure_dies(sandbox, compile_script):
    sandbox.fake("systemctl", "exit 1")
    systemctl.start("a.service", user=True)
    result = sandbox.run(compile_script())
    assert result.returncode == 1
    assert "systemctl start a.service failed" in result.stderr


def test_system_unit_uses_sudo(sandbox, compile_script):
    systemctl.enable("sshd.service")
    sandbox.run(compile_script())
    assert sandbox.calls("sudo") == ["sudo systemctl enable --now sshd.service"]


def test_user_unit_does_not_use_sudo(sandbox, compile_script):
    systemctl.start("a.service", user=True)
    sandbox.run(compile_script())
    assert sandbox.calls("sudo") == []


def test_dry_run_does_not_call_systemctl(sandbox, compile_script):
    script(dry_run=True)
    systemctl.enable("a.service", user=True)
    sandbox.run(compile_script(), "-n")
    assert sandbox.calls("systemctl") == []
