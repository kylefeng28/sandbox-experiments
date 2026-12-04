import pytest

from shellgen import *


@pytest.mark.parametrize("pkgs", [("fish",), ("fish", "jq", "tmux")])
def test_pacman(sandbox, compile_script, pkgs):
    pacman(*pkgs)
    result = sandbox.run(compile_script())
    assert result.returncode == 0, result.stderr
    assert sandbox.calls("pacman") == [f"pacman -S --needed --noconfirm {' '.join(pkgs)}"]
    assert sandbox.calls("sudo")


def test_pacman_failure_stops_script(sandbox, compile_script):
    sandbox.fake("pacman", "exit 1")
    pacman("fish")
    echo("unreachable")
    result = sandbox.run(compile_script())
    assert result.returncode != 0
    assert "unreachable" not in result.stdout


def test_aur_prefers_paru(sandbox, compile_script):
    sandbox.fake("paru")
    sandbox.fake("yay")
    aur("brave-bin", "spotify")
    assert sandbox.run(compile_script()).returncode == 0
    assert sandbox.calls("paru") == ["paru -S --needed --noconfirm brave-bin spotify"]
    assert sandbox.calls("yay") == []
    assert sandbox.calls("sudo") == []


def test_aur_falls_back_to_yay(sandbox, compile_script):
    sandbox.fake("yay")
    aur("brave-bin")
    assert sandbox.run(compile_script()).returncode == 0
    assert sandbox.calls("yay") == ["yay -S --needed --noconfirm brave-bin"]


def test_aur_without_helper_fails(sandbox, compile_script):
    aur("brave-bin")
    echo("unreachable")
    result = sandbox.run(compile_script())
    assert result.returncode != 0
    assert "no AUR helper found" in result.stderr
    assert "unreachable" not in result.stdout


@pytest.mark.xfail(strict=True, reason="-n does not guard pacman/aur steps")
def test_dry_run_does_not_install(sandbox, compile_script):
    sandbox.fake("paru")
    script(dry_run=True)
    pacman("fish")
    aur("brave-bin")
    sandbox.run(compile_script(), "-n")
    assert sandbox.calls("pacman") + sandbox.calls("paru") == []


@pytest.mark.xfail(strict=True, raises=IndexError, reason="pacman() with no packages crashes")
def test_empty_package_list(compile_script):
    pacman()
    compile_script()
