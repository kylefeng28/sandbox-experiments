import pytest

from shellgen import *

_FAKE_GDBUS = """
case "$*" in
  *allComponents*) echo "([],)" ;;
  *setShortcutKeys*) keys="${@: -2:1}"; echo "($keys,)" ;;
esac
"""


@pytest.mark.parametrize("shortcut, keycode", [
    ("Meta+Return", 0x11000004), ("Meta+1", 0x10000031), ("Ctrl+Alt+F5", 0x0D000034),
])
def test_kde_shortcut_registers_and_binds(sandbox, compile_script, shortcut, keycode):
    apps = sandbox.home / ".local/share/applications"
    apps.mkdir(parents=True)
    (apps / "term.desktop").write_text(
        "[Desktop Entry]\nName=My Term\n\n[Desktop Action new]\nName=New Window\n"
    )
    sandbox.fake("gdbus", _FAKE_GDBUS)
    kde_shortcut("term.desktop", "new", shortcut)
    result = sandbox.run(compile_script())

    assert result.returncode == 0, result.stderr
    register_call, bind_call = sandbox.calls("gdbus")[1:]
    assert "doRegister ['term.desktop', 'new', 'My Term', 'New Window']" in register_call
    assert f"[([{keycode}, 0, 0, 0],)] 4" in bind_call


def test_kde_shortcut_dies_on_unexpected_reply(sandbox, compile_script):
    sandbox.fake("gdbus", 'echo "([],)"')
    kde_shortcut("term.desktop", "_launch", "Meta+Return")
    result = sandbox.run(compile_script())
    assert result.returncode == 1
    assert "unexpected result" in result.stderr


@pytest.mark.parametrize("shortcut", ["Meta+Nope", "Hyper+A", "Meta", ""])
def test_kde_shortcut_rejects_unknown_keys(shortcut):
    with pytest.raises(ValueError):
        kde_shortcut("term.desktop", "_launch", shortcut)


def test_sets_value_then_skips(sandbox, compile_script):
    kde_config("kxkbrc", "Layout", "Options", "caps:escape,compose:ralt")
    run_if_changed("echo RELOAD")
    script_text = compile_script()

    first = sandbox.run(script_text)
    assert first.returncode == 0, first.stderr
    assert "set Layout/Options" in first.stdout
    assert "RELOAD" in first.stdout
    assert (sandbox.home / "kde_kxkbrc_Layout_Options").read_text() == "caps:escape,compose:ralt"

    second = sandbox.run(script_text)
    assert "already set" in second.stdout
    assert "RELOAD" not in second.stdout
    assert len(sandbox.calls("kwriteconfig6")) == 1


def test_expands_variables_and_keeps_spaces(sandbox, compile_script):
    var("NAME", "my value")
    kde_config("rc", "General", "Key With Space", "$NAME")
    assert sandbox.run(compile_script()).returncode == 0
    assert (sandbox.home / "kde_rc_General_Key With Space").read_text() == "my value"


def test_dry_run_does_not_write(sandbox, compile_script):
    script(dry_run=True)
    kde_config("rc", "G", "K", "v")
    result = sandbox.run(compile_script(), "-n")
    assert "[dry-run] set G/K in rc" in result.stdout
    assert sandbox.calls("kwriteconfig6") == []


def test_config_if_desktop(sandbox, compile_script):
    with config_if_desktop("app.desktop", "app-pkg", apps_dir="$HOME"):
        kde_config("rc", "G", "K", "v")
    script_text = compile_script()

    missing = sandbox.run(script_text)
    assert missing.returncode == 0, missing.stderr
    assert "install app-pkg" in missing.stderr
    assert sandbox.calls("kwriteconfig6") == []

    (sandbox.home / "app.desktop").touch()
    sandbox.run(script_text)
    assert len(sandbox.calls("kwriteconfig6")) == 1


def test_empty_config_if_desktop_is_valid(compile_script, assert_valid_bash):
    with config_if_desktop("app.desktop", "app-pkg"):
        pass
    assert_valid_bash(compile_script())


@pytest.mark.parametrize("notify", [True, False])
def test_notify_flag(sandbox, compile_script, notify):
    kde_config("rc", "G", "K", "v", notify=notify)
    assert sandbox.run(compile_script()).returncode == 0
    [call] = sandbox.calls("kwriteconfig6")
    assert call.endswith(" v --notify" if notify else " v")


def test_write_failure_dies(sandbox, compile_script):
    sandbox.fake("kwriteconfig6", "exit 1")
    kde_config("rc", "G", "K", "v")
    result = sandbox.run(compile_script())
    assert result.returncode == 1
    assert "could not set G/K in rc" in result.stderr


def test_writes_without_kreadconfig(sandbox, compile_script):
    (sandbox.bin / "kreadconfig6").unlink()
    kde_config("rc", "G", "K", "v")
    assert sandbox.run(compile_script()).returncode == 0
    assert len(sandbox.calls("kwriteconfig6")) == 1
