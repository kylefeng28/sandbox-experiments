from shellgen import *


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
