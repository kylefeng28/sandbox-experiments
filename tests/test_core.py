import pytest

from shellgen import *
from shellgen import _core


def test_header_and_strict_mode(compile_script):
    script("my setup")
    out = compile_script()
    assert out.startswith("#!/usr/bin/env bash\n")
    assert "# my setup" in out
    assert "set -euo pipefail" in out


def test_only_needed_helpers_are_emitted(compile_script):
    echo("hi")
    out = compile_script()
    for helper in ("die()", "write_file()", "have()", "kde_config()", "_aur_helper()"):
        assert helper not in out
    assert "CHANGED" not in out


def test_vars_and_export(sandbox, compile_script):
    var("A", "one")
    var("B", "$A-two", export=True)
    raw('echo "$B"; bash -c \'echo "child=${B:-}:${A:-}"\'')
    result = sandbox.run(compile_script())
    assert result.stdout == "one-two\nchild=one-two:\n"


def test_require_commands_fails_on_missing(sandbox, compile_script):
    require_commands("cat", "definitely-missing")
    echo("unreachable")
    result = sandbox.run(compile_script())
    assert result.returncode == 1
    assert "definitely-missing not found" in result.stderr
    assert "unreachable" not in result.stdout


def test_require_systemd_unit(sandbox, compile_script):
    require_systemd_unit("foo.service", message="no foo")
    script_text = compile_script()
    assert sandbox.run(script_text).returncode == 0
    sandbox.fake("systemctl", "exit 1")
    result = sandbox.run(script_text)
    assert result.returncode == 1
    assert "no foo" in result.stderr


@pytest.mark.parametrize("content", [
    "plain",
    "two\nlines",
    "it's \"quoted\" with $HOME and `ticks`",
    "back\\slash\tand tab",
])
def test_write_file_is_literal_and_idempotent(sandbox, compile_script, content):
    write_file("$HOME/deep/dir/file", content)
    run_if_changed("echo CHANGED-RAN")
    script_text = compile_script()

    first = sandbox.run(script_text)
    assert first.returncode == 0, first.stderr
    assert (sandbox.home / "deep/dir/file").read_text() == content + "\n"
    assert "CHANGED-RAN" in first.stdout

    second = sandbox.run(script_text)
    assert "already up to date" in second.stdout
    assert "CHANGED-RAN" not in second.stdout


def test_write_root_file_uses_sudo_and_is_idempotent(sandbox, compile_script):
    target = sandbox.root / "etc/app.conf"
    write_root_file(str(target), "key=value")
    script_text = compile_script()

    assert sandbox.run(script_text).returncode == 0
    assert target.read_text() == "key=value\n"
    assert any(c.startswith("sudo tee") for c in sandbox.calls("sudo"))

    before = len(sandbox.calls("sudo"))
    assert "up to date" in sandbox.run(script_text).stdout
    assert len(sandbox.calls("sudo")) == before


def test_write_root_file_enforces_mode(sandbox, compile_script):
    target = sandbox.root / "sudoers"
    write_root_file(str(target), "x", mode="0440")
    script_text = compile_script()
    assert sandbox.run(script_text).returncode == 0
    assert target.stat().st_mode & 0o777 == 0o440

    target.chmod(0o644)
    assert "wrote" in sandbox.run(script_text).stdout
    assert target.stat().st_mode & 0o777 == 0o440
    assert "up to date" in sandbox.run(script_text).stdout


@pytest.mark.parametrize("validator, installed", [("grep -q good", True), ("grep -q bad", False)])
def test_write_root_file_validates_before_installing(sandbox, compile_script, validator, installed):
    target = sandbox.root / "conf"
    write_root_file(str(target), "good", validate=validator)
    result = sandbox.run(compile_script())
    assert target.exists() is installed
    assert (result.returncode == 0) is installed


def test_write_root_file_expand(sandbox, compile_script):
    target = sandbox.root / "autologin"
    var("LOGIN_USER", "alice")
    write_root_file(str(target), 'User=$LOGIN_USER\nNote="`literal`"', expand=True)
    assert sandbox.run(compile_script()).returncode == 0
    assert target.read_text() == 'User=alice\nNote="`literal`"\n'


@pytest.mark.parametrize("existing", [None, "", "a\n", "no newline"])
def test_append_line_once(sandbox, compile_script, existing):
    target = sandbox.home / "rc"
    if existing is not None:
        target.write_text(existing)
    line = """-e 'eval "$(mise activate)"' *"""
    append_line("$HOME/rc", line)
    script_text = compile_script()
    sandbox.run(script_text)
    sandbox.run(script_text)

    before = (existing or "").splitlines()
    assert target.read_text().splitlines() == [*before, line]


def test_append_line_rejects_multiple_lines():
    with pytest.raises(ValueError):
        append_line("f", "a\nb")


def test_log(sandbox, compile_script):
    var("WHO", "me")
    log('hi "$WHO" 100%')
    result = sandbox.run(compile_script())
    assert result.stdout == '\x1b[1;34m==>\x1b[0m hi "me" 100%\n'


@pytest.mark.parametrize("value, expected", [
    ('say "hi"', 'say "hi"'),
    (r'already \"escaped\"', 'already "escaped"'),
    ("trailing\\", "trailing\\"),
    (r"cost \$5", "cost $5"),
    ('$(printf "%s" "a b")', "a b"),
    ('${UNSET:-"quoted default"}', "quoted default"),
    ("$(printf '%s' ')')", ")"),
    ('$(echo $((1 + 2))) "x"', '3 "x"'),
])
def test_var_values(sandbox, compile_script, value, expected):
    var("V", value)
    raw('echo "$V"')
    result = sandbox.run(compile_script())
    assert result.returncode == 0, result.stderr
    assert result.stdout == expected + "\n"


@pytest.mark.parametrize("message, expected", [
    ('no "quotes" `here`', 'no "quotes" `here`'),
    ('got $(printf "%s" "a b")', "got a b"),
])
def test_die_messages_and_echo_handle_quotes(sandbox, compile_script, message, expected):
    echo(message)
    run("false", die_message=message)
    result = sandbox.run(compile_script())
    assert result.stdout == expected + "\n"
    assert result.stderr == f"error: {expected}\n"


def test_require_systemd_unit_message_with_quotes(sandbox, compile_script):
    sandbox.fake("systemctl", "exit 1")
    require_systemd_unit("a.service", message='install "a"')
    assert 'error: install "a"' in sandbox.run(compile_script()).stderr


def test_unterminated_substitution_is_a_compile_error(compile_script):
    var("V", "$(oops")
    with pytest.raises(ValueError, match="unterminated"):
        compile_script()


def test_run_dies_with_message(sandbox, compile_script):
    run("false", die_message="boom")
    echo("unreachable")
    result = sandbox.run(compile_script())
    assert result.returncode == 1
    assert "error: boom" in result.stderr
    assert "unreachable" not in result.stdout


def test_multiline_run(sandbox, compile_script):
    run("echo one \\\n  two")
    assert sandbox.run(compile_script()).stdout == "one two\n"


def test_dry_run_guards_run_but_not_shell(sandbox, compile_script):
    script(dry_run=True)
    run('echo real > "$HOME/from_run"', die_message="make from_run")
    shell('echo real > "$HOME/from_shell"')
    script_text = compile_script()

    dry = sandbox.run(script_text, "-n")
    assert "[dry-run] make from_run" in dry.stdout
    assert not (sandbox.home / "from_run").exists()
    assert (sandbox.home / "from_shell").exists()

    assert sandbox.run(script_text).returncode == 0
    assert (sandbox.home / "from_run").exists()


def test_dry_run_reports_only_pending_writes(sandbox, compile_script):
    script(dry_run=True)
    write_file("$HOME/f", "x")
    with if_changed():
        run("true", die_message="follow-up")
    script_text = compile_script()

    pending = sandbox.run(script_text, "-n").stdout
    assert "[dry-run] write" in pending and "[dry-run] follow-up" in pending

    sandbox.run(script_text)
    settled = sandbox.run(script_text, "-n").stdout
    assert "[dry-run]" not in settled


def test_dry_run_env_var_is_ignored_without_the_flag(sandbox, compile_script):
    write_file("$HOME/f", "x")
    sandbox.run("export DRY_RUN=true\n" + compile_script())
    assert (sandbox.home / "f").exists()


def test_mkdir_and_chmod(sandbox, compile_script):
    mkdir("$HOME/private", mode="700")
    raw('echo x > "$HOME/private/key"')
    chmod("$HOME/private/key", "600")
    assert sandbox.run(compile_script()).returncode == 0
    assert (sandbox.home / "private").stat().st_mode & 0o777 == 0o700
    assert (sandbox.home / "private/key").stat().st_mode & 0o777 == 0o600


def test_user_install_runs_once(sandbox, compile_script):
    install = (
        'mkdir -p "$HOME/.local/bin" && echo "#!/bin/bash" > "$HOME/.local/bin/mytool" '
        '&& chmod +x "$HOME/.local/bin/mytool"'
    )
    user_install("mytool", install)
    script_text = compile_script()

    assert "Installing mytool" in sandbox.run(script_text).stdout
    assert "already installed: mytool" in sandbox.run(script_text).stdout


def test_user_install_check_cmd_and_failure(sandbox, compile_script):
    user_install("present", "false", check_cmd="cat")
    user_install("broken", "exit 3")
    result = sandbox.run(compile_script())
    assert "already installed: present" in result.stdout
    assert result.returncode == 1
    assert "could not install broken" in result.stderr


def test_if_changed_with_handles_only_reacts_to_those_steps(sandbox, compile_script):
    a = write_file("$HOME/a", "1")
    b = write_file("$HOME/b", "1")
    with if_changed(a):
        echo("A")
    with if_changed(b):
        echo("B")
    with if_changed(a, b):
        echo("EITHER")
    with if_changed():
        echo("ANY")
    script_text = compile_script()
    sandbox.run(script_text)

    (sandbox.home / "b").write_text("edited\n")
    lines = sandbox.run(script_text).stdout.splitlines()
    assert "A" not in lines
    assert {"B", "EITHER", "ANY"} <= set(lines)


def test_tracking_keeps_earlier_global_change(sandbox, compile_script):
    write_file("$HOME/first", "1")
    second = write_file("$HOME/second", "1")
    with if_changed(second):
        echo("SECOND")
    with if_changed():
        echo("ANY")
    (sandbox.home / "second").write_text("1\n")
    lines = sandbox.run(compile_script()).stdout.splitlines()
    assert "ANY" in lines and "SECOND" not in lines


@pytest.mark.parametrize("make_step", [
    lambda: write_file("f", "x"),
    lambda: write_root_file("f", "x"),
    lambda: append_line("f", "x"),
    lambda: kde_config("rc", "G", "K", "v"),
    lambda: git_clone("url", "dest"),
    lambda: download("url", "dest"),
    lambda: add_user_to_group("docker"),
], ids=["write_file", "write_root_file", "append_line", "kde_config",
        "git_clone", "download", "add_user_to_group"])
def test_every_changing_step_passes_its_flag(compile_script, assert_valid_bash, make_step):
    with if_changed(make_step()):
        echo("x")
    out = compile_script()
    assert "CHANGE_FLAG=_changed_1 " in out
    assert "mark_changed()" in out
    assert_valid_bash(out)


def test_compiler_that_ignores_the_flag_is_rejected(compile_script, monkeypatch):
    monkeypatch.setattr(_core, "_changed_setters", {*_core._changed_setters, "forgetful"})
    monkeypatch.setattr(_core, "_step_compilers", [
        *_core._step_compilers,
        lambda s, c: ["true"] if s["type"] == "forgetful" else None,
    ])
    with if_changed(step({"type": "forgetful"})):
        echo("x")
    with pytest.raises(ValueError, match="compiler.flag"):
        compile_script()


def test_if_changed_rejects_steps_without_a_handle():
    with pytest.raises(TypeError):
        if_changed(echo("x"))


@pytest.mark.parametrize("args, expected", [
    ([], ["base"]),
    (["games"], ["games"]),
    (["base", "games"], ["base", "games"]),
])
def test_group_selection(sandbox, compile_script, args, expected):
    with group("base"):
        echo("base")
    with group("games", default=False):
        echo("games")
    result = sandbox.run(compile_script(), *args)
    assert result.returncode == 0, result.stderr
    assert result.stdout.split() == expected


def test_group_with_dry_run_flag_and_unknown_name(sandbox, compile_script):
    script(dry_run=True)
    with group("base"):
        run("true", die_message="base step")
    script_text = compile_script()
    assert "[dry-run] base step" in sandbox.run(script_text, "-n", "base").stdout
    result = sandbox.run(script_text, "nope")
    assert result.returncode == 1
    assert "unknown group: nope (known: base)" in result.stderr


def test_no_default_groups_selects_nothing(sandbox, compile_script):
    with group("extra", default=False):
        echo("extra")
    result = sandbox.run(compile_script())
    assert (result.returncode, result.stdout) == (0, "")


def test_invalid_group_name():
    with pytest.raises(ValueError):
        group("a b")


@pytest.mark.parametrize("host, expected", [
    ("laptop", ["portable", "mine"]), ("tower", ["mine"]), ("other", []),
])
def test_on_host(sandbox, compile_script, host, expected):
    with on_host("laptop"):
        echo("portable")
    with on_host("laptop", "tower"):
        echo("mine")
    result = sandbox.run(f"export HOSTNAME={host}\n" + compile_script())
    assert result.returncode == 0, result.stderr
    assert result.stdout.split() == expected


@pytest.mark.parametrize("names", [(), ('a"b',)])
def test_on_host_rejects_bad_names(names):
    with pytest.raises(ValueError):
        on_host(*names)


def test_if_changed_nests_steps(compile_script, assert_valid_bash):
    with if_changed():
        section("inner")
        with if_changed():
            echo("deeper")
    out = compile_script()
    assert "CHANGED=false" in out
    assert '    echo "deeper"' in out
    assert_valid_bash(out)


def test_register_custom_module(compile_script, monkeypatch):
    for name in ("_helpers", "_helper_deps", "_step_helper_needs"):
        monkeypatch.setattr(_core, name, dict(getattr(_core, name)))
    monkeypatch.setattr(_core, "_step_compilers", list(_core._step_compilers))

    register(
        helpers={"greet": 'greet() { echo "hello $1"; }'},
        helper_deps={"greet": ["die"]},
        step_helper_needs={"greet": ["greet"]},
        step_compiler=lambda s, c: [f'greet "{s["who"]}"'] if s["type"] == "greet" else None,
    )
    step({"type": "greet", "who": "world"})
    out = compile_script()
    assert out.index("die()") < out.index("greet()") < out.index('greet "world"')


def test_unknown_step_type_raises(compile_script):
    step({"type": "nope"})
    with pytest.raises(ValueError, match="nope"):
        compile_script()


# -- Regressions --------------------------------------------------------------


@pytest.mark.parametrize("add_step", [
    lambda: write_file("$HOME/f", "x"),
    lambda: write_root_file("$HOME/f", "x"),
    lambda: mkdir("$HOME/f"),
    lambda: user_install("tool", 'echo x > "$HOME/f"'),
], ids=["write_file", "write_root_file", "mkdir", "user_install"])
def test_dry_run_changes_nothing(sandbox, compile_script, add_step):
    script(dry_run=True)
    add_step()
    sandbox.run(compile_script(), "-n")
    assert not (sandbox.home / "f").exists()


@pytest.mark.parametrize("body", [lambda: None, lambda: raw("# nothing yet")],
                         ids=["empty", "comment-only"])
def test_empty_if_changed_is_valid(compile_script, assert_valid_bash, body):
    with if_changed():
        body()
    assert_valid_bash(compile_script())


@pytest.mark.parametrize("message", ['say "hi"', "run `prefix+I`", "back\\slash"])
def test_echo_and_section_are_literal(sandbox, compile_script, message):
    echo(message)
    section(message)
    assert sandbox.run(compile_script()).stdout == f"{message}\n{message}...\n"


def test_echo_expands_variables(sandbox, compile_script):
    var("NAME", "x")
    echo("name=$NAME")
    assert sandbox.run(compile_script()).stdout == "name=x\n"


def test_output_is_deterministic(run_python):
    source = "from shellgen import *\nwrite_file('/tmp/a', 'x')\n"
    first = run_python(source, env={"PYTHONHASHSEED": "1"})
    second = run_python(source, env={"PYTHONHASHSEED": "2"})
    assert first.stdout == second.stdout
