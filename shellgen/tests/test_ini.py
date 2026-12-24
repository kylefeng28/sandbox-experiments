import pytest

from shellgen import *
from shellgen.text import ini

_PACMAN = """\
# Color is nice
[options]
#Color
ParallelDownloads = 5
CheckSpace
XferCommand = /bin/x

[core]
CheckSpace
XferCommand = keep
"""

_EDITED = """\
# Color is nice
[options]
Color
ParallelDownloads=10
#CheckSpace

[core]
CheckSpace
XferCommand = keep
"""


@pytest.fixture
def conf(sandbox):
    path = sandbox.home / "my pacman.conf"
    path.write_text(_PACMAN)
    return path


def _options():
    return ini("$HOME/my pacman.conf").section("options")


def _edit_all():
    script(dry_run=True)
    opts = _options()
    opts.key("Color").uncomment()
    jobs = opts.key("ParallelDownloads").set("10")
    opts.key("CheckSpace").comment()
    opts.key("XferCommand").delete()
    with if_changed(jobs):
        echo("jobs changed")


def test_edits_stay_in_section_and_are_idempotent(sandbox, compile_script, conf):
    _edit_all()
    compiled = compile_script()

    first = sandbox.run(compiled)
    assert first.returncode == 0, first.stderr
    assert conf.read_text() == _EDITED
    assert "jobs changed" in first.stdout

    second = sandbox.run(compiled)
    assert second.returncode == 0, second.stderr
    assert conf.read_text() == _EDITED
    assert "jobs changed" not in second.stdout


def test_dry_run_leaves_file_alone(sandbox, compile_script, conf):
    _edit_all()
    result = sandbox.run(compile_script(), "-n")
    assert result.returncode == 0, result.stderr
    assert "[dry-run] edit" in result.stdout
    assert conf.read_text() == _PACMAN


@pytest.mark.parametrize("before, after", [
    ("", "[s]\nk=v\n"),
    ("[other]\na=1\n", "[other]\na=1\n\n[s]\nk=v\n"),
    ("[s]\na=1\n\n[t]\n", "[s]\na=1\nk=v\n\n[t]\n"),
    ("[s]  \nk = old\nk=older\n", "[s]  \nk=v\n"),
    ("[s]\n[t]\nk=1\n", "[s]\nk=v\n[t]\nk=1\n"),
])
def test_set_adds_or_replaces(sandbox, compile_script, before, after):
    path = sandbox.home / "a.ini"
    path.write_text(before)
    ini("$HOME/a.ini").section("s").key("k").set("v")
    result = sandbox.run(compile_script())
    assert result.returncode == 0, result.stderr
    assert path.read_text() == after


def test_set_is_literal(sandbox, compile_script):
    path = sandbox.home / "a.ini"
    path.write_text("[a.b]\nx[1]=old\n")
    value = r"$repo/a?b=1&c=\2 '\"`"
    ini("$HOME/a.ini").section("a.b").key("x[1]").set(value)
    result = sandbox.run(compile_script())
    assert result.returncode == 0, result.stderr
    assert path.read_text() == f"[a.b]\nx[1]={value}\n"


def test_get(sandbox, compile_script):
    (sandbox.home / "app.desktop").write_text(
        "[Desktop Entry]\nExec=app --a=b %U\nEmpty=\n[Desktop Action n]\nExec=other\n"
    )
    entry = ini("$HOME/app.desktop").section("Desktop Entry")
    entry.key("Exec").get(into="EXEC")
    entry.key("Empty").get(into="EMPTY")
    echo("<$EXEC><$EMPTY>")
    result = sandbox.run(compile_script())
    assert result.returncode == 0, result.stderr
    assert "<app --a=b %U><>" in result.stdout


def test_get_missing_key_fails(sandbox, compile_script, conf):
    _options().key("Nope").get(into="X")
    result = sandbox.run(compile_script())
    assert result.returncode == 1
    assert "could not read X" in result.stderr


@pytest.mark.parametrize("content, found", [
    ("[options]\n#Color\n#Color\n", 2),
    ("[options]\n", 0),
])
def test_uncomment_needs_exactly_one_line(sandbox, compile_script, conf, content, found):
    conf.write_text(content)
    _options().key("Color").uncomment()
    result = sandbox.run(compile_script())
    assert result.returncode == 1
    assert f"found {found}" in result.stderr
    assert conf.read_text() == content


@pytest.mark.parametrize("method", ["comment", "delete", "uncomment"])
def test_missing_file_fails_without_creating_it(sandbox, compile_script, method):
    getattr(_options().key("Color"), method)()
    result = sandbox.run(compile_script())
    assert result.returncode == 1
    assert "not found" in result.stderr
    assert not (sandbox.home / "my pacman.conf").exists()


def test_failing_sed_does_not_empty_the_file(sandbox, compile_script, conf):
    (sandbox.bin / "sed").unlink()
    sandbox.fake("sed", "exit 4")
    _options().key("CheckSpace").delete()
    result = sandbox.run(compile_script())
    assert result.returncode == 1
    assert conf.read_text() == _PACMAN


def test_root_writes_through_sudo(sandbox, compile_script, conf):
    ini("$HOME/my pacman.conf", root=True).section("options").key("CheckSpace").delete()
    result = sandbox.run(compile_script())
    assert result.returncode == 0, result.stderr
    assert any(call.startswith("sudo tee") for call in sandbox.calls("sudo"))


def test_invalid_names():
    section = ini("f").section("s")
    with pytest.raises(ValueError):
        section.key("a=b")
    with pytest.raises(ValueError):
        section.key("k").set("a\nb")
    with pytest.raises(ValueError):
        section.key("k").get(into="1x")
