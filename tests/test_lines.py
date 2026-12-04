import pytest

from shellgen import *
from shellgen.text import cat, head, lines


@pytest.fixture
def conf(sandbox):
    return sandbox.home / "conf"


def _auth():
    return lines("$HOME/conf").matching("^#?Auth[[:space:]]")


@pytest.mark.parametrize("before, after", [
    ("#Auth yes\nPort 22\nAuth yes\n", "Auth no\nPort 22\n"),
    ("Port 22\nAuth yes", "Port 22\nAuth no\n"),
])
def test_replace_is_idempotent(sandbox, compile_script, conf, before, after):
    conf.write_text(before)
    _auth().replace("Auth no")
    compiled = compile_script()
    for _ in range(2):
        result = sandbox.run(compiled)
        assert result.returncode == 0, result.stderr
        assert conf.read_text() == after


def test_uncomment_style_replace_survives_a_second_run(sandbox, compile_script, conf):
    conf.write_text("#en_US.UTF-8 UTF-8\n")
    lines("$HOME/conf").matching(r"^#en_US\.UTF-8").replace("en_US.UTF-8 UTF-8")
    compiled = compile_script()
    for _ in range(2):
        result = sandbox.run(compiled)
        assert result.returncode == 0, result.stderr
        assert conf.read_text() == "en_US.UTF-8 UTF-8\n"


@pytest.mark.parametrize("append, code, after", [
    (False, 1, "Port 22\n"), (True, 0, "Port 22\nPath=/a&b\\1\n"),
])
def test_replace_without_a_match(sandbox, compile_script, conf, append, code, after):
    conf.write_text("Port 22\n")
    lines("$HOME/conf").matching("^Path=/").replace("Path=/a&b\\1", append=append)
    result = sandbox.run(compile_script())
    assert result.returncode == code, result.stderr
    assert conf.read_text() == after


def test_get_and_delete_with_slashes(sandbox, compile_script, conf):
    conf.write_text("a /x/y\nb\na /x/y 2\n")
    match = lines("$HOME/conf").matching(r"/x\/y")
    match.get(into="FOUND")
    match.delete()
    shell('printf "%s\\n" "$FOUND"')
    result = sandbox.run(compile_script())
    assert result.returncode == 0, result.stderr
    assert result.stdout.endswith("a /x/y\na /x/y 2\n")
    assert conf.read_text() == "b\n"


def test_head(sandbox, compile_script, conf):
    conf.write_text("1\n2\n3\n")
    (cat("$HOME/conf") | head(1)).into("FIRST")
    echo("[$FIRST]")
    result = sandbox.run(compile_script())
    assert result.returncode == 0, result.stderr
    assert "[1]" in result.stdout
