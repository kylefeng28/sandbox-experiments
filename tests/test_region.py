import pytest

from shellgen import *
from shellgen.text import between, marked


@pytest.fixture
def rc(sandbox):
    return sandbox.home / "rc"


def _run(sandbox, compile_script):
    return sandbox.run(compile_script())


@pytest.mark.parametrize("before, after", [
    (None, "# >>> a.b >>>\nnew\n# <<< a.b <<<\n"),
    ("top\n", "top\n# >>> a.b >>>\nnew\n# <<< a.b <<<\n"),
    ("top\n\n# >>> a.b >>>\nold\nolder\n# <<< a.b <<<\n\nend\n",
     "top\n\n# >>> a.b >>>\nnew\n# <<< a.b <<<\n\nend\n"),
    ("# >>> a.b >>>\n# <<< a.b <<<\n", "# >>> a.b >>>\nnew\n# <<< a.b <<<\n"),
])
def test_marked_replace(sandbox, compile_script, rc, before, after):
    if before is not None:
        rc.write_text(before)
    marked("$HOME/rc", "a.b").replace("new\n")
    compiled = compile_script()
    for _ in range(2):
        result = sandbox.run(compiled)
        assert result.returncode == 0, result.stderr
        assert rc.read_text() == after
    assert "already up to date" in result.stdout


def test_marked_get_and_delete(sandbox, compile_script, rc):
    rc.write_text("top\n# >>> n >>>\n$x \\1 &\n# <<< n <<<\nend\n")
    block = marked("$HOME/rc", "n")
    block.get(into="BODY")
    block.delete()
    shell('printf "%s\\n" "$BODY"')
    result = _run(sandbox, compile_script)
    assert result.returncode == 0, result.stderr
    assert "$x \\1 &" in result.stdout.splitlines()
    assert rc.read_text() == "top\nend\n"


def test_between_keeps_boundaries(sandbox, compile_script, rc):
    rc.write_text("a\n<x/y>\nold\n</x/y>\nz\n")
    region = between("$HOME/rc", "^<x/y>$", "^</x/y>$")
    region.replace("new")
    region.get(into="ONE")
    region.delete()
    region.get(into="TWO")
    echo("[$ONE][$TWO]")
    result = _run(sandbox, compile_script)
    assert result.returncode == 0, result.stderr
    assert "[new][]" in result.stdout
    assert rc.read_text() == "a\n<x/y>\n</x/y>\nz\n"


@pytest.mark.parametrize("method, args, ok", [
    ("replace", ("x",), False), ("delete", (), True),
])
def test_between_without_a_region(sandbox, compile_script, rc, method, args, ok):
    rc.write_text("a\n")
    getattr(between("$HOME/rc", "^s$", "^e$"), method)(*args)
    result = _run(sandbox, compile_script)
    assert (result.returncode == 0) is ok, result.stderr
    assert rc.read_text() == "a\n"


@pytest.mark.parametrize("method, args", [("replace", ("x",)), ("delete", ())])
def test_unterminated_block_is_left_alone(sandbox, compile_script, rc, method, args):
    content = "# >>> n >>>\nkeep\n"
    rc.write_text(content)
    getattr(marked("$HOME/rc", "n"), method)(*args)
    result = _run(sandbox, compile_script)
    assert result.returncode == 1
    assert "no end line" in result.stderr
    assert rc.read_text() == content


def test_bad_regex_does_not_write(sandbox, compile_script, rc):
    rc.write_text("a\n")
    between("$HOME/rc", "(", "^e$").replace("x")
    result = _run(sandbox, compile_script)
    assert result.returncode == 1
    assert rc.read_text() == "a\n"


def test_if_changed(sandbox, compile_script, rc):
    block = marked("$HOME/rc", "n").replace("x")
    with if_changed(block):
        echo("block changed")
    compiled = compile_script()
    assert "block changed" in sandbox.run(compiled).stdout
    assert "block changed" not in sandbox.run(compiled).stdout
