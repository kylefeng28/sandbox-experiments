import pytest

from shellgen import *

_FAKE_ID = """
case "$1" in
  -un) echo alice ;;
  -nG) cat "$HOME/groups" ;;
esac
"""


@pytest.mark.parametrize("groups, added", [
    ("wheel", True), ("wheel docker", False), ("docker-users", True),
])
def test_add_user_to_group(sandbox, compile_script, groups, added):
    (sandbox.home / "groups").write_text(groups)
    sandbox.fake("id", _FAKE_ID)
    sandbox.fake("usermod")
    add_user_to_group("docker")
    result = sandbox.run(compile_script())

    assert result.returncode == 0, result.stderr
    assert sandbox.calls("usermod") == (["usermod -aG docker alice"] if added else [])


def test_explicit_user_and_failure(sandbox, compile_script):
    (sandbox.home / "groups").write_text("wheel")
    sandbox.fake("id", _FAKE_ID)
    sandbox.fake("usermod", "exit 6")
    add_user_to_group("docker", "bob")
    result = sandbox.run(compile_script())
    assert result.returncode == 1
    assert "could not add bob to group docker" in result.stderr


def test_invalid_group_name():
    with pytest.raises(ValueError):
        add_user_to_group("a b")
