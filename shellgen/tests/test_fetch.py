from shellgen import *

_FAKE_GIT = 'mkdir -p "${@: -1}"'


def test_download_once_with_mode(sandbox, compile_script):
    sandbox.fake("curl", 'echo data > "$3"')
    download("https://example.invalid/f", "$HOME/bin/f", mode="700")
    script_text = compile_script()

    assert sandbox.run(script_text).returncode == 0
    target = sandbox.home / "bin/f"
    assert target.read_text() == "data\n"
    assert target.stat().st_mode & 0o777 == 0o700
    assert "already present" in sandbox.run(script_text).stdout
    assert len(sandbox.calls("curl")) == 1


def test_failed_download_leaves_nothing(sandbox, compile_script):
    sandbox.fake("curl", 'echo partial > "$3"; exit 22')
    download("https://example.invalid/f", "$HOME/f")
    result = sandbox.run(compile_script())
    assert result.returncode == 1
    assert list(sandbox.home.iterdir()) == []


def test_git_clone_once(sandbox, compile_script):
    sandbox.fake("git", _FAKE_GIT)
    repo = git_clone("https://example.invalid/r.git", "$HOME/a/r", depth=1)
    with if_changed(repo):
        echo("NEW")
    script_text = compile_script()

    first = sandbox.run(script_text)
    assert first.returncode == 0, first.stderr
    assert "NEW" in first.stdout
    assert sandbox.calls("git") == [
        f"git clone --depth 1 -- https://example.invalid/r.git {sandbox.home}/a/r"
    ]

    assert "NEW" not in sandbox.run(script_text).stdout
    assert len(sandbox.calls("git")) == 1


def test_git_clone_failure_and_dry_run(sandbox, compile_script):
    sandbox.fake("git", "exit 128")
    script(dry_run=True)
    git_clone("https://example.invalid/r.git", "$HOME/r")
    script_text = compile_script()

    assert "[dry-run] clone" in sandbox.run(script_text, "-n").stdout
    assert sandbox.calls("git") == []
    result = sandbox.run(script_text)
    assert result.returncode == 1
    assert "could not clone" in result.stderr
