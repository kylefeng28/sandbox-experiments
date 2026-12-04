import pytest

from shellgen import *
from shellgen.text import awk, cat, cut, grep, sed, tail


def test_pipelines(sandbox, compile_script):
    (sandbox.home / "pacman.conf").write_text(
        "[options]\nParallelDownloads = 5\n[core]\nParallelDownloads = 9\n"
    )
    (sandbox.home / "my app.desktop").write_text("Name=a\nExec=app --x=$HOME\n")
    (sandbox.home / "fstab").write_text("UUID=1 / ext4 rw,noatime 0 1\n")

    (cat("$HOME/pacman.conf")
     | sed().between(r"^\[options\]", r"^\[").quiet().sub(r"^ParallelDownloads *= *", "", "p")
     | tail(1)
    ).into("JOBS")
    (grep("^Exec=", "$HOME/my app.desktop") | cut(delim="=", fields="2-")).into("EXEC")
    awk("$2 == mp {print $4}", vars={"mp": "/"}, file="$HOME/fstab").into("OPTS")
    awk("BEGIN {print v}", vars={"v": r"a\nb 'c' $d"}).into("LITERAL")
    shell('printf "%s\\n" "$JOBS" "$EXEC" "$OPTS" "$LITERAL"')

    result = sandbox.run(compile_script())
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == ["5", "app --x=$HOME", "rw,noatime", r"a\nb 'c' $d"]


def test_failure_anywhere_in_the_pipeline_stops_the_script(sandbox, compile_script):
    (cat("$HOME/missing") | tail(1)).into("X")
    result = sandbox.run(compile_script())
    assert result.returncode == 1
    assert "could not read X" in result.stderr


def test_sed_without_edits_is_rejected():
    with pytest.raises(ValueError):
        sed().between("a", "b").into("X")


def test_not_exported_from_the_top_level():
    import shellgen

    assert not {"cat", "sed", "ini"} & {k for k, v in vars(shellgen).items() if callable(v)}
