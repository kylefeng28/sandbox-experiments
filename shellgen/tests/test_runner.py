"""End-to-end: atexit emission, -o, the runner, and every example."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

EXAMPLES = sorted((Path(__file__).parent.parent / "examples").glob("*.py"))
SOURCE = "from shellgen import *\necho('hi')\n"


def test_direct_run_prints_script(run_python):
    result = run_python(SOURCE)
    assert result.returncode == 0, result.stderr
    assert 'echo "hi"' in result.stdout


def test_output_flag_writes_executable(run_python, tmp_path):
    target = tmp_path / "out.sh"
    result = run_python(SOURCE, "-o", str(target))
    assert result.stdout == ""
    assert 'echo "hi"' in target.read_text()
    assert os.access(target, os.X_OK)


def test_module_runner(tmp_path):
    source = tmp_path / "dsl.py"
    source.write_text(SOURCE)
    target = tmp_path / "out.sh"
    subprocess.run(
        [sys.executable, "-m", "shellgen", str(source), "-o", str(target)],
        check=True, capture_output=True,
    )
    assert 'echo "hi"' in target.read_text()


@pytest.mark.parametrize("failure", [
    "raise RuntimeError('typo')", "import sys; sys.exit('bad config')",
])
def test_failed_dsl_emits_nothing(run_python, tmp_path, failure):
    target = tmp_path / "out.sh"
    result = run_python(SOURCE + failure + "\n", "-o", str(target))
    assert result.returncode != 0
    assert not target.exists()


def test_compile_error_exits_nonzero(run_python, tmp_path):
    target = tmp_path / "out.sh"
    result = run_python(SOURCE + "step({'type': 'nope'})\n", "-o", str(target))
    assert result.returncode == 1
    assert "Unknown step type: 'nope'" in result.stderr
    assert not target.exists()


@pytest.mark.parametrize("args, status", [(["--help"], 0), (["no-such-file.py"], 1)])
def test_runner_prints_no_stray_script(args, status):
    result = subprocess.run(
        [sys.executable, "-m", "shellgen", *args], capture_output=True, text=True,
    )
    assert result.returncode == status
    assert "set -euo pipefail" not in result.stdout
    assert "nothing written" not in result.stderr


def test_clean_exit_still_emits(run_python):
    assert 'echo "hi"' in run_python(SOURCE + "import sys; sys.exit(0)\n").stdout


@pytest.mark.parametrize("example", EXAMPLES, ids=lambda p: p.name)
def test_example_compiles(example, assert_valid_bash):
    result = subprocess.run(
        [sys.executable, str(example)], capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr
    assert "set -euo pipefail" in result.stdout
    assert_valid_bash(result.stdout)
