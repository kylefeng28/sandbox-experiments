"""Recognize a small Git argv grammar for editor integrations."""
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import tempfile
from typing import NamedTuple


FLAGS = {
    "status": {"-s", "--short", "--porcelain", "--porcelain=v1", "--porcelain=v2",
               "-z", "-uno", "--untracked-files=no", "--branch", "--ignored"},
    "diff": {"--cached", "--staged", "--no-color", "--no-ext-diff", "--no-textconv",
             "--no-renames", "--name-only", "--name-status", "--numstat", "--stat",
             "-U0", "--unified=0", "--exit-code", "--quiet", "-z", "HEAD"},
    "ls-files": {"-z", "-v", "-s", "--stage", "--cached", "--modified", "--others",
                 "--exclude-standard", "--error-unmatch", "--full-name"},
    "rev-parse": {"--show-toplevel", "--show-prefix", "--git-dir", "--absolute-git-dir",
                  "--is-inside-work-tree", "--verify", "--short", "--abbrev-ref", "HEAD"},
}
OPERATIONS = (*FLAGS, "gitgutter-diff")
SHELLS = ("sh", "bash", "zsh")


class Git(NamedTuple):
    runtime: str
    executable: str
    directory: str
    subcommand: str
    args: list

    def execute(self):
        argv = [self.executable, "--no-pager", "--no-optional-locks",
                "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null",
                "-C", self.directory]
        env = dict(os.environ, GIT_NO_LAZY_FETCH="1")
        if self.subcommand == "gitgutter-diff":
            return compare_buffer(argv, env, *self.args)
        argv.append(self.subcommand)
        if self.subcommand == "diff":
            argv.extend(["--no-ext-diff", "--no-textconv"])
        os.execve(self.executable, argv + self.args, env)


def compare_buffer(git, env, index, buffer):
    # GitGutter redirects 'show --textconv' to a temporary path. Instead,
    # supply the raw index blob on stdin. Never open its redirection target.
    path = Path(buffer)
    directory = path.parent.stat()
    info = path.lstat()
    if (directory.st_uid != os.geteuid() or directory.st_mode & 0o077
            or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or info.st_uid != os.geteuid() or info.st_mode & 0o022):
        raise ValueError("unsafe GitGutter buffer")
    with tempfile.TemporaryFile() as blob:
        result = subprocess.run([*git, "cat-file", "blob", index], env=env,
                                stdin=subprocess.DEVNULL, stdout=blob)
        if result.returncode:
            return result.returncode
        blob.seek(0)
        result = subprocess.run([*git, "diff", "--no-index", "--no-ext-diff",
                                 "--no-textconv", "--no-color", "-U0", "--", "-", buffer],
                                env=env, stdin=blob)
        return 0 if result.returncode == 1 else result.returncode


def gutter_args(words):
    """Recognize just Vim GitGutter's default index-to-buffer comparison."""
    if len(words) not in (31, 37):
        return None
    launch = words[1:5]
    index, output, buffer = words[7], words[9], words[-5]
    config = ["-c", "diff.autorefreshindex=0", "-c", "diff.noprefix=false",
              "-c", "core.safecrlf=false"] if len(words) == 37 else []
    expected = ["(", *launch, "show", "--textconv", index, ">", output,
                "||", "exit", "0", ")", "&&", "(", *launch, *config,
                "diff", "--no-ext-diff", "--no-color", "-U0", "--", output,
                buffer, "||", "exit", "0", ")"]
    if (words != expected or launch[1] != "-C" or launch[3] != "--no-pager"
            or not index.startswith(":") or not index[1:] or ":" in index[1:]
            or index[1:].startswith("/") or ".." in Path(index[1:]).parts):
        return None
    first, second = Path(output), Path(buffer)
    if (not second.is_absolute() or first.parent != second.parent or first == second
            or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:\.[\w-]+)?", first.name)
            or first.suffixes != second.suffixes or not second.stem.split(".")[0].isdigit()):
        return None
    roots = [Path("/tmp"), Path(os.getenv("TMPDIR") or "/tmp")]
    if not any(second.parent.resolve().is_relative_to(root.resolve()) for root in roots):
        return None
    return launch[0], launch[2], "gitgutter-diff", [index, buffer]


def literal_args(words):
    if len(words) < 4 or words[1] != "-C":
        return None
    tool, _, directory, *rest = words
    if rest[0] == "--no-pager":
        rest = rest[1:]
    # GitGutter's rename lookup. No caller-defined config values are accepted.
    if rest == ["-c", "core.safecrlf=false", "diff", "--diff-filter=R", "--name-status"]:
        return tool, directory, "diff", rest[3:]
    if not rest or rest[0] not in FLAGS:
        return None
    subcommand, *options = rest
    for i, option in enumerate(options):
        if option == "--" and subcommand != "rev-parse":
            if any(not path or path.startswith(":") for path in options[i+1:]):
                return None
            break
        if option not in FLAGS[subcommand]:
            return None
    return tool, directory, subcommand, options


def parse(runtime, args):
    """Accept literal words only. Never pass a rule-approved string to a shell."""
    if runtime not in SHELLS or len(args) != 2 or args[0] != "-c":
        return None
    code = args[1]
    if any(c in code for c in "\\$;<\x60{}[]*?~!#") or not code.isprintable():
        return None
    try:
        if code.startswith("("):
            lexer = shlex.shlex(code, posix=True, punctuation_chars=True)
            lexer.whitespace_split = True
            parsed = gutter_args(list(lexer))
        elif not any(c in code for c in "&|>()"):
            parsed = literal_args(shlex.split(code))
        else:
            return None
    except (ValueError, OSError, RuntimeError):
        return None
    if not parsed:
        return None
    tool, directory, subcommand, options = parsed
    if not os.path.isabs(directory):
        return None
    if tool != "git" and (not os.path.isabs(tool) or Path(tool).name != "git"):
        return None
    path = shutil.which(tool)
    if not path or not os.path.isabs(path):
        return None
    return Git(runtime, os.path.realpath(path), directory, subcommand, options)


def read_rules(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return []
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.geteuid())
                or info.st_mode & 0o022 or info.st_nlink != 1):
            raise ValueError("unsafe rules.json")
        rules = json.load(stream)
    if not isinstance(rules, list):
        raise ValueError("expected an array of rules")
    fields = {"name", "parent", "runtime", "executable", "subcommands"}
    for i, rule in enumerate(rules):
        # Omitting the filter selects only operations with a validated parser.
        # Explicit empty, null or unknown values are still configuration errors.
        if isinstance(rule, dict):
            rule.setdefault("subcommands", list(OPERATIONS))
        if (not isinstance(rule, dict) or set(rule) != fields
                or any(not isinstance(rule[k], str) or not rule[k].isprintable() or not rule[k]
                       for k in fields - {"subcommands"})
                or rule["runtime"] not in SHELLS or not os.path.isabs(rule["parent"])
                or not os.path.isabs(rule["executable"])
                or not isinstance(rule["subcommands"], list) or not rule["subcommands"]
                or any(not isinstance(op, str) or op not in OPERATIONS for op in rule["subcommands"])):
            raise ValueError(f"invalid Git rule at index {i}")
    return rules


def match(rules, parent, command):
    for rule in rules:
        if (parent == rule["parent"] and command.runtime == rule["runtime"]
                and command.executable == rule["executable"]
                and command.subcommand in rule["subcommands"]):
            return rule["name"]
