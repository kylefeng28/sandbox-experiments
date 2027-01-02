"""Recognize a small Git argv grammar for editor integrations."""
import json
import os
from pathlib import Path
import shlex
import shutil
import stat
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
                "-C", self.directory, self.subcommand]
        if self.subcommand == "diff":
            argv.extend(["--no-ext-diff", "--no-textconv"])
        os.execve(self.executable, argv + self.args, dict(os.environ, GIT_NO_LAZY_FETCH="1"))


def parse(runtime, args):
    """Accept literal words only. Never pass a rule-approved string to a shell."""
    if runtime not in SHELLS or len(args) != 2 or args[0] != "-c":
        return None
    code = args[1]
    if any(c in code for c in "\\$;&|<>\x60(){}[]*?~!#") or not code.isprintable():
        return None
    try:
        words = shlex.split(code)
    except ValueError:
        return None
    if len(words) < 4 or words[1] != "-C" or not os.path.isabs(words[2]):
        return None
    tool, _, directory, *rest = words
    if tool != "git" and (not os.path.isabs(tool) or Path(tool).name != "git"):
        return None
    if rest[0] == "--no-pager":
        rest = rest[1:]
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
            rule.setdefault("subcommands", list(FLAGS))
        if (not isinstance(rule, dict) or set(rule) != fields
                or any(not isinstance(rule[k], str) or not rule[k].isprintable() or not rule[k]
                       for k in fields - {"subcommands"})
                or rule["runtime"] not in SHELLS or not os.path.isabs(rule["parent"])
                or not os.path.isabs(rule["executable"])
                or not isinstance(rule["subcommands"], list) or not rule["subcommands"]
                or any(not isinstance(op, str) or op not in FLAGS for op in rule["subcommands"])):
            raise ValueError(f"invalid Git rule at index {i}")
    return rules


def match(rules, parent, command):
    for rule in rules:
        if (parent == rule["parent"] and command.runtime == rule["runtime"]
                and command.executable == rule["executable"]
                and command.subcommand in rule["subcommands"]):
            return rule["name"]
