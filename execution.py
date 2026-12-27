"""Plan Santa execution rules against a local rule export."""

import glob
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

SANTACTL = "/usr/local/bin/santactl"
RULE = ["/usr/bin/sudo", SANTACTL, "rule"]
FORMATS = {
    "binary": r"[a-fA-F0-9]{64}",
    "signingid": r"(?:platform|[A-Z0-9]{10}):[^:\s*]+",
    "teamid": r"[A-Z0-9]{10}",
}
SOURCES = {"path", "glob", "xcrun", "rustup"}


def inspect(names):
    for name in names:
        path = shutil.which(name) if "/" not in name else os.path.expanduser(name)
        if not path:
            raise ValueError(f"command not found: {name}")
        path = Path(path).resolve(strict=True)
        print(f"\n{path}", flush=True)
        for cmd in (
            ["/usr/bin/codesign", "-dvv"],
            ["/usr/sbin/spctl", "-a", "-vvv", "-t", "install"],
            [
                SANTACTL,
                "fileinfo",
                "--key",
                "Signing ID",
                "--key",
                "Team ID",
                "--key",
                "SHA-256",
                "--key",
                "Rule",
            ],
        ):
            print(shlex.join(cmd), flush=True)
            result = subprocess.run([*cmd, path], stderr=subprocess.STDOUT, check=False)
            if result.returncode:
                print(f"exit {result.returncode}", flush=True)


def validate(rule):
    if not isinstance(rule, dict) or len(SOURCES.intersection(rule)) != 1:
        raise ValueError("specify exactly one of path, glob, xcrun or rustup")
    source = next(iter(SOURCES.intersection(rule)))
    extra = rule.keys() - SOURCES - {"type", "identifier", "compiler", "regex"}
    if extra or not isinstance(rule[source], str) or not rule[source]:
        raise ValueError(f"invalid fields in {rule!r}")
    kind = rule.get("type")
    if not isinstance(kind, str) or kind not in FORMATS:
        raise ValueError("type must be binary, signingid or teamid")
    if kind != "binary" or "identifier" in rule:
        pin = rule.get("identifier")
        if not isinstance(pin, str) or not re.fullmatch(FORMATS[kind], pin):
            raise ValueError(f"invalid or missing {kind} identifier")
    if rule.get("compiler", False) is not False and rule.get("compiler") is not True:
        raise ValueError("compiler must be a boolean")
    if "regex" in rule and (source != "glob" or not isinstance(rule["regex"], str)):
        raise ValueError("regex requires a glob and a string pattern")
    return source


def expand(rule):
    source = validate(rule)
    value = rule[source]
    if source in ("xcrun", "rustup"):
        if not re.fullmatch(r"[a-zA-Z0-9][\w.+-]*", value):
            raise ValueError(f"invalid tool name {value!r}")
        cmd = ["/usr/bin/xcrun", "--find"] if source == "xcrun" else ["rustup", "which"]
        if source == "rustup" and not shutil.which("rustup"):
            print(f"UNAVAILABLE rustup {value}: rustup is not installed")
            return
        result = subprocess.run(
            [*cmd, value], text=True, capture_output=True, check=False
        )
        if result.returncode:
            print(f"UNAVAILABLE {source} {value}: {result.stderr.strip()}")
            return
        value = result.stdout.strip()
    value = os.path.expanduser(value)
    if not os.path.isabs(value):
        raise ValueError("use an absolute path or ~/")
    pattern = re.compile(rule.get("regex", ".*"))
    matches = sorted(glob.glob(value, recursive=True)) if source == "glob" else [value]
    found = False
    for item in matches:
        path = Path(item)
        if not pattern.fullmatch(path.name):
            continue
        if not (
            path.is_dir()
            and path.suffix == ".app"
            or path.is_file()
            and os.access(path, os.X_OK)
        ):
            continue
        found = True
        yield path.resolve()
    if not found:
        print(f"UNMATCHED {value!r}")


def identity(path, kind):
    if kind == "binary" and path.is_file():
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
        return digest.hexdigest()
    key = {"binary": "SHA-256", "signingid": "Signing ID", "teamid": "Team ID"}[kind]
    return subprocess.check_output(
        [SANTACTL, "fileinfo", "--key", key, path], text=True
    ).strip()


@dataclass(frozen=True)
class Change:
    path: Path
    kind: str
    identifier: str
    compiler: bool
    previous: str | None

    def command(self):
        flags = [] if self.kind == "binary" else ["--" + self.kind]
        return [
            *RULE,
            "--compiler" if self.compiler else "--allow",
            *flags,
            "--identifier",
            self.identifier,
            "--comment",
            f"Rule created from {self.path}",
        ]


def current_rules(snapshot, *, noninteractive=False):
    if snapshot:
        data = json.loads(snapshot.read_text())
    else:
        with tempfile.TemporaryDirectory() as folder:
            export = Path(folder) / "rules.json"
            command = [RULE[0], "-n", *RULE[1:]] if noninteractive else RULE
            subprocess.run([*command, "--export", export], check=True)
            data = json.loads(export.read_text())
    if not (
        isinstance(data, dict) and "rules" in data and isinstance(data["rules"], list)
    ):
        raise ValueError("invalid Santa export")
    return sorted(data["rules"], key=lambda row: json.dumps(row, sort_keys=True))


def plan(specs, existing):
    if not isinstance(specs, list) or not specs:
        raise ValueError("expected a nonempty list of execution rules")
    policies = {}
    publishers = {}
    for row in existing:
        if not isinstance(row, dict) or not all(
            isinstance(row.get(k), str) for k in ("rule_type", "identifier", "policy")
        ):
            raise ValueError("invalid Santa export entry")
        kind, identifier = row["rule_type"].lower(), row["identifier"]
        policies[kind, identifier] = row["policy"]
        if kind in ("signingid", "teamid"):
            path = (row.get("comment") or "").removeprefix("Rule created from ")
            if path.startswith("/"):
                publishers.setdefault(path, set()).add((kind, identifier))
            if kind == "signingid" and ":" in identifier:
                publishers.setdefault(identifier.split(":", 1)[1], set()).add(
                    (kind, identifier)
                )

    # A broad binary glob must never override a pinned rule or a compiler.
    targets = {}
    for index, spec in enumerate(specs, 1):
        try:
            for path in expand(spec):
                targets.setdefault(path, []).append(spec)
        except (ValueError, re.error) as exc:
            raise ValueError(f"rule {index}: {exc}") from exc

    changes = {}
    conflicts = 0
    unchanged = set()
    for path, candidates in targets.items():
        strict = [s for s in candidates if "identifier" in s or s.get("compiler")]
        selected = strict or candidates
        spec = selected[0]
        kind = spec["type"]
        pin = spec.get("identifier", "")
        compiler = spec.get("compiler", False)
        if any(
            (s["type"], s.get("identifier", ""), s.get("compiler", False))
            != (kind, pin, compiler)
            for s in selected
        ):
            raise ValueError(f"conflicting YAML rules for {path}")
        actual = identity(path, kind)
        if kind == "binary":
            pin = pin.lower()
        if not re.fullmatch(FORMATS[kind], actual) or (pin and actual != pin):
            print(
                f"CONFLICT {str(path)!r}: expected {pin or kind}, found {actual or 'no identity'}"
            )
            conflicts += 1
            continue
        key = kind, actual
        old = policies.get(key)
        prior = publishers.get(str(path), set())
        if kind == "signingid":
            prior = prior | publishers.get(actual.split(":", 1)[1], set())
        different = {v for k, v in prior if k == kind and v != actual}
        if kind == "signingid":
            team = actual.split(":", 1)[0]
            different.update(v for k, v in prior if k == "teamid" and v != team)
            if policies.get(("teamid", team), "ALLOWLIST") not in (
                "ALLOWLIST",
                "ALLOWLIST_COMPILER",
                "ALLOWLIST_LOCAL_TEAMID",
            ):
                different.add(team)
        elif kind == "teamid":
            different.update(
                v for k, v in prior if k == "signingid" and v.split(":", 1)[0] != actual
            )
        if different and not old:
            print(
                f"CONFLICT {str(path)!r}: existing {sorted(different)}, requested {actual}"
            )
            conflicts += 1
            continue
        if old == "ALLOWLIST_COMPILER":
            unchanged.add(key)
            continue
        if old in ("ALLOWLIST", "ALLOWLIST_LOCAL_" + kind.upper()):
            if not compiler:
                unchanged.add(key)
                continue
        elif old is not None:
            print(f"CONFLICT {str(path)!r}: existing {old} for {actual}")
            conflicts += 1
            continue
        if key not in changes or compiler:
            changes[key] = Change(path, kind, actual, compiler, old)
    for change in changes.values():
        action = f"CHANGE {change.previous} ->" if change.previous else "ADD"
        print(
            action,
            "compiler" if change.compiler else "allow",
            change.kind,
            change.identifier,
            repr(str(change.path)),
        )
    print(
        f"{len(changes)} proposed, {len(unchanged - changes.keys())} unchanged, {conflicts} conflicts skipped"
    )
    return list(changes.values())


def import_rules(specs, dry_run, snapshot=None, *, check_existing=None):
    if snapshot and not dry_run:
        raise ValueError("an export file can only be used with --dry-run")
    if not isinstance(specs, list) or not specs:
        raise ValueError("expected a nonempty list of execution rules")
    for spec in specs:
        validate(spec)
    existing = current_rules(snapshot)
    if check_existing:
        check_existing(existing)
    changes = plan(specs, existing)
    if not changes:
        return
    if not dry_run:
        answer = input("Apply these Santa rules? [y/N/dry-run] ").strip().lower()
        if answer in ("d", "dry-run"):
            dry_run = True
        elif answer not in ("yes", "y"):
            print("Cancelled")
            return
    if not dry_run:
        if current_rules(None) != existing:
            raise ValueError("Santa rules changed during review. Run the import again.")
        for change in changes:
            if identity(change.path, change.kind) != change.identifier:
                raise ValueError(
                    f"{change.path} changed during review. Run the import again."
                )
    for change in changes:
        if dry_run:
            print(shlex.join(change.command()))
        else:
            subprocess.run(change.command(), check=True)
            print(f"Applied {change.identifier}")
