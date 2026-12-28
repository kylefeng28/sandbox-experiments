#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.10"
# dependencies = ["PyYAML>=6.0.2,<7"]
# ///
"""Generate Santa file policy or manage individual local execution rules."""
import argparse
import os
import plistlib
import re
import shlex
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

import yaml

import execution
import safety

ROOT = Path(__file__).resolve().parent
STAGED = ROOT / "file_access_rules.xml"
CONFIG = ROOT / "santa.yaml"
PREFS = str(safety.PREFS)
PROFILE = ROOT / "santa.mobileconfig"
SANTACTL = execution.SANTACTL


class PolicyLoader(yaml.SafeLoader):
    """Prevent a repeated YAML key from silently dropping a rule."""

    def construct_mapping(self, node, deep=False):
        result = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str) or key in result:
                raise ValueError(f"line {key_node.start_mark.line + 1}: invalid or duplicate key {key!r}")
            result[key] = self.construct_object(value_node, deep=deep)
        return result


def fields(obj, required, optional=()):
    if not isinstance(obj, dict) or not required <= obj.keys() <= required.union(optional):
        raise ValueError(f"expected keys {sorted(required)}, optional {sorted(optional)}, got {obj!r}")


def entries(value):
    if not isinstance(value, list) or not value:
        raise ValueError("paths and allow must be nonempty lists")
    return value


def absolute(value):
    if not isinstance(value, str) or not value.startswith(("/", "~/")):
        raise ValueError(f"expected an absolute or ~/ path, got {value!r}")
    return os.path.expanduser(value)


def process(entry, *, platform_binary=True):
    if isinstance(entry, str):
        path = absolute(entry)
        if any(c in path for c in "*?["):
            raise ValueError(f"process paths cannot contain globs: {path}")
        return {"BinaryPath": os.path.realpath(path)}
    fields(entry, {"signing_id"})
    match = re.fullmatch(r"(platform|[A-Z0-9]{10}):([^:*\s]+\*?)", str(entry["signing_id"]))
    if not match:
        raise ValueError("use TEAMID:SigningID or platform:SigningID")
    team, signing = match.groups()
    if team == "platform" and not platform_binary:
        return {"SigningID": entry["signing_id"]}
    scope = {"PlatformBinary": True} if team == "platform" else {"TeamID": team}
    return {"SigningID": signing, **scope}


def watch_item(rule, seen):
    fields(rule, {"paths"}, {"allow", "deny", "mode", "audit_only", "allow_read_access", "parent_directory_protection", "platform_binary"})
    if ("allow" in rule) == ("deny" in rule):
        raise ValueError("specify exactly one of allow or deny")
    denied = "deny" in rule
    if denied and "platform_binary" in rule:
        raise ValueError("platform_binary is only valid with allow")
    platform_binary = rule.get("platform_binary", not denied)
    if platform_binary is not True and platform_binary is not False:
        raise ValueError("platform_binary must be true or false")
    if "mode" in rule and "audit_only" in rule:
        raise ValueError("choose either mode or audit_only")
    mode = rule.get("mode", "audit")
    audit = rule.get("audit_only", mode == "audit")
    if audit is not True and audit is not False:
        raise ValueError("audit_only must be true or false")
    read = rule.get("allow_read_access", False)
    if mode not in ("audit", "enforce") or not isinstance(read, bool):
        raise ValueError("use mode audit or enforce and a boolean allow_read_access")
    options = {"AllowReadAccess": read, "AuditOnly": audit,
               "RuleType": "PathsWithDeniedProcesses" if denied else "PathsWithAllowedProcesses"}
    if "parent_directory_protection" in rule:
        parent = rule["parent_directory_protection"]
        if parent not in ("audit", "enforce"):
            raise ValueError("parent_directory_protection must be audit or enforce")
        options["ParentDirectoryProtection"] = parent

    paths = []
    for entry in entries(rule["paths"]):
        prefix = isinstance(entry, dict)
        if prefix:
            fields(entry, {"prefix"})
            entry = entry["prefix"]
        path = absolute(entry)
        if path in seen or "**" in path or any(p in (".", "..") for p in path.split("/")):
            raise ValueError(f"duplicate or unsupported path: {path}")
        seen.add(path)
        paths.append({"Path": path, "IsPrefix": prefix})
    if not denied and not platform_binary and not safety.user_paths(paths):
        raise ValueError("platform_binary: false requires every path to be under /Users/<user>/")
    subjects = rule["deny"] if denied else entries(rule["allow"])
    if not isinstance(subjects, list):
        raise ValueError("deny must be a list (use [] for an unrestricted exception)")
    processes = [process(p, platform_binary=platform_binary) for p in subjects]
    if platform_binary:
        processes.insert(0, safety.PLATFORM.copy())
    return {"Paths": paths, "Options": options, "Processes": processes}


@dataclass(frozen=True)
class FileAccessPolicy:
    source: Path
    deployed_path: Path
    update_interval_sec: int


@dataclass(frozen=True)
class SantaConfig:
    file_access_policy: FileAccessPolicy
    execution_rules: Path | None


def source_path(config, section, value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{section}.source must name a YAML file")
    return config.parent / Path(value).expanduser()


def load_config(path=CONFIG, source_override=None):
    data = yaml.load(path.read_text(encoding="utf-8"), Loader=PolicyLoader)
    fields(data, {"file_access_policy"}, {"execution_rules"})
    execution_source = None
    if "execution_rules" in data:
        rules = data["execution_rules"]
        fields(rules, {"source"})
        execution_source = source_path(path, "execution_rules", rules["source"])
    faa = data["file_access_policy"]
    fields(faa, {"source", "deployed_path", "update_interval_sec"})
    source = source_path(path, "file_access_policy", faa["source"])
    destination = faa["deployed_path"]
    interval = faa["update_interval_sec"]
    if (not isinstance(destination, str) or not destination.startswith("/")
            or any(part in ("", ".", "..") for part in destination.split("/")[1:])):
        raise ValueError("file_access_policy.deployed_path must be an absolute file path")
    if type(interval) is not int or interval < 15:
        raise ValueError("file_access_policy.update_interval_sec must be an integer of at least 15 seconds")
    policy_config = FileAccessPolicy(source_override or source, Path(destination), interval)
    return SantaConfig(policy_config, execution_source)


def policy(source):
    data = yaml.load(source, Loader=PolicyLoader)
    fields(data, {"version", "rules"})
    if not isinstance(data["version"], str) or not data["version"].strip():
        raise ValueError("version must be a nonempty string")
    if not isinstance(data["rules"], dict) or not data["rules"]:
        raise ValueError("rules must be a nonempty mapping")
    items = {}
    seen = set()
    for name, rule in data["rules"].items():
        if not re.fullmatch(r"[A-Za-z0-9._:-]{1,64}", name):
            raise ValueError(f"invalid rule name: {name!r}")
        try:
            items[name] = watch_item(rule, seen)
        except ValueError as exc:
            raise ValueError(f"{name}: {exc}") from exc
    result = {"Version": data["version"], "WatchItems": items}
    safety.require_safe(safety.faa_issues(result))
    return result


def checked_profile(config):
    profile = safety.load_plist(PROFILE)
    profile.setdefault("PayloadVersion", 1)
    payload = safety.profile_payload(profile)
    if "FileAccessPolicy" in payload:
        raise ValueError(f"{PROFILE} embeds FileAccessPolicy, which overrides the external policy")
    payload.update(FileAccessPolicyPlist=str(config.deployed_path),
                   FileAccessPolicyUpdateIntervalSec=config.update_interval_sec)
    safety.require_safe(safety.config_issues(payload))
    return profile


def write_plist(result, output):
    with tempfile.TemporaryDirectory(dir=ROOT) as folder:
        candidate = Path(folder) / output.name
        candidate.write_bytes(plistlib.dumps(result, sort_keys=False))
        subprocess.run(["/usr/bin/plutil", "-lint", "-s", candidate], check=True)
        candidate.replace(output)


def check_import(config, dry_run):
    policy(config.file_access_policy.source.read_text(encoding="utf-8"))
    checked_profile(config.file_access_policy)
    safety.require_safe(safety.faa_issues(safety.load_plist(STAGED)))
    if not dry_run:
        safety.require_safe(safety.config_issues(safety.load_plist(PREFS), installed=True))


def check_execution(rows):
    safety.require_safe(safety.execution_issues(rows))


def stage(config, generate_profile=False):
    result = policy(config.file_access_policy.source.read_text(encoding="utf-8"))
    profile = checked_profile(config.file_access_policy)
    write_plist(result, STAGED)
    if generate_profile:
        output = ROOT / "generated.mobileconfig"
        write_plist(profile, output)
        print(f"Staged profile in {output}")
    print(f"Lint passed. Staged {len(result['WatchItems'])} rules in {STAGED}")


def install(config):
    destination = config.deployed_path
    path = subprocess.check_output(
        ["/usr/bin/defaults", "read", PREFS, "FileAccessPolicyPlist"], text=True
    ).strip()
    if path != str(destination):
        raise ValueError(f"managed FileAccessPolicyPlist is {path!r}, expected {destination}")
    if destination.is_dir() or destination.is_symlink():
        raise ValueError(f"expected a regular file destination: {destination}")
    managed = safety.load_plist(PREFS)
    if "FileAccessPolicy" in managed:
        raise ValueError("managed FileAccessPolicy overrides the external plist")
    safety.require_safe(safety.config_issues(managed))
    safety.require_safe(safety.faa_issues(safety.load_plist(STAGED)))
    subprocess.run(["sudo", "/usr/bin/install", "-m", "644", "-o", "root", "-g", "wheel",
                    STAGED, destination], check=True)
    print(f"Installed {destination}")


def approve(paths, compiler, dry_run):
    targets = []
    for path in dict.fromkeys(p.expanduser().resolve(strict=True) for p in paths):
        if not (path.is_file() or (path.is_dir() and path.suffix == ".app")):
            raise ValueError(f"expected binary or .app bundle: {path}")
        target = ["--path", str(path)]
        if path.is_dir() and not compiler:
            signing = subprocess.check_output(
                [SANTACTL, "fileinfo", "--key", "Signing ID", str(path)], text=True
            ).strip()
            if re.fullmatch(r"[A-Z0-9]{10}:[^:\s]+", signing):
                target = ["--signingid", "--identifier", signing]
        targets.append(target)

    command = ["sudo", SANTACTL, "rule"]
    for target in targets:
        add = command + ["--compiler" if compiler else "--allow", *target]
        if dry_run:
            print(shlex.join(add))
            continue
        if not compiler:
            status = subprocess.check_output(command + ["--check", *target], text=True).strip()
            if status != "No matching rule exists":
                print(f"Skipped {target[-1]}: {status}")
                continue
        subprocess.run(add, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--santa-config", type=Path, default=CONFIG, help="profile and rule sources (default: santa.yaml)")
    parser.add_argument("--config", type=Path, help="override the FAA rules YAML source")
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--doctor", action="store_true", help="check installed policies and core OS processes")
    actions.add_argument("--generate-profile", action="store_true", help="stage a checked generated.mobileconfig and FAA plist")
    actions.add_argument("--install", action="store_true", help="install after generation and lint")
    actions.add_argument("--approve", nargs="+", type=Path, metavar="PATH", help="allow binaries or apps")
    actions.add_argument("--compiler", nargs="+", type=Path, metavar="PATH", help="mark trusted compilers")
    actions.add_argument("--import", dest="rules", type=Path, metavar="YAML", nargs="?",
                         default=argparse.SUPPRESS,
                         help="review and import execution_rules.source or an explicit YAML file")
    actions.add_argument("--info", nargs="+", metavar="NAME", help="inspect a command, binary or app")
    parser.add_argument("--from-export", type=Path, help="compare against a saved export (dry runs only)")
    parser.add_argument("--dry-run", action="store_true", help="preview execution rule commands")
    argv = sys.argv[1:]
    if argv[:1] == ["doctor"]:
        argv[0] = "--doctor"
    args = parser.parse_args(argv)
    if args.doctor:
        raise SystemExit(safety.doctor(args.from_export))
    importing = hasattr(args, "rules")
    if args.from_export and not (importing and args.dry_run):
        parser.error("--from-export requires doctor or --import and --dry-run")
    if importing:
        config = load_config(args.santa_config, args.config)
        source = args.rules or config.execution_rules
        if source is None:
            parser.error("set execution_rules.source in your Santa config or use --import FILE")
        print(f"Execution rules: {source}")
        data = yaml.load(source.read_text(encoding="utf-8"), Loader=PolicyLoader)
        if isinstance(data, dict):
            fields(data, {"rules"})
            data = data["rules"]
        check_import(config, args.dry_run)
        execution.import_rules(data, args.dry_run, args.from_export, check_existing=check_execution)
    elif args.info:
        execution.inspect(args.info)
    elif args.approve or args.compiler:
        approve(args.approve or args.compiler, bool(args.compiler), args.dry_run)
    elif args.dry_run:
        parser.error("--dry-run requires --import, --approve or --compiler. Run without flags to stage only.")
    else:
        config = load_config(args.santa_config, args.config)
        stage(config, args.generate_profile)
        if args.install:
            install(config.file_access_policy)


if __name__ == "__main__":
    try:
        main()
    except (EOFError, plistlib.InvalidFileException, ValueError, yaml.YAMLError, OSError, subprocess.CalledProcessError) as error:
        sys.exit(f"error: {error}")
