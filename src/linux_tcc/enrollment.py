from dataclasses import replace
import os
import subprocess
import sys

from .packages import has_pacman_signature, measure, scan
from .provenance import Options, Unavailable, authenticated_files


GROUPS = {
    "base": "coreutils coreutils-* grep sed gawk mawk findutils util-linux* busybox* libc6 glibc systemd systemd-* sudo",
    "shells": "sh bash bash-* dash zsh fish ksh* tcsh",
    "login": "sddm* gdm* lightdm* greetd* ly",
    "desktop": "plasma* kde* kwin* kscreen* dolphin konsole gnome* mutter* nautilus xfce* cinnamon* mate-* sway hyprland",
    "tools": "apt* dpkg* rpm* dnf* yum* pacman* git gcc* python* openssl",
    "other": "*",
}


def group(name):
    from fnmatch import fnmatchcase
    return next(g for g, patterns in GROUPS.items()
                if any(fnmatchcase(name, p) for p in patterns.split()))


def review(names, manager, assume_yes):
    selected = set()
    for category in GROUPS:
        packages = sorted(n for n in names if group(
            n.rsplit(".", 1)[0] if manager == "rpm" else n.split(":")[0]) == category)
        if not packages:
            continue
        print(f"{category} ({len(packages)})", " ".join(packages))
        if assume_yes:
            selected.update(packages)
            continue
        answer = input("Enroll group [y/N], pick packages [p], or finish [q]? ").strip().lower()
        if answer == "q":
            break
        if answer == "y":
            selected.update(packages)
        if answer == "p":
            selected.update(set(input("Space-separated names? ").split()) & set(packages))
    return selected


def manual(state, paths, yes):
    if not paths:
        raise ValueError("--manual requires executable paths")
    for target in paths:
        path = os.path.abspath(target)
        record = measure(path)
        if not record:
            raise ValueError(f"{path!r} is not a regular executable")
        print(f"Level 1 manual approval {path!r} SHA-256 {record['sha256']}")
        if yes or input("Approve these bytes [y/N]? ").strip().lower() == "y":
            state.setdefault("manual", {})[path] = record


def approve(manager, name, versions, options, automatic):
    proofs = []
    if options.mode != "local":
        try:
            hashes, proofs = authenticated_files(manager, name, versions, options)
        except Unavailable as exc:
            if options.mode == "strict":
                raise
            print(f"{name} — Level 2 fallback ({exc})", file=sys.stderr)
    if not proofs and automatic and manager == "pacman" and not has_pacman_signature(name, versions):
        raise ValueError("no recorded PGP validation, review manually")
    files = scan(manager, name, versions)
    if proofs and hashes != {path: record["sha256"] for path, record in files.items()}:
        raise ValueError("executable set or digest differs from authenticated archive")
    level = 3 if proofs else 2
    print(f"{name} — Level {level}, {len(files)} executables")
    return dict(files=files, level=level, proofs=proofs, source="automatic" if automatic else "manual")


def reconcile(state, current, command, requested=(), yes=False, options=None):
    manager = state["manager"]
    options = options or Options()
    strict = set(state.get("strict", []))
    old = state["installed"]
    approved = state["approved"]
    excluded = set(state.get("excluded", []))
    pending = set(state["pending"]) & current.keys()
    changed = {name for name in current if current[name] != old.get(name)}
    failed = False
    for name in (set(approved) - current.keys()) | changed:
        approved.pop(name, None)
    # A skipped baseline package remains skipped through upgrades.
    pending.update(n for n in changed if n not in state["skipped"])
    if command == "exclude":
        for item in requested:
            if "/" in item:
                state.get("manual", {}).pop(os.path.abspath(item), None)
            else:
                excluded.add(item)
        for name in excluded:
            approved.pop(name, None)
        pending -= excluded
        state["skipped"] = sorted(set(state["skipped"]) | excluded)
        targets = set()
    elif command == "sync":
        targets = pending.copy()
    else:
        unknown = set(requested) - current.keys()
        if unknown:
            raise ValueError(f"unknown packages {sorted(unknown)}")
        targets = review(requested or (current.keys() - approved.keys() - excluded), manager, yes)

    state["installed"] = current
    for name in sorted(targets):
        try:
            policy = options
            if name in strict and (command == "sync" or options.mode == "auto"):
                policy = replace(options, mode="strict")
            approved[name] = approve(manager, name, current[name], policy, command == "sync")
            if policy.mode == "strict":
                strict.add(name)
            elif command == "enroll" and policy.mode == "local":
                strict.discard(name)
            excluded.discard(name)
            pending.discard(name)
            if name in state["skipped"]:
                state["skipped"].remove(name)
        except (OSError, ValueError, subprocess.CalledProcessError) as error:
            print(f"{name} {error}", file=sys.stderr)
            failed = True
    state["strict"] = sorted(strict)
    state["excluded"] = sorted(excluded)
    state["pending"] = sorted(pending)
    print(f"{len(approved)} packages approved, {sum(len(p['files']) for p in approved.values())} executables, "
          f"{len(pending)} pending")
    return int(failed or bool(pending))
