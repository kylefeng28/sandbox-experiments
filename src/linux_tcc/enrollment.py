import subprocess
import sys

from .packages import has_pacman_signature, scan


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


def reconcile(state, current, command, requested=(), yes=False):
    manager = state["manager"]
    old = state["installed"]
    approved = state["approved"]
    excluded = set(state.get("excluded", []))
    pending = set(state["pending"]) & current.keys()
    changed = {name for name in current if current[name] != old.get(name)}
    if command == "verify":
        failed = current != old or bool(pending)
        if current != old:
            print("Package inventory changed. Run sync.")
        if pending:
            print("Pending", *sorted(pending))
        targets = approved.keys()
    else:
        failed = False
        for name in (set(approved) - current.keys()) | changed:
            approved.pop(name, None)
        # A skipped baseline package remains skipped through upgrades.
        pending.update(n for n in changed if n not in state["skipped"])
        if command == "exclude":
            excluded.update(requested)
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
            if name not in current or current[name] != state["installed"][name]:
                raise ValueError("version changed or removed")
            if command == "sync" and manager == "pacman" and not has_pacman_signature(name, current[name]):
                raise ValueError("no recorded PGP validation, review manually")
            files = scan(manager, name, current[name])
            if command == "verify":
                if files != approved[name]["files"]:
                    raise ValueError("executable inventory changed")
            else:
                approved[name] = dict(files=files, source="automatic" if command == "sync" else "manual")
                excluded.discard(name)
                pending.discard(name)
                if name in state["skipped"]:
                    state["skipped"].remove(name)
        except (OSError, ValueError, subprocess.CalledProcessError) as error:
            print(f"{name} {error}", file=sys.stderr)
            failed = True
    state["excluded"] = sorted(excluded)
    state["pending"] = sorted(pending)
    print(f"{len(approved)} packages approved, {sum(len(p['files']) for p in approved.values())} executables, "
          f"{len(pending)} pending")
    return int(failed or bool(pending))
