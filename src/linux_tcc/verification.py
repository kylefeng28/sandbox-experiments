"""Check selected signed records, measuring only requested installed binaries."""
import os
from shlex import join
import subprocess
import sys

from .enrollment import group
from .packages import candidates, has_pacman_signature, measure
from .provenance import authenticated_files, Unavailable


def diagnostics(manager, name, version, path, proofs, options):
    if manager == "pacman":
        commands = [["pacman", "-Qo", path], ["pacman", "-Qkk", name], ["pacman", "-Qi", name],
                    ["zcat", f"/var/lib/pacman/local/{name}-{version}/mtree"]]
    elif manager == "dpkg":
        commands = [["dpkg", "-S", path], ["dpkg", "--verify", name], ["debsums", name]]
    elif manager == "rpm":
        commands = [["rpm", "-qf", path], ["rpm", "-V", name]]
    else:
        commands = []
    for proof in proofs:
        archive = proof["archive"]
        if options.archives and (options.archives / archive).exists():
            archive = str(options.archives / archive)
        elif manager == "pacman":
            archive = "/var/cache/pacman/pkg/" + archive
        if manager == "pacman":
            print("Detached PGP (base64)", proof.get("detached", "unavailable"))
            commands.append(["pacman-key", "--verify", archive + ".sig", archive])
        elif manager == "rpm":
            commands.append(["rpmkeys", "--checksig", "--verbose", archive])
        elif manager == "dpkg":
            commands.append(["gpgv", "--keyring", proof["keyring"], "/var/lib/apt/lists/" + proof["release"]])
    for command in commands + [["sha256sum", path]]:
        print("  " + join(command))


def report(path, record, actual, name, manager, version, level, signing, proofs, verbose, options):
    digest = record["package_digest"]
    algorithm = {32: "MD5", 64: "SHA-256", 128: "SHA-512"}.get(len(digest or ""), "—")
    rows = [
        ("Path", path), ("Package", name or "—"), ("Provider", manager or "manual"),
        ("Package version", version or "—"), ("Package digest", algorithm),
        ("Expected digest", digest or "—"), ("Enrolled SHA-256", record["sha256"]),
        ("Actual SHA-256", actual["sha256"] if actual else "missing or not executable"),
        ("Digest match", "PASS" if actual and actual["sha256"] == record["sha256"] else "FAIL"),
        ("Local signature", "PASS (RSA-3072/SHA-256 inventory)"), ("Distro signing", signing),
        ("Trust level", {1: "1 — Manual approval", 2: "2 — Locally enrolled", 3: "3 — Verified distribution"}[level]),
    ]
    for proof in proofs:
        rows.extend([("Archive", proof["archive"]), ("Archive SHA-256", proof["sha256"])])
    for label, value in rows:
        print(f"{label:18} {value}")
    if verbose:
        diagnostics(manager, name, version, path, proofs, options)
    print()


def verify_package(state, current, name, selected, options, verbose, detailed):
    manager = state["manager"]
    versions = state["installed"][name]
    entry = state["approved"][name]
    level = entry.get("level", 2)
    files = entry["files"]
    if versions != current.get(name):
        raise ValueError("installed version changed or removed")
    expected = dict(candidates(manager, name, versions))
    signing = "Local metadata only"
    if manager == "pacman" and has_pacman_signature(name, versions):
        signing = "Recorded PGP validation"
    hashes, proofs = {}, []
    if options.mode != "local":
        try:
            hashes, proofs = authenticated_files(manager, name, versions, options)
            signing = proofs[0]["validation"] + " (reverified)"
        except Unavailable as error:
            if options.mode == "strict" or level == 3:
                raise
            print(f"{name} — Level 2 fallback ({error})", file=sys.stderr)
    elif level == 3:
        signing += " (archive check skipped by --local)"
    if proofs and level == 3 and [p["sha256"] for p in proofs] != [p["sha256"] for p in entry["proofs"]]:
        raise ValueError("archive differs from enrolled archive")
    if selected is None:
        if proofs and hashes.keys() != files.keys():
            raise ValueError("authenticated executable set changed")
        for path in expected.keys() - files.keys():
            if measure(path, expected[path]):
                raise ValueError(f"unexpected executable {path!r}")
    failed = False
    for path in sorted(files if selected is None else selected):
        record = files[path]
        try:
            actual = measure(path)
            if detailed:
                report(path, record, actual, name, manager, ", ".join(versions), level,
                       signing, proofs, verbose, options)
            if not actual or {**actual, "package_digest": record["package_digest"]} != record:
                raise ValueError("file content or attributes changed")
            if expected.get(path) != record["package_digest"]:
                raise ValueError("package metadata changed")
            if proofs and hashes.get(path) != actual["sha256"]:
                raise ValueError("archive digest mismatch")
        except (ValueError, OSError) as error:
            print(f"{path!r} FAIL — {error}", file=sys.stderr)
            failed = True
    return failed


def verify(state, current, signature, options, targets=(), groups=(), verbose=False):
    approved = state["approved"]
    manual = state.get("manual", {})
    full = not targets and not groups
    packages = dict.fromkeys(approved) if full else {}
    paths = set(manual) if full else set()
    failed = False
    if full and (current != state["installed"] or state["pending"]):
        print("Inventory changed or pending packages. Run sync.", file=sys.stderr)
        failed = True
    for category in groups:
        members = [n for n in approved if group(
            n.rsplit(".", 1)[0] if state["manager"] == "rpm" else n.split(":")[0]) == category]
        if not members:
            print(f"No enrolled packages in {category}", file=sys.stderr)
            failed = True
        packages.update(dict.fromkeys(members))
    for target in targets:
        if target in approved:
            packages[target] = None
            continue
        path = os.path.abspath(target)
        owners = [name for name, entry in approved.items() if path in entry["files"]]
        if not owners and path not in manual:
            print(f"{target!r} FAIL — not enrolled", file=sys.stderr)
            failed = True
        for name in owners:
            if name not in packages or packages[name] is not None:
                packages.setdefault(name, set()).add(path)
        if path in manual:
            paths.add(path)
    for name, selected in sorted(packages.items()):
        try:
            failed |= verify_package(state, current, name, selected, options, verbose, verbose or not full)
        except (OSError, ValueError, subprocess.CalledProcessError) as error:
            print(f"{name} FAIL — {error}", file=sys.stderr)
            failed = True
    for path in sorted(paths):
        try:
            actual = measure(path)
            if verbose or not full:
                report(path, manual[path], actual, None, None, None, 1, "None", [], verbose, options)
            if options.mode != "auto":
                raise ValueError("manual approval lacks package evidence")
            if actual != manual[path]:
                raise ValueError("manual executable changed")
        except (OSError, ValueError) as error:
            print(f"{path!r} FAIL — {error}", file=sys.stderr)
            failed = True
    print(f"Signature (base64) {signature}")
    print(f"{len(packages)} packages, {len(paths)} manual paths — {'FAIL' if failed else 'PASS'}")
    return int(failed)
