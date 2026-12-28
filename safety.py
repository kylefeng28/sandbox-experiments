"""Read-only checks shared by Santa policy generation, import and doctor."""

import json
import os
import plistlib
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from xml.parsers.expat import ExpatError

import execution

DOMAIN = "com.northpolesec.santa"
PREFS = Path("/Library/Managed Preferences") / (DOMAIN + ".plist")
PLATFORM = {"PlatformBinary": True}
SYSTEM = "/System/Library"
CORE = SYSTEM + "/CoreServices"
FRAME = SYSTEM + "/Frameworks"
PRIVATE = SYSTEM + "/PrivateFrameworks"
METADATA = (
    FRAME
    + "/CoreServices.framework/Versions/A/Frameworks/Metadata.framework/Versions/A/Support"
)
COMPONENTS = [
    "/sbin/launchd",
    *(
        f"{CORE}/{name}.app/Contents/MacOS/{name}"
        for name in ("loginwindow", "Finder", "Dock", "WindowManager", "Spotlight")
    ),
    PRIVATE + "/SkyLight.framework/Versions/A/Resources/WindowServer",
    FRAME + "/LocalAuthentication.framework/Support/coreauthd",
    PRIVATE + "/TCC.framework/Support/tccd",
    CORE + "/Applications/Keychain Access.app/Contents/MacOS/Keychain Access",
    "/System/Applications/System Settings.app/Contents/MacOS/System Settings",
    FRAME
    + "/Metal.framework/Versions/A/XPCServices/MTLCompilerService.xpc/Contents/MacOS/MTLCompilerService",
    *(METADATA + "/" + name for name in ("mds", "mdworker", "mdworker_shared")),
    *("/usr/sbin/" + name for name in ("coreaudiod", "securityd", "notifyd")),
    *(
        "/usr/libexec/" + name
        for name in (
            "replayd",
            "transparencyd",
            "networkserviceproxy",
            "trustd",
            "amfid",
            "syspolicyd",
            "opendirectoryd",
            "runningboardd",
            "configd",
            "logd",
            "taskgated",
        )
    ),
]
SYSTEM_ROOTS = {
    "System",
    "Library",
    "private",
    "var",
    "etc",
    "usr",
    "bin",
    "sbin",
    "dev",
    "cores",
    "Volumes",
    "Applications",
    "opt",
}


class CheckedDict(dict):
    def __setitem__(self, key, value):
        # The original device profile repeats descriptive payload metadata.
        if key in self and key not in {
            "PayloadDisplayName",
            "PayloadIdentifier",
            "PayloadVersion",
            "PayloadType",
        }:
            raise ValueError(f"duplicate plist key {key!r}")
        if key == "PayloadType" and key in self and self[key] != value:
            raise ValueError("conflicting payload types")
        super().__setitem__(key, value)


def load_plist(path):
    try:
        with Path(path).open("rb") as stream:
            data = plistlib.load(stream, dict_type=CheckedDict)
    except (ExpatError, plistlib.InvalidFileException) as exc:
        raise ValueError(f"invalid plist {path}: {exc}") from exc
    if not isinstance(data, dict) or not data:
        raise ValueError(f"{path} must be a plist dictionary")
    return data


def sensitive(path, prefix):
    # Never expand protected globs or inspect the files they name.
    parts = os.path.normpath(path).strip("/").split("/")
    root = parts[0].casefold()
    if (
        not root
        or root in {name.casefold() for name in SYSTEM_ROOTS}
        or re.search(r"[*?\[\\]", root)
    ):
        return True
    if (
        prefix
        and len(parts) == 1
        and any(name.casefold().startswith(root) for name in SYSTEM_ROOTS)
    ):
        return True
    if root == "users":
        return (
            len(parts) <= 2
            or len(parts) == 3
            and parts[2].casefold() in ("library", "*")
        )
    return False


def user_paths(paths):
    """Only allow narrower scopes inside user homes, without expanding globs."""
    if not isinstance(paths, list) or not paths:
        return False
    for entry in paths:
        path = entry.get("Path") if isinstance(entry, dict) else entry
        if not isinstance(path, str) or not path.startswith("/Users/"):
            return False
        parts = path.removesuffix("/").split("/")[2:]
        if (
            len(parts) < 2
            or "\\" in path
            or "**" in path
            or any(part in ("", ".", "..") for part in parts)
            or sensitive(path, False)
        ):
            return False
    return True


def faa_issues(policy):
    if (
        not isinstance(policy, dict)
        or not isinstance(policy.get("WatchItems"), dict)
        or not policy["WatchItems"]
    ):
        yield "invalid FAA WatchItems"
        return
    for name, item in policy["WatchItems"].items():
        if not isinstance(item, dict) or not isinstance(item.get("Options"), dict):
            yield f"{name}: missing FAA Options"
            continue
        opts = item["Options"]
        kind = opts.get("RuleType")
        audit = opts.get("AuditOnly", True)
        processes = item.get("Processes", [])
        paths = item.get("Paths")
        if (
            not isinstance(audit, bool)
            or not isinstance(processes, list)
            or not all(isinstance(p, dict) for p in processes)
        ):
            yield f"{name}: invalid AuditOnly or Processes"
            continue
        mode = "audit" if audit else "ENFORCED"
        if kind == "PathsWithAllowedProcesses":
            selective = (
                user_paths(paths)
                and processes
                and all(p and "PlatformBinary" not in p for p in processes)
            )
            if not selective and not any(
                len(p) == 1 and p.get("PlatformBinary") is True for p in processes
            ):
                yield f"{name} ({mode}): missing standalone PlatformBinary=true exception"
        elif kind in (
            "PathsWithDeniedProcesses",
            "ProcessesWithAllowedPaths",
            "ProcessesWithDeniedPaths",
        ):
            # For these types Processes names the RESTRICTED subjects.
            for proc in processes:
                signing = str(proc.get("SigningID", ""))
                binary = str(proc.get("BinaryPath", ""))
                if (
                    proc.get("PlatformBinary") is True
                    or signing.startswith(("platform:", "com.apple."))
                    or binary
                    and sensitive(binary, False)
                    or not proc
                ):
                    yield f"{name} ({mode}): {kind} restricts possible platform processes"
                    break
            # An explicit empty path denylist restricts no processes.
            unrestricted = (
                kind == "PathsWithDeniedProcesses"
                and item.get("Processes") == []
                and "ProcessesWithOptions" not in item
            )
            if not audit and not unrestricted:
                yield f"{name}: enforced {kind} cannot guarantee a platform exemption"
        else:
            yield f"{name}: unknown FAA RuleType {kind!r}"
        if not isinstance(paths, list) or not paths:
            yield f"{name}: missing FAA paths"
            continue
        for entry in paths:
            if isinstance(entry, str):
                entry = {"Path": entry}
            if (
                not isinstance(entry, dict)
                or not isinstance(entry.get("Path"), str)
                or not entry["Path"].startswith("/")
            ):
                yield f"{name}: invalid FAA path"
            elif not audit and sensitive(entry["Path"], entry.get("IsPrefix", False)):
                yield f"{name}: refusing enforced system or broad path {entry['Path']!r}"


def execution_issues(rows, identities=()):
    if not isinstance(rows, list):
        yield "expected an array of execution rules"
        return
    for row in rows:
        if not isinstance(row, dict):
            yield "invalid execution rule"
            continue
        rule = {k.lower(): v for k, v in row.items()}
        action = str(rule.get("policy", "")).upper()
        kind = str(rule.get("rule_type", rule.get("type", ""))).upper()
        identifier = str(rule.get("identifier", "")).lower()
        if (action.startswith("ALLOWLIST") or action == "REMOVE") and not rule.get(
            "cel_expr"
        ):
            continue
        if not ("BLOCK" in action or "DENY" in action or "CEL" in action):
            yield f"unrecognized execution policy {action!r}"
            continue
        # A certificate hash alone cannot establish the signer. Fail closed.
        if (
            kind in ("CERTIFICATE", "CERT", "TEAMID", "BINARY", "CDHASH")
            or identifier.startswith(("platform:", "com.apple."))
            or ":com.apple." in identifier
            or identifier in identities
            or "CEL" in action
            or kind != "SIGNINGID"
        ):
            yield f"unsafe or unverifiable {action} {kind} {identifier}"


def config_issues(config, *, installed=False):
    yield from execution_issues(config.get("StaticRules", []))
    if config.get("BlockedPathRegex") or config.get("BlacklistRegex"):
        yield "execution block regex cannot be proven safe for system processes"
    if "FileAccessPolicy" in config:
        yield from faa_issues(config["FileAccessPolicy"])
    elif installed:
        path = config.get("FileAccessPolicyPlist")
        if not isinstance(path, str) or not os.path.isabs(path):
            yield "no absolute managed FileAccessPolicyPlist"
            return
        path = Path(path)
        status = path.stat()
        if (
            path.is_symlink()
            or status.st_uid
            or status.st_gid
            or status.st_mode & 0o022
        ):
            yield f"{path}: expected root:wheel, no group/world writes or symlink"
        parent = path.parent.stat()
        if parent.st_uid or parent.st_mode & 0o022:
            yield f"{path.parent}: FAA directory must be root-owned without group/world write access"
        yield from faa_issues(load_plist(path))


def require_safe(issues):
    problems = list(issues)
    if problems:
        raise ValueError(
            "Santa safety check failed\n" + "\n".join(f"CRITICAL {s}" for s in problems)
        )


def profile_payload(profile):
    payloads = [
        p
        for p in profile.get("PayloadContent", [])
        if isinstance(p, dict) and p.get("PayloadType") == DOMAIN
    ]
    if len(payloads) != 1:
        raise ValueError("expected exactly one Santa payload")
    return payloads[0]


def fileinfo(paths, keys):
    flags = [flag for key in keys for flag in ("--key", key)]
    text = subprocess.check_output(
        [execution.SANTACTL, "fileinfo", "--json", *flags, *paths],
        text=True,
        timeout=25,
    )
    rows = json.loads(text)
    if not isinstance(rows, list) or not all(
        isinstance(row, dict) and "Path" in row for row in rows
    ):
        raise ValueError("invalid santactl fileinfo response")
    return {row["Path"]: row for row in rows}


def decision_batch(paths):
    try:
        return fileinfo(paths, ["Path", "Rule", "Expected Decision"])
    except (OSError, subprocess.SubprocessError, ValueError, KeyError):
        return {}


def component_checks():
    paths = [p for p in COMPONENTS if os.path.isfile(p)]
    for path in set(COMPONENTS) - set(paths):
        print(f"UNKNOWN component absent on this OS: {path}")
    if not paths:
        return ["no system components found"], set(), True
    metadata = fileinfo(
        paths, ["Path", "Signing ID", "SHA-256", "CDHash", "Signing Chain"]
    )
    identities = set()
    problems = []
    unknown = len(COMPONENTS) - len(paths)
    decisions = {}
    # Bound the wait even when the Santa daemon cannot be contacted.
    with ThreadPoolExecutor(max_workers=6) as pool:
        for batch in pool.map(
            decision_batch, [paths[i : i + 5] for i in range(0, len(paths), 5)]
        ):
            decisions.update(batch)
    for path in paths:
        info = metadata.get(path, {})
        identities.update(
            str(info.get(k, "")).lower() for k in ("Signing ID", "SHA-256", "CDHash")
        )
        identities.update(
            c["SHA-256"].lower()
            for c in info.get("Signing Chain", [])
            if "SHA-256" in c
        )
        signing = info.get("Signing ID", "")
        live = decisions.get(path, {})
        rule = str(live.get("Rule") or "")
        expected = str(live.get("Expected Decision") or "")
        detail = f"{Path(path).name} | {signing or 'no signing ID'} | Rule={rule or 'unknown'} | decision={expected or 'unknown'}"
        if re.search(r"block|den(y|ied)", f"{rule} {expected}", re.IGNORECASE):
            problems.append(f"blocked component: {detail}")
        elif not signing.startswith("platform:"):
            problems.append(f"platform signature not verified: {detail}")
        elif "platform binary" in rule.lower() and "allow" in expected.lower():
            print(f"OK {detail}")
        else:
            print(f"UNKNOWN {detail}")
            unknown += 1
    print(f"Checked {len(paths)} components, {unknown} unverified")
    return problems, identities, bool(unknown)


def doctor(snapshot=None):
    failures = []
    incomplete = False
    identities = set()
    errors = (
        OSError,
        ValueError,
        plistlib.InvalidFileException,
        subprocess.SubprocessError,
    )
    try:
        config = load_plist(PREFS)
        source = (
            "embedded FileAccessPolicy"
            if "FileAccessPolicy" in config
            else config.get("FileAccessPolicyPlist")
        )
        print(
            f"Managed FAA: {source}, override={config.get('OverrideFileAccessAction', 'none')}"
        )
        if config.get("OverrideFileAccessAction", "none").upper() in (
            "AUDIT_ONLY",
            "DISABLE",
        ):
            print("WARNING global override prevents normal FAA enforcement")
            incomplete = True
        failures.extend(config_issues(config, installed=True))
    except errors as exc:
        failures.append(f"cannot verify managed Santa policy: {exc}")
    try:
        issues, identities, unknown = component_checks()
        incomplete |= unknown
        failures.extend(issues)
    except errors as exc:
        print(f"UNKNOWN component checks failed: {exc}")
        incomplete = True
    try:
        if snapshot:
            print(f"Execution snapshot only: {snapshot}")
            incomplete = True
        rows = execution.current_rules(snapshot, noninteractive=True)
        print(f"Scanned {len(rows)} execution rules")
        failures.extend(execution_issues(rows, identities))
    except errors as exc:
        print(
            f"UNKNOWN execution rules: {exc}. Supply --from-export or authenticate sudo first."
        )
        incomplete = True
    for issue in failures:
        print(f"CRITICAL {issue}")
    if failures:
        return 2
    if incomplete:
        return 1
    print("No issues found in the checked policies and components.")
    return 0
