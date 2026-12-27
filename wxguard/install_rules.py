"""Render by default. Install only in a lab with an existing policy engine."""
import argparse
import os
from pathlib import Path
import plistlib
import subprocess
import sys

NAMES = "bash dash sh zsh fish python python3 lua perl node".split()


def interpreters():
    paths = set()
    for directory in ("/bin", "/usr/bin", "/usr/local/bin", "/opt/homebrew/bin"):
        for name in NAMES:
            path = Path(directory, name)
            if path.is_file():
                paths.add(str(path.resolve()))
    return sorted(paths)


def rules(system, paths):
    if system == "linux":
        inbox = "/var/lib/wxguard/inbox/"
        lines = [f"deny perm=execute all : dir={inbox}"]
        lines.extend(f"deny perm=open exe={p} : dir={inbox}" for p in paths
                     if all(c.isalnum() or c in "/._-+" for c in p))
        return inbox, Path("/etc/fapolicyd/rules.d/01-wxguard.rules"), ("\n".join(lines)+"\n").encode()
    inbox = "/private/var/db/wxguard/inbox/"
    item = {
        "Paths": [{"Path": inbox, "IsPrefix": True}],
        "Options": {"AllowReadAccess": False, "AuditOnly": False,
                    "RuleType": "PathsWithDeniedProcesses"},
        "Processes": [{"BinaryPath": p} for p in paths],
    }
    return inbox, Path("/private/var/db/wxguard/Access.plist"), plistlib.dumps(
        {"Version": "1", "WatchItems": {"WXGuardInbox": item}})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--install", action="store_true")
    args = parser.parse_args()
    if sys.platform not in ("linux", "darwin"):
        sys.exit("unsupported system")
    inbox, dest, data = rules(sys.platform, interpreters())
    if not args.install:
        sys.stdout.buffer.write(data)
        return
    uid = int(os.getenv("SUDO_UID", "0"))
    if os.geteuid() or uid <= 0:
        sys.exit("run via sudo from the lab user")
    if sys.platform == "linux" and not dest.parent.is_dir():
        sys.exit("install fapolicyd with rules.d support first")
    os.umask(0o022)
    directory = Path(inbox)
    directory.parent.mkdir()
    directory.mkdir(mode=0o700)
    os.chown(directory, uid, -1)
    with dest.open("xb") as out:
        out.write(data)
    print("Installed", dest, flush=True)
    if sys.platform == "linux":
        subprocess.run(["/usr/sbin/fagenrules", "--load"], check=True)
    else:
        print("Activate through Santa FileAccessPolicyPlist:", dest)


if __name__ == "__main__":
    main()
