"""Discover running lab cores from their open files, including pre-registry labs."""
import argparse
import ctypes
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess


def lab_identity(root, socket, paths):
    """Match the open lock to belt's canonical workspace and launch scope."""
    match = re.fullmatch(r"/private/tmp/belt-[a-f0-9]{20}/hc(?:-([A-Za-z0-9]{6}-[ab]))?\.sock", socket)
    if not match:
        return None
    name = match.group(1)
    if name:
        scope = "herdr-lab-" + name
    else:
        # Older launches used a dedicated scratch workspace and a fixed scope.
        old = re.fullmatch(r"/private/tmp/hclab\.([A-Za-z0-9]{6})/codex-([ab])", root)
        if not old:
            return None
        name = "-".join(old.groups())
        scope = "herdr-lab"
    key = hashlib.sha256(os.fsencode(root) + b"\0" + scope.encode()).hexdigest()[:16]
    state = Path.home() / ".agent-seatbelt" / ("generic-" + key)
    lock = state / "state/herdr-core/default/core.lock"
    return name if str(lock) in paths else None


def discover():
    result = subprocess.run(
        ["/usr/sbin/lsof", "-nP", "-a", "-u", str(os.getuid()), "-c", "herdr-core", "-Fpn"],
        capture_output=True, text=True, errors="replace", timeout=10,
    )
    if result.returncode and (result.stderr or result.returncode != 1):
        raise SystemExit(result.stderr or "lsof failed")
    check = ctypes.CDLL(None).sandbox_check
    for block in re.split(r"(?m)^p(?=\d)", result.stdout)[1:]:
        pid, *files = block.splitlines()
        paths = {line[1:] for line in files if line.startswith("n")}
        cwd = re.search(r"(?m)^fcwd\nn(/.+)$", block)
        if not cwd or check(int(pid), None, 0) != 1:
            continue
        root = cwd.group(1)
        for path in paths:
            name = lab_identity(root, path, paths)
            if name is None:
                continue
            sock = Path(path)
            try:
                parent, info = sock.parent.lstat(), sock.lstat()
            except FileNotFoundError:
                continue
            if (not stat.S_ISDIR(parent.st_mode) or not stat.S_ISSOCK(info.st_mode)
                    or any(f.st_uid != os.getuid() or f.st_mode & 0o077 for f in (parent, info))):
                continue
            yield (info.st_mtime, name, int(pid), path, root)


def host_env():
    env = {k: v for k, v in os.environ.items() if not k.startswith("HC_")}
    return env


def client_env(path):
    return dict(host_env(), HC_SOCKET=path)


def server_info(pid, path):
    response = subprocess.check_output(
        ["hc", "server", "status", "--json"], env=client_env(path), timeout=3,
        stderr=subprocess.DEVNULL,
    )
    data = json.loads(response)
    if data["pid"] != pid:
        raise ValueError("Server changed")
    return data


def status(pid, path):
    return server_info(pid, path)["live"]


def machine_via(path):
    # hc appends its remote command as one argument. Skip a vanished lab socket
    # on GUI reconnect so hc connect cannot start a replacement on the host.
    return shlex.join(["/usr/bin/env", "HC_SOCKET=" + path, "/bin/sh", "-c",
                       'test -S "$HC_SOCKET" && exec /bin/sh -c "$1"', "herdr-lab"])


def ensure_gui_labels(name, path):
    """Repair only the lab terminal. hc ls omits labels, so read them with get."""
    env = client_env(path)
    terminal = "codex-" + name[-1]
    listing = json.loads(subprocess.check_output(["hc", "ls", "--json"], env=env, timeout=5))
    for item in listing["terminals"]:
        address = item["address"]
        if item.get("name") != terminal or "/" in address or item["state"] != "live":
            continue
        record = json.loads(subprocess.check_output(
            ["hc", "get", address, "--json"], env=env, timeout=5,
        ))
        if record["state"] != "live" or record.get("name") != terminal:
            continue
        labels = record["labels"]
        defaults = {"herdr.space": "herdr-lab", "herdr.tab": terminal}
        missing = [f"{key}={value}" for key, value in defaults.items() if not labels.get(key)]
        if missing:
            subprocess.run(["hc", "label", address, *missing], env=env, check=True,
                           stdout=subprocess.DEVNULL, timeout=5)
            print(f"Added GUI labels to {name}/{address}: {', '.join(missing)}")
        return


def register_machine(name, pid, path):
    env = host_env()
    target = "sandbox-" + name.lower()
    via = machine_via(path)
    machines = json.loads(subprocess.check_output(
        ["hc", "machine", "ls", "--json"], env=env, timeout=10,
    ))["machines"]
    core_id = server_info(pid, path)["core"]["id"]
    for machine in machines:
        if machine.get("id") == core_id:
            ensure_gui_labels(name, path)
            print(f"{name} is registered as {machine['name']} ({machine['state']})")
            return
    if any(m["name"] == target for m in machines):
        raise SystemExit(f"{target} is already assigned to another machine")
    try:
        subprocess.run(["hc", "machine", "add", "--name", target, "--via", via],
                       env=env, stdin=subprocess.DEVNULL, check=True, timeout=45,
                       capture_output=True, text=True)
    except subprocess.CalledProcessError as error:
        detail = (error.stderr or error.stdout or "").strip()
        try:
            detail = json.loads(detail)["error"]["message"]
        except (ValueError, KeyError, TypeError):
            pass  # Some hc versions return plain text.
        raise ValueError(detail or f"hc machine add exited with {error.returncode}") from error
    print(f"Added {target} to Herdr")
    ensure_gui_labels(name, path)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["list", "machine", "attach", "stop", "stop-empty"])
    parser.add_argument("id", nargs="?")
    args = parser.parse_args()
    if (args.action in ("machine", "attach", "stop")) != bool(args.id):
        parser.error("machine, attach and stop require one ID, list and stop-empty take none")
    labs = sorted(discover(), reverse=True)
    if args.id:
        labs = [lab for lab in labs if lab[1] == args.id]
        if len(labs) != 1:
            parser.error("No unique running lab with that ID. Run ./herdr-lab list")
    if args.action == "list":
        print("ID        STARTED      PID    LIVE  SOCKET                                          WORKSPACE")
    for stamp, name, pid, path, root in labs:
        if args.action == "machine":
            try:
                register_machine(name, pid, path)
            except (OSError, subprocess.SubprocessError, ValueError, KeyError) as error:
                parser.error(f"Could not register {name}: {error}")
            return
        try:
            live = status(pid, path)
        except (OSError, subprocess.SubprocessError, ValueError, KeyError):
            if args.id:
                parser.error("Could not verify server status")
            live = None
        if args.action == "list":
            when = datetime.datetime.fromtimestamp(stamp).strftime("%m-%d %H:%M")
            print(f"{name}  {when}  {pid:5}  {str(live) if live is not None else '?':>4}  {path}  {root}")
        elif args.action == "attach":
            if not live:
                parser.error("This core has no live terminals")
            os.execvpe("hc", ["hc", "attach", "codex-" + name[-1]], client_env(path))
        elif args.action == "stop" or live == 0:
            if live and input(f"Stop {name} with {live} live terminal(s)? Type {name} to confirm: ") != name:
                raise SystemExit("Cancelled")
            if status(pid, path) != live:
                raise SystemExit("Terminal count changed. List again.")
            print(f"Stopping {name}", flush=True)
            subprocess.run(["hc", "server", "stop"], env=client_env(path), check=True, timeout=15)


if __name__ == "__main__":
    main()
