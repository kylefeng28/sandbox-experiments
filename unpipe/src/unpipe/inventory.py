"""File / network inventory of a Plan: what will be read, written, modified, removed, downloaded, installed as an
executable, and which of those touches something sensitive. Pure: it only looks at the Action objects (never runs
anything, never touches the filesystem). Partly unresolved paths keep their known prefix and the ⟦marker⟧ for the rest.
"""

from __future__ import annotations

import os
import posixpath
import re
from dataclasses import asdict, dataclass, field

from . import actions as A
from .state import UNRES

SCRATCH = "$UNPIPE_TMP"
_STREAM = re.compile(r"^\$UNPIPE_TMP/stream\d+$")
_NOT_A_PATH = {"", "-", "<captured>", "<stdin>", "/dev/null"}

# directories that are (conventionally) on PATH. "std" ones are on PATH on practically every system.
_STD_BIN = {"/usr/local/bin", "/usr/local/sbin", "/usr/bin", "/usr/sbin", "/bin", "/sbin", "/opt/homebrew/bin", "/snap/bin"}
_USER_BIN = {"$HOME/.local/bin", "$HOME/bin", "$HOME/.cargo/bin", "$HOME/go/bin", "$HOME/.bun/bin", "$HOME/.deno/bin",
             "$HOME/.volta/bin", "$HOME/.npm-global/bin", "$HOME/.nix-profile/bin", "$HOME/.rye/shims", "$HOME/.pixi/bin"}
_OPT_BIN = re.compile(r"^/opt/[^/]+/s?bin$")

_RC = re.compile(r"(^|/)(\.bashrc|\.bash_profile|\.bash_login|\.bash_logout|\.profile|\.zshrc|\.zprofile|\.zshenv|\.zlogin|"
                 r"\.zlogout|config\.fish|\.cshrc|\.tcshrc)$|/\.config/fish/(conf\.d|functions)/")
_CRED = ("$HOME/.gnupg", "$HOME/.aws", "$HOME/.netrc", "$HOME/.git-credentials", "$HOME/.config/gh", "$HOME/.docker/config.json",
         "$HOME/.kube", "$HOME/.npmrc", "$HOME/.pypirc")
_AUTOSTART = ("$HOME/.config/systemd/user", "$HOME/.config/autostart", "$HOME/.config/environment.d", "$HOME/Library/LaunchAgents",
              "/Library/LaunchAgents", "/Library/LaunchDaemons", "/etc/systemd", "/usr/lib/systemd", "/lib/systemd", "/etc/cron",
              "/var/spool/cron", "/etc/init.d", "/etc/xdg/autostart", "/etc/profile.d", "/etc/rc.local", "/etc/udev")
_SYSTEM = ("/etc", "/usr", "/var", "/boot", "/lib", "/lib64", "/bin", "/sbin", "/root", "/sys", "/proc", "/dev", "/srv", "/Library", "/System")
_SYSTEM_OK = ("/usr/local", "/var/tmp")   # the executor's own allowed areas / tmp are not "system" by themselves


def _under(p: str, root: str) -> bool:
    return p == root or p.startswith(root.rstrip("/") + "/")


def normalize(path: str) -> str:
    """Canonical symbolic form: `~` and `${HOME}` become `$HOME`; `.`/`..`/double slashes are collapsed (unresolved parts kept)."""
    p = path
    if p == "~" or p.startswith("~/"):
        p = "$HOME" + p[1:]
    p = p.replace("${HOME}", "$HOME")
    if UNRES in p or ".." in p.split("/"):
        # don't normpath across markers / `..` (kept so it can be flagged); collapse `//` only OUTSIDE ⟦markers⟧,
        # whose text (e.g. an https:// URL) must stay as it was
        parts = re.split(r"(\u27e6[^\u27e7]*\u27e7)", p)
        return "".join(x if x.startswith("\u27e6") else re.sub(r"/{2,}", "/", x) for x in parts)
    return posixpath.normpath(p) if p else p


def expand(path: str, home: str) -> str:
    """Expanded display form: $HOME/~ -> the real home dir; $UNPIPE_TMP -> <scratch>. Other $VARs / ⟦markers⟧ stay symbolic."""
    p = normalize(path)
    if p == "$HOME" or p.startswith("$HOME/"):
        p = home.rstrip("/") + p[len("$HOME"):]
    if p == SCRATCH or p.startswith(SCRATCH + "/"):
        p = "<scratch>" + p[len(SCRATCH):]
    return p


def has_exec_bit(mode: str | None) -> bool:
    """Does a chmod/install mode (`755`, `0755`, `+x`, `u+x`, `a=rx`, `ug+rwx,o-x`) give anyone execute permission?"""
    if not mode:
        return False
    m = mode.strip()
    if re.fullmatch(r"0?[0-7]{3,4}", m):
        return any(int(d) & 1 for d in m[-3:])
    for clause in m.split(","):
        mm = re.fullmatch(r"[ugoa]*([+=-])([rwxXstugo]*)", clause.strip())
        if mm and mm.group(1) in "+=" and ("x" in mm.group(2) or "X" in mm.group(2) or "s" in mm.group(2)):
            return True
    return False


@dataclass
class PathUse:
    path: str                      # as the plan has it (symbolic, may contain ⟦markers⟧)
    expanded: str                  # $HOME/~ expanded, $UNPIPE_TMP -> <scratch>
    op: str                        # what is done (download, extract, copy, chmod, sed -i, ...)
    step: int                      # 1-based index of the plan action
    resolved: bool = True          # False when part of the path is an unresolved ⟦marker⟧
    known_prefix: str = ""         # for unresolved paths: the statically known leading part
    scratch: bool = False          # inside the scratch dir / tmp
    conditional: bool = False
    detail: str = ""


@dataclass
class NetUse:
    url: str
    step: int
    direction: str = "download"    # download | upload | script
    dest: str = ""                 # file it is saved to, "<pipe>" (stream to the next stage), "<captured>" or "" (unknown)
    insecure: bool = False
    detail: str = ""


@dataclass
class ExecInstall:
    path: str
    expanded: str
    step: int
    via: str                       # how it becomes executable (install -m755, chmod +x, extracted into bin dir, ...)
    certain: bool                  # False: only inferred from living in a bin dir (copy/extract keep the source's mode)
    directory: str = ""
    bin_dir: bool = False          # lives in a bin-style directory
    on_path: str = "no"            # yes | conventional | bin-named | unknown | no
    scratch: bool = False


@dataclass
class Sensitive:
    path: str
    expanded: str
    category: str                  # shell-rc | ssh | credentials | autostart | system | dotfile | privileged | unresolved-path | path-traversal
    why: str
    op: str
    step: int


@dataclass
class Inventory:
    reads: list = field(default_factory=list)
    writes: list = field(default_factory=list)          # new files (created/overwritten)
    modifies: list = field(default_factory=list)        # edited in place, appended to, chmod'd, keyrings imported into
    removes: list = field(default_factory=list)
    creates_dirs: list = field(default_factory=list)
    network_sources: list = field(default_factory=list)
    executables: list = field(default_factory=list)
    sensitive: list = field(default_factory=list)
    uploads: list = field(default_factory=list)          # data the script sends to remote hosts (subset of network_sources)
    home: str = ""

    def is_empty(self) -> bool:
        return not any((self.reads, self.writes, self.modifies, self.removes, self.creates_dirs, self.network_sources,
                        self.executables, self.sensitive))

    def to_dict(self) -> dict:
        d = {k: [asdict(x) for x in getattr(self, k)] for k in
             ("reads", "writes", "modifies", "removes", "creates_dirs", "network_sources", "executables", "sensitive", "uploads")}
        d["home"] = self.home
        return d


class _Builder:
    def __init__(self, home: str, path_env: str | None):
        self.inv = Inventory(home=home)
        self.home = home
        env = os.environ.get("PATH", "") if path_env is None else path_env
        self.env_dirs = {normalize(self._home_sym(d)) for d in env.split(":") if d}
        self.exec: dict[str, ExecInstall] = {}
        self.produced: dict[str, str] = {}      # normalized path -> op that created it
        self.extract_dirs: list[str] = []
        self.step = 0

    def _home_sym(self, d: str) -> str:
        h = self.home.rstrip("/")
        return "$HOME" + d[len(h):] if h and (d == h or d.startswith(h + "/")) else d

    # --- path helpers
    def use(self, path: str, op: str, a: A.Action, detail: str = "") -> PathUse | None:
        if not isinstance(path, str) or path in _NOT_A_PATH or _STREAM.match(path):
            return None
        n = normalize(path)
        resolved = UNRES not in n
        known = "" if resolved else n.split(UNRES, 1)[0]
        scratch = _under(n, SCRATCH) or _under(n, "/tmp") or _under(n, "/var/tmp")
        return PathUse(n, expand(n, self.home), op, self.step, resolved, known, scratch, a.conditional, detail)

    def _add(self, lst: list, path: str, op: str, a: A.Action, detail: str = "", sens: bool = False, produced: bool = False):
        u = self.use(path, op, a, detail)
        if u is None:
            return None
        lst.append(u)
        if sens:
            self.classify(u, a)
        if produced:
            self.produced[u.path] = op
        return u

    # --- sensitivity
    def classify(self, u: PathUse, a: A.Action) -> None:
        p = u.path
        hits = []
        if _RC.search(p):
            hits.append(("shell-rc", "shell startup file"))
        if _under(p, "$HOME/.ssh") or p.endswith("/authorized_keys"):
            hits.append(("ssh", "SSH configuration / keys"))
        if any(_under(p, c) for c in _CRED):
            hits.append(("credentials", "credential / token store"))
        if any(_under(p, c) for c in _AUTOSTART) or p.startswith(("/etc/cron", "/etc/anacrontab")) or p.endswith("/crontab"):
            hits.append(("autostart", "runs automatically (systemd / cron / autostart / launchd)"))
        if p.startswith("/etc/sudoers"):
            hits.append(("system", "sudo configuration"))
        elif any(_under(p, r) for r in _SYSTEM) and not any(_under(p, r) for r in _SYSTEM_OK) and p != "/dev/null":
            hits.append(("system", "system directory"))
        if re.fullmatch(r"\$HOME/\.[^/]+", p) and not _RC.search(p) and p not in ("$HOME/.local", "$HOME/.cache", "$HOME/.config"):
            hits.append(("dotfile", "dotfile in the home directory"))
        if ".." in p.split("/"):
            hits.append(("path-traversal", "path contains `..`"))
        if not u.resolved and (u.known_prefix in ("", "/") or not u.known_prefix.startswith(("/", "$"))):
            hits.append(("unresolved-path", "destination is not known"))
        if a.privileged and not u.scratch:
            hits.append(("privileged", "done with sudo/doas"))
        seen = set()
        for cat, why in hits:
            if cat not in seen:
                seen.add(cat)
                self.inv.sensitive.append(Sensitive(u.path, u.expanded, cat, why, u.op, u.step))

    # --- executables
    def bin_status(self, directory: str) -> tuple[bool, str]:
        d = normalize(directory)
        if UNRES in d:
            return False, "unknown"
        if d in _STD_BIN or _OPT_BIN.match(d):
            return True, "yes"
        if d in _USER_BIN:
            return True, ("yes" if d in self.env_dirs else "conventional")
        if d in self.env_dirs:
            return posixpath.basename(d) in ("bin", "sbin"), "yes"
        if posixpath.basename(d) in ("bin", "sbin"):
            return True, "bin-named"
        return False, "no"

    def mark_exec(self, path: str, via: str, a: A.Action, certain: bool):
        n = normalize(path)
        if n in _NOT_A_PATH or _STREAM.match(n):
            return
        cur = self.exec.get(n)
        if cur:
            if via not in cur.via:
                cur.via += ", " + via
            cur.certain = cur.certain or certain
            return
        d = posixpath.dirname(n.rstrip("/")) if "/" in n else ""
        in_bin, on_path = self.bin_status(d) if d else (False, "unknown")
        scratch = _under(n, SCRATCH) or _under(n, "/tmp") or _under(n, "/var/tmp")
        self.exec[n] = ExecInstall(n, expand(n, self.home), self.step, via, certain, d, in_bin, on_path, scratch)

    def into_dir(self, dest: str, src: str) -> str:
        """`cp a /dir/` (trailing slash) copies *into* the directory."""
        return dest + posixpath.basename(src.rstrip("/")) if dest.endswith("/") else dest

    # --- per-action mapping
    def run(self, plan: A.Plan) -> Inventory:
        for i, a in enumerate(plan.actions, 1):
            self.step = i
            fn = getattr(self, "_" + type(a).__name__, None)
            if fn is not None:
                fn(a)
        inv = self.inv
        inv.executables = sorted(self.exec.values(), key=lambda e: e.step)
        return inv

    def _MakeTemp(self, a): self._add(self.inv.creates_dirs, a.path, "scratch dir", a)

    def _MakeDir(self, a):
        self._add(self.inv.creates_dirs, a.path, "mkdir", a, f"mode {a.mode}" if a.mode else "", sens=True)

    def _PackageInstall(self, a):
        pass          # no file paths: the package manager decides (see the plan's action list)

    def _Download(self, a):
        pipe = a.dest in ("-",) or bool(_STREAM.match(a.dest or ""))
        dest = "<pipe>" if pipe else a.dest
        self.inv.network_sources.append(NetUse(a.url, self.step, "download", dest, a.insecure))
        if not pipe and a.dest != "<captured>":
            self._add(self.inv.writes, a.dest, "download", a, a.url, sens=True, produced=True)

    def _VerifyChecksum(self, a):
        self._add(self.inv.reads, a.path, "checksum", a)
        if a.checksum_file and a.checksum_file != "<stdin>":
            self._add(self.inv.reads, a.checksum_file, "checksum list", a)

    def _Extract(self, a):
        self._add(self.inv.reads, a.archive, f"extract ({a.format})", a)
        u = self._add(self.inv.writes, a.dest, f"extract ({a.format})", a, f"{len(a.members)} named member(s)" if a.members else "all members",
                      sens=True, produced=True)
        if u:
            self.extract_dirs.append(u.path)
            in_bin, _ = self.bin_status(u.path)
            if in_bin:
                names = [m for m in a.members if isinstance(m, str)] or ["*"]
                for m in names:
                    self.mark_exec(u.path.rstrip("/") + "/" + m, "extracted into a bin dir", a, certain=False)

    def _FileOp(self, a):
        op = a.op
        dest = self.into_dir(a.dest, a.src)
        if op == "symlink":
            self._add(self.inv.writes, dest, "symlink", a, f"-> {a.src}", sens=True, produced=True)
        else:
            self._add(self.inv.reads, a.src, op, a)
            self._add(self.inv.writes, dest, op, a, f"mode {a.mode}" if a.mode else "", sens=True, produced=True)
            if op == "move":
                self._add(self.inv.removes, a.src, "move (source)", a)
        n_src, n_dest = normalize(a.src), normalize(dest)
        in_bin, _ = self.bin_status(posixpath.dirname(n_dest))
        if has_exec_bit(a.mode):
            self.mark_exec(dest, f"{op} -m {a.mode}", a, certain=True)
        elif n_src in self.exec and op in ("copy", "move", "install"):
            self.mark_exec(dest, f"{op} of an executable", a, certain=True)
        elif in_bin and op != "install":
            self.mark_exec(dest, f"{op} into a bin dir", a, certain=False)
        elif in_bin:
            self.mark_exec(dest, "install into a bin dir (default mode 755)", a, certain=False)

    def _Decompress(self, a):
        self._add(self.inv.reads, a.src, f"decompress ({a.format})", a)
        self._add(self.inv.writes, a.dest, f"decompress ({a.format})", a, sens=True, produced=True)

    def _Dearmor(self, a):
        self._add(self.inv.reads, a.src, "gpg --dearmor", a)
        self._add(self.inv.writes, a.dest, "gpg --dearmor", a, sens=True, produced=True)

    def _GpgImport(self, a):
        self._add(self.inv.reads, a.path, "gpg import", a)
        for target in (a.keyring, a.homedir):
            if target:
                self._add(self.inv.modifies, target, "gpg import into", a, sens=True)

    def _GpgVerify(self, a):
        self._add(self.inv.reads, a.sig, "gpg verify (signature)", a)
        self._add(self.inv.reads, a.path, "gpg verify (data)", a)
        for target in (a.keyring, a.homedir):
            if target:
                self._add(self.inv.reads, target, "gpg verify (trusted keys)", a)

    def _Chmod(self, a):
        u = self._add(self.inv.modifies, a.path, f"chmod {a.mode}", a, "" if self._created(a.path) else "existing file/dir", sens=True)
        if u and has_exec_bit(a.mode):
            self.mark_exec(a.path, f"chmod {a.mode}", a, certain=True)

    def _created(self, path: str) -> bool:
        n = normalize(path)
        return n in self.produced or any(_under(n, d) for d in self.extract_dirs)

    def _Remove(self, a):
        self._add(self.inv.removes, a.path, "rm -r" if a.recursive else "rm", a, sens=True)

    def _WriteFile(self, a):
        if a.append:
            self._add(self.inv.modifies, a.path, "append", a, sens=True)
        else:
            self._add(self.inv.writes, a.path, "write", a, sens=True, produced=True)

    def _EditFile(self, a):
        self._add(self.inv.reads, a.path, "sed -i", a)
        self._add(self.inv.modifies, a.path, "sed -i", a, sens=True)
        if a.backup_suffix:
            self._add(self.inv.writes, a.path + a.backup_suffix, "sed -i backup", a, sens=True)

    def _FindApply(self, a):
        self._add(self.inv.reads, a.root, "find", a)
        if a.op == "chmod":
            self._add(self.inv.modifies, a.root, f"find -exec chmod {a.mode}", a, "everything matching under root", sens=True)
        else:
            self._add(self.inv.removes, a.root, "find -delete" if a.op == "remove" else "find -exec rm -rf",
                      a, "everything matching under root", sens=True)

    def _ShellRcEdit(self, a):
        u = self._add(self.inv.modifies, a.path, "append line", a, a.line.strip()[:80], sens=True)
        if u and not any(s.path == u.path and s.category == "shell-rc" for s in self.inv.sensitive):
            self.inv.sensitive.append(Sensitive(u.path, u.expanded, "shell-rc", "shell startup file", u.op, u.step))

    def _RunBinary(self, a):
        if a.argv:
            self._add(self.inv.reads, a.argv[0], "execute", a)

    def _NestedScript(self, a):
        if a.shell and not a.source:
            return
        src = a.source or ""
        if src.startswith(("http://", "https://")):
            self.inv.network_sources.append(NetUse(src, self.step, "script", "<shell>"))
        else:
            self._add(self.inv.reads, src, "run as script", a)

    def _Unknown(self, a):
        # curl data upload is refused as an Unknown with this reason; keep the destination visible
        if "sends data" in (a.reason or ""):
            m = re.search(r"https?://[^\s'\"]+", a.command or "")
            n = NetUse(m.group(0) if m else "<unknown host>", self.step, "upload", "", detail=" ".join((a.command or "").split())[:100])
            self.inv.network_sources.append(n)
            self.inv.uploads.append(n)
            # the local files being sent (`-T f`, `-d @f`, `-F k=@f`): record them as sensitive reads, e.g. ~/.ssh keys
            for m in re.finditer(r"(?:^|[\s=@])((?:~|\$HOME|\$\{HOME\}|/etc|/root)(?:/[^\s'\"]*)?)", a.command or ""):
                self._add(self.inv.reads, m.group(1), "uploaded", a, sens=True)


def build(plan: A.Plan, home: str | None = None, path_env: str | None = None) -> Inventory:
    """Plan -> Inventory. `home` is used only to show expanded paths; `path_env` is the PATH to compare bin dirs with."""
    home = os.environ.get("HOME", "") if home is None else home
    return _Builder(home or "~", path_env).run(plan)


# ----- rendering

_ON_PATH = {"yes": "on PATH", "conventional": "conventional bin dir (usually on PATH once your profile adds it)",
            "bin-named": "a bin dir, but not a known PATH dir", "unknown": "location not resolved", "no": "not a bin dir"}


def _show(u, full: bool) -> str:
    s = u.path
    if full and u.expanded != u.path:
        s += f"  ({u.expanded})"
    return s


def _group(lst: list) -> list:
    """Collapse repeats of the same path+op."""
    seen, out = set(), []
    for u in lst:
        k = (u.path, u.op)
        if k not in seen:
            seen.add(k)
            out.append(u)
    return out


def render_inventory(inv: Inventory, full: bool = False) -> str:
    """Compact (default plan output) or full (`--inventory`) text. Empty string when there is nothing to report."""
    if inv.is_empty():
        return ""
    out = ["", "Inventory (files and network)" + ("" if full else "   [--inventory for details]")]
    sections = (("reads", "reads"), ("writes", "creates/writes"), ("modifies", "modifies"), ("removes", "removes"), ("creates_dirs", "creates dirs"))
    if full:
        for attr, label in sections:
            items = _group(getattr(inv, attr))
            if not items:
                continue
            out.append(f"  {label}:")
            for u in items:
                tags = ("  [scratch]" if u.scratch else "") + ("  [partly unresolved]" if not u.resolved else "") + \
                       ("  [conditional]" if u.conditional else "")
                out.append(f"    {_show(u, True)}   <- {u.op}" + (f" ({u.detail})" if u.detail and attr != "reads" else "") + tags)
        if inv.network_sources:
            out.append("  network:")
            for n in inv.network_sources:
                arrow = {"download": "->", "upload": "<- uploads data (not performed; blocked)", "script": "runs as script:"}[n.direction]
                out.append(f"    {n.url}  {arrow} {n.dest}".rstrip() + ("  [TLS verification off]" if n.insecure else ""))
    else:
        counts = []
        for attr, label in sections:
            n = len({u.path for u in getattr(inv, attr) if not u.scratch})
            if n:
                counts.append(f"{label} {n}")
        scratch = len({u.path for attr, _ in sections for u in getattr(inv, attr) if u.scratch})
        if counts:
            out.append("  outside scratch: " + ", ".join(counts) + (f"  (+{scratch} scratch paths)" if scratch else ""))
        elif scratch:
            out.append(f"  only scratch paths ({scratch})")
        if inv.network_sources:
            hosts = sorted({re.sub(r"^\w+://([^/]+).*$", r"\1", n.url) for n in inv.network_sources})
            ups = f", {len(inv.uploads)} UPLOAD(S)" if inv.uploads else ""
            out.append(f"  network: {len(inv.network_sources)} request(s) to {', '.join(hosts[:4])}{'...' if len(hosts) > 4 else ''}{ups}")
    real_exec = [e for e in inv.executables if not e.scratch]
    if real_exec:
        out.append("  installed executables:")
        for e in real_exec:
            out.append(f"    {_show(e, full)}   {_ON_PATH.get(e.on_path, e.on_path)}; {e.via}" + ("" if e.certain else " (inferred)"))
    if inv.sensitive:
        out.append("  sensitive:")
        seen = set()
        for s in inv.sensitive:
            if (s.path, s.category) in seen:
                continue
            seen.add((s.path, s.category))
            out.append(f"    [{s.category}] {_show(s, full)}  ({s.op}: {s.why})")
    return "\n".join(out)
