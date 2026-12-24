"""Intermediate actions recorded by the analyzer."""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass, field

from .textscan import escape_char

LOW, MEDIUM, HIGH, CRITICAL = "low", "medium", "high", "critical"
RISK_ORDER = {LOW: 0, MEDIUM: 1, HIGH: 2, CRITICAL: 3}     # CRITICAL: never executable, always a blocker


@dataclass
class Action:
    kind = "action"
    risk = LOW
    executable = True
    conditional: bool = field(default=False, kw_only=True)
    privileged: bool = field(default=False, kw_only=True)

    def describe(self) -> str:
        raise NotImplementedError

    def to_dict(self) -> dict:
        d = asdict(self)
        d.update(kind=self.kind, risk=self.risk, executable=self.executable, description=self.describe())
        return d


@dataclass
class MakeTemp(Action):
    kind = "make-temp"
    path: str = ""

    def describe(self):
        return f"create scratch directory {self.path}"


@dataclass
class PackageInstall(Action):
    kind = "package-install"
    risk = MEDIUM
    manager: str = ""
    packages: list = field(default_factory=list)
    update_only: bool = False

    def describe(self):
        if self.update_only:
            return f"refresh {self.manager} package index"
        return f"install via {self.manager}: {' '.join(self.packages)}"


@dataclass
class Download(Action):
    kind = "download"
    risk = MEDIUM
    url: str = ""
    dest: str = ""
    insecure: bool = False

    def describe(self):
        return f"download {self.url} -> {self.dest}"


@dataclass
class VerifyChecksum(Action):
    kind = "verify-checksum"
    path: str = ""
    expected: str | None = None          # the exact sha256 (hex) when known, or a ⟦marker⟧ when it is a runtime value
    checksum_file: str | None = None
    expected_from: str | None = None     # where an unresolved expected value comes from (variable / URL / manifest)
    path_from: str | None = None         # where the file being checked came from (URL)

    def describe(self):
        if self.expected:
            head = f"verify sha256 of {self.path}"
        elif self.checksum_file == "<stdin>":
            head = f"verify sha256 of files in {self.path} against checksums read from stdin"
        else:
            head = f"verify sha256 of files listed in {self.checksum_file}"
        lines = [head]
        if self.expected:
            lines.append(f"expected sha256: {self.expected}" if "\u27e6" not in self.expected
                         else f"expected sha256: {self.expected}  (runtime value)")
        if self.expected_from:
            lines.append(f"expected value comes from: {self.expected_from}")
        if self.path_from:
            lines.append(f"{'file' if self.expected else 'checksum file'} comes from: {self.path_from}")
        return "\n      ".join(lines)


@dataclass
class Extract(Action):
    kind = "extract"
    archive: str = ""
    dest: str = ""
    format: str = "tar"
    strip_components: int = 0
    members: list = field(default_factory=list)

    def describe(self):
        s = f"extract {self.archive} into {self.dest}"
        return s + (f" (strip {self.strip_components})" if self.strip_components else "")


@dataclass
class MakeDir(Action):
    kind = "mkdir"
    path: str = ""
    mode: str | None = None

    def describe(self):
        return f"mkdir -p {self.path}" + (f" (mode {self.mode})" if self.mode else "")


@dataclass
class FileOp(Action):
    kind = "file-op"
    op: str = "copy"
    src: str = ""
    dest: str = ""
    mode: str | None = None

    def describe(self):
        m = f" (mode {self.mode})" if self.mode else ""
        return f"{self.op} {self.src} -> {self.dest}{m}"


@dataclass
class Decompress(Action):
    """Single-file decompression (zstd/gzip/xz/bz2), e.g. the left half of `zstd -dc x | tar -x`."""
    kind = "decompress"
    src: str = ""
    dest: str = ""
    format: str = "zstd"

    def describe(self):
        return f"decompress ({self.format}) {self.src} -> {self.dest}"


@dataclass
class Dearmor(Action):
    """`gpg --dearmor`: ASCII-armored key -> binary keyring file (done natively, gpg not needed)."""
    kind = "dearmor-key"
    risk = MEDIUM
    src: str = ""
    dest: str = ""

    def describe(self):
        return f"convert PGP key {self.src} into keyring {self.dest}"


@dataclass
class GpgImport(Action):
    kind = "gpg-import"
    risk = MEDIUM
    path: str = ""
    homedir: str | None = None
    keyring: str | None = None
    key_from: str | None = None
    fingerprints: list = field(default_factory=list)    # known statically when the key is a literal in the script

    def describe(self):
        where = self.keyring or self.homedir or "default keyring"
        lines = [f"import PGP key {self.path} into {where}"]
        if self.key_from:
            lines.append(f"key comes from: {self.key_from}")
        if self.fingerprints:
            lines.append("key fingerprint: " + ", ".join(self.fingerprints))
        return "\n      ".join(lines)


@dataclass
class GpgVerify(Action):
    """Signature check. Assumed to succeed; the executor aborts the whole run if it doesn't."""
    kind = "gpg-verify"
    sig: str = ""
    path: str = ""
    homedir: str | None = None
    keyring: str | None = None
    sig_from: str | None = None
    data_from: str | None = None
    key_from: str | None = None
    fingerprints: list = field(default_factory=list)    # fingerprints of the key it will be checked against, if known

    def describe(self):
        lines = [f"verify PGP signature {self.sig} of {self.path}"]
        for label, src in (("signature", self.sig_from), ("signed file", self.data_from), ("trusted key", self.key_from)):
            if src:
                lines.append(f"{label} comes from: {src}")
        if self.fingerprints:
            lines.append("trusted key fingerprint: " + ", ".join(self.fingerprints))
        return "\n      ".join(lines)


@dataclass
class Chmod(Action):
    kind = "chmod"
    path: str = ""
    mode: str = "755"

    def describe(self):
        return f"chmod {self.mode} {self.path}"


@dataclass
class Remove(Action):
    kind = "remove"
    path: str = ""
    recursive: bool = False

    def describe(self):
        return f"remove {self.path}"


@dataclass
class WriteFile(Action):
    kind = "write-file"
    risk = MEDIUM
    path: str = ""
    content: str = ""
    append: bool = False

    def describe(self):
        return f"{'append to' if self.append else 'write'} {self.path}: {self.content.strip()[:80]!r}"


@dataclass
class EditFile(Action):
    """`sed -i`: the edit is applied natively by unpipe's own sed engine."""
    kind = "edit-file"
    risk = MEDIUM
    path: str = ""
    script: str = ""
    extended: bool = False
    quiet: bool = False
    backup_suffix: str | None = None

    def describe(self):
        return f"edit {self.path} (sed {self.script.strip()[:70]!r})"


@dataclass
class FindApply(Action):
    """`find ROOT <filters> -delete | -exec rm -rf {} + | -exec chmod MODE {} +`."""
    kind = "find-apply"
    risk = MEDIUM
    op: str = "remove"          # remove (files + empty dirs, like -delete) | remove-tree (rm -rf) | chmod
    root: str = ""
    name: str | None = None
    iname: str | None = None
    type: str | None = None     # f | d | l
    mindepth: int = 0
    maxdepth: int | None = None
    older_days: int | None = None
    mode: str | None = None

    def describe(self):
        f = [f"name={self.name}" if self.name else "", f"iname={self.iname}" if self.iname else "",
             f"type={self.type}" if self.type else "", f"depth>={self.mindepth}" if self.mindepth else "",
             f"depth<={self.maxdepth}" if self.maxdepth is not None else "",
             f"older than {self.older_days}d" if self.older_days is not None else ""]
        what = {"remove": "delete", "remove-tree": "delete recursively", "chmod": f"chmod {self.mode}"}[self.op]
        return f"{what} everything under {self.root} matching [{', '.join(x for x in f if x) or 'all'}]"


@dataclass
class ShellRcEdit(Action):
    kind = "shell-rc-edit"
    risk = MEDIUM
    path: str = ""
    line: str = ""

    def describe(self):
        return f"add to {self.path}: {self.line.strip()}"


@dataclass
class RunBinary(Action):
    kind = "run-binary"
    risk = HIGH
    executable = False
    argv: list = field(default_factory=list)

    def describe(self):
        return "execute " + " ".join(self.argv)


@dataclass
class AssembledCommand(Action):
    kind = "assembled-command"
    risk = CRITICAL
    executable = False
    obfuscated: str = ""
    deobfuscated: str = ""

    @staticmethod
    def _line(value):
        visible = "".join(ch if ch.isprintable() else escape_char(ch) for ch in value[:4096])
        return visible + (" ... (full text in --json)" if len(value) > 4096 else "")

    def describe(self):
        return self._header() + f"\n      deobfuscated: {self._line(self.deobfuscated)}"

    def _header(self):
        return f"found obfuscated/assembled command:\n      obfuscated: {self._line(self.obfuscated)}"

    def describe_group(self, commands):
        lines = [self._header()]
        counts = Counter((a.deobfuscated, a.privileged, a.conditional) for a in commands)
        for (command, privileged, conditional), count in counts.items():
            tags = ("  [needs sudo]" if privileged else "") + ("  [conditional]" if conditional else "")
            repeat = f"  (x{count})" if count > 1 else ""
            lines.append(f"      deobfuscated: {self._line(command)}{tags}{repeat}")
        return "\n".join(lines)


def grouped_descriptions(actions):
    """Display each original source once, leaving individual actions intact for execution and JSON."""
    groups = {}
    for a in actions:
        if isinstance(a, AssembledCommand):
            groups.setdefault(a.obfuscated, []).append(a)
    for a in actions:
        if isinstance(a, AssembledCommand):
            group = groups.pop(a.obfuscated, None)
            if group:
                yield a, a.describe_group(group)
        else:
            yield a, a.describe()


@dataclass
class NestedScript(Action):
    kind = "nested-script"
    risk = HIGH
    executable = False
    source: str = ""
    shell: str = ""
    payload: str | None = None
    partial: bool = False
    findings: list[str] = field(default_factory=list)

    def describe(self):
        if self.shell:
            origin = f" from {self.source}" if self.source else ""
            status = "unknown" if self.payload is None else "partial" if self.partial else "decoded"
            return f"pipes {status} payload{origin} into {self.shell}"
        return f"runs another script: {self.source}"


@dataclass
class Unknown(Action):
    kind = "unknown"
    risk = HIGH
    executable = False
    command: str = ""
    reason: str = ""

    def describe(self):
        cmd = " ".join(self.command.split())
        cmd = cmd if len(cmd) <= 100 else cmd[:97] + "..."
        return f"unrecognized command: {cmd}" + (f" ({self.reason})" if self.reason else "")


@dataclass
class SuspiciousText(Action):
    """Characters in the raw script text that make what you read differ from what runs (see textscan.py).
    critical => BIDI/zero-width/control characters: never executable."""
    kind = "suspicious-text"
    risk: str = HIGH
    executable: bool = False
    findings: list = field(default_factory=list)       # textscan.Finding.to_dict() entries
    def describe(self):
        n = len(self.findings)
        sev = self.risk.upper()
        head = f"{sev}: {n} suspicious character{'s' if n != 1 else ''} in the script text"
        rows = [f"{f['line']}:{f['col']} {f['codepoint']} {f['name']} ({f['reason']}; in {f['context']})\n      | {f['excerpt']}"
                for f in self.findings[:6]]
        more = [f"... and {n - 6} more"] if n > 6 else []
        return "\n      ".join([head, *rows, *more])


@dataclass
class Plan:
    origin: str
    sha256: str = ""
    host: str = ""
    actions: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    messages: list = field(default_factory=list)

    @property
    def max_risk(self) -> str:
        return max((a.risk for a in self.actions), key=RISK_ORDER.get, default=LOW)

    @property
    def executable(self) -> bool:
        return all(a.executable and not a.conditional for a in self.actions)

    def blockers(self) -> list:
        return [a for a in self.actions if not a.executable or a.conditional]

    def to_dict(self) -> dict:
        return {"origin": self.origin, "sha256": self.sha256, "host": self.host,
                "max_risk": self.max_risk, "executable": self.executable,
                "warnings": self.warnings, "messages": self.messages,
                "actions": [a.to_dict() for a in self.actions]}
