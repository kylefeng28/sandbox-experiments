"""Per-source history of the scripts unpipe has seen and run.

For every source (a URL, an absolute file path, or an explicit `--as ID`) we keep each distinct version of the script
(keyed by its sha256) with when it was first/last seen and when it was run. The script text is stored as *data* (never
executed) so a later run can show what changed. Layout:

    <state dir>/<sha256(source)[:16]>/history.json        metadata for every version
    <state dir>/<sha256(source)[:16]>/<script sha256>.sh   the script text of each version

State dir: $UNPIPE_STATE_DIR, else $XDG_STATE_HOME/unpipe, else ~/.local/state/unpipe.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import tempfile
from dataclasses import dataclass, field

MAX_VERSIONS = 100
SCHEMA = 1


def state_dir() -> str:
    explicit = os.environ.get("UNPIPE_STATE_DIR")
    if explicit:
        return explicit
    base = os.environ.get("XDG_STATE_HOME") or os.path.join(os.path.expanduser("~"), ".local", "state")
    return os.path.join(base, "unpipe")


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def short_date(iso: str | None) -> str:
    return iso[:10] if iso else "never"


def identity(spec: str, origin: str) -> str | None:
    """Stable name for a script's source. None = nothing stable to key on (stdin)."""
    if origin in ("", "<stdin>"):
        return None
    if os.path.isfile(origin):
        return os.path.abspath(origin)
    return origin


@dataclass
class Version:
    sha256: str
    first_seen: str
    last_seen: str
    args: list = field(default_factory=list)
    risk: str = ""
    blockers: int = 0
    runs: list = field(default_factory=list)        # [{"at": iso, "status": "ok"|"failed"}]

    @property
    def last_ok_run(self) -> str | None:
        ok = [r["at"] for r in self.runs if r.get("status") == "ok"]
        return max(ok) if ok else None

    def to_dict(self) -> dict:
        return dict(self.__dict__)


class History:
    def __init__(self, root: str | None = None):
        self.root = root or state_dir()

    # -- paths --
    def _dir(self, source: str) -> str:
        return os.path.join(self.root, hashlib.sha256(source.encode()).hexdigest()[:16])

    def _meta_path(self, source: str) -> str:
        return os.path.join(self._dir(source), "history.json")

    def script_path(self, source: str, sha: str) -> str:
        return os.path.join(self._dir(source), f"{sha}.sh")

    # -- io --
    def versions(self, source: str) -> list:
        try:
            with open(self._meta_path(source), encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            return []
        if data.get("source") != source:        # hash-prefix collision or tampering: ignore rather than mix histories
            return []
        out = []
        for v in data.get("versions", []):
            try:
                out.append(Version(**{k: v[k] for k in Version.__dataclass_fields__ if k in v}))
            except (TypeError, KeyError):
                continue
        return out

    def _save(self, source: str, versions: list):
        d = self._dir(source)
        os.makedirs(d, mode=0o700, exist_ok=True)
        os.chmod(self.root, 0o700) if os.path.isdir(self.root) else None
        fd, tmp = tempfile.mkstemp(dir=d, prefix=".history-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump({"schema": SCHEMA, "source": source, "versions": [v.to_dict() for v in versions]}, f, indent=1)
            os.replace(tmp, self._meta_path(source))
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def text(self, source: str, sha: str) -> str | None:
        try:
            with open(self.script_path(source, sha), encoding="utf-8", errors="replace") as f:
                return f.read()
        except OSError:
            return None

    # -- recording --
    def record_seen(self, source: str, text: str, sha: str, args: list, risk: str, blockers: int,
                    when: str | None = None) -> tuple:
        """Remember this script. Returns (baseline, current, is_new). baseline is the version to compare against: the last
        version that was successfully run (which may be the current one: nothing changed), else the most recently seen
        *other* version, else None."""
        when = when or now()
        versions = self.versions(source)
        cur = next((v for v in versions if v.sha256 == sha), None)
        is_new = cur is None
        if cur is None:
            cur = Version(sha256=sha, first_seen=when, last_seen=when, args=list(args), risk=risk, blockers=blockers)
            versions.append(cur)
        cur.last_seen, cur.risk, cur.blockers = when, risk, blockers
        others = [v for v in versions if v.sha256 != sha]
        ran = [v for v in versions if v.last_ok_run]            # may include the current version itself ("unchanged")
        baseline = max(ran, key=lambda v: v.last_ok_run) if ran else (max(others, key=lambda v: v.last_seen) if others else None)
        if is_new:
            os.makedirs(self._dir(source), mode=0o700, exist_ok=True)
            with open(self.script_path(source, sha), "w", encoding="utf-8") as f:
                f.write(text)
        for old in sorted(versions, key=lambda v: v.last_seen)[: max(0, len(versions) - MAX_VERSIONS)]:
            versions.remove(old)
            try:
                os.unlink(self.script_path(source, old.sha256))
            except OSError:
                pass
        self._save(source, versions)
        return baseline, cur, is_new

    def record_run(self, source: str, sha: str, status: str, when: str | None = None):
        versions = self.versions(source)
        for v in versions:
            if v.sha256 == sha:
                v.runs.append({"at": when or now(), "status": status})
        self._save(source, versions)
