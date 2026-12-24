"""Summarize what changed between two analyses of the same source (the version you last ran vs. the one in front of you).

The comparison is of *parsed plans*, not of text: the old script is re-analyzed with the current host and tool, so the
two plans are directly comparable even if unpipe itself has improved since the old run.
"""

from __future__ import annotations

import difflib
import hashlib
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

from . import actions as A

_RISK = A.RISK_ORDER


@dataclass
class Summary:
    old_risk: str
    new_risk: str
    old_executable: bool
    new_executable: bool
    added: list = field(default_factory=list)          # step descriptions only in the new plan
    removed: list = field(default_factory=list)        # step descriptions only in the old plan
    changed: list = field(default_factory=list)        # (old, new) pairs that are the same step with different details
    warnings_added: list = field(default_factory=list)
    warnings_removed: list = field(default_factory=list)
    old_steps: int = 0
    new_steps: int = 0
    text_added: int = 0
    text_removed: int = 0
    hosts_added: list = field(default_factory=list)    # download hosts that are new
    hosts_removed: list = field(default_factory=list)
    old_verifications: int = 0                         # checksum / signature checks
    new_verifications: int = 0

    @property
    def plan_unchanged(self) -> bool:
        return not (self.added or self.removed or self.changed or self.warnings_added or self.warnings_removed
                    or self.old_risk != self.new_risk or self.old_executable != self.new_executable)

    @property
    def risk_increased(self) -> bool:
        return _RISK.get(self.new_risk, 0) > _RISK.get(self.old_risk, 0)

    @property
    def verification_weakened(self) -> bool:
        return self.new_verifications < self.old_verifications

    def to_dict(self) -> dict:
        d = dict(self.__dict__)
        d["plan_unchanged"] = self.plan_unchanged
        d["verification_weakened"] = self.verification_weakened
        return d


_VERIFY_KINDS = ("verify-checksum", "gpg-verify")


def steps(plan: A.Plan) -> list:
    """One normalized entry per action (details on following lines), tagged so newly-unresolved steps show up."""
    out = []
    for a in plan.actions:
        first, *rest = a.describe().split("\n")
        if isinstance(a, A.NestedScript) and a.payload is not None:
            rest.append("payload sha256 " + hashlib.sha256(a.payload.encode()).hexdigest())
        tags = ("  [conditional]" if a.conditional else "") + ("  [needs sudo]" if a.privileged else "")
        out.append("\n".join([first.strip() + tags] + [r.strip() for r in rest]))
    return out


def hosts(plan: A.Plan) -> set:
    out = set()
    for a in plan.actions:
        if a.kind == "download" and a.url:
            netloc = urlparse(a.url).netloc
            out.add(netloc or a.url.split("/")[0])
    return out


_TOKEN = re.compile(r"([/\s]+)")


def inline_diff(old: str, new: str) -> str:
    """git-style word diff of two one-line strings: `https://[old.host -> new.host]/x`."""
    a, b = _TOKEN.split(old), _TOKEN.split(new)
    out = []
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag == "equal":
            out.append("".join(a[i1:i2]))
        else:
            out.append(f"[{''.join(a[i1:i2])} -> {''.join(b[j1:j2])}]")
    return "".join(out)


def _pair(removed: list, added: list) -> tuple:
    """Match removed/added steps that are the same step with edited details."""
    pairs, used = [], set()
    for old in removed:
        verb = old.split(" ", 1)[0]
        best, best_r = None, 0.0
        for j, new in enumerate(added):
            if j in used or new.split(" ", 1)[0] != verb:
                continue
            r = difflib.SequenceMatcher(None, old.split("\n")[0], new.split("\n")[0], autojunk=False).ratio()
            if r > best_r:
                best, best_r = j, r
        if best is not None and best_r >= 0.6:
            used.add(best)
            pairs.append((old, added[best]))
    paired_old = {o for o, _ in pairs}
    return pairs, [r for r in removed if r not in paired_old], [x for j, x in enumerate(added) if j not in used]


def summarize(old_plan: A.Plan, new_plan: A.Plan, old_text: str = "", new_text: str = "") -> Summary:
    old_s, new_s = steps(old_plan), steps(new_plan)
    sm = Summary(old_plan.max_risk, new_plan.max_risk, not old_plan.blockers(), not new_plan.blockers(),
                 old_steps=len(old_s), new_steps=len(new_s))
    removed, added = [], []
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, old_s, new_s, autojunk=False).get_opcodes():
        if tag in ("replace", "delete"):
            removed += old_s[i1:i2]
        if tag in ("replace", "insert"):
            added += new_s[j1:j2]
    sm.changed, sm.removed, sm.added = _pair(removed, added)
    wr, wa = [w for w in old_plan.warnings if w not in new_plan.warnings], [w for w in new_plan.warnings if w not in old_plan.warnings]
    wpairs, sm.warnings_removed, sm.warnings_added = _pair(wr, wa)
    sm.changed += wpairs
    sm.text_added, sm.text_removed = text_stats(old_text, new_text)
    oh, nh = hosts(old_plan), hosts(new_plan)
    sm.hosts_added, sm.hosts_removed = sorted(nh - oh), sorted(oh - nh)
    sm.old_verifications = sum(a.kind in _VERIFY_KINDS for a in old_plan.actions)
    sm.new_verifications = sum(a.kind in _VERIFY_KINDS for a in new_plan.actions)
    return sm


def text_stats(old: str, new: str) -> tuple:
    add = rem = 0
    for line in difflib.unified_diff(old.splitlines(), new.splitlines(), lineterm="", n=0):
        if line.startswith("+") and not line.startswith("+++"):
            add += 1
        elif line.startswith("-") and not line.startswith("---"):
            rem += 1
    return add, rem


def unified(old_text: str, new_text: str, old_label: str, new_label: str) -> str:
    return "\n".join(difflib.unified_diff(old_text.splitlines(), new_text.splitlines(), old_label, new_label, lineterm="", n=3))


def _block(prefix: str, text: str, indent: str = "    ") -> list:
    first, *rest = text.split("\n")
    return [f"{indent}{prefix} {first}"] + [f"{indent}  {r}" for r in rest]


def render_summary(sm: Summary, limit: int = 30) -> str:
    out = []
    if sm.old_risk != sm.new_risk:
        out.append(f"  risk:          {sm.old_risk.upper()} -> {sm.new_risk.upper()}" + ("   (HIGHER)" if sm.risk_increased else ""))
    else:
        out.append(f"  risk:          {sm.new_risk.upper()} (unchanged)")
    if sm.old_executable != sm.new_executable:
        out.append(f"  executable:    {'yes' if sm.old_executable else 'NO'} -> {'yes' if sm.new_executable else 'NO'}")
    out.append(f"  verification:  {sm.old_verifications} -> {sm.new_verifications} checksum/signature checks"
               + ("   (FEWER CHECKS THAN BEFORE)" if sm.verification_weakened else ""))
    if sm.hosts_added or sm.hosts_removed:
        out.append("  download hosts:" + "".join(f" +{h}" for h in sm.hosts_added) + "".join(f" -{h}" for h in sm.hosts_removed))
    out.append(f"  steps:         {sm.old_steps} -> {sm.new_steps}")
    out.append(f"  script text:   +{sm.text_added} -{sm.text_removed} lines")
    if sm.plan_unchanged:
        out.append("  what it does is unchanged: the edits don't alter any parsed step (comments, wording, or logic that")
        out.append("  resolves the same way on this machine)")
        return "\n".join(out)
    sections = (("steps changed (same step, different details)", [inline_diff(o, n) for o, n in sm.changed if o.split("\n")[0] != n.split("\n")[0]], "~"),
                ("steps removed", sm.removed, "-"), ("steps added", sm.added, "+"),
                ("warnings removed", sm.warnings_removed, "-"), ("warnings added", sm.warnings_added, "+"))
    # details-only changes (e.g. a verification's source) are shown through their full lines
    detail_only = [n for o, n in sm.changed if o.split("\n")[0] == n.split("\n")[0]]
    for label, items, mark in sections:
        if items:
            out.append(f"  {label}:")
            for item in items[:limit]:
                out += _block(mark, item[:400] if mark != "~" else item)
            if len(items) > limit:
                out.append(f"    ... and {len(items) - limit} more")
    if detail_only:
        out.append("  steps whose details changed:")
        for item in detail_only[:limit]:
            out += _block("~", item)
    return "\n".join(out)
