"""Human-readable plan report."""

from __future__ import annotations

import sys
import unicodedata

from . import actions as A
from . import inventory, textscan

_COL = {A.LOW: "32", A.MEDIUM: "33", A.HIGH: "31", A.CRITICAL: "1;97;41"}


def _safe(s: str) -> str:
    """Never echo hidden/control characters from the analyzed script into the terminal: show them as <U+XXXX NAME>."""
    return "".join(textscan.escape_char(c) if (c not in "\n\t" and (unicodedata.category(c)[0] in "C" or unicodedata.category(c) in ("Zl", "Zp"))) else c
                   for c in s)


def _c(text: str, code: str, on: bool) -> str:
    return f"\033[{code}m{text}\033[0m" if on else text


def render(plan: A.Plan, color: bool | None = None, blockers: list | None = None, inventory_detail: bool = False) -> str:
    color = sys.stdout.isatty() if color is None else color
    blockers = plan.blockers() if blockers is None else blockers
    out = [f"unpipe plan for {plan.origin}",
           f"  host:    {plan.host}",
           f"  script:  sha256 {plan.sha256}",
           f"  risk:    {_c(plan.max_risk.upper(), _COL[plan.max_risk], color)}"
           f"   executable: {'yes' if not blockers else 'NO'}", ""]
    if any(isinstance(a, A.NestedScript) and a.shell for a in plan.actions):
        out += [_c("!!! CRITICAL: piped input can run arbitrary shell commands. Do not run it.", "1;97;41", color), ""]
    if any(isinstance(a, A.SuspiciousText) and a.risk == A.CRITICAL for a in plan.actions):
        out += [_c("!!! CRITICAL: the script text contains invisible, bidirectional or control characters. What you read here or in an", "1;97;41", color),
                _c("!!! editor is NOT necessarily what a shell would run (\"Trojan Source\"). Do not run it. Findings are listed below.", "1;97;41", color), ""]
    if plan.messages:
        out.append("The script tells the user:")
        out += [f"  | {_safe(m.splitlines()[0][:110])}" for m in plan.messages[:8]]
        out.append("")
    out.append("What it actually does on this machine:")
    if not plan.actions:
        out.append("  (nothing)")
    rows = []   # collapse identical consecutive-or-repeated steps: "(x5)"
    for a, description in A.grouped_descriptions(plan.actions):
        payload = a.payload if isinstance(a, A.NestedScript) else None
        source = a.obfuscated if isinstance(a, A.AssembledCommand) else None
        key = (a.risk, _safe(description), a.privileged, a.conditional, payload, source)
        for r in rows:
            if r[0] == key:
                r[2] += 1
                break
        else:
            rows.append([key, a, 1])
    for i, (key, a, n) in enumerate(rows, 1):
        tags = ("  [needs sudo]" if a.privileged else "") + ("  [conditional]" if a.conditional else "") + (f"  (x{n})" if n > 1 else "")
        if isinstance(a, A.AssembledCommand):
            tags = ""  # each expanded command has its own tags
        first, *detail = key[1].split("\n")
        label = a.risk.upper() if a.risk == A.CRITICAL else a.risk
        out.append(f"  {i:>2}. {_c(f'[{label}]', _COL[a.risk], color):<{9 + (9 if color else 0)}} {first}{tags}")
        out += [f"      {d.strip()}" if not d.startswith("      ") else d for d in detail]
        if isinstance(a, A.NestedScript) and a.shell and a.payload is not None:
            out.append("      Payload preview (untrusted):")
            for line in a.payload[:4096].split("\n"):
                out.append("      | " + _safe(line))
            if len(a.payload) > 4096:
                out.append("      ... preview truncated (full text in --json)")
            if a.findings:
                out.append("      Possible actions in the payload (static analysis):")
                for finding in a.findings:
                    for line in finding.split("\n"):
                        out.append("      | " + _safe(line[:512]))
    inv_text = inventory.render_inventory(inventory.build(plan), full=inventory_detail)
    if inv_text:
        out.append(_safe(inv_text))
    if plan.warnings:
        out += ["", "Warnings:"] + [f"  ! {_safe(w)}" for w in plan.warnings]
    if blockers:
        out += ["", "Cannot be executed automatically (review by hand):"]
        seen = set()
        for a in blockers:
            if isinstance(a, A.AssembledCommand):
                if a.kind not in seen:
                    out.append("  x obfuscated/assembled commands (see expanded commands above)")
                    seen.add(a.kind)
                continue
            line = f"  x {_safe(a.describe())}" + (" -- depends on a value that could not be resolved" if a.conditional else "")
            if line not in seen:
                seen.add(line)
                out.append(line)
    return "\n".join(out)
