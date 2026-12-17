"""Human-readable plan report."""

from __future__ import annotations

import sys

from . import actions as A

_COL = {A.LOW: "32", A.MEDIUM: "33", A.HIGH: "31"}


def _c(text: str, code: str, on: bool) -> str:
    return f"\033[{code}m{text}\033[0m" if on else text


def render(plan: A.Plan, color: bool | None = None, blockers: list | None = None) -> str:
    color = sys.stdout.isatty() if color is None else color
    blockers = plan.blockers() if blockers is None else blockers
    out = [f"unpipe plan for {plan.origin}",
           f"  host:    {plan.host}",
           f"  script:  sha256 {plan.sha256}",
           f"  risk:    {_c(plan.max_risk.upper(), _COL[plan.max_risk], color)}"
           f"   executable: {'yes' if not blockers else 'NO'}", ""]
    if plan.messages:
        out.append("The script tells the user:")
        out += [f"  | {m.splitlines()[0][:110]}" for m in plan.messages[:8]]
        out.append("")
    out.append("What it actually does on this machine:")
    if not plan.actions:
        out.append("  (nothing)")
    rows = []   # collapse identical consecutive-or-repeated steps: "(x5)"
    for a in plan.actions:
        key = (a.risk, a.describe(), a.privileged, a.conditional)
        for r in rows:
            if r[0] == key:
                r[2] += 1
                break
        else:
            rows.append([key, a, 1])
    for i, (key, a, n) in enumerate(rows, 1):
        tags = ("  [needs sudo]" if a.privileged else "") + ("  [conditional]" if a.conditional else "") + (f"  (x{n})" if n > 1 else "")
        first, *detail = a.describe().split("\n")        # multi-line steps (verification) keep their tags on line 1
        out.append(f"  {i:>2}. {_c(f'[{a.risk}]', _COL[a.risk], color):<{9 + (9 if color else 0)}} {first}{tags}")
        out += [f"      {d.strip()}" if not d.startswith("      ") else d for d in detail]
    if plan.warnings:
        out += ["", "Warnings:"] + [f"  ! {w}" for w in plan.warnings]
    if blockers:
        out += ["", "Cannot be executed automatically (review by hand):"]
        seen = set()
        for a in blockers:
            line = f"  x {a.describe()}" + (" -- depends on a value that could not be resolved" if a.conditional else "")
            if line not in seen:
                seen.add(line)
                out.append(line)
    return "\n".join(out)
