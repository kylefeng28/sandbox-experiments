"""Differential check between parsers.

The dangerous failure for a tool like unpipe is not "can't parse" but "parses differently from bash". This compares:

* the *skeleton* of each successfully-parsed tree: every simple command (assignments, words, redirections) in order
  with its nesting path, so a disagreement about where one command ends and the next begins shows up; and
* shellcheck's verdict on whether the script is syntactically valid.

A parser that simply can't handle the script (bashlex on `case`, `[[ ]]`) is reported as a note, not a disagreement.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .. import shparse as S
from . import get, shellcheck


@dataclass
class Report:
    disagreements: list = field(default_factory=list)
    notes: list = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.disagreements


def skeleton(node, path: str = "") -> list:
    """Flatten an AST into [(path, description)] for every simple command, in source order."""
    out: list = []
    t = type(node)
    if t is S.Seq:
        for i, it in enumerate(node.items):
            out += skeleton(it, path)
    elif t is S.Simple:
        words = " ".join(S.render_word(w) for w in node.words)
        assigns = " ".join(f"{n}={S.render_word(w)}" for n, w in node.assigns)
        redirs = " ".join(f"{r.fd or ''}{r.op}{S.render_word(r.target) if r.target else (r.heredoc.delim if r.heredoc else '')}"
                          for r in node.redirs)
        out.append((path, f"{assigns} | {words} | {redirs}".strip()))
    elif t is S.Pipeline:
        for c in node.cmds:
            out += skeleton(c, path + ("!|" if node.negate else "|"))
    elif t is S.AndOr:
        out += skeleton(node.first, path + "&")
        for op, n in node.rest:
            out += skeleton(n, path + op)
    elif t is S.If:
        for cond, body in node.branches:
            out += skeleton(cond, path + "if?") + skeleton(body, path + "if:")
        if node.orelse is not None:
            out += skeleton(node.orelse, path + "else:")
    elif t is S.Loop:
        for part, tag in ((node.cond, "cond?"), (node.body, "body:")):
            if part is not None:
                out += skeleton(part, path + node.kind + tag)
    elif t is S.Group:
        out += skeleton(node.body, path + ("(" if node.subshell else "{"))
    elif t is S.FuncDef:
        out += skeleton(node.body, path + f"fn:{node.name}:")
    elif t is S.Case:
        for pats, body in node.clauses:
            out += skeleton(body, path + "case:")
    return out


def cross_check(src: str, primary: str = "builtin", others: list | None = None, use_shellcheck: bool = True) -> Report:
    rep = Report()
    try:
        base = get(primary).parse(src)
        base_sk = skeleton(base)
        base_err = None
    except S.ParseError as e:
        base_sk, base_err = None, str(e)

    for name in (others if others is not None else [n for n in ("builtin", "bashlex") if n != primary]):
        try:
            backend = get(name)
        except ValueError as e:
            rep.notes.append(str(e))
            continue
        try:
            sk = skeleton(backend.parse(src))
        except S.ParseError as e:
            rep.notes.append(f"{name}: could not parse ({e}); no comparison made")
            continue
        if base_sk is None:
            rep.disagreements.append(f"{primary} rejected the script ({base_err}) but {name} parsed it")
            continue
        if sk != base_sk:
            diff = next((i for i, (a, b) in enumerate(zip(base_sk, sk)) if a != b), min(len(base_sk), len(sk)))
            a = base_sk[diff] if diff < len(base_sk) else "<end>"
            b = sk[diff] if diff < len(sk) else "<end>"
            rep.disagreements.append(f"{primary} and {name} parse the script differently at command #{diff + 1}: {a} vs {b}")
        else:
            rep.notes.append(f"{name}: agrees with {primary} on all {len(sk)} commands")

    if use_shellcheck:
        if not shellcheck.available():
            rep.notes.append("shellcheck: not installed; syntax cross-check skipped")
        else:
            try:
                errs = [f for f in shellcheck.lint(src) if f.is_syntax_error]
            except (RuntimeError, OSError, ValueError) as e:
                rep.notes.append(f"shellcheck: {e}")
            else:
                if errs and base_sk is not None:
                    f = errs[0]
                    rep.disagreements.append(f"shellcheck reports a syntax error (SC{f.code}, line {f.line}: {f.message}) "
                                             f"in a script {primary} accepted")
                elif not errs and base_sk is None:
                    rep.disagreements.append(f"{primary} rejected the script ({base_err}) but shellcheck found no syntax error")
                else:
                    rep.notes.append("shellcheck: agrees on syntax validity")
    return rep
