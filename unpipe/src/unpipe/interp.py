"""Abstract interpreter: resolve probes and record side effects as actions."""

from __future__ import annotations

import fnmatch
import glob
import hashlib
import os
import posixpath
import re

from . import actions as A
from . import commands as C
from . import construction as build
from . import textscan
from .commands import posixtext
from .hostinfo import HostInfo
from .shparse import (AndOr, Arith, ArrayLit, Case, CmdSub, Simple, FuncDef, Group, If, Lexer, Lit, Loop,
                      ParseError, Pipeline, Seq, Unk, Var, render_word)
from .parsing import parse
from .state import LATE_VARS, MISSING, UNRES, Cmd, Construction, Res, State, Stream

MAX_STEPS = 20000
MAX_MESSAGES = 30


class Exit(Exception):
    pass


class Return(Exception):
    def __init__(self, rc=0):
        self.rc = rc


class Break(Exception):
    pass


class Continue(Exception):
    pass


# Read-only utilities whose output we can't know but which cannot change the system.
SAFE_UNRESOLVED = {"date", "hostname", "nproc", "locale", "lsb_release", "sw_vers", "sysctl",
                   "readlink", "realpath", "sort", "uniq", "wc",
                   "ls", "stat", "df", "du", "file", "ps", "tty", "od", "xxd", "jq",
                   "printenv", "expr", "seq", "free", "lscpu", "groups", "getent", "uptime", "logname",
                   "dirname", "basename", "id", "uname", "arch", "whoami", "compgen"}
NOOP = {"set", "shopt", "umask", "ulimit", "wait", "hash", "clear", "stty", "tput", "sleep", "alias",
        "unalias", "sync", "disown", "bind", "complete"}
SHELLS = {"sh", "bash", "zsh", "dash", "ash", "ksh", "fish"}
INTERPRETERS = {"python", "python3", "perl", "ruby", "node", "php", "lua"}


def word_lit_first(words) -> str | None:
    w = words[0] if words else None
    return w[0].text if w and len(w) == 1 and isinstance(w[0], Lit) else None


def _strip_prefix(v: str, pat: str, longest: bool) -> str:
    for i in (range(len(v), -1, -1) if longest else range(len(v) + 1)):
        if fnmatch.fnmatchcase(v[:i], pat):
            return v[i:]
    return v


def _strip_suffix(v: str, pat: str, longest: bool) -> str:
    for i in (range(len(v) + 1) if longest else range(len(v), -1, -1)):
        if fnmatch.fnmatchcase(v[i:], pat):
            return v[:i]
    return v


def _tri_and(vals):
    if any(v is False for v in vals):
        return False
    return None if any(v is None for v in vals) else True


def _tri_or(vals):
    if any(v is True for v in vals):
        return True
    return None if any(v is None for v in vals) else False


class Interp:
    def __init__(self, host: HostInfo, origin: str = "<stdin>", args: list | None = None):
        self.host = host
        self.inspect_payloads = True
        self.assignment_source = ""
        self.plan = A.Plan(origin=origin, host=f"{host.os}/{host.arch} distro={host.distro} pkg={host.pkg_manager}")
        self.st = State(host=host, plan=self.plan, args=list(args or []))
        self.st.dispatch = self.dispatch
        self.cap_rc: int | None = 0
        self.builtins = {
            ":": self.b_true, "true": self.b_true, "false": self.b_false, "echo": self.b_echo,
            "printf": self.b_printf, "cat": self.b_cat, "tee": self.b_tee, "exit": self.b_exit,
            "return": self.b_return, "break": self.b_break, "continue": self.b_continue,
            "cd": self.b_cd, "pwd": self.b_pwd, "test": self.b_test, "[": self.b_test, "[[": self.b_test,
            "export": self.b_export, "local": self.b_export, "declare": self.b_export,
            "typeset": self.b_export, "unset": self.b_unset, "shift": self.b_shift,
            "read": self.b_read, "getopts": self.b_read, "trap": self.b_trap,
            "command": self.b_command, "type": self.b_lookup, "which": self.b_lookup,
            "uname": self.b_uname, "id": self.b_id, "whoami": self.b_id, "arch": self.b_uname,
            "ldd": self.b_ldd, "getconf": self.b_getconf, "source": self.b_source, ".": self.b_source,
            "eval": self.b_eval,
        }
        self.builtins["readonly"] = self.b_export
        for n in NOOP:
            self.builtins.setdefault(n, self.b_true)
        for n in SAFE_UNRESOLVED:
            if n not in C.HANDLERS:     # a real handler (commands/posix.py) beats the "unknown output" fallback
                self.builtins.setdefault(n, self.b_safe)
        for n in SHELLS:
            self.builtins[n] = self.b_shell
        for n in INTERPRETERS:
            self.builtins[n] = self.b_interpreter

    # ---- entry ---------------------------------------------------------------
    def run(self, src: str) -> A.Plan:
        self.plan.sha256 = hashlib.sha256(src.encode()).hexdigest()
        self._scan_text(src)       # raw-text scan runs before parsing, so it also covers scripts that don't parse
        try:
            tree = parse(src)
        except ParseError as e:
            self.plan.actions.append(A.Unknown(command="<script>", reason=f"could not parse script: {e}"))
            return self.plan
        self._run_guarded(tree)
        if self.st.exit_trap is not None:
            self.st.dirty = False
            self._run_guarded(self.st.exit_trap)
        if not any(not isinstance(a, A.SuspiciousText) for a in self.plan.actions):   # an empty plan must never read as "safe"
            self.plan.actions.append(A.Unknown(command="<script>", reason="no actions could be extracted; the script may reject the given "
                                                "arguments/host or do something this tool can't see -- review it by hand"))
        return self.plan

    def _scan_text(self, src: str):
        """Hidden/lookalike characters (textscan): one action per severity, so the plan shows them up front."""
        findings = textscan.scan(src)
        for sev in (textscan.CRITICAL, textscan.HIGH, textscan.MEDIUM, textscan.LOW):
            fs = [f for f in findings if f.severity == sev]
            if fs:
                crit_or_high = sev in (textscan.CRITICAL, textscan.HIGH)
                self.plan.actions.append(A.SuspiciousText(risk=sev, executable=not crit_or_high, findings=[f.to_dict() for f in fs]))
                if crit_or_high:
                    self.plan.warnings.append(f"{sev.upper()}: {len(fs)} suspicious character(s) in the script text (see plan)")

    def _run_guarded(self, tree):
        try:
            self.exec_node(tree)
        except (Exit, Return, Break, Continue):
            pass
        except Exception as e:  # fail closed: an analyzer bug must never look like a clean plan
            self.plan.actions.append(A.Unknown(command="<analysis>", reason=f"internal analyzer error ({type(e).__name__}: {e}); results are incomplete"))

    # ---- expansion -------------------------------------------------------------
    def var(self, p: Var) -> str | None:
        st, name = self.st, p.name
        if name == "#":
            v = str(len(st.args))
        elif name in ("@", "*"):
            v = " ".join(st.args)
        elif name == "?":
            v = None if st.last_rc is None else str(st.last_rc)
        elif name == "$":
            v = "0"
        elif name == "0":
            v = "install.sh"
        elif name == "!" or name == "-":
            v = None
        elif name.isdigit():
            n = int(name)
            v = st.args[n - 1] if n <= len(st.args) else MISSING
        else:
            v = st.env.get(name, MISSING)
            if v is MISSING and name in LATE_VARS:
                v = "$" + name
        op = p.op
        if op in ("arr@", "alen", "idx"):
            if v is None:
                return None
            items = v if isinstance(v, list) else ([] if v is MISSING or v == "" else [v])
            if op == "alen":
                return str(len(items))
            if op == "arr@":
                return " ".join(items)
            i = int(p.arg[0].text)
            return items[i] if i < len(items) else ""
        if isinstance(v, list):               # $arr == ${arr[0]}
            v = v[0] if v else MISSING
        if op is None:
            return "" if v is MISSING else v
        if op == "len":
            return None if v is None else ("0" if v is MISSING else str(len(v)))
        unset_or_empty = v is MISSING or v == ""
        if op in (":-", "-", ":=", "="):
            if (unset_or_empty if op[0] == ":" else v is MISSING):
                val = self.expand_str(p.arg or [])
                if op in (":=", "=") and val is not None:
                    st.env[name] = build.assigned(val)
                return val
            return v
        if op in (":+", "+"):
            if v is None:
                return None
            return self.expand_str(p.arg or []) if not (unset_or_empty if op[0] == ":" else v is MISSING) else ""
        if v is None or v is MISSING:
            return None if v is None else ""
        pat = self.expand_str(p.arg or [])
        if pat is None:
            return None
        return {"#": lambda: _strip_prefix(v, pat, False), "##": lambda: _strip_prefix(v, pat, True),
                "%": lambda: _strip_suffix(v, pat, False), "%%": lambda: _strip_suffix(v, pat, True)}[op]()

    def capture(self, script: str, fallback: str | None = None) -> str | None:
        st = self.st
        try:
            tree = parse(script)
        except ParseError:
            return None
        saved = (dict(st.env), st.cwd, list(st.args), st.dirty, st.priv)
        try:
            res = self.exec_node(tree, capture=True)
        except (Exit, Return):
            res = Res(None, None)
        self.cap_rc = res.rc
        st.env, st.cwd, st.args, st.dirty, st.priv = saved[0], saved[1], saved[2], saved[3], saved[4]
        value = fallback if res.out is None else res.out.rstrip("\n")
        return None if value is None else build.tracked(value, res.construction)

    def _pieces(self, word) -> list:
        """[(text, splittable)] -- marks st.dirty if anything was unresolved."""
        out = []
        for p in word:
            if isinstance(p, Lit):
                out.append((build.tracked(p.text, Construction(disguised=True)) if p.encoded else p.text, False))
                continue
            if isinstance(p, Var):
                v, split = self.var(p), not p.quoted
                fallback = f"{UNRES}{p.name}\u27e7"
            elif isinstance(p, CmdSub):
                fallback = f"{UNRES}$({'\u2423'.join(p.script.split())[:40]})\u27e7"   # no whitespace: must survive word splitting
                v, split = self.capture(p.script, fallback), not p.quoted
            elif isinstance(p, ArrayLit):
                v, split, fallback = None, False, f"{UNRES}(array)\u27e7"
            else:
                v, split, fallback = None, False, f"{UNRES}{p.text[:40]}\u27e7"
            if v is None:
                v = fallback
            if UNRES in v:
                self.st.dirty = True
            out.append((v, split))
        return out

    def _origin_of(self, word) -> str | None:
        """Best description of where an unresolved assigned value comes from."""
        st = self.st
        for p in word:
            if isinstance(p, CmdSub):
                if st.last_capture_url:
                    return f"the response of {st.last_capture_url}"
                for name in re.findall(r"\$\{?([A-Za-z_]\w*)", p.script):
                    if name in st.origins:
                        return st.origins[name]
            elif isinstance(p, Var) and p.name in st.origins:
                return st.origins[p.name]
        return None

    def expand_str(self, word) -> str:
        """Expand without word splitting. Returns None only via var() internals; callers use st.dirty."""
        return build.joined([t for t, _ in self._pieces(word)])

    def expand_args(self, words) -> list:
        args = []
        for w in words:
            if len(w) == 1 and isinstance(w[0], Var) and w[0].op == "arr@" and w[0].quoted:
                v = self.st.env.get(w[0].name, MISSING)
                if v is None:
                    self.st.dirty = True
                    args.append(f"{UNRES}{w[0].name}[@]\u27e7")
                elif isinstance(v, list):
                    args.extend(v)
                elif v is not MISSING and v != "":
                    args.append(v)
                continue
            if len(w) == 1 and isinstance(w[0], Var) and w[0].name == "@" and w[0].op is None:
                args.extend(self.st.args)       # "$@": one field per argument, zero when there are none
                continue
            fields, cur, has = [], [], False
            for text, split in self._pieces(w):
                if not split:
                    cur.append(text)
                    has = True
                    continue
                for seg in re.split(r"(\s+)", text):
                    if seg.isspace():
                        if cur or has:
                            fields.append(build.joined(cur))
                        cur, has = [], False
                    elif seg:
                        cur.append(build.tracked(seg, build.origin(text)))
                        has = True
            if cur or has:
                fields.append(build.joined(cur))
            args.extend(fields)
        return args

    def expand_heredoc(self, body: str) -> str:
        try:
            lx = Lexer(body.replace('"', '\\"') + '"')
            return "".join(t for t, _ in self._pieces(lx._dquote()))
        except ParseError:
            self.st.dirty = True
            return body

    # ---- control flow -----------------------------------------------------------
    def exec_node(self, n, inp: Res | None = None, piped_out=False, capture=False) -> Res:
        st = self.st
        st.steps += 1
        if st.steps > MAX_STEPS:
            st.warn("analysis step limit reached; the plan may be incomplete")
            raise Exit()
        if isinstance(n, Simple):
            if not n.words and n.assigns and not self.assignment_source:
                # Substitutions are parsed separately. Keep the enclosing assignment
                # for each stage, including the original pipes, quotes and escapes.
                self.assignment_source = n.source
                try:
                    return self.exec_simple(n, inp, piped_out, capture)
                finally:
                    self.assignment_source = ""
            return self.exec_simple(n, inp, piped_out, capture)
        if isinstance(n, Seq):
            res, outs = Res(), []
            construction = Construction()
            for it in n.items:
                res = self.exec_node(it, capture=capture)
                if res.out != "":
                    construction = construction.merge(res.construction)
                st.last_rc = res.rc
                outs.append(res.out)
            res.out = None if any(o is None for o in outs) else "".join(outs)
            res.construction = construction
            return res
        if isinstance(n, Pipeline):
            prev, res = None, Res()
            for i, c in enumerate(n.cmds):
                last = i == len(n.cmds) - 1
                res = self.exec_node(c, inp=prev, piped_out=not last, capture=capture and last)
                prev = res
            if n.negate and res.rc is not None:
                res = Res(res.out, 0 if res.rc else 1)
            elif n.negate:
                res = Res(res.out, None)
            return res
        if isinstance(n, AndOr):
            res = self.exec_node(n.first, capture=capture)
            out = res.out
            for op, node in n.rest:
                run_if = 0 if op == "&&" else 1
                if res.rc is None:
                    r2 = self._maybe(node, capture)
                elif (res.rc == 0) == (run_if == 0):
                    r2 = self.exec_node(node, capture=capture)
                else:
                    continue
                res = Res(None if out is None or r2.out is None else out + r2.out, r2.rc,
                          construction=res.construction.merge(r2.construction))
                out = res.out
            return res
        if isinstance(n, If):
            return self._if(n.branches, n.orelse, capture)
        if isinstance(n, Case):
            return self._case(n, capture)
        if isinstance(n, Loop):
            return self._loop(n)
        if isinstance(n, Arith):
            for m in re.finditer(r"([A-Za-z_]\w*)\s*(?:\+\+|--|[-+*/%&|^]?=(?!=)|<<=|>>=)|(?:\+\+|--)\s*([A-Za-z_]\w*)", n.text):
                st.env[m.group(1) or m.group(2)] = None
            return Res(None, None)
        if isinstance(n, FuncDef):
            st.funcs[n.name] = n.body
            return Res()
        if isinstance(n, Group):
            if n.subshell:
                saved = (dict(st.env), st.cwd, list(st.args))
                try:
                    return self.exec_node(n.body, capture=capture or piped_out)
                finally:
                    st.env, st.cwd, st.args = saved
            return self.exec_node(n.body, capture=capture or piped_out)
        raise ParseError(f"unhandled node {type(n).__name__}")

    def _maybe(self, node, capture) -> Res:
        res = []
        self.alternatives([lambda: res.append(self.exec_node(node, capture=capture))], optional=True)
        return Res(None, None) if not res else Res(res[0].out, None, construction=res[0].construction)

    def alternatives(self, fns: list, optional: bool = False):
        """Run undecidable branches; actions inside are marked conditional; env is merged."""
        st = self.st
        base = (dict(st.env), st.cwd, list(st.args))
        outcomes, last_exc = [], None
        st.cond += 1
        try:
            for fn in fns:
                st.env, st.cwd, st.args = dict(base[0]), base[1], list(base[2])
                try:
                    fn()
                    outcomes.append((st.env, st.cwd))
                except (Exit, Return, Break, Continue) as e:
                    last_exc = e
        finally:
            st.cond -= 1
        if optional:
            outcomes.append((base[0], base[1]))
        st.args = base[2]
        if not outcomes:
            st.env, st.cwd = base[0], base[1]
            raise last_exc  # every branch leaves the script/loop/function
        keys = set().union(*(set(e) for e, _ in outcomes))
        merged = {}
        for k in keys:
            vals = [e.get(k, MISSING) for e, _ in outcomes]
            value = vals[0] if all(v == vals[0] for v in vals) else None
            if isinstance(value, str):
                info = build.origin(value)
                for other in vals[1:]:
                    info = info.merge(build.origin(other))
                value = build.tracked(value, info)
            merged[k] = value
        st.env = {k: v for k, v in merged.items() if v is not MISSING}
        st.cwd = outcomes[0][1] if all(c == outcomes[0][1] for _, c in outcomes) else base[1]

    def _if(self, branches, orelse, capture) -> Res:
        out: list[Res] = []
        branches = list(branches)
        while branches:
            cond, body = branches[0]
            rc = self.exec_node(cond).rc
            if rc == 0:
                return self.exec_node(body, capture=capture)
            if rc is None:
                rest = branches[1:]
                alts = [lambda: out.append(self.exec_node(body, capture=capture)),
                        lambda: out.append(self._if(rest, orelse, capture)) if (rest or orelse) else None]
                self.alternatives(alts, optional=not (rest or orelse))
                return Res(None, None)
            branches.pop(0)
        return self.exec_node(orelse, capture=capture) if orelse is not None else Res()

    def _pattern_match(self, subject: str, pats: list) -> bool | None:
        for w in pats:
            self.st.dirty = False
            pat = "".join(glob.escape(p.text) if isinstance(p, Lit) and p.quoted else t
                          for p, (t, _) in zip(w, self._pieces(w)))
            if self.st.dirty:
                return None
            if fnmatch.fnmatchcase(subject, pat):
                return True
        return False

    def _case(self, n: Case, capture) -> Res:
        st = self.st
        st.dirty = False
        subject = self.expand_str(n.subject)
        if st.dirty:
            alts = [(lambda b=b: self.exec_node(b, capture=capture)) for _, b in n.clauses]
            if alts:
                self.alternatives(alts, optional=True)
            return Res(None, None)
        for i, (pats, body) in enumerate(n.clauses):
            m = self._pattern_match(subject, pats)
            if m is None:  # pattern itself unresolved: this and later clauses are uncertain
                rest = n.clauses[i:]
                self.alternatives([(lambda b=b: self.exec_node(b, capture=capture)) for _, b in rest], optional=True)
                return Res(None, None)
            if m:
                return self.exec_node(body, capture=capture)
        return Res()

    def _loop(self, n: Loop) -> Res:
        st = self.st
        if n.kind == "cfor":
            self.alternatives([lambda: self._body(n.body)], optional=True)
            return Res(None, None)
        if n.kind == "for":
            st.dirty = False
            items = self.expand_args(n.items) if n.items is not None else list(st.args)
            if st.dirty or len(items) > 20:
                st.env[n.var] = None
                self.alternatives([lambda: self._body(n.body)], optional=True)
                return Res(None, None)
            for it in items:
                st.env[n.var] = it
                try:
                    self.exec_node(n.body)
                except Break:
                    break
                except Continue:
                    continue
            return Res()
        for _ in range(50):
            rc = self.exec_node(n.cond).rc
            if rc is None:
                self.alternatives([lambda: self._body(n.body)], optional=True)
                return Res(None, None)
            if (rc == 0) != (n.kind == "while"):
                return Res()
            try:
                self.exec_node(n.body)
            except Break:
                return Res()
            except Continue:
                continue
        st.warn("loop did not terminate within 50 iterations during analysis")
        return Res(None, None)

    def _body(self, body):
        try:
            self.exec_node(body)
        except (Break, Continue):
            pass

    def call_func(self, name: str, args: list, c: Cmd) -> Res:
        st = self.st
        if st.depth >= 20:
            st.warn(f"recursion limit hit calling {name}()")
            return Res(None, None)
        saved_args, st.args, st.depth = st.args, args, st.depth + 1
        try:
            return self.exec_node(st.funcs[name], capture=c.capture, piped_out=c.piped_out)
        except Return as r:
            return Res("", r.rc)
        finally:
            st.args, st.depth = saved_args, st.depth - 1

    # ---- simple commands ------------------------------------------------------------
    def _redirs(self, node: Simple) -> tuple:
        mode = path = heredoc = None
        for r in node.redirs:
            if r.heredoc:
                body = r.heredoc.body[0]
                heredoc = body if r.heredoc.quoted else self.expand_heredoc(body)
                continue
            target = self.expand_str(r.target)
            if r.op == "<<<":
                heredoc = target + "\n"
            elif r.op in (">", ">>", "&>") and r.fd in (None, "1"):
                mode, path = ("discard" if target == "/dev/null" else ("append" if r.op == ">>" else "write")), target
            elif r.op == ">&" and r.fd in (None, "1"):
                mode, path = ("discard", "&2") if target.isdigit() else ("write", target)
        return mode, path, heredoc

    def _assign_array(self, name: str, lit: ArrayLit):
        st = self.st
        items = self.expand_args(lit.words)
        append = name.endswith("+")
        name = name.rstrip("+")
        cur = st.env.get(name, MISSING)
        if append and cur is None:
            st.env[name] = None
        elif st.dirty:
            st.env[name] = None
        else:
            base = [] if (not append or cur is MISSING) else (cur if isinstance(cur, list) else [cur])
            st.env[name] = base + items

    def _expanded_display(self, c: Cmd) -> str:
        """Keep missing quoted variables visible without changing dispatch arguments."""
        parts = []
        for arg, word in zip(c.argv, c.arg_words):
            p = word[0]
            if (not arg and len(word) == 1 and isinstance(p, Var) and not p.op
                    and p.name not in self.st.env and p.name.isidentifier()):
                arg = f"{UNRES}{p.name}\u27e7"
            parts.append(arg or "''")
        return " ".join(parts)

    def exec_simple(self, node: Simple, inp: Res | None, piped_out: bool, capture: bool) -> Res:
        st = self.st
        st.dirty, st.priv = False, False
        mode, path, heredoc = self._redirs(node)
        if not node.words:
            rc: int | None = 0
            for name, w in node.assigns:
                st.dirty = False
                self.cap_rc = 0
                if len(w) == 1 and isinstance(w[0], ArrayLit):
                    self._assign_array(name, w[0])
                    continue
                st.last_capture_url = None
                val = self.expand_str(w)
                origin = self._origin_of(w)
                if origin and UNRES in val:
                    st.origins[name.rstrip("+")] = origin
                if name.endswith("+"):               # name+=value
                    name, cur = name[:-1], st.env.get(name[:-1], "")
                    val = None if cur is None else build.joined([cur, val])
                    # Appending more flags does not add another alias to the command name.
                    st.env[name] = build.assigned(val) if cur == "" else val
                    continue
                if (st.dirty and val.startswith(UNRES) and val.endswith("\u27e7") and val.count(UNRES) == 1
                        and not val.startswith(UNRES + "sha256:")):
                    val = build.tracked(f"{UNRES}{name}\u27e7", build.origin(val))
                st.env[name] = build.assigned(val)
                rc = self.cap_rc
            return Res("", rc)
        decl = word_lit_first(node.words)
        if decl in ("local", "declare", "typeset", "export", "readonly"):
            kept = []
            for w in node.words:
                last = w[-1] if w else None
                if isinstance(last, ArrayLit) and len(w) >= 2 and isinstance(w[-2], Lit) and w[-2].text.endswith("="):
                    st.dirty = False
                    self._assign_array(w[-2].text[:-1] if not w[-2].text.endswith("+=") else w[-2].text[:-1], last)
                else:
                    kept.append(w)
            node = Simple(node.assigns, kept, node.redirs, node.source)
        argv, arg_words = [], []
        for word in node.words:
            fields = self.expand_args([word])
            argv.extend(fields)
            arg_words.extend([word] * len(fields))
        if not argv:
            return Res("")
        text_in = inp.out if inp and not inp.stream else None     # a stream carries bytes, not known text
        if text_in is None and heredoc is not None:      # here-string / heredoc feeds text filters
            text_in = heredoc
        c = Cmd(argv=argv, stdin=inp.stream if inp else None, stdin_text=text_in,
                pipe=inp, source=self.assignment_source or node.source, arg_words=arg_words,
                piped_out=piped_out, capture=capture, out_mode=mode, out_path=path, heredoc=heredoc, raw=" ".join(argv))
        return self.dispatch(c)

    def dispatch(self, c: Cmd) -> Res:
        """Run one command through functions, builtins and handlers. Wrappers (env, sudo, find -exec, ...)
        call this (via State.dispatch) for the command they run."""
        st, argv = self.st, c.argv
        mode = c.out_mode
        name = argv[0]
        if c.arg_words and name and build.origin(name).critical:
            display = self._expanded_display(c)
            st.add(A.AssembledCommand(obfuscated=c.source, deobfuscated=display, conditional=UNRES in display))
        if name in st.funcs:
            return self.call_func(name, argv[1:], c)
        if c.pipe is not None and posixpath.basename(name) in SHELLS and c.heredoc is None:
            res = self.b_shell(c)
        elif name in self.builtins:
            res = self.builtins[name](c)
        elif name in C.HANDLERS:
            res = C.HANDLERS[name](st, c)
        elif len(argv) == 2 and argv[1] in ("--version", "-V", "--help", "-h") and "/" not in name and UNRES not in name:
            return Res(None, None)      # asking an installed tool about itself
        elif "/" in name or UNRES in name or st.abspath(name) in st.produced:
            st.add(A.RunBinary(argv=argv))
            return Res(None, None)
        else:
            return C.unknown(st, c, "command not understood")
        if c.capture or c.piped_out:
            res.construction = res.construction.merge(build.output_origin(argv, c.pipe))
            if c.piped_out and res.construction.critical and not res.assembled_source:
                res.assembled_source = c.source
        if mode in ("write", "append") and name not in C.CONSUMES_REDIRECT and c.out_path != "/dev/null":
            if res.out is not None and res.stream is None:
                C.write_via_redirect(st, c, res.out)        # output known: perform the write natively
                res = Res("", res.rc)
            else:
                C.unknown_redirect(st, c, "redirects output we cannot compute to a file")
        return res

    # ---- builtins (each takes Cmd) ----------------------------------------------------
    def b_true(self, c):
        if c.out_mode in ("write", "append"):       # `: >file` creates/truncates
            C.write_via_redirect(self.st, c, "")
        return Res("", 0)
    def b_false(self, c): return Res("", 1)

    def _text_out(self, c: Cmd, text: str | None) -> Res:
        st = self.st
        if text is not None and c.out_mode in ("write", "append"):
            C.write_via_redirect(st, c, text)
            return Res("", 0)
        if text is not None and c.out_mode is None and not c.capture and not c.piped_out:
            if len(st.plan.messages) < MAX_MESSAGES and text.strip() and text.strip() not in st.plan.messages:
                st.plan.messages.append(text.strip())
        elif text is not None and c.out_mode == "discard" and c.out_path == "&2":
            if len(st.plan.messages) < MAX_MESSAGES and text.strip() and text.strip() not in st.plan.messages:
                st.plan.messages.append(text.strip())
        return Res(None, 0, preview=text) if self.st.dirty else Res(text, 0)

    def b_echo(self, c):
        args = c.argv[1:]
        nl, esc = True, False
        while args and re.fullmatch(r"-[neE]+", args[0]):
            nl = nl and "n" not in args[0]
            esc = ("e" in args[0]) or (esc and "E" not in args[0])
            args = args[1:]
        text = " ".join(args)
        if esc:         # echo -e: backslash escapes (sh builtins differ, so only when asked)
            text = posixtext.unescape(text)
            if text is None:
                return Res(None, 0)
            if "\0STOP" in text:
                text, nl = text.split("\0STOP")[0], False
        return self._text_out(c, text + ("\n" if nl else ""))

    def b_printf(self, c):
        if len(c.argv) < 2:
            return Res("", 0)
        out = posixtext.printf(c.argv[1], c.argv[2:])
        if out is None:
            return Res(None, 0)     # a conversion we don't model (%f, %*d ...): value unknown
        return self._text_out(c, out.split("\0STOP")[0])

    def b_cat(self, c):
        if c.heredoc is not None and len(c.argv) == 1:
            return self._text_out(c, c.heredoc)
        if len(c.argv) == 1 and c.stdin_text is not None:
            return self._text_out(c, c.stdin_text)
        return Res(None, None)

    def b_tee(self, c):
        from .state import parse_args
        flags, pos = parse_args(c.argv[1:], set())
        text = c.heredoc if c.heredoc is not None else c.stdin_text
        if text is None and c.stdin is not None and not any(f == "-a" for f, _ in flags):
            for p in pos:       # raw bytes from an earlier pipeline stage (curl / gpg --dearmor): a file copy
                self.st.add(A.FileOp(op="copy", src=c.stdin.path, dest=self.st.abspath(p)))
                self.st.produced.add(self.st.abspath(p))
            return Res("", 0)
        if text is None:
            return C.unknown(self.st, c, "tee with unknown input")
        for p in pos:
            c2 = Cmd(argv=c.argv, out_mode="append" if any(f == "-a" for f, _ in flags) else "write", out_path=p)
            C.write_via_redirect(self.st, c2, text)
        return Res(text, 0)

    def b_exit(self, c):
        code = c.argv[1] if len(c.argv) > 1 else "0"
        if self.st.cond == 0 and code not in ("0", "") and not self.st.dirty:
            self.st.warn(f"analysis reached an unconditional `exit {code}`: the script rejects these arguments/host, "
                         "so the plan after that point is not shown (try --arg / --os / --arch / --distro)")
        raise Exit()
    def b_break(self, c): raise Break()
    def b_continue(self, c): raise Continue()

    def b_return(self, c):
        try:
            raise Return(int(c.argv[1]) if len(c.argv) > 1 else 0)
        except ValueError:
            raise Return(0)

    def b_cd(self, c):
        st = self.st
        if len(c.argv) > 1 and not st.dirty and c.argv[1] != "-":
            st.cwd = st.abspath(c.argv[1])
        return Res("", 0)

    def b_pwd(self, c): return Res(self.st.cwd + "\n", 0)

    def b_export(self, c):
        for a in c.argv[1:]:
            name, eq, val = a.partition("=")
            if eq and re.fullmatch(r"[A-Za-z_]\w*", name):
                self.st.env[name] = build.assigned(val, source=a)
        return Res("", 0)

    def b_unset(self, c):
        for a in c.argv[1:]:
            self.st.env.pop(a, None)
        return Res("", 0)

    def b_shift(self, c):
        try:
            n = int(c.argv[1]) if len(c.argv) > 1 else 1
        except ValueError:
            n = 1
        self.st.args = self.st.args[n:]
        return Res("", 0)

    def b_read(self, c):
        for a in c.argv[1:]:
            if re.fullmatch(r"[A-Za-z_]\w*", a):
                self.st.env[a] = None
        self.st.warn("script reads interactive input; the value is unknown at analysis time")
        return Res(None, None)

    def b_trap(self, c):
        if len(c.argv) >= 3 and any(s in ("EXIT", "0") for s in c.argv[2:]):
            try:
                self.st.exit_trap = parse(c.argv[1])
            except ParseError:
                self.st.warn("could not parse EXIT trap")
        return Res("", 0)

    def b_command(self, c):
        if "-v" in c.argv[1:2] or "-V" in c.argv[1:2]:
            return self.b_lookup(c)
        return C.HANDLERS["command"](self.st, c)

    def b_lookup(self, c):
        names = [a for a in c.argv[1:] if not a.startswith("-")]
        if c.argv[0] == "command" and "-v" not in c.argv and "-V" not in c.argv:
            return self.b_unknown(c)
        if self.st.dirty or not names:
            return Res(None, None)
        found = [n for n in names if self.host.has_tool(n)]
        return Res("".join(f"/usr/bin/{n}\n" for n in found), 0 if len(found) == len(names) else 1)

    def b_uname(self, c):
        flag = c.argv[1] if len(c.argv) > 1 else "-s"
        if c.argv[0] == "arch":
            flag = "-m"
        h = self.host
        table = {"-s": h.kernel, "-m": h.machine, "-p": h.machine,
                 "-o": "Darwin" if h.os == "darwin" else "GNU/Linux"}
        return Res(table[flag] + "\n", 0) if flag in table else Res(None, 0)

    def b_id(self, c):
        a = c.argv[1:]
        if c.argv[0] == "whoami" or a in (["-un"], ["-nu"]):
            return Res("$USER\n", 0)
        return Res(f"{self.host.uid}\n", 0) if a == ["-u"] else Res(None, 0)

    def b_ldd(self, c):
        h = self.host
        if c.argv[1:] != ["--version"] or h.libc is None:
            return Res(None, None)
        if h.libc == "musl":
            return Res(f"musl libc ({h.machine})\nVersion 1.2.4\n", 1)
        return Res("ldd (GNU libc) 2.36\n", 0)

    def b_getconf(self, c):
        if c.argv[1:] == ["LONG_BIT"]:
            return Res("64\n" if self.host.machine in ("x86_64", "aarch64", "arm64", "amd64") else None, 0)
        return Res(None, None)

    def b_safe(self, c): return Res(None, None)  # read-only utility, output unknown
    def b_unknown(self, c): return C.unknown(self.st, c, "command not understood")

    def b_source(self, c):
        st = self.st
        target = c.argv[1] if len(c.argv) > 1 else ""
        if target in ("/etc/os-release", "/usr/lib/os-release") and not st.dirty:
            for k, v in self.host.os_release.items():
                st.env[k] = v
            return Res("", 0 if self.host.os_release else 1)
        st.add(A.NestedScript(source=target or c.raw))
        return Res(None, None)

    def b_eval(self, c):
        text = " ".join(c.argv[1:])
        if c.argv[1:]:
            text = build.tracked(text, build.origin(c.argv[1]))
        return self._inline(c, text)

    def _inline(self, c: Cmd, text: str) -> Res:
        st = self.st
        if build.origin(text).critical:
            st.add(A.AssembledCommand(obfuscated=c.source, deobfuscated=text))
        if st.dirty or st.depth >= 5:
            st.add(A.NestedScript(source=c.raw))
            return Res(None, None)
        try:
            tree = parse(text)
        except ParseError:
            st.add(A.NestedScript(source=c.raw))
            return Res(None, None)
        st.depth += 1
        try:
            return self.exec_node(tree, capture=c.capture)
        finally:
            st.depth -= 1

    def _shell_pipe(self, c: Cmd, inspect: bool):
        # Record the blocker before inspecting any bytes. A child plan is evidence only.
        source = (c.stdin.src or c.stdin.path) if c.stdin else ""
        partial = c.pipe.preview is not None
        action = A.NestedScript(shell=c.argv[0], source=source, partial=partial, conditional=partial,
                                payload=c.pipe.preview if partial else c.stdin_text)
        action.risk = A.CRITICAL
        self.st.add(action)
        if inspect and c.pipe.assembled_source and action.payload:
            self.st.add(A.AssembledCommand(obfuscated=c.pipe.assembled_source,
                                           deobfuscated=action.payload.rstrip("\n"), conditional=partial))
        if not (inspect and self.inspect_payloads and action.payload and not partial and len(action.payload) <= 65536):
            return
        child = Interp(self.host)
        child.inspect_payloads = False
        child._scan_text(action.payload)
        try:
            child._run_guarded(parse(action.payload))
        except ParseError as e:
            action.findings.append(f"Could not parse payload: {e}")
        for a, description in A.grouped_descriptions(child.plan.actions[:20]):
            prefix = "[CRITICAL] " if a.risk == A.CRITICAL else ""
            action.findings.append(prefix + description)

    def b_shell(self, c):
        st = self.st
        args = c.argv[1:]
        i = next((i for i, a in enumerate(args) if re.fullmatch(r"-[a-z]*c[a-z]*", a)), None)
        if c.pipe is not None and c.heredoc is None:
            self._shell_pipe(c, inspect=i is None)
            if i is None:
                return Res(None, None)
        if i is not None and i + 1 < len(args):
            return self._inline(c, args[i + 1])
        if c.heredoc is not None:
            return self._inline(c, c.heredoc)
        st.add(A.NestedScript(source=c.raw))
        return Res(None, None)

    def b_interpreter(self, c):
        self.st.add(A.NestedScript(source=c.raw))
        return Res(None, None)

    # ---- [ ] / [[ ]] / test -------------------------------------------------------------
    def b_test(self, c):
        args = c.argv[1:]
        dbl = c.argv[0] == "[["
        if c.argv[0] in ("[", "[[") and args and args[-1] == ("]" if c.argv[0] == "[" else "]]"):
            args = args[:-1]
        verdict = self._hash_compare(args)
        if verdict is not None:
            return verdict
        if self.st.dirty:
            return Res(None, None)
        try:
            val = self._test(args, dbl)
        except (IndexError, ValueError):
            val = None
        return Res("", None if val is None else (0 if val else 1))

    _HASH_REF = re.compile(UNRES + r"sha256:(\d+)\u27e7")

    def _hash_compare(self, args: list) -> Res | None:
        """`[ "$(sha256sum f | cut -d' ' -f1)" = "$expected" ]` is a checksum verification: record it as one.
        Like gpg --verify it is assumed to pass; the executor aborts the run if the real digest differs."""
        st = self.st
        if len(args) != 3 or args[1] not in ("=", "==", "!="):
            return None
        for i in (0, 2):
            m = self._HASH_REF.fullmatch(args[i])
            if m:
                expected = args[2 - i]
                break
        else:
            return None
        if self._HASH_REF.search(expected):
            return None                         # hash compared with another computed hash: not a trust check
        path = st.hash_refs[int(m.group(1))]
        st.dirty = UNRES in expected            # an unknown expected value makes the step conditional
        st.verify_checksum(path, expected)
        return Res("", 0 if args[1] in ("=", "==") else 1)

    def _test(self, a: list, dbl: bool):
        pos = 0

        def peek(): return a[pos] if pos < len(a) else None

        def expr():
            nonlocal pos
            vals = [and_()]
            while peek() in ("-o", "||"):
                pos += 1
                vals.append(and_())
            return _tri_or(vals)

        def and_():
            nonlocal pos
            vals = [not_()]
            while peek() in ("-a", "&&"):
                pos += 1
                vals.append(not_())
            return _tri_and(vals)

        def not_():
            nonlocal pos
            if peek() == "!":
                pos += 1
                v = not_()
                return None if v is None else not v
            return primary()

        def primary():
            nonlocal pos
            t = peek()
            if t == "(":
                pos += 1
                v = expr()
                pos += 1
                return v
            nxt = a[pos + 1] if pos + 1 < len(a) else None
            if t in ("-z", "-n") and nxt is not None and not (pos + 2 < len(a) and a[pos + 2] in _BINOPS):
                pos += 2
                return (nxt == "") if t == "-z" else (nxt != "")
            if t in _FILE_OPS and nxt is not None:
                pos += 2
                return self._file_test(t, nxt)
            if t == "-t" and nxt is not None:
                pos += 2
                return None
            if t == "-v" and nxt is not None:
                pos += 2
                return nxt in self.st.env
            if nxt in _BINOPS and pos + 2 < len(a):
                lhs, op, rhs = t, nxt, a[pos + 2]
                pos += 3
                return _binop(lhs, op, rhs, dbl)
            pos += 1
            return t != "" if t is not None else False

        v = expr()
        if pos != len(a):
            return None
        return v

    def _file_test(self, op: str, path: str):
        st = self.st
        ap = st.abspath(path)
        if "${" in ap or "$(" in ap or ap.startswith("$UNPIPE_TMP") or any(
                ap == p or ap.startswith(p.rstrip("/") + "/") or p.startswith(ap.rstrip("/") + "/") for p in st.produced):
            return None
        real = os.path.expandvars(os.path.expanduser(ap)) if "$PWD" not in ap else os.path.expandvars(ap.replace("$PWD", os.getcwd()))
        if "$" in real:
            return None
        test = {"-e": os.path.exists, "-f": os.path.isfile, "-d": os.path.isdir, "-L": os.path.islink,
                "-h": os.path.islink, "-r": lambda p: os.access(p, os.R_OK), "-w": lambda p: os.access(p, os.W_OK),
                "-x": lambda p: os.access(p, os.X_OK), "-s": lambda p: os.path.exists(p) and os.path.getsize(p) > 0}
        return test[op](real)


_FILE_OPS = {"-e", "-f", "-d", "-L", "-h", "-r", "-w", "-x", "-s"}
_BINOPS = {"=", "==", "!=", "=~", "<", ">", "-eq", "-ne", "-lt", "-le", "-gt", "-ge", "-nt", "-ot", "-ef"}


def _binop(lhs: str, op: str, rhs: str, dbl: bool):
    if op in ("=", "=="):
        return fnmatch.fnmatchcase(lhs, rhs) if dbl else lhs == rhs
    if op == "!=":
        return not fnmatch.fnmatchcase(lhs, rhs) if dbl else lhs != rhs
    if op == "=~":
        try:
            return re.search(rhs, lhs) is not None
        except re.error:
            return None
    if op in ("<", ">"):
        return lhs < rhs if op == "<" else lhs > rhs
    if op in ("-nt", "-ot", "-ef"):
        return None
    x, y = int(lhs), int(rhs)
    return {"-eq": x == y, "-ne": x != y, "-lt": x < y, "-le": x <= y, "-gt": x > y, "-ge": x >= y}[op]


def analyze(src: str, host: HostInfo, origin: str = "<stdin>", args: list | None = None) -> A.Plan:
    return Interp(host, origin, args).run(src)
