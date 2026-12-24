"""A small, pure awk evaluator for the one-liners installers use to pick fields out of text.

Supported: `-F sep`, `-v var=val`; BEGIN / END / `pattern {action}` / bare pattern; patterns built from
/re/, NR/NF/$N/variables with == != < <= > >= ~ !~, && || !; actions print, printf (%s %d %f %%), next,
exit, `var = expr`, `var += expr`, `var++`; expressions with $N, $NF, $(NF-1), NR, NF, strings, numbers,
concatenation, + - * / %, length(), substr(), tolower(), toupper(). Anything else raises AwkError, and the
caller treats the output as unknown. Programs that can run commands or write files are rejected by `dangerous()`.
"""

from __future__ import annotations

import re


class AwkError(Exception):
    pass


_DANGER = [re.compile(p) for p in (
    r"\bsystem\s*\(", r"\bgetline\b", r"\bclose\s*\(", r"\bfflush\s*\(",
    r"\|\s*&?\s*[\"A-Za-z_(]",                               # print | "cmd"  /  "cmd" | getline
    r"\b(?:print|printf)\b[^;}\n]*?(?<![<>=!-])>>?(?!=)",    # print > "file"
)]


def dangerous(prog: str) -> bool:
    flat = re.sub(r'"(?:\\.|[^"\\])*"', '""', prog)         # ignore string contents
    flat = re.sub(r"\|\|", " OR ", flat)
    return any(rx.search(flat) for rx in _DANGER)


_TOK = re.compile(r'''\s*(?:
    (?P<num>\d+(?:\.\d+)?)|
    (?P<str>"(?:\\.|[^"\\])*")|
    (?P<re>/(?:\\.|[^/\\])+/)|
    (?P<name>[A-Za-z_]\w*)|
    (?P<op>\+\+|--|\+=|-=|\*=|/=|%=|==|!=|<=|>=|&&|\|\||!~|[-+*/%<>=!~$(){},;\n]))''', re.X)


def _tokens(src: str) -> list:
    out, i = [], 0
    while i < len(src):
        if src[i] == "#":
            while i < len(src) and src[i] != "\n":
                i += 1
            continue
        if src[i] in " \t\r":
            i += 1
            continue
        # a '/' starts a regex only where a value is expected
        prev = out[-1] if out else ("op", ";")
        if src[i] == "/" and not (prev[0] in ("num", "str", "name", "re") or prev[1] in (")",)):
            m = re.compile(r"/(?:\\.|[^/\\])+/").match(src, i)
            if not m:
                raise AwkError("bad regex")
            out.append(("re", m.group()[1:-1]))
            i = m.end()
            continue
        m = _TOK.match(src, i)
        if not m or m.end() == i:
            raise AwkError(f"cannot tokenize near {src[i:i+10]!r}")
        i = m.end()
        kind = m.lastgroup
        val = m.group(kind)
        if kind == "str":
            val = bytes(val[1:-1], "utf-8").decode("unicode_escape")
        elif kind == "re":
            val = val[1:-1]
        out.append((kind, val))
    return out


def _num(v) -> float:
    if isinstance(v, (int, float)):
        return float(v)
    m = re.match(r"\s*[-+]?(\d+\.?\d*|\.\d+)([eE][-+]?\d+)?", v)
    return float(m.group()) if m else 0.0


def _str(v) -> str:
    if isinstance(v, float):
        return str(int(v)) if v == int(v) else f"{v:.6g}"
    return str(v)


def _looks_numeric(v) -> bool:
    return isinstance(v, float) or bool(re.fullmatch(r"\s*[-+]?(\d+\.?\d*|\.\d+)([eE][-+]?\d+)?\s*", v))


class _P:
    """Recursive-descent parser producing nested tuples."""

    def __init__(self, toks):
        self.t, self.i = toks, 0

    def peek(self, off=0):
        return self.t[self.i + off] if self.i + off < len(self.t) else ("eof", "")

    def eat(self, val=None, kind="op"):
        tok = self.peek()
        if tok[0] == kind and (val is None or tok[1] == val):
            self.i += 1
            return tok
        return None

    def expect(self, val):
        if not self.eat(val):
            raise AwkError(f"expected {val!r}")

    def skip_sep(self):
        while self.peek()[0] == "op" and self.peek()[1] in (";", "\n"):
            self.i += 1

    def program(self):
        items = []
        self.skip_sep()
        while self.peek()[0] != "eof":
            tok = self.peek()
            if tok == ("name", "BEGIN") or tok == ("name", "END"):
                self.i += 1
                items.append((tok[1], None, self.block()))
            else:
                pat = None if self.peek() == ("op", "{") else self.expr()
                body = self.block() if self.peek() == ("op", "{") else [("print", [])]
                items.append(("MAIN", pat, body))
            self.skip_sep()
        return items

    def block(self):
        self.expect("{")
        stmts = []
        self.skip_sep()
        while not self.eat("}"):
            if self.peek()[0] == "eof":
                raise AwkError("unterminated block")
            stmts.append(self.stmt())
            self.skip_sep()
        return stmts

    def stmt(self):
        tok = self.peek()
        if tok == ("name", "print") or tok == ("name", "printf"):
            self.i += 1
            args = []
            if not (self.peek()[0] == "eof" or self.peek()[1] in (";", "}", "\n") and self.peek()[0] == "op"):
                args.append(self.expr())
                while self.eat(","):
                    args.append(self.expr())
            return (tok[1], args)
        if tok == ("name", "next"):
            self.i += 1
            return ("next",)
        if tok == ("name", "exit"):
            self.i += 1
            if self.peek()[0] in ("num", "name", "str"):
                self.expr()
            return ("exit",)
        if tok[0] == "name" and self.peek(1)[0] == "op" and self.peek(1)[1] in ("=", "+=", "-=", "*=", "/=", "%=", "++", "--"):
            self.i += 2
            op = self.t[self.i - 1][1]
            if op in ("++", "--"):
                return ("assign", tok[1], "+=" if op == "++" else "-=", ("num", 1.0))
            return ("assign", tok[1], op, self.expr())
        raise AwkError(f"unsupported statement near {tok[1]!r}")

    # precedence: || && ! comparison/match concat additive multiplicative unary primary
    def expr(self):
        left = self.and_()
        while self.eat("||"):
            left = ("or", left, self.and_())
        return left

    def and_(self):
        left = self.not_()
        while self.eat("&&"):
            left = ("and", left, self.not_())
        return left

    def not_(self):
        if self.eat("!"):
            return ("not", self.not_())
        return self.cmp()

    def cmp(self):
        left = self.concat()
        tok = self.peek()
        if tok[0] == "op" and tok[1] in ("==", "!=", "<", "<=", ">", ">=", "~", "!~"):
            self.i += 1
            right = self.concat()
            return ("cmp", tok[1], left, right)
        return left

    def concat(self):
        left = self.add()
        while self.peek()[0] in ("num", "str", "name", "re") or (self.peek()[0] == "op" and self.peek()[1] in ("$", "(")):
            if self.peek() in (("name", "BEGIN"), ("name", "END")):
                break
            left = ("cat", left, self.add())
        return left

    def add(self):
        left = self.mul()
        while self.peek()[0] == "op" and self.peek()[1] in ("+", "-"):
            op = self.t[self.i][1]
            self.i += 1
            left = ("bin", op, left, self.mul())
        return left

    def mul(self):
        left = self.unary()
        while self.peek()[0] == "op" and self.peek()[1] in ("*", "/", "%"):
            op = self.t[self.i][1]
            self.i += 1
            left = ("bin", op, left, self.unary())
        return left

    def unary(self):
        if self.eat("-"):
            return ("bin", "-", ("num", 0.0), self.unary())
        return self.primary()

    def primary(self):
        tok = self.peek()
        if tok[0] == "num":
            self.i += 1
            return ("num", float(tok[1]))
        if tok[0] == "str":
            self.i += 1
            return ("str", tok[1])
        if tok[0] == "re":
            self.i += 1
            return ("match0", tok[1])
        if tok == ("op", "$"):
            self.i += 1
            return ("field", self.primary())
        if tok == ("op", "("):
            self.i += 1
            e = self.expr()
            self.expect(")")
            return e
        if tok[0] == "name":
            self.i += 1
            if self.peek() == ("op", "(") and tok[1] in ("length", "substr", "tolower", "toupper"):
                self.i += 1
                args = []
                if not self.eat(")"):
                    args.append(self.expr())
                    while self.eat(","):
                        args.append(self.expr())
                    self.expect(")")
                return ("call", tok[1], args)
            if tok[1] == "length":
                return ("call", "length", [])
            return ("var", tok[1])
        raise AwkError(f"unsupported expression near {tok[1]!r}")


class _Exit(Exception):
    pass


class _Next(Exception):
    pass


class _Env:
    def __init__(self, fs, variables):
        self.vars = dict(variables)
        self.vars.setdefault("OFS", " ")
        self.fs = fs
        self.nr = 0
        self.rec = ""
        self.fields: list = []
        self.out: list[str] = []

    def set_record(self, line):
        self.rec = line
        fs = self.fs
        if fs in (None, " "):
            self.fields = line.split()
        elif len(fs) == 1:
            self.fields = line.split(fs)
        else:
            self.fields = re.split(fs, line)

    def field(self, n: int):
        if n == 0:
            return self.rec
        return self.fields[n - 1] if 0 < n <= len(self.fields) else ""

    def ev(self, e):
        k = e[0]
        if k == "num" or k == "str":
            return e[1]
        if k == "var":
            if e[1] == "NR":
                return float(self.nr)
            if e[1] == "NF":
                return float(len(self.fields))
            return self.vars.get(e[1], "")
        if k == "field":
            return self.field(int(_num(self.ev(e[1]))))
        if k == "match0":
            return 1.0 if re.search(e[1], self.rec) else 0.0
        if k == "cat":
            return _str(self.ev(e[1])) + _str(self.ev(e[2]))
        if k == "bin":
            a, b = _num(self.ev(e[2])), _num(self.ev(e[3]))
            if e[1] in "/%" and b == 0:
                raise AwkError("division by zero")
            return {"+": a + b, "-": a - b, "*": a * b, "/": a / b if b else 0, "%": a % b if b else 0}[e[1]]
        if k == "not":
            return 0.0 if self.truth(self.ev(e[1])) else 1.0
        if k == "and":
            return 1.0 if self.truth(self.ev(e[1])) and self.truth(self.ev(e[2])) else 0.0
        if k == "or":
            return 1.0 if self.truth(self.ev(e[1])) or self.truth(self.ev(e[2])) else 0.0
        if k == "cmp":
            op, l, r = e[1], self.ev(e[2]), e[3]
            if op in ("~", "!~"):
                pat = r[1] if r[0] == "match0" else _str(self.ev(r))
                hit = re.search(pat, _str(l)) is not None
                return 1.0 if hit == (op == "~") else 0.0
            rv = self.ev(r)
            if _looks_numeric(l) and _looks_numeric(rv):
                a, b = _num(l), _num(rv)
            else:
                a, b = _str(l), _str(rv)
            return 1.0 if {"==": a == b, "!=": a != b, "<": a < b, "<=": a <= b, ">": a > b, ">=": a >= b}[op] else 0.0
        if k == "call":
            name, args = e[1], [self.ev(a) for a in e[2]]
            if name == "length":
                return float(len(_str(args[0]) if args else self.rec))
            if name == "tolower":
                return _str(args[0]).lower()
            if name == "toupper":
                return _str(args[0]).upper()
            if name == "substr":
                s, m = _str(args[0]), int(_num(args[1]))
                start = max(m, 1) - 1
                return s[start:] if len(args) < 3 else s[start:start + max(int(_num(args[2])) - (1 - max(m, 1) + m if m < 1 else 0), 0)]
        raise AwkError(f"cannot evaluate {k}")

    @staticmethod
    def truth(v) -> bool:
        return bool(_num(v)) if _looks_numeric(v) else v != ""

    def printf(self, args):
        fmt = _str(self.ev(args[0]))
        vals = [self.ev(a) for a in args[1:]]
        it = iter(vals)

        def sub(m):
            conv = m[1][-1]
            if conv == "%":
                return "%"
            v = next(it, "")
            if conv in "di":
                return (m[0][:-1] + "d") % int(_num(v))
            if conv in "feEgG":
                return m[0] % _num(v)
            return m[0] % _str(v)
        return re.sub(r"%[-+ 0#]*\d*(?:\.\d+)?([a-zA-Z%])", sub, fmt)

    def run_block(self, stmts):
        for s in stmts:
            k = s[0]
            if k == "print":
                self.out.append((self.vars["OFS"].join(_str(self.ev(a)) for a in s[1]) if s[1] else self.rec) + "\n")
            elif k == "printf":
                if not s[1]:
                    raise AwkError("printf needs a format")
                self.out.append(self.printf(s[1]).replace("\\n", "\n"))
            elif k == "next":
                raise _Next()
            elif k == "exit":
                raise _Exit()
            elif k == "assign":
                _, name, op, e = s
                v = self.ev(e)
                cur = self.vars.get(name, 0.0)
                if op == "=":
                    self.vars[name] = v
                else:
                    a, b = _num(cur), _num(v)
                    self.vars[name] = {"+=": a + b, "-=": a - b, "*=": a * b, "/=": a / b if b else 0, "%=": a % b if b else 0}[op]


def run(prog: str, text: str, fs: str | None = None, variables: dict | None = None) -> str:
    if dangerous(prog):
        raise AwkError("program can run commands or write files")
    items = _P(_tokens(prog)).program()
    env = _Env(fs, variables or {})
    try:
        try:
            for kind, _, body in items:
                if kind == "BEGIN":
                    env.run_block(body)
        except _Exit:
            return "".join(env.out)
        for line in text.splitlines():
            env.nr += 1
            env.set_record(line)
            try:
                for kind, pat, body in items:
                    if kind == "MAIN" and (pat is None or env.truth(env.ev(pat))):
                        env.run_block(body)
            except _Next:
                continue
            except _Exit:
                break
        for kind, _, body in items:
            if kind == "END":
                try:
                    env.run_block(body)
                except _Exit:
                    break
        return "".join(env.out)
    except (IndexError, ValueError, KeyError, re.error) as e:
        raise AwkError(str(e)) from None
