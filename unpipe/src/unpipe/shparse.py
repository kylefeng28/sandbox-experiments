"""Parser for the bash subset used by installer scripts"""

from __future__ import annotations

import re
from dataclasses import dataclass, field


class ParseError(Exception):
    pass


# ---- word parts ------------------------------------------------------------

@dataclass
class Lit:
    text: str
    quoted: bool = False
    encoded: bool = False


@dataclass
class Var:
    name: str
    op: str | None = None        # ':-', ':=', '-', '#', '##', '%', '%%', ':+', 'len', or None
    arg: list | None = None      # Word for op argument
    quoted: bool = False


@dataclass
class CmdSub:
    script: str
    quoted: bool = False


@dataclass
class ArrayLit:
    """name=(a b "c d"): the element words, kept unevaluated."""
    words: list


@dataclass
class Unk:
    text: str


Word = list  # list[Lit | Var | CmdSub | Unk]


def word_literal(w: Word) -> str | None:
    """The word's text if it's purely literal, else None."""
    if all(isinstance(p, Lit) for p in w):
        return "".join(p.text for p in w)
    return None


def render_word(w: Word) -> str:
    out = []
    for p in w:
        if isinstance(p, Lit):
            out.append(p.text)
        elif isinstance(p, Var):
            out.append("${%s%s}" % (p.name, (p.op or "") if p.op != "len" else ""))
        elif isinstance(p, CmdSub):
            out.append("$(%s)" % p.script.strip())
        elif isinstance(p, ArrayLit):
            out.append("(" + " ".join(render_word(x) for x in p.words) + ")")
        else:
            out.append(p.text)
    return "".join(out)


# ---- AST -------------------------------------------------------------------

@dataclass
class Heredoc:
    delim: str
    quoted: bool
    body: list = field(default_factory=lambda: [""])  # filled at next newline (1-elem list = mutable str)


@dataclass
class Redir:
    op: str                       # > >> < >& <<  etc
    fd: str | None
    target: Word | None = None
    heredoc: Heredoc | None = None


@dataclass
class Simple:
    assigns: list                 # [(name, Word)]
    words: list                   # [Word]
    redirs: list
    source: str = field(default="", compare=False, repr=False)


@dataclass
class Pipeline:
    cmds: list
    negate: bool = False


@dataclass
class AndOr:
    first: object
    rest: list                    # [(op, node)]


@dataclass
class Seq:
    items: list


@dataclass
class If:
    branches: list                # [(cond Seq, body Seq)]
    orelse: object | None


@dataclass
class Case:
    subject: Word
    clauses: list                 # [([Word patterns], Seq)]


@dataclass
class Loop:
    kind: str                     # for / while / until
    var: str | None
    items: list | None
    cond: object | None
    body: object


@dataclass
class Arith:
    text: str


@dataclass
class FuncDef:
    name: str
    body: object


@dataclass
class Group:
    body: object
    subshell: bool = False


# ---- lexer -----------------------------------------------------------------

_OPS3 = ("<<-", "<<<", ";;&")
_OPS2 = ("&&", "||", ";;", ">>", "<<", ">&", "<&", "&>", ";&", "|&", "<>", ">|")
_OPCH = set(";&|()<>")
_SPECIAL_VARS = set("?$!#@*-0123456789")


def _find_close(s: str, i: int, open_c: str, close_c: str) -> int:
    """s[i] is just past an opener; return index of its matching closer."""
    depth, n = 1, len(s)
    while i < n:
        c = s[i]
        if c == "\\":
            i += 2
            continue
        if c == "'" and open_c != "{":
            j = s.find("'", i + 1)
            i = (j if j >= 0 else n) + 1
            continue
        if c == '"':
            i += 1
            while i < n and s[i] != '"':
                i += 2 if s[i] == "\\" else 1
            i += 1
            continue
        if c == open_c:
            depth += 1
        elif c == close_c:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise ParseError(f"unterminated {open_c}")


class Lexer:
    def __init__(self, src: str):
        self.s = src
        self.i = 0
        self.tokens: list = []          # ('word', Word) | ('op', str) | ('nl',) | ('redir', op, fd, Heredoc|None)
        self.pending: list[Heredoc] = []
        self.dbl = False                # inside [[ ... ]]: (, ), |, <, > are ordinary word characters
        self.pos: list[int] = []        # exclusive end offset of each token

    def run(self) -> list:
        s, n = self.s, len(self.s)
        while self.i < n:
            start = self.i
            while len(self.pos) < len(self.tokens):
                self.pos.append(start)
            c = s[self.i]
            if c == "\n":
                self.i += 1
                self._read_heredocs()
                self.tokens.append(("nl",))
            elif c in " \t":
                self.i += 1
            elif c == "\\" and s[self.i:self.i + 2] == "\\\n":
                self.i += 2
            elif c == "#":
                while self.i < n and s[self.i] != "\n":
                    self.i += 1
            elif (c == "(" and s[self.i + 1:self.i + 2] == "(" and not self.dbl and self._arith()):
                pass
            elif not self.dbl and (c in _OPCH or (c.isdigit() and self._fd_redir())):
                self._operator()
            else:
                w = self._word()
                self.tokens.append(("word", w))
                lit = "".join(p.text for p in w if isinstance(p, Lit)) if all(isinstance(p, Lit) and not p.quoted for p in w) else None
                if lit == "[[" and self._cmd_position():
                    self.dbl = True
                elif lit == "]]":
                    self.dbl = False
        if self.pending:
            raise ParseError("unterminated heredoc")
        while len(self.pos) < len(self.tokens):
            self.pos.append(n)
        return self.tokens

    def _cmd_position(self, back: int = 2) -> bool:
        """Is the token about to be (or just) emitted in command position? back=2 after emitting, 1 before."""
        if len(self.tokens) < back:
            return True
        prev = self.tokens[-back]
        if prev[0] in ("nl", "op", "redir"):
            return prev[0] != "redir"
        if prev[0] == "word" and len(prev[1]) == 1 and isinstance(prev[1][0], Lit):
            return prev[1][0].text in ("if", "elif", "while", "until", "then", "do", "else", "!", "{")
        return False

    def _arith(self) -> bool:
        """`(( expr ))` in command position (or after `for`)."""
        if not (self._cmd_position(1) or (self.tokens and self.tokens[-1] == ("word", [Lit("for")]))):
            return False
        try:
            end = _find_close(self.s, self.i + 1, "(", ")")
        except ParseError:
            return False
        if self.s[end - 1] != ")":
            return False
        self.tokens.append(("arith", self.s[self.i + 2:end - 1]))
        self.i = end + 1
        return True

    def _fd_redir(self) -> bool:
        j = self.i
        while j < len(self.s) and self.s[j].isdigit():
            j += 1
        return j < len(self.s) and self.s[j] in "<>"

    def _operator(self):
        s = self.s
        fd = None
        if s[self.i].isdigit():
            j = self.i
            while s[j].isdigit():
                j += 1
            fd, self.i = s[self.i:j], j
        for ops in (_OPS3, _OPS2):
            for op in ops:
                if s.startswith(op, self.i):
                    return self._emit_op(op, fd, len(op))
        return self._emit_op(s[self.i], fd, 1)

    def _emit_op(self, op: str, fd, ln: int):
        self.i += ln
        if op in ("<", ">", ">>", ">&", "<&", "&>", "<<<", "<>", ">|") or fd is not None:
            if s_next_is_paren(self.s, self.i) and op in ("<", ">"):  # process substitution <( ) >( )
                end = _find_close(self.s, self.i + 1, "(", ")")
                self.tokens.append(("word", [Unk(self.s[self.i - 1:end + 1])]))
                self.i = end + 1
                return
            self.tokens.append(("redir", op, fd, None))
        elif op in ("<<", "<<-"):
            while self.i < len(self.s) and self.s[self.i] in " \t":
                self.i += 1
            w = self._word()
            raw = "".join(p.text for p in w if isinstance(p, Lit))
            quoted = any(isinstance(p, Lit) and p.quoted for p in w)
            hd = Heredoc(delim=raw, quoted=quoted)
            hd.strip_tabs = op == "<<-"  # type: ignore[attr-defined]
            self.pending.append(hd)
            self.tokens.append(("redir", "<<", fd, hd))
        else:
            self.tokens.append(("op", op))

    def _read_heredocs(self):
        s = self.s
        for hd in self.pending:
            lines = []
            while self.i <= len(s):
                j = s.find("\n", self.i)
                line = s[self.i:] if j < 0 else s[self.i:j]
                self.i = len(s) + 1 if j < 0 else j + 1
                check = line.lstrip("\t") if getattr(hd, "strip_tabs", False) else line
                if check == hd.delim:
                    break
                lines.append(check if getattr(hd, "strip_tabs", False) else line)
            else:
                raise ParseError("unterminated heredoc")
            hd.body[0] = "\n".join(lines) + ("\n" if lines else "")
        self.i = min(self.i, len(s))
        self.pending = []

    # -- words --
    def _word(self) -> Word:
        s, n = self.s, len(self.s)
        parts: list = []
        buf: list[str] = []

        def flush(q=False):
            if buf:
                parts.append(Lit("".join(buf), q))
                buf.clear()

        while self.i < n:
            c = s[self.i]
            if c in " \t\n":
                break
            if c in _OPCH and (not self.dbl or (not parts and "".join(buf) == "]]")):
                break
            if c == "\\":
                if s[self.i + 1:self.i + 2] == "\n":
                    self.i += 2
                    continue
                flush()
                parts.append(Lit(s[self.i + 1:self.i + 2], True))
                self.i += 2
            elif c == "'":
                j = s.find("'", self.i + 1)
                if j < 0:
                    raise ParseError("unterminated '")
                flush()
                parts.append(Lit(s[self.i + 1:j], True))
                self.i = j + 1
            elif c == '"':
                flush()
                self.i += 1
                parts.extend(self._dquote())
            elif c == "`":
                j = s.find("`", self.i + 1)
                if j < 0:
                    raise ParseError("unterminated `")
                flush()
                parts.append(CmdSub(s[self.i + 1:j]))
                self.i = j + 1
            elif c == "$":
                flush()
                parts.append(self._dollar(False))
            else:
                buf.append(c)
                self.i += 1
        flush()
        return parts

    def _dquote(self) -> list:
        s, n = self.s, len(self.s)
        parts: list = []
        buf: list[str] = []

        def flush():
            if buf:
                parts.append(Lit("".join(buf), True))
                buf.clear()

        while self.i < n and s[self.i] != '"':
            c = s[self.i]
            if c == "\\" and s[self.i + 1:self.i + 2] in ('$', '"', "\\", "`", "\n"):
                if s[self.i + 1] != "\n":
                    buf.append(s[self.i + 1])
                self.i += 2
            elif c == "$":
                flush()
                parts.append(self._dollar(True))
            elif c == "`":
                j = s.find("`", self.i + 1)
                if j < 0:
                    raise ParseError("unterminated `")
                flush()
                parts.append(CmdSub(s[self.i + 1:j], True))
                self.i = j + 1
            else:
                buf.append(c)
                self.i += 1
        if self.i >= n:
            raise ParseError('unterminated "')
        self.i += 1
        flush()
        if not parts:
            parts.append(Lit("", True))
        return parts

    def _dollar(self, quoted: bool):
        s = self.s
        nxt = s[self.i + 1:self.i + 2]
        if nxt == "(":
            if s[self.i + 2:self.i + 3] == "(":
                end = _find_close(s, self.i + 2, "(", ")")
                txt = s[self.i:end + 1]
                self.i = end + 1
                return Unk(txt)
            end = _find_close(s, self.i + 2, "(", ")")
            body = s[self.i + 2:end]
            self.i = end + 1
            return CmdSub(body, quoted)
        if nxt == "{":
            end = _find_close(s, self.i + 2, "{", "}")
            body = s[self.i + 2:end]
            self.i = end + 1
            return self._param(body, quoted)
        if nxt == "'":  # $'..' ANSI-C quoting
            j = s.find("'", self.i + 2)
            if j < 0:
                raise ParseError("unterminated $'")
            txt = s[self.i + 2:j]
            self.i = j + 1
            return Lit(txt.encode().decode("unicode_escape", "ignore"), True,
                       encoded=bool(re.search(r"\\[0-7xuU]", txt)))
        if nxt and (nxt.isalpha() or nxt == "_"):
            j = self.i + 1
            while j < len(s) and (s[j].isalnum() or s[j] == "_"):
                j += 1
            name = s[self.i + 1:j]
            self.i = j
            return Var(name, quoted=quoted)
        if nxt and nxt in _SPECIAL_VARS:
            self.i += 2
            return Var(nxt, quoted=quoted)
        self.i += 1
        return Lit("$")

    def _param(self, body: str, quoted: bool):
        m = re.fullmatch(r"(#?)([A-Za-z_]\w*)\[(@|\*|\d+)\]", body)      # ${a[@]} ${#a[@]} ${a[2]}
        if m:
            if m[1]:
                return Var(m[2], "alen", quoted=quoted)
            if m[3] in ("@", "*"):
                return Var(m[2], "arr@", quoted=quoted)
            return Var(m[2], "idx", [Lit(m[3])], quoted=quoted)
        if body.startswith("#") and len(body) > 1 and (body[1].isalpha() or body[1] == "_"):
            return Var(body[1:], "len", quoted=quoted)
        j = 0
        while j < len(body) and (body[j].isalnum() or body[j] == "_" or (j == 0 and body[j] in _SPECIAL_VARS)):
            j += 1
        name, rest = body[:j], body[j:]
        if not name:
            return Unk("${%s}" % body)
        if not rest:
            return Var(name, quoted=quoted)
        for op in (":-", ":=", ":+", "##", "%%", "-", "=", "+", "#", "%"):
            if rest.startswith(op):
                return Var(name, op, Lexer(rest[len(op):])._word_until_end(), quoted=quoted)
        return Unk("${%s}" % body)  # ${x//a/b}, ${x:1:3}, ${x^^}...

    def _word_until_end(self) -> Word:
        # for ${x:-default}: the whole remainder is one word (spaces allowed)
        s = self.s
        parts: list = []
        sub = Lexer(s)
        buf = []
        while sub.i < len(s):
            c = s[sub.i]
            if c == "$":
                if buf:
                    parts.append(Lit("".join(buf)))
                    buf = []
                parts.append(sub._dollar(False))
            elif c == '"' or c == "'":
                q = c
                j = s.find(q, sub.i + 1)
                if j < 0:
                    raise ParseError("unterminated quote in ${}")
                buf.append(s[sub.i + 1:j])
                sub.i = j + 1
            else:
                buf.append(c)
                sub.i += 1
        if buf:
            parts.append(Lit("".join(buf)))
        return parts


def s_next_is_paren(s: str, i: int) -> bool:
    return s[i:i + 1] == "("


# ---- parser ----------------------------------------------------------------

_KW = {"if", "then", "elif", "else", "fi", "case", "esac", "for", "while", "until",
       "do", "done", "in", "function", "{", "}", "!", "[[", "]]"}


class Parser:
    def __init__(self, tokens: list, src: str = "", pos: list | None = None):
        self.t = tokens
        self.p = 0
        self.src, self.tpos = src, pos or []

    def line(self) -> int:
        if not self.tpos:
            return 0
        i = self.tpos[min(self.p, len(self.tpos) - 1)] if self.tpos else 0
        return self.src.count("\n", 0, i) + 1

    # token helpers
    def peek(self):
        return self.t[self.p] if self.p < len(self.t) else None

    def kw(self, tok=None) -> str | None:
        tok = tok or self.peek()
        if tok and tok[0] == "word":
            lit = word_literal(tok[1])
            if lit is not None and not any(isinstance(x, Lit) and x.quoted for x in tok[1]):
                return lit
        return None

    def is_op(self, *ops) -> bool:
        tok = self.peek()
        return bool(tok and tok[0] == "op" and tok[1] in ops)

    def skip_nl(self):
        while self.peek() and (self.peek()[0] == "nl" or self.is_op(";")):
            self.p += 1

    def expect_kw(self, name: str):
        self.skip_nl()
        if self.kw() != name:
            raise ParseError(f"expected '{name}'")
        self.p += 1

    # grammar
    def parse(self) -> Seq:
        seq = self.parse_seq(set())
        if self.peek() is not None:
            raise ParseError(f"unexpected token {self.peek()!r}")
        return seq

    def parse_seq(self, stop: set) -> Seq:
        items = []
        while True:
            self.skip_nl()
            tok = self.peek()
            if tok is None:
                break
            if self.kw() in stop or (tok[0] == "op" and tok[1] in stop):
                break
            items.append(self.parse_andor())
            if self.is_op("&"):
                self.p += 1
        return Seq(items)

    def parse_andor(self):
        first = self.parse_pipeline()
        rest = []
        while self.is_op("&&", "||"):
            op = self.peek()[1]
            self.p += 1
            while self.peek() and self.peek()[0] == "nl":
                self.p += 1
            rest.append((op, self.parse_pipeline()))
        return AndOr(first, rest) if rest else first

    def parse_pipeline(self):
        neg = False
        if self.kw() == "!":
            neg = True
            self.p += 1
        cmds = [self.parse_command()]
        while self.is_op("|", "|&"):
            self.p += 1
            while self.peek() and self.peek()[0] == "nl":
                self.p += 1
            cmds.append(self.parse_command())
        return Pipeline(cmds, neg) if (len(cmds) > 1 or neg) else cmds[0]

    def parse_command(self):
        tok = self.peek()
        if tok is None:
            raise ParseError("unexpected end of input")
        if tok[0] == "arith":
            self.p += 1
            return Arith(tok[1])
        k = self.kw()
        if k == "if":
            return self.parse_if()
        if k == "case":
            return self.parse_case()
        if k in ("for", "while", "until"):
            return self.parse_loop(k)
        if k == "{":
            self.p += 1
            body = self.parse_seq({"}"})
            self.expect_kw("}")
            return self._with_redirs(Group(body))
        if k == "function":
            self.p += 1
            name = self.kw()
            if name is None:
                raise ParseError("bad function name")
            self.p += 1
            if self.is_op("("):
                self.p += 2
            return FuncDef(name, self._func_body())
        if tok[0] == "op" and tok[1] == "(":
            self.p += 1
            body = self.parse_seq({")"})
            if not self.is_op(")"):
                raise ParseError("expected ')'")
            self.p += 1
            return self._with_redirs(Group(body, True))
        # name() { ... }
        if (tok[0] == "word" and k is not None and "=" not in k and self.p + 2 < len(self.t)
                and self.t[self.p + 1] == ("op", "(") and self.t[self.p + 2] == ("op", ")")):
            self.p += 3
            return FuncDef(k, self._func_body())
        if k in ("then", "elif", "else", "fi", "do", "done", "esac", "}", "in"):
            raise ParseError(f"unexpected '{k}'")
        return self.parse_simple()

    def _func_body(self):
        while self.peek() and self.peek()[0] == "nl":
            self.p += 1
        return self.parse_command()

    def _with_redirs(self, node):
        # redirections on compound commands are ignored (rare in installers)
        while self.peek() and self.peek()[0] == "redir":
            self.p += 1
            if self.peek() and self.peek()[0] == "word":
                self.p += 1
        return node

    def parse_if(self):
        self.p += 1
        branches, orelse = [], None
        cond = self.parse_seq({"then"})
        self.expect_kw("then")
        body = self.parse_seq({"elif", "else", "fi"})
        branches.append((cond, body))
        while True:
            self.skip_nl()
            k = self.kw()
            if k == "elif":
                self.p += 1
                cond = self.parse_seq({"then"})
                self.expect_kw("then")
                body = self.parse_seq({"elif", "else", "fi"})
                branches.append((cond, body))
            elif k == "else":
                self.p += 1
                orelse = self.parse_seq({"fi"})
            elif k == "fi":
                self.p += 1
                break
            else:
                raise ParseError("unterminated if")
        return self._with_redirs(If(branches, orelse))

    def parse_case(self):
        self.p += 1
        tok = self.peek()
        if not tok or tok[0] != "word":
            raise ParseError("bad case")
        subject = tok[1]
        self.p += 1
        self.skip_nl()
        if self.kw() != "in":
            raise ParseError("expected 'in'")
        self.p += 1
        clauses = []
        while True:
            self.skip_nl()
            if self.kw() == "esac":
                self.p += 1
                break
            if self.is_op("("):
                self.p += 1
            pats = []
            while True:
                tok = self.peek()
                if not tok or tok[0] != "word":
                    raise ParseError("bad case pattern")
                pats.append(tok[1])
                self.p += 1
                if self.is_op("|"):
                    self.p += 1
                    continue
                break
            if not self.is_op(")"):
                raise ParseError("expected ')' in case")
            self.p += 1
            body = self.parse_seq({";;", ";&", ";;&", "esac"})
            if self.is_op(";;", ";&", ";;&"):
                self.p += 1
            clauses.append((pats, body))
        return self._with_redirs(Case(subject, clauses))

    def parse_loop(self, kind: str):
        self.p += 1
        var = items = cond = None
        if kind == "for" and self.peek() and self.peek()[0] == "arith":
            self.p += 1
            self.skip_nl()
            self.expect_kw("do")
            body = self.parse_seq({"done"})
            self.expect_kw("done")
            return Loop("cfor", None, None, None, body)
        if kind == "for":
            tok = self.peek()
            var = self.kw(tok)
            self.p += 1
            self.skip_nl()
            if self.kw() == "in":
                self.p += 1
                items = []
                while self.peek() and self.peek()[0] == "word" and self.kw() != "do":
                    items.append(self.peek()[1])
                    self.p += 1
            self.skip_nl()
        else:
            cond = self.parse_seq({"do"})
        self.expect_kw("do")
        body = self.parse_seq({"done"})
        self.expect_kw("done")
        return self._with_redirs(Loop(kind, var, items, cond, body))

    def parse_simple(self) -> Simple:
        start = self.tpos[self.p - 1] if self.tpos and self.p else 0
        assigns, words, redirs = [], [], []
        in_dbl = False
        while True:
            tok = self.peek()
            if tok is None or tok[0] in ("nl", "arith"):
                break
            if tok[0] == "op":
                if in_dbl and tok[1] in ("&&", "||", "(", ")"):
                    words.append([Lit(tok[1])])
                    self.p += 1
                    continue
                break
            if tok[0] == "redir":
                self.p += 1
                if tok[3] is not None:
                    redirs.append(Redir("<<", tok[2], None, tok[3]))
                else:
                    t2 = self.peek()
                    if not t2 or t2[0] != "word":
                        raise ParseError("redirection without target")
                    self.p += 1
                    redirs.append(Redir(tok[1], tok[2], t2[1]))
                continue
            w = tok[1]
            self.p += 1
            last = w[-1] if w else None
            if isinstance(last, Lit) and not last.quoted and last.text.endswith("=") and self.is_op("("):
                self.p += 1                       # array literal: name=(a b "c d")
                elems = []
                while self.peek() and not self.is_op(")"):
                    t2 = self.peek()
                    if t2[0] == "word":
                        elems.append(t2[1])
                    elif t2[0] != "nl":
                        raise ParseError("unsupported syntax inside array literal")
                    self.p += 1
                if not self.is_op(")"):
                    raise ParseError("unterminated array literal")
                self.p += 1
                w = w + [ArrayLit(elems)]
            if not words and w and isinstance(w[0], Lit) and not w[0].quoted:
                m = re.match(r"^([A-Za-z_]\w*)(\+?)=", w[0].text)
                if m:
                    rest = ([Lit(w[0].text[m.end():])] if w[0].text[m.end():] else []) + w[1:]
                    assigns.append((m[1] + m[2], rest))
                    continue
            if not words and word_literal(w) == "[[":
                in_dbl = True
            elif in_dbl and word_literal(w) == "]]":
                in_dbl = False
            words.append(w)
        if not (assigns or words or redirs):
            raise ParseError(f"unexpected token {self.peek()!r}")
        source = self.src[start:self.tpos[self.p - 1]].strip() if self.tpos else ""
        return Simple(assigns, words, redirs, source)


def lex_word(text: str) -> Word:
    """Split the source text of ONE shell word into Lit/Var/CmdSub parts (quoting preserved).
    Used by alternative parser backends that find word boundaries themselves."""
    lx = Lexer(text)
    w = lx._word()
    if lx.i < len(text):
        raise ParseError(f"cannot lex word {text!r}")
    return w


def parse(src: str) -> Seq:
    lx = Lexer(src)
    try:
        toks = lx.run()
    except ParseError as e:
        raise ParseError(f"{e} (line {src.count(chr(10), 0, lx.i) + 1})") from None
    p = Parser(toks, src, lx.pos)
    try:
        return p.parse()
    except ParseError as e:
        raise ParseError(f"{e} (line {p.line()})") from None
