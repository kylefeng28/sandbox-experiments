"""Adapter: bashlex tree -> shparse AST.

bashlex gives us command structure. Its `word` strings are already de-quoted, which would lose the quoted/unquoted
distinction the interpreter needs for word splitting, so every word is re-lexed from its *source text* (taken from the
node's position) with shparse's own word lexer.

Anything bashlex represents in a way we can't map faithfully raises ParseError (fail closed), as does anything bashlex
itself rejects. bashlex does not support `[[ ]]`, `(( ))`, `case`, and several expansions, so many real installers
don't parse with this backend; use it as a second opinion (see `cross_check`) rather than the primary parser.
"""

from __future__ import annotations

import bashlex
import bashlex.errors

from .. import shparse as S


class BashlexBackend:
    name = "bashlex"

    def parse(self, src: str) -> S.Seq:
        try:
            nodes = bashlex.parse(src)
        except bashlex.errors.ParsingError as e:
            raise S.ParseError(f"bashlex: {e}") from None
        except NotImplementedError as e:
            raise S.ParseError(f"bashlex: unsupported syntax ({e})") from None
        except Exception as e:      # bashlex raises assorted errors on odd input
            raise S.ParseError(f"bashlex: {type(e).__name__}: {e}") from None
        return _Convert(src).seq(nodes)


class _Convert:
    def __init__(self, src: str):
        self.src = src

    # -- helpers --
    def text(self, node) -> str:
        a, b = node.pos
        return self.src[a:b]

    def word(self, node) -> S.Word:
        return S.lex_word(self.text(node))

    def bad(self, node):
        raise S.ParseError(f"bashlex adapter: unsupported {node.kind} node")

    # -- statements --
    def _flat(self, nodes):
        for n in nodes:
            if n.kind == "list":
                yield from self._flat(n.parts)
            else:
                yield n

    def seq(self, nodes) -> S.Seq:
        """Runs of command nodes separated by operator nodes (; & && ||); `&&`/`||` chains become AndOr."""
        items, cur, op = [], None, None
        for n in self._flat(nodes):
            if n.kind == "operator":
                if n.op in (";", "&", "\n"):
                    if cur is not None:
                        items.append(cur)
                    cur, op = None, None
                elif n.op in ("&&", "||"):
                    op = n.op
                else:
                    raise S.ParseError(f"bashlex adapter: unsupported operator {n.op!r}")
                continue
            node = self.node(n)
            if cur is None:
                cur = node
            elif op is not None:
                rest = cur.rest if isinstance(cur, S.AndOr) else []
                cur = S.AndOr(cur.first if isinstance(cur, S.AndOr) else cur, rest + [(op, node)])
                op = None
            else:
                items.append(cur)
                cur = node
        if cur is not None:
            items.append(cur)
        return S.Seq(items)

    def body(self, node) -> S.Seq:
        if node.kind == "list":
            return self.seq(node.parts)
        return self.seq([node])

    def node(self, n):
        k = n.kind
        if k == "command":
            return self.command(n)
        if k == "pipeline":
            return self.pipeline(n)
        if k == "compound":
            return self.compound(n)
        if k == "function":
            return self.function(n)
        return self.bad(n)

    def pipeline(self, n):
        cmds, neg = [], False
        for p in n.parts:
            if p.kind == "pipe":
                if p.pipe != "|":
                    raise S.ParseError("bashlex adapter: |& is not supported")
            elif p.kind == "reservedword" and p.word == "!":
                neg = True
            else:
                cmds.append(self.node(p))
        return S.Pipeline(cmds, neg)

    def command(self, n) -> S.Simple:
        assigns, words, redirs = [], [], []
        for p in n.parts:
            if p.kind == "assignment":
                text = self.text(p)
                name, _, rest = text.partition("=")
                if not name.replace("_", "a").replace("+", "a").isalnum():
                    raise S.ParseError(f"bashlex adapter: odd assignment {text!r}")
                assigns.append((name, S.lex_word(rest) if rest else []))
            elif p.kind == "word":
                words.append(self.word(p))
            elif p.kind == "redirect":
                redirs.append(self.redirect(p))
            else:
                self.bad(p)
        return S.Simple(assigns, words, redirs, self.text(n))

    def redirect(self, p) -> S.Redir:
        fd = str(p.input) if isinstance(getattr(p, "input", None), int) else None
        if p.type in ("<<", "<<-"):
            hd = getattr(p, "heredoc", None)
            delim_src = self.text(p.output)
            quoted = delim_src != p.output.word
            delim = p.output.word
            body = hd.value if hd is not None else ""
            if body.endswith(delim):
                body = body[: -len(delim)]
            if p.type == "<<-":
                body = "".join(l.lstrip("\t") + "\n" for l in body.splitlines())
            h = S.Heredoc(delim, quoted, [body])
            return S.Redir("<<", fd, None, h)
        out = getattr(p, "output", None)
        if isinstance(out, int):
            target = [S.Lit(str(out))]
        elif out is not None:
            target = self.word(out)
        else:
            raise S.ParseError("bashlex adapter: redirect without target")
        return S.Redir(p.type, fd, target)

    def compound(self, n):
        # bashlex wraps if/for/while/until/case in a compound whose list holds the real node;
        # { } and ( ) are compounds whose list is [reservedword, body, reservedword].
        lst = n.list
        first = lst[0]
        if first.kind == "reservedword" and first.word in ("{", "("):
            inner = [x for x in lst[1:-1]]
            body = self.seq([y for x in inner for y in (x.parts if x.kind == "list" else [x])])
            return S.Group(body, subshell=(first.word == "("))
        if len(lst) == 1:
            return getattr(self, "k_" + first.kind, self.bad)(first)
        return self.bad(n)

    def k_if(self, n):
        branches, orelse, cond, state = [], None, None, None
        for p in n.parts:
            if p.kind == "reservedword":
                state = p.word
                continue
            seq = self.body(p)
            if state in ("if", "elif"):
                cond = seq
            elif state == "then":
                branches.append((cond, seq))
            elif state == "else":
                orelse = seq
        return S.If(branches, orelse)

    def k_for(self, n):
        var, items, state, body = None, [], None, None
        for p in n.parts:
            if p.kind == "reservedword":
                state = p.word
                continue
            if state == "for":
                var = p.word
            elif state == "in":
                items.append(self.word(p))
            elif state == "do":
                body = self.body(p)
        if body is None:
            raise S.ParseError("bashlex adapter: empty for body")
        return S.Loop("for", var, items if "in" in [q.word for q in n.parts if q.kind == "reservedword"] else None, None, body)

    def _while(self, n, kind):
        cond = body = None
        state = None
        for p in n.parts:
            if p.kind == "reservedword":
                state = p.word
                continue
            if state == kind:
                cond = self.body(p)
            elif state == "do":
                body = self.body(p)
        if cond is None or body is None:
            raise S.ParseError(f"bashlex adapter: malformed {kind}")
        return S.Loop(kind, None, None, cond, body)

    def k_while(self, n): return self._while(n, "while")
    def k_until(self, n): return self._while(n, "until")

    def function(self, n):
        name = body = None
        for p in n.parts:
            if p.kind == "word" and name is None:
                name = p.word
            elif p.kind == "compound":
                body = self.compound(p)
            elif p.kind == "command":
                body = self.command(p)
        if name is None or body is None:
            raise S.ParseError("bashlex adapter: malformed function")
        return S.FuncDef(name, body)
