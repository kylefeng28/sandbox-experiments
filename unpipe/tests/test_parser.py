import unittest

from unpipe.shparse import (AndOr, Arith, Case, FuncDef, If, Loop, ParseError, Pipeline,
                              Simple, parse, word_literal)


class ParserTests(unittest.TestCase):
    def test_pipeline_and_andor(self):
        t = parse("curl -fsSL https://x.sh | sh -s -- -y && echo ok")
        self.assertIsInstance(t.items[0], AndOr)
        self.assertIsInstance(t.items[0].first, Pipeline)

    def test_heredoc_quoted_and_body(self):
        t = parse("cat > f <<'EOF'\nhello $x\nEOF\necho after\n")
        hd = t.items[0].redirs[1].heredoc
        self.assertTrue(hd.quoted)
        self.assertEqual(hd.body[0], "hello $x\n")
        self.assertEqual(len(t.items), 2)

    def test_case_if_function_loop(self):
        t = parse("f() { echo hi; }\nif [ a = b ]; then :; elif true; then :; else :; fi\n"
                  "case $x in a|b) echo ab ;; *) echo other ;; esac\nfor i in 1 2; do echo $i; done\n"
                  "while true; do break; done")
        kinds = [type(i) for i in t.items]
        self.assertEqual(kinds, [FuncDef, If, Case, Loop, Loop])
        self.assertEqual(len(t.items[2].clauses), 2)

    def test_double_bracket_regex_with_parens_and_pipes(self):
        t = parse('if [[ ! "$T" =~ ^(stable|latest|[0-9]+)$ ]]; then echo bad; fi')
        words = t.items[0].branches[0][0].items[0].words
        self.assertEqual(word_literal(words[-2]), "^(stable|latest|[0-9]+)$")

    def test_arrays_are_not_subshells(self):
        t = parse("local required=(curl mktemp uname)\nfoo+=(x)\n")
        self.assertTrue(all(isinstance(i, Simple) for i in t.items))
        self.assertEqual(len(t.items), 2)

    def test_arithmetic(self):
        t = parse("n=$((n + 1))\n(( i++ ))\nfor (( i=0; i<3; i++ )); do :; done")
        self.assertIsInstance(t.items[1], Arith)
        self.assertEqual(t.items[2].kind, "cfor")

    def test_nested_command_substitution_and_quotes(self):
        t = parse('x="$(echo "$(uname -m)" | tr a b)"')
        self.assertEqual(t.items[0].assigns[0][0], "x")

    def test_fd_redirects(self):
        t = parse("cmd 2>&1 >/dev/null; exec 9<>file")
        self.assertEqual(len(t.items), 2)

    def test_errors_carry_line_numbers(self):
        with self.assertRaises(ParseError) as cm:
            parse("echo ok\nif true; then\n  echo x\n")
        self.assertIn("line", str(cm.exception))
        with self.assertRaises(ParseError):
            parse('echo "unterminated')


if __name__ == "__main__":
    unittest.main()
