import unittest

from unpipe import actions as A
from unpipe.executor import Executor, Options
from unpipe.interp import analyze
from unpipe.render import render
from .test_analysis import host


class AssembledCommandTests(unittest.TestCase):
    def test_pipeline_inside_assignment(self):
        setup = r"""
            first=$(printf '\170\170\144')
            tool=$(printf '\x6f\u0070en\U00000073sl')
            end=cat
            _z=(41 42)
        """
        source = """_r=$(printf '%s' "${_z[@]}" | ${first} -r -p | ${tool} version "$_k" | ${end})"""
        plan = analyze(setup + source, host())
        findings = [a for a in plan.actions if isinstance(a, A.AssembledCommand)]
        self.assertEqual([a.deobfuscated for a in findings], ["xxd -r -p", "openssl version ⟦_k⟧", "cat"])
        for a in findings:
            self.assertEqual(a.obfuscated, source)
            self.assertEqual(a.risk, A.CRITICAL)
            self.assertIn(a, Executor(plan, Options(allow_exec=True)).blockers())
        self.assertTrue(findings[1].conditional)
        text = render(plan, color=False)
        self.assertIn("[CRITICAL] found obfuscated/assembled command:", text)
        self.assertEqual(text.count(source), 1)
        self.assertIn("deobfuscated: openssl version ⟦_k⟧  [conditional]", text)
        self.assertNotIn("Trojan Source", text)

    def test_four_stages_share_one_source_in_plan_and_nested_findings(self):
        source = 'result=$($one hi | $two | $three | $four)'
        script = 'one=echo; two=cat; three=sort; four=uniq; ' + source
        plan = analyze(script, host())
        self.assertEqual(len([a for a in plan.to_dict()["actions"] if a["kind"] == "assembled-command"]), 4)
        nested = analyze("printf '%s' '" + script + "' | zsh", host())
        shell, = [a for a in nested.actions if isinstance(a, A.NestedScript)]
        for text in (render(plan, color=False), "\n".join(shell.findings)):
            self.assertEqual(text.count(source), 1)
            self.assertEqual(text.count("[CRITICAL] found obfuscated/assembled command:"), 1)
            self.assertEqual([line.split("deobfuscated: ")[1] for line in text.splitlines()
                              if "deobfuscated: " in line], ["echo hi", "cat", "sort", "uniq"])

    def test_repeat_counts_and_privilege_stay_with_their_stage(self):
        source = 'out=$($tool | sudo $tool | $tool)'
        text = render(analyze("tool=cat; " + source + "; other=$($tool)", host()), color=False)
        self.assertEqual(text.count(source), 1)
        self.assertEqual(text.count("other=$($tool)"), 1)
        self.assertIn("deobfuscated: cat  (x2)", text)
        self.assertIn("deobfuscated: cat  [needs sudo]", text)

    def test_assembled_command_alone_blocks_and_preserves_actions(self):
        for src in (r"""a=mk; b=dir; "${a}${b}" /tmp/example""",
                    r"""$(printf '\155\x6b\u0064ir') /tmp/example""",
                    r"""$'\x6dkdir' /tmp/example""",
                    r"""mk'di'r /tmp/example"""):
            with self.subTest(src=src):
                plan = analyze(src, host())
                self.assertFalse(plan.executable)
                a, = plan.blockers()
                self.assertEqual(a.to_dict()["kind"], "assembled-command")
                self.assertEqual(a.to_dict()["deobfuscated"], "mkdir /tmp/example")
                self.assertEqual(plan.max_risk, A.CRITICAL)
                self.assertEqual(plan.actions[-1].kind, "mkdir")

    def test_wrapper_and_control_characters(self):
        src = r"""cmd=$(printf '\145cho'); sudo env "${cmd}" "$(printf '\033[2J')" """
        plan = analyze(src, host())
        a, = plan.blockers()
        self.assertTrue(a.privileged)
        self.assertEqual(a.risk, A.CRITICAL)
        self.assertEqual(a.obfuscated, src.split("; ")[1].strip())
        self.assertNotIn("\x1b", render(plan, color=False))
        self.assertIn("<U+001B ESC>", a.describe())

    def test_ordinary_data_and_directory_expansion(self):
        for src in (r"""v=$(printf '\x61'); mkdir "/tmp/$v" """,
                    r"""printf '\143\165\162\154' > /tmp/example""",
                    r""""$HOME/bin/tool" --version"""):
            self.assertNotEqual(analyze(src, host()).max_risk, A.CRITICAL)
