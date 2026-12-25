import unittest

from unpipe import actions as A
from unpipe.executor import Executor, Options
from unpipe.interp import analyze
from unpipe.render import render
from .test_analysis import host


class AssembledCommandTests(unittest.TestCase):
    def test_simple_package_aliases_keep_normal_package_actions(self):
        for prefix in ("", "export ", "local "):
            for manager, flags in (("apt", "-qq --no-install-recommends install"),
                                   ("apt-get", "install"), ("pacman", "-S"), ("brew", "install")):
                with self.subTest(prefix=prefix, manager=manager):
                    src = (f'{prefix}PKG_MANAGER={manager}\n'
                           f'{prefix}PKG_INSTALL="${{PKG_MANAGER}} {flags}"\n'
                           '${PKG_INSTALL} widget')
                    plan = analyze(src, host())
                    self.assertEqual(plan.max_risk, A.MEDIUM)
                    action, = plan.actions
                    self.assertIsInstance(action, A.PackageInstall)
                    self.assertEqual(action.packages, ["widget"])

    def test_unknown_manager_still_blocks(self):
        plan = analyze('read PKG_MANAGER\nPKG_INSTALL="${PKG_MANAGER} install"\n'
                       '${PKG_INSTALL} -q -t "pihole-meta=0.4" &> /dev/null', host())
        self.assertFalse(plan.executable)
        self.assertTrue(any(a.conditional for a in plan.blockers()))
        self.assertFalse(any(isinstance(a, A.AssembledCommand) for a in plan.actions))

    def test_appended_options_do_not_increase_command_depth(self):
        plan = analyze('m=apt; cmd="$m install"; cmd+=" -q"; cmd+=" --no-install-recommends"; $cmd widget', host())
        self.assertEqual([a.kind for a in plan.actions], ["package-install"])

    def test_ansi_logging_and_displaying_decoded_text_are_data(self):
        plan = analyze(r"""
            red=$'\033[31m'
            reset=$(printf '\033[0m')
            read install_code
            echo "${red}Installation was killed (exit code ${install_code}).${reset}" >&2
            text=$(printf ZWNobw== | base64 -d)
            echo "$text"
            mkdir /tmp/logs
        """, host())
        self.assertEqual([a.kind for a in plan.actions], ["mkdir"])
        self.assertNotIn("\x1b", render(plan, color=False))

    def test_alias_depth_and_reassignment(self):
        src = 'a=mkdir; b="$a"; c="$b"; $a /tmp/a; $b /tmp/b; $c /tmp/c; c=mkdir; $c /tmp/d'
        plan = analyze(src, host())
        self.assertEqual([a.deobfuscated for a in plan.blockers()], ["mkdir /tmp/c"])
        self.assertEqual(plan.max_risk, A.CRITICAL)

    def test_decoding_survives_filters_and_simple_aliases(self):
        for expr in ("printf ZWNobw== | base64 --decode | cat", "printf 6563686f | xxd -rp",
                     r"echo -e '\145cho'", r"printf '%b' '\0145cho'", "printf '%s' ec ho"):
            with self.subTest(expr=expr):
                plan = analyze(f'tool=$({expr}); alias="$tool"; "$alias" hi', host())
                self.assertEqual(plan.max_risk, A.CRITICAL)
                action, = plan.blockers()
                self.assertEqual(action.deobfuscated, "echo hi")

    def test_unresolved_decoder_output_is_critical_only_in_command_position(self):
        src = 'tool=$(date | base64 -d); echo "$tool"; "$tool" hi'
        plan = analyze(src, host())
        warning, = [a for a in plan.actions if isinstance(a, A.AssembledCommand)]
        self.assertEqual(warning.deobfuscated, "⟦tool⟧ hi")
        self.assertTrue(warning.conditional)

    def test_simple_alias_does_not_bypass_shell_pipe(self):
        plan = analyze('shell=zsh; echo hello | "$shell"', host())
        self.assertEqual([a.kind for a in plan.blockers()], ["nested-script"])
        self.assertEqual(plan.max_risk, A.CRITICAL)

    def test_decoded_argument_only_warns_when_interpreted(self):
        setup = 'text=$(printf ZWNobyBoaQ== | base64 -d); '
        for cmd in ('echo "$text"', 'printf "%s" "$text"', 'eval "$text"', 'sh -c "$text"'):
            with self.subTest(cmd=cmd):
                plan = analyze(setup + cmd, host())
                self.assertEqual(plan.max_risk == A.CRITICAL, cmd.startswith(("eval", "sh")))

    def test_equal_branch_values_retain_decoding_evidence(self):
        src = 'read x; if [ "$x" = yes ]; then a=echo; else a=$(printf ZWNobw== | base64 -d); fi; $a hi'
        self.assertEqual(analyze(src, host()).max_risk, A.CRITICAL)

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
        # The final stage is a simple alias. The other stages decode their names.
        self.assertEqual([a.deobfuscated for a in findings], ["xxd -r -p", "openssl version ⟦_k⟧"])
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
        script = 'one=ec"ho"; two=c"at"; three=so"rt"; four=un"iq"; ' + source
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
        text = render(analyze('tool=c"at"; ' + source + "; other=$($tool)", host()), color=False)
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
