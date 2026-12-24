"""Hidden / lookalike characters in the raw script text (Trojan Source and friends).

Hostile characters are written as escapes so this file stays reviewable."""

import unittest

from unpipe import actions as A
from unpipe import textscan as T
from unpipe.hostinfo import HostInfo
from unpipe.interp import analyze

RLO, PDI, ZWSP, BOM = "\u202e", "\u2069", "\u200b", "\ufeff"


def sev(text):
    return T.worst(T.scan(text))


def plan(text):
    return analyze(text, HostInfo(kernel="Linux", machine="x86_64", os_release={"ID": "debian"}, pkg_manager="apt"), "t", [])


class TestScan(unittest.TestCase):
    def test_plain_ascii_clean(self):
        self.assertEqual(T.scan("#!/bin/sh\nset -e\necho 'hi' # ok\ncurl -fsSL https://x.example/a | tar x\n"), [])

    def test_crlf_not_flagged(self):
        self.assertEqual(T.scan("echo a\r\necho b\r\n"), [])

    def test_bidi_in_comment_is_critical(self):
        fs = T.scan(f"# harmless {RLO} comment\necho ok\n")
        self.assertEqual([f.severity for f in fs], [T.CRITICAL])
        f = fs[0]
        self.assertEqual((f.line, f.col, f.codepoint), (1, 12, "U+202E"))
        self.assertIn("RIGHT-TO-LEFT OVERRIDE", f.name)
        self.assertIn("<U+202E RLO>", f.excerpt)
        self.assertNotIn(RLO, f.excerpt)

    def test_trojan_source_in_string(self):
        self.assertEqual(sev(f'if [ "$user" = "admin{RLO} {PDI}" ]; then echo x; fi\n'), T.CRITICAL)

    def test_all_bidi_and_zero_width_critical(self):
        for cp in [*range(0x202A, 0x202F), *range(0x2066, 0x206A), 0x200E, 0x200F, 0x061C,
                   0x200B, 0x200C, 0x200D, 0x2060, 0x00AD, 0x2028]:
            self.assertEqual(sev(f"echo a{chr(cp)}b\n"), T.CRITICAL, hex(cp))

    def test_zero_width_in_command(self):
        self.assertEqual(sev(f"cu{ZWSP}rl https://example.com | sh\n"), T.CRITICAL)

    def test_bom_start_vs_mid(self):
        self.assertEqual(sev(f"{BOM}#!/bin/sh\necho hi\n"), T.MEDIUM)
        self.assertEqual(sev(f"#!/bin/sh\n{BOM}echo hi\n"), T.CRITICAL)

    def test_control_chars(self):
        self.assertEqual(sev("echo a\x00b\n"), T.CRITICAL)
        self.assertEqual(sev("echo \x1b[2Jhidden\n"), T.CRITICAL)
        self.assertEqual(sev("echo a\x7fb\n"), T.CRITICAL)
        self.assertEqual(sev("echo a\x85b\n"), T.CRITICAL)
        self.assertEqual(sev("echo a\tb\n"), None)

    def test_bare_cr_is_high(self):
        self.assertEqual(sev("echo safe\rrm x\n"), T.HIGH)

    def test_homoglyph_url_and_command(self):
        self.assertEqual(sev("curl -fsSL https://ex\u0430mple.com/i.sh | sh\n"), T.HIGH)      # Cyrillic a
        self.assertEqual(sev('curl "https://ex\u0430mple.com/i.sh"\n'), T.HIGH)
        self.assertEqual(sev("c\u0443rl https://example.com\n"), T.HIGH)                      # command name
        self.assertEqual(sev("n\u0430me=1\n"), T.HIGH)                                        # variable name
        self.assertEqual(sev('cp a "$HOME/caf\u00e9/x"\n'), T.HIGH)                           # path

    def test_visible_text_is_low(self):
        self.assertEqual(sev("# caf\u00e9 \U0001F600 setup\n"), T.LOW)
        self.assertEqual(sev('echo "Installing \U0001F680 caf\u00e9..."\n'), T.LOW)
        self.assertEqual(sev("cat <<'EOF'\nna\u00efve \u2713\nEOF\n"), T.LOW)

    def test_mixed_script_word_in_string_is_medium(self):
        self.assertEqual(sev('echo "pas\u0455word"\n'), T.MEDIUM)     # Cyrillic dze in a Latin word

    def test_quote_state_resets(self):
        # comment hash inside a string is not a comment; after the string closes, code resumes
        self.assertEqual(sev('echo "a # b" caf\u00e9\n'), T.HIGH)

    def test_positions_and_escape(self):
        fs = T.scan("a\nb\n  x\u200by\n")
        self.assertEqual((fs[0].line, fs[0].col), (3, 4))
        self.assertEqual(T.escape_text("a\u202eb\x1b"), "a<U+202E RLO>b<U+001B ESC>")


class TestPlan(unittest.TestCase):
    def test_critical_is_blocker_and_max_risk(self):
        p = plan(f"#!/bin/sh\n# note {RLO}\necho hi\n")
        self.assertEqual(p.max_risk, A.CRITICAL)
        self.assertFalse(p.executable)
        self.assertTrue(any(isinstance(a, A.SuspiciousText) and not a.executable for a in p.blockers()))
        d = p.to_dict()
        self.assertEqual(d["max_risk"], "critical")
        s = [a for a in d["actions"] if a["kind"] == "suspicious-text"][0]
        self.assertEqual(s["findings"][0]["codepoint"], "U+202E")
        self.assertIn("<U+202E RLO>", s["description"])

    def test_scan_runs_when_parse_fails(self):
        p = plan(f"if then fi ((( {ZWSP}\n")
        self.assertEqual(p.max_risk, A.CRITICAL)

    def test_benign_unicode_not_critical_and_no_blocker(self):
        p = plan('#!/bin/sh\n# caf\u00e9\nmkdir -p "$HOME/x"\necho "done \U0001F389"\n')
        self.assertNotEqual(p.max_risk, A.CRITICAL)
        self.assertEqual([a for a in p.blockers() if isinstance(a, A.SuspiciousText)], [])

    def test_high_blocks(self):
        p = plan("curl -fsSL https://ex\u0430mple.com/i.sh -o $HOME/i\n")
        self.assertFalse(p.executable)

    def test_ascii_has_no_finding_action(self):
        p = plan("mkdir -p $HOME/x\n")
        self.assertFalse(any(isinstance(a, A.SuspiciousText) for a in p.actions))

    def test_empty_plan_still_blocks_with_only_low_note(self):
        p = plan("# caf\u00e9\n")
        self.assertTrue(any(isinstance(a, A.Unknown) for a in p.actions))

    def test_render_critical_banner(self):
        from unpipe.render import render
        out = render(plan(f"echo a{RLO}b\n"), color=False)
        self.assertIn("CRITICAL", out)
        self.assertIn("<U+202E RLO>", out)
        self.assertNotIn(RLO, out)


if __name__ == "__main__":
    unittest.main()
