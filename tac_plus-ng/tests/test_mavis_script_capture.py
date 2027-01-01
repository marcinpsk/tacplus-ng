"""A $N capture in a MAVIS script gives the text that the latest regex matched.

The script kept a pointer into the value of the matched attribute. A later "set" or "unset" of that attribute
released the value, and a $N after it read the old memory. Now the script keeps its own copy of the matched text.
"""

import re

from tactest import DaemonTestCase
from test_regex_match_error import mavistest_outputs

VALUE = "a" * 40 + "b" * 40
CAPTURE = "a" * 40

SCRIPT = """id = test {
	mavis module = null {
		script in {
			set $CUSTOM_0 = "%s"
			set $CUSTOM_2 = "yy"
			eval ($CUSTOM_0 =~ /^(a+)/)
%s
			set $CUSTOM_1 = "<$1>"
			set $RESULT = ACK
			return
		}
	}
}
"""


class MavisScriptCapture(DaemonTestCase):
    CONFIG = None

    def answer(self, statements, cfg=None):
        """The attributes of the answer of mavistest; the statements come after the match and before the use of $1."""
        cfg = cfg or SCRIPT % (VALUE, statements)
        (output,) = mavistest_outputs(self.scratch_file("mavistest.cfg", cfg), b"alice")
        self.assertRegex(output, re.compile(r"^RESULT\s+ACK$", re.M))
        return dict(m.groups() for m in re.finditer(r"^(CUSTOM_\d)\s+(.*)$", output, re.M))

    def test_attribute_not_changed(self):
        self.assertEqual(self.answer("set $CUSTOM_3 = \"$1\"")["CUSTOM_1"], "<%s>" % CAPTURE)

    def test_set_of_the_matched_attribute(self):
        """The new value has the length of the old one: the allocator gives the new copy the released block."""
        av = self.answer("set $CUSTOM_0 = \"%s\"" % ("c" * len(VALUE)))
        self.assertEqual(av["CUSTOM_1"], "<%s>" % CAPTURE)
        self.assertEqual(av["CUSTOM_0"], "c" * len(VALUE))

    def test_set_of_the_matched_attribute_from_its_capture(self):
        av = self.answer("set $CUSTOM_0 = \"$1-x\"")
        self.assertEqual(av["CUSTOM_1"], "<%s>" % CAPTURE)
        self.assertEqual(av["CUSTOM_0"], CAPTURE + "-x")

    def test_unset_of_the_matched_attribute(self):
        av = self.answer("unset $CUSTOM_0")
        self.assertEqual(av["CUSTOM_1"], "<%s>" % CAPTURE)
        self.assertNotIn("CUSTOM_0", av)

    def test_set_in_a_branch(self):
        av = self.answer("if ($CUSTOM_2 == yy) { set $CUSTOM_0 = \"%s\" }" % ("c" * len(VALUE)))
        self.assertEqual(av["CUSTOM_1"], "<%s>" % CAPTURE)

    def test_toupper_of_the_matched_attribute(self):
        """toupper changes the value in place: $1 is the text that matched, not the new text."""
        av = self.answer("toupper $CUSTOM_0")
        self.assertEqual(av["CUSTOM_1"], "<%s>" % CAPTURE)
        self.assertEqual(av["CUSTOM_0"], VALUE.upper())

    def test_failed_match_after_the_match(self):
        """$1 comes from the latest match; a regex that does not match gives no substrings."""
        self.assertEqual(self.answer("eval ($CUSTOM_2 =~ /^(x+)$/)")["CUSTOM_1"], "<>")

    def test_match_of_an_undefined_attribute(self):
        """With no value, no match is done: $1 stays from the match before."""
        self.assertEqual(self.answer("eval ($CUSTOM_3 =~ /^(x+)$/)")["CUSTOM_1"], "<%s>" % CAPTURE)

    def test_next_module(self):
        """The script of the next module gets no substrings of the match in the script of this module."""
        cfg = """id = test {
	mavis module = null {
		script in {
			set $CUSTOM_0 = "%s"
			eval ($CUSTOM_0 =~ /^(a+)/)
			set $CUSTOM_0 = "%s"
		}
	}
	mavis module = null {
		script in {
			set $CUSTOM_1 = "<$1>"
			set $RESULT = ACK
			return
		}
	}
}
""" % (VALUE, "c" * len(VALUE))
        self.assertEqual(self.answer(None, cfg)["CUSTOM_1"], "<>")
