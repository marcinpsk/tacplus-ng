"""Packet debug shows the shared key only with the USERINPUT debug flag, as it shows the user input."""

import os
import unittest

from tactest import SOURCE, DaemonTestCase, config
from tactest.daemon import prefix

KEY = "tacacs-Key-7Qx"
RADIUS_KEY = "radius-Key-9Wz"
DEBUG_PACKET = 1 << 5
DICTIONARY = os.path.join(SOURCE, "tac_plus-ng", "sample", "radius-dict.cfg")


class DebugKey:
    """A login with "debug = PACKET" and with "debug = PACKET USERINPUT"; the key text in the debug output of each."""

    CONFIG = None

    def debug_output(self, debug):
        d = self.start_daemon("\tdebug = %s\n" % debug + self.BODY, key=KEY, udp=self.UDP, debug=DEBUG_PACKET)
        self.request(d)
        with open(d.stderr_path, errors="replace") as f:
            return f.read()

    def test_packet_hides_the_key(self):
        out = self.debug_output("PACKET")
        self.assertIn("key used: <hidden>", out)
        self.assertNotIn(self.SECRET, out)

    def test_userinput_shows_the_key(self):
        out = self.debug_output("PACKET USERINPUT")
        self.assertIn("key used: " + self.SECRET, out)
        self.assertNotIn("key used: <hidden>", out)


class TacacsDebugKey(DebugKey, DaemonTestCase):
    BODY = ""
    UDP = False
    SECRET = KEY

    def request(self, d):
        self.connect(daemon=d).pap("tactest-generation-0", "tactest")


class RadiusDebugKey(DebugKey, DaemonTestCase):
    BODY = '\tinclude = "%s"\n\tradius.key = %s\n' % (DICTIONARY, RADIUS_KEY)
    UDP = True
    SECRET = RADIUS_KEY

    def request(self, d):
        self.radius(RADIUS_KEY, daemon=d).access_request("alice", "alicepw", message_authenticator=True)


@unittest.skipUnless(os.access(os.path.join(prefix(), "sbin", "tac_plus"), os.X_OK), "no tac_plus in the installation under test")
class TacPlusDebugKey(DebugKey, DaemonTestCase):
    PROGRAM = "tac_plus"
    TEMPLATE = config.TAC_PLUS
    BODY = ""
    UDP = False
    SECRET = KEY

    def request(self, d):
        self.connect(daemon=d).pap("tactest-generation-0", "tactest")
