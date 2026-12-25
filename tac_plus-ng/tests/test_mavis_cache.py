"""The cache module keeps only an answer that a lower module accepted (RESULT ACK, or no RESULT and a DBPASSWORD).

It kept each answer with a DBPASSWORD, also a NAK, ERR or NFD of a lower module. The auth module above makes such an
answer NFD, but it compares the kept DBPASSWORD of the next request in the cache lifetime and answers ACK.
mavistest gives the requests to the modules in one process, so the second request finds the kept answer.
"""

import os
import re
import subprocess

from tactest import DaemonTestCase
from tactest.daemon import prefix, sanitizer_env

# a lower module: the user found, with a RESULT from the user name
LOWER = """	mavis module = null {
		script in {
			set $DBPASSWORD = pw
			if ($USER == nak) set $RESULT = NAK
			if ($USER == err) set $RESULT = ERR
			if ($USER == nfd) set $RESULT = NFD
			if ($USER == ack) set $RESULT = ACK
			if ($USER == wrong) set $DBPASSWORD = other
			return
		}
	}
"""


class CacheKeepsOnlyAcceptedAnswers(DaemonTestCase):
    CONFIG = None

    def answers(self, modules, user):
        """(RESULT, from the cache) of each answer of mavistest to two FTP requests of user with password pw."""
        cfg = self.scratch_file("mavistest.cfg", "id = test {\n" + modules + LOWER + "}\n")
        p = subprocess.run([os.path.join(prefix(), "bin", "mavistest"), "-l", "2", cfg, "test", "FTP", user, "pw"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=60, env=sanitizer_env(),
                           check=False)
        stderr = p.stderr.decode(errors="replace")
        self.assertEqual(p.returncode, 0, stderr)
        # mavistest prints each answer after "Output", and the next request after "Input"
        outputs = [out.split("\nInput ", 1)[0] for out in stderr.split("\nOutput ")[1:]]
        self.assertEqual(len(outputs), 2, stderr)
        result = [re.search(r"^RESULT\s+(\S+)$", out, re.MULTILINE) for out in outputs]
        self.assertTrue(all(result), stderr)
        return [(m[1], bool(re.search(r"^COMMENT\s+cached$", out, re.MULTILINE))) for m, out in zip(result, outputs)]

    def test_auth_above_cache(self):
        """The documented order: the auth module checks the password of the kept answer."""
        modules = "\tmavis module = auth { }\n\tmavis module = cache { expire = 60 }\n"
        for user in ("nak", "err", "nfd"):
            with self.subTest(user):
                self.assertEqual(self.answers(modules, user), [("NFD", False), ("NFD", False)])
        self.assertEqual(self.answers(modules, "ok"), [("ACK", False), ("ACK", True)])
        # the auth module refuses an answer with a RESULT, but its kept copy has no RESULT
        self.assertEqual(self.answers(modules, "ack"), [("NFD", False), ("ACK", True)])

    def test_cache_above_auth(self):
        """The cache module keeps the answer of the auth module: an ACK, but not a NAK or an NFD."""
        modules = "\tmavis module = cache { expire = 60 }\n\tmavis module = auth { }\n"
        self.assertEqual(self.answers(modules, "wrong"), [("NAK", False), ("NAK", False)])
        self.assertEqual(self.answers(modules, "nak"), [("NFD", False), ("NFD", False)])
        # the kept copy has no RESULT, and no module below the cache module checks it
        self.assertEqual(self.answers(modules, "ok"), [("ACK", False), ("NFD", True)])
