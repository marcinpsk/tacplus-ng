"""The values that scripts set for one check do not reach the next check of the session.

A password change for a known user runs the checks (device script, ruleset, account dates) before the CHPW
and again after its answer: the second run starts from the values that the session had before the first one.
The context changes of a TACACS+ authentication go to the connection only with a PASS.
A failed authentication does not change the context that earlier requests of the connection set.
"""

import os
import re
import unittest

from tactest import SOURCE, DaemonTestCase, Stub, needs_loopback_net, tacacs

CHPASS = """
	user backend = mavis
	login backend = mavis chpass
"""

# the script actions of tac_script_eval_r() in tac_plus-ng/config.c: the tests of a value that a run keeps, or why there is none
SCRIPT_ACTIONS = {
    "S_return": "control flow",
    "S_permit": "control flow",
    "S_deny": "control flow",
    "S_if": "control flow",
    "S_acl": "control flow",
    "S_PASSWORD": "the prompt pass only, once for each session, before the first password",
    "S_attr": "a profile or user script: authorization only",
    "S_radius": "a profile or user script: RADIUS only, no retry and no password change",
    "S_add": "a profile or user script of an authorization",
    "S_set": "a profile or user script of an authorization",
    "S_optional": "a profile or user script of an authorization",
    "S_mfa": "a profile or user script of an authorization",
    "S_context": ("PasswordChangeChecksTwice.test_context_of_the_first_check",
                  "PasswordChangeChecksTwice.test_context_of_the_password_acl",
                  "PasswordChangeChecksTwice.test_context_of_an_earlier_request",
                  "FailedLogin.test_later_requests_of_the_connection",
                  "ContextOfAnotherRequest.test_interleaved_failed_logins"),
    "S_message": "the reply of an authorization or of RADIUS: a TACACS+ authentication does not send it",
    "S_motd": ("PasswordChangeChecksTwice.test_motd_of_the_first_check",),
    "S_rewrite": ("PasswordChangeChecksTwice.test_request_values_of_the_first_check",
                  "ContextOfARewrittenLogin.test_context_stays_with_the_name_of_the_login"),
    "S_label": ("PasswordChangeChecksTwice.test_request_values_of_the_first_check",
                "MandatoryChangeCheck.test_check_has_the_label_of_the_user_filter"),
    "S_custom_0": ("PasswordChangeChecksTwice.test_request_values_of_the_first_check",
                   "PasswordChangeChecksTwice.test_custom_values_of_the_first_check"),
    "S_custom_1": ("PasswordChangeChecksTwice.test_custom_values_of_the_first_check",),
    "S_custom_2": ("PasswordChangeChecksTwice.test_request_values_of_the_first_check",
                   "PasswordChangeChecksTwice.test_custom_values_of_the_first_check"),
    "S_custom_3": ("PasswordChangeChecksTwice.test_request_values_of_the_first_check",
                   "PasswordChangeChecksTwice.test_custom_values_of_the_first_check"),
    "S_profile": ("PasswordChangeChecksTwice.test_profile_of_the_first_check",
                  "PasswordChangeChecksTwice.test_request_values_of_the_first_check"),
}


class ScriptActions(unittest.TestCase):
    """Each script action has a line in SCRIPT_ACTIONS: a new action that sets a value needs its tests here."""

    def test_each_action_has_a_line(self):
        with open(os.path.join(SOURCE, "tac_plus-ng", "config.c")) as f:
            source = f.read()
        start = source.index("\nenum token tac_script_eval_r(")
        body = source[start:source.index("\n}\n", start)]
        actions = set(re.findall(r"^    case (S_\w+):", body[body.index("    switch (m->code) {\n"):], re.M))
        self.assertEqual(actions, set(SCRIPT_ACTIONS))
        for tests in SCRIPT_ACTIONS.values():
            if isinstance(tests, tuple):
                for test in tests:
                    cls, method = test.split(".")
                    self.assertTrue(callable(getattr(globals()[cls], method, None)), test)


@needs_loopback_net
class PasswordChangeChecksTwice(DaemonTestCase):
    """A password change of a known user: the checks before the CHPW leave no value for the CHPW and the checks after it."""

    CONFIG = None
    CAROL = "\tuser carol {\n\t\tpassword login = mavis\n\t}\n"
    # the INFO answer has the group staff, the CHPW answer has none: the answer replaces the user of the session
    REPLACED = Stub.module(childs=(1, 1), script="""
        script out {
            if ($$TACTYPE == CHPW) { unset $$TACMEMBER }
        }
""") + CHPASS.replace("chpass", "chpass prefetch") + "\tgroup staff { }\n"

    def start(self, body, users=("carol",)):
        self.d = self.start_daemon(body)
        self.stub = Stub(self.d)
        self.stub.set(users={u: {"password": "old", "new_password": "new", "member": ["staff"]} for u in users})
        return self.d

    def change(self, user="carol", source=None, c=None):
        if c is not None:
            return c.ascii_login(user, "", data=["old", "new", "new"])
        with self.d.connect(source=source) as c:
            return c.ascii_login(user, "", data=["old", "new", "new"])

    def chpw(self):
        return [(e["user"], e["result"]) for e in self.stub.requests(type="CHPW")]

    def test_context_of_the_first_check(self):
        """The first check sets the context; the check after the answer does not see it."""
        self.start(Stub.module(childs=(1, 1)) + CHPASS + self.CAROL + """
	ruleset {
		rule { script { if (context == seen) deny context = seen permit } }
	}
""")
        r = self.change()
        self.assertEqual(r.status_name, "PASS", r)
        self.assertEqual(self.chpw(), [("carol", "ACK")])

    def test_context_of_the_password_acl(self):
        """The password ACL sets the context before the first check: the check after the answer still sees it."""
        self.start(Stub.module(childs=(1, 1)) + CHPASS + self.CAROL + """
	acl pw { context = from-acl permit }
	password acl = pw
	ruleset { rule { script { if (context == from-acl) permit deny } } }
""")
        r = self.change()
        self.assertEqual(r.status_name, "PASS", r)
        self.assertEqual(self.chpw(), [("carol", "ACK")])

    def test_context_of_an_earlier_request(self):
        """The context of an earlier authorization on the connection decides both checks; without it there is no CHPW."""
        self.start(Stub.module(childs=(1, 1)) + CHPASS + self.CAROL + """
	device lab {
		address = 127.0.0.10
		key = tactest
		single-connection = yes
	}
	profile shell { script { context = granted permit } }
	ruleset {
		rule { script { if (type == authen) { if (context == granted) permit deny } profile = shell permit } }
	}
""")
        r = self.change(source="127.0.0.10")
        self.assertEqual(r.status_name, "FAIL", r)
        self.assertEqual(self.chpw(), [])
        c = self.connect(source="127.0.0.10", daemon=self.d)
        c.single_connect = True
        with c:
            self.assertEqual(c.author("carol", ["service=shell", "cmd="]).status_name, "PASS_ADD")
            r = self.change(c=c)
        self.assertEqual(r.status_name, "PASS", r)
        self.assertEqual(self.chpw(), [("carol", "ACK")])

    def test_device_script_of_the_parent(self):
        """Top-down device scripts: the parent denies although the child permits, so there is no CHPW."""
        self.start(Stub.module(childs=(1, 1)) + CHPASS + self.CAROL + """
	script-order host = top-down
	device parent {
		address = 127.0.9.0/24
		key = tactest
		script { if (type == authen) deny }
		device child {
			address = 127.0.9.1
			script { permit }
		}
	}
	ruleset { rule { script { permit } } }
""")
        r = self.change(source="127.0.9.1")
        self.assertEqual(r.status_name, "FAIL", r)
        self.assertEqual(self.chpw(), [])

    def test_profile_of_the_first_check(self):
        """The profile of the first check is not the profile of the user of the CHPW answer."""
        self.start(self.REPLACED + """
	profile p { acl { if (member == staff) permit deny } }
	ruleset {
		rule { script { if (member == staff) { profile = p } permit } }
	}
""", users=("alice",))
        r = self.change("alice")
        self.assertEqual(r.status_name, "PASS", r)
        self.assertEqual(self.chpw(), [("alice", "ACK")])

    def test_motd_of_the_first_check(self):
        self.start(self.REPLACED + """
	ruleset {
		rule { script { if (member == staff) { motd banner = "for staff" } permit } }
	}
""", users=("alice",))
        r = self.change("alice")
        self.assertEqual(r.status_name, "PASS", r)
        self.assertNotIn("for staff", r.server_msg)

    def test_request_values_of_the_first_check(self):
        """The CHPW has the user name, user.original and the custom values as without the first check."""
        self.start(Stub.module(childs=(1, 1)) + CHPASS + self.CAROL.replace("carol", "erin") + """
	mavis format custom_0 = "primary"
	mavis format custom_1 = "$${label}/$${rule}/$${profile}/$${user.original}"
	profile p { }
	rewrite to-erin2 { rewrite /^erin$$/ erin2 }
	ruleset {
		rule r1 {
			script {
				rewrite user = to-erin2
				label = staff
				custom_0 = secondary custom_2 = two custom_3 = three
				profile = p
				permit
			}
		}
	}
""", users=("erin",))
        r = self.change("erin")
        self.assertEqual(r.status_name, "PASS", r)
        [e] = self.stub.requests(type="CHPW")
        self.assertEqual((e["user"], e["result"]), ("erin", "ACK"))
        self.assertEqual(e["custom"][0], "primary")
        label, rule, profile, original = e["custom"][1].split("/")
        self.assertNotRegex("/".join((label, rule, profile)), "staff|r1|p$")
        self.assertNotIn("erin", original)
        self.assertEqual(e["custom"][2:], [None, None])
        self.d.wait_log("authentication", "\terin2\ttty0\t127.0.0.1\tpassword change succeeded")

    def test_custom_values_of_the_first_check(self):
        """The ruleset sets custom_0 to custom_3 in the first check: the CHPW request has none of them."""
        self.start(Stub.module(childs=(1, 1)) + CHPASS + self.CAROL + """
	ruleset { rule { script { custom_0 = zero custom_1 = one custom_2 = two custom_3 = three permit } } }
""")
        r = self.change()
        self.assertEqual(r.status_name, "PASS", r)
        [e] = self.stub.requests(type="CHPW")
        self.assertEqual((e["user"], e["result"], e["custom"]), ("carol", "ACK", [None] * 4))


@needs_loopback_net
class MandatoryChangeCheck(DaemonTestCase):
    """The back-end asks for a new password at login: the check before the CHPW has the values of the login."""

    def test_ruleset_denies_the_new_password(self):
        """The ruleset permits the login with the old password and denies the new password: there is no CHPW."""
        d = self.start_daemon(Stub.module(childs=(1, 1), script="""
        script out {
            if ($$TACTYPE == CHPW) { unset $$PASSWORD_MUSTCHANGE }
        }
""") + CHPASS + """
	ruleset { rule { script { if (password == new) deny permit } } }
""")
        stub = Stub(d)
        stub.set(users={"alice": {"password": "old", "new_password": "new", "mustchange": True}})
        with d.connect() as c:
            r = c.ascii_login("alice", "old", data=["new", "new"])
        self.assertEqual(r.status_name, "FAIL", r)
        self.assertEqual([(e["type"], e["user"], e["result"]) for e in stub.requests()], [("AUTH", "alice", "ACK")])

    def test_check_has_the_label_of_the_user_filter(self):
        """The user filter sets a label for the AUTH request, and the ruleset needs it."""
        d = self.start_daemon(Stub.module(childs=(1, 1), script="""
        script out {
            if ($$TACTYPE == CHPW) { unset $$PASSWORD_MUSTCHANGE }
        }
""") + CHPASS + """
	acl filter { label = filtered permit }
	mavis user filter = filter
	ruleset { rule { script { if ("$${label}" == filtered) permit deny } } }
""")
        stub = Stub(d)
        stub.set(users={"alice": {"password": "old", "new_password": "new", "mustchange": True}})
        with d.connect() as c:
            r = c.ascii_login("alice", "old", data=["new", "new"])
        self.assertEqual(r.status_name, "PASS", r)
        self.assertEqual([(e["type"], e["user"], e["result"]) for e in stub.requests()],
                         [("AUTH", "alice", "ACK"), ("CHPW", "alice", "ACK")])


@needs_loopback_net
class FailedLogin(DaemonTestCase):
    """A failed login leaves no context: the later requests of the connection do not see the context of its rules."""

    CONFIG = """
	device lab {
		address = 127.0.0.11
		key = tactest
		single-connection = yes
	}
	user alice { password login = clear pw }
	profile shell { script { permit } }
	ruleset {
		rule { script {
			if (context == from-login) deny
			if (type == authen) { context = from-login if (nac =~ /^192[.]0[.]2[.]66$$/) deny }
			profile = shell
			permit
		} }
	}
"""

    def test_later_requests_of_the_connection(self):
        c = self.connect(source="127.0.0.11")
        c.single_connect = True
        with c:
            self.assertEqual(c.ascii_login("alice", "pw", rem_addr="192.0.2.66").status_name, "FAIL")
            self.assertEqual(c.author("alice", ["service=shell", "cmd="]).status_name, "PASS_ADD")
            self.assertEqual(c.ascii_login("alice", "pw").status_name, "PASS")
        self.wait_log("authentication", "\talice\ttty0\t192.0.2.66\tshell login denied by ACL")


@needs_loopback_net
class ContextOfAnotherRequest(DaemonTestCase):
    """The context that an authorization sets, and a login of the same user and port on the same connection."""

    CONFIG = """
	device lab {
		address = 127.0.0.12
		key = tactest
		single-connection = yes
		script {
			if (type == authen) {
				if (nac =~ /^192[.]0[.]2[.]66$$/) { context = login-a }
				if (nac =~ /^192[.]0[.]2[.]67$$/) { context = login-b }
				if (nac =~ /^192[.]0[.]2[.]68$$/) { context = login-c }
			}
		}
	}
	user alice { password login = clear pw }
	profile shell { script {
		if (nac =~ /^192[.]0[.]2[.]1$$/) { context = from-shell permit }
		if (context == from-shell) permit
		if (context == login-c) permit
		deny
	} }
	ruleset { rule { script { if (type == authen) { if (context == login-a) deny } profile = shell permit } } }
"""

    def single_connection(self):
        c = self.connect(source="127.0.0.12")
        c.single_connect = True
        return c

    def open_login(self, c, rem_addr):
        login = c.session()
        r = login.start(user="alice", authen_type=tacacs.AUTHEN_TYPE_ASCII, rem_addr=rem_addr)
        self.assertEqual(r.status_name, "GETPASS", r)
        return login

    def test_login_reads_its_own_context(self):
        """The device script sets the context at the start of the login, and the ruleset of the login sees it."""
        with self.single_connection() as c:
            self.assertEqual(c.ascii_login("alice", "pw", rem_addr="192.0.2.66").status_name, "FAIL")
        self.wait_log("authentication", "\talice\ttty0\t192.0.2.66\tshell login denied by ACL")

    def test_failed_login_keeps_the_context_of_the_authorization(self):
        with self.single_connection() as c:
            login = self.open_login(c, "192.0.2.67")
            self.assertEqual(c.author("alice", ["service=shell", "cmd="], rem_addr="192.0.2.1").status_name, "PASS_ADD")
            self.assertEqual(login.cont("wrong").status_name, "FAIL")
            self.assertEqual(c.author("alice", ["service=shell", "cmd="], rem_addr="192.0.2.2").status_name, "PASS_ADD")

    def test_open_login_changes_are_not_visible(self):
        """An authorization does not see the context that an open login set."""
        with self.single_connection() as c:
            login = self.open_login(c, "192.0.2.68")
            self.assertEqual(c.author("alice", ["service=shell", "cmd="], rem_addr="192.0.2.2").status_name, "FAIL")
            self.assertEqual(login.cont("wrong").status_name, "FAIL")

    def test_interleaved_failed_logins(self):
        """Two failed logins of the same user and port change the context one after the other: the context stays."""
        with self.single_connection() as c:
            self.assertEqual(c.author("alice", ["service=shell", "cmd="], rem_addr="192.0.2.1").status_name, "PASS_ADD")
            first = self.open_login(c, "192.0.2.66")
            second = self.open_login(c, "192.0.2.67")
            self.assertEqual(first.cont("wrong").status_name, "FAIL")
            self.assertEqual(second.cont("wrong").status_name, "FAIL")
            self.assertEqual(c.author("alice", ["service=shell", "cmd="], rem_addr="192.0.2.2").status_name, "PASS_ADD")

    def test_passed_login_applies_the_changes_in_order(self):
        """The device script sets the context, then the PASS removes it: no context stays."""
        with self.single_connection() as c:
            self.assertEqual(c.ascii_login("alice", "pw", rem_addr="192.0.2.68").status_name, "PASS")
            self.assertEqual(c.author("alice", ["service=shell", "cmd="], rem_addr="192.0.2.2").status_name, "FAIL")

    def test_passed_login_clears_the_context(self):
        """As before, a login that passes removes the context of its user and port."""
        with self.single_connection() as c:
            self.assertEqual(c.author("alice", ["service=shell", "cmd="], rem_addr="192.0.2.1").status_name, "PASS_ADD")
            self.assertEqual(c.author("alice", ["service=shell", "cmd="], rem_addr="192.0.2.2").status_name, "PASS_ADD")
            self.assertEqual(c.ascii_login("alice", "pw").status_name, "PASS")
            self.assertEqual(c.author("alice", ["service=shell", "cmd="], rem_addr="192.0.2.2").status_name, "FAIL")


@needs_loopback_net
class ContextOfARewrittenLogin(DaemonTestCase):
    """The device script sets the context for the user name of the login, then rewrites the name."""

    CONFIG = """
	rewrite to-alice { rewrite /^alias$$/ alice }
	device lab {
		address = 127.0.0.14
		key = tactest
		single-connection = yes
		script { if (type == authen) { context = from-login rewrite user = to-alice } }
	}
	user alias { password login = clear pw }
	user alice { password login = clear pw }
	profile shell { script { if (context == from-login) permit deny } }
	ruleset { rule { script { profile = shell permit } } }
"""

    def test_context_stays_with_the_name_of_the_login(self):
        """The PASS removes the context of alice; the context of alias stays."""
        c = self.connect(source="127.0.0.14")
        c.single_connect = True
        with c:
            self.assertEqual(c.ascii_login("alias", "pw").status_name, "PASS")
            self.assertEqual(c.author("alias", ["service=shell", "cmd="]).status_name, "PASS_ADD")
            self.assertEqual(c.author("alice", ["service=shell", "cmd="]).status_name, "FAIL")


@needs_loopback_net
class ContextOfAnMfaLogin(DaemonTestCase):
    """A login with MFA: the PASS after the MFA answer gives the context of the login to the connection."""

    CONFIG = Stub.module(childs=(1, 1)) + CHPASS + """
	mavis mfa = yes
	device lab {
		address = 127.0.0.13
		key = tactest
		single-connection = yes
		script { if (type == authen) { context = from-login } }
	}
	profile shell { script { if (context == from-login) permit deny } }
	ruleset { rule { script { profile = shell permit } } }
"""

    def test_later_request_sees_the_context(self):
        stub = Stub(self.daemon)
        stub.set(users={"alice": {"password": "apw"}}, result={"MFA": "ACK"})
        c = self.connect(source="127.0.0.13")
        c.single_connect = True
        with c:
            self.assertEqual(c.author("alice", ["service=shell", "cmd="]).status_name, "FAIL")
            self.assertEqual(c.ascii_login("alice", "apw").status_name, "PASS")
            self.assertEqual(c.author("alice", ["service=shell", "cmd="]).status_name, "PASS_ADD")
        self.assertIn("MFA", [e["type"] for e in stub.requests()])
