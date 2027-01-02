"""The values that scripts set for one check do not reach the next check of the session.

A password change for a known user runs the checks (device script, ruleset, account dates) before the CHPW
and again after its answer: the second run starts from the values that the session had before the first one.
The context changes of a TACACS+ authentication go to the connection only with a PASS.
A failed authentication does not change the context that earlier requests of the connection set.
"""

import os
import re
import time
import unittest

from tactest import SOURCE, DaemonTestCase, Stub, config, needs_loopback_net, tacacs

CHPASS = """
	user backend = mavis
	login backend = mavis chpass
"""
TOP = "\tpassword max-attempts = 2\n"
MAVIS = "\tuser backend = mavis\n\tlogin backend = mavis\n"
PERMIT = "\truleset { rule { script { permit } } }\n"
CACHE60 = config.BASE.replace("mavis cache timeout = 0", "mavis cache timeout = 60")
NO_MUSTCHANGE_AT_CHPW = """
        script out {
            if ($$TACTYPE == CHPW) { unset $$PASSWORD_MUSTCHANGE }
        }
"""
NO_MUSTCHANGE_AT_INFO = """
        script out {
            if ($$TACTYPE == INFO) { unset $$PASSWORD_MUSTCHANGE }
        }
"""

# the script actions of tac_script_eval_r() in tac_plus-ng/config.c: the tests of a value that a run keeps, or why there is none
SCRIPT_ACTIONS = {
    "S_return": "control flow",
    "S_permit": "control flow",
    "S_deny": "control flow",
    "S_if": "control flow",
    "S_acl": "control flow",
    "S_PASSWORD": ("PromptPass.test_prompt_of_the_ruleset_stays",),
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
                  "ContextOfAnotherRequest.test_interleaved_failed_logins",
                  "AsciiLoginRetry.test_context_of_a_failed_attempt",
                  "MandatoryChange.test_context_of_the_login_checks"),
    "S_message": "the reply of an authorization or of RADIUS: a TACACS+ authentication does not send it",
    "S_motd": ("PasswordChangeChecksTwice.test_motd_of_the_first_check",
               "AsciiLoginRetry.test_motd_of_a_failed_attempt"),
    "S_rewrite": ("PasswordChangeChecksTwice.test_request_values_of_the_first_check",
                  "ContextOfARewrittenLogin.test_context_stays_with_the_name_of_the_login",
                  "AsciiLoginRetry.test_user_name_of_a_failed_attempt",
                  "MandatoryChange.test_request_has_the_login_name",
                  "MandatoryChange.test_request_has_the_name_of_the_auth_request"),
    "S_label": ("PasswordChangeChecksTwice.test_request_values_of_the_first_check",
                "MandatoryChangeCheck.test_check_has_the_label_of_the_user_filter",
                "AsciiLoginRetry.test_label_of_a_failed_attempt",
                "AugmentedEnable.test_line_starts_without_the_values_of_the_enable_user_acl"),
    "S_custom_0": ("PasswordChangeChecksTwice.test_request_values_of_the_first_check",
                   "PasswordChangeChecksTwice.test_custom_values_of_the_first_check",
                   "AsciiLoginRetry.test_custom_attribute_of_a_failed_attempt",
                   "AugmentedEnable.test_line_starts_without_the_values_of_the_enable_user_acl",
                   "MandatoryChange.test_request_has_the_custom_value_of_the_user_filter"),
    "S_custom_1": ("PasswordChangeChecksTwice.test_custom_values_of_the_first_check",
                   "AsciiLoginRetry.test_custom_attribute_of_a_failed_attempt"),
    "S_custom_2": ("PasswordChangeChecksTwice.test_request_values_of_the_first_check",
                   "PasswordChangeChecksTwice.test_custom_values_of_the_first_check",
                   "AsciiLoginRetry.test_custom_attribute_of_a_failed_attempt"),
    "S_custom_3": ("PasswordChangeChecksTwice.test_request_values_of_the_first_check",
                   "PasswordChangeChecksTwice.test_custom_values_of_the_first_check",
                   "AsciiLoginRetry.test_custom_attribute_of_a_failed_attempt"),
    "S_profile": ("PasswordChangeChecksTwice.test_profile_of_the_first_check",
                  "PasswordChangeChecksTwice.test_request_values_of_the_first_check",
                  "AsciiLoginRetry.test_profile_of_a_failed_attempt"),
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


# A value that session_new_username() starts again, but that a new attempt keeps: why.
KEPT_FOR_THE_SESSION = {
    "password": "check_access() erases the password of a failed attempt",
    "password_new": "only the password change dialog sets it",
    "password_bad": "the check for a repeated bad password compares two attempts",
    "password_bad_again": "the check for a repeated bad password compares two attempts",
    "bad_backend_data": "an error of the session: no later attempt can pass",
    "flag_mavis_auth": "do_ascii_login() clears it before the new prompt",
}
# A value of an attempt that is not a value of the user name: why.
OF_THE_ATTEMPT_ONLY = {
    "context_changes": "each change has the digest of its own user name",
}
# The other fields of struct tac_session: not values of a user name or of an attempt.
OTHER_FIELDS = {
    "the connection and the request": "ctx mem host session_id version seq_no type tls_data nac_address nac_addr_ascii"
                                      " nac_addr_valid nac_dns_name port priv_lvl authen_action authen_type authen_service"
                                      " authen_method passwd_changeable chpass is_callcheck is_dacl_download",
    "the dialog": "authfn resumefn welcome_banner msg enable_getuser enable_augmented_line session_timeout authfail_delay"
                  " authen_data mavis_data mavis_pending revmap_pending revmap_timedout",
    "memory of the session": "held_users",
    "errors of the session": "username_rewrite_error",
    "the check for a repeated bad password": "password_bad_salt password_bad_hash",
    "one evaluation": "eval_log_raw eval_log_full eval_prompt_only backend_eval not_cacheable",
    "other request types": "cert_check service protocol cmdline acct_type arg_cnt arg_len argp arg_out_cnt arg_out_len argp_out"
                           " ssh_key_hash ssh_key_id ssh_key service_type author_data radius_data autonumber chap mschap eap"
                           " attr_dflt correlation_id",
    "the MFA request after the last attempt": "mfa_info mfa_hint mfa_msg",
}


def block(source, start, end="\n}\n"):
    start = source.index(start)
    return source[start:source.index(end, start)]


def session_fields(header):
    """The members of struct tac_session; a named struct member counts as one field, an unnamed one gives its members."""
    body = block(header, "\nstruct tac_session {\n", "\n};\n")
    body = re.sub(r"/\*.*?\*/|//[^\n]*", "", body, flags=re.S)
    fields, skip = set(), 0
    lines = [line.strip() for line in body.split("\n")[2:]]
    # the end of each "struct {" or "union {": its name, or "" for an unnamed member
    ends, stack = {}, []
    for i, line in enumerate(lines):
        if line.endswith("{"):
            stack.append(i)
        elif line.startswith("}"):
            ends[stack.pop()] = (i, re.match(r"\}\s*(\w*);$", line.replace("__attribute__((__packed__))", "")).group(1))
    for i, line in enumerate(lines):
        if i < skip or not line or line.startswith(("#", "}")):
            continue
        if line.endswith("{"):
            end, name = ends[i]
            if name:
                fields.add(name)
                skip = end
            continue
        m = re.match(r"BISTATE\((\w+)\);$|.*\(\*(\w+)\)\(.*\);$|[^,;]*?[\s*](\w+)(\[[^\]]*\])*;$", line)
        assert m, line
        fields.add(m.group(1) or m.group(2) or m.group(3))
    return fields


class AttemptValues(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(SOURCE, "tac_plus-ng", "authen.c")) as f:
            self.authen = f.read()
        with open(os.path.join(SOURCE, "tac_plus-ng", "headers.h")) as f:
            self.header = f.read()
        body = block(self.authen, "\nstatic void attempt_values_copy(")
        self.copied = set(re.findall(r"^    to->(\w+) = from->\1;$", body, re.M)) | set(re.findall(r"^    memcpy\(to->(\w+), from->\1, ", body, re.M))
        self.assertEqual(len(self.copied), body.count(";"), "a line of attempt_values_copy() that is not a copy of one field")

    def test_copy_has_each_value_of_a_user_name(self):
        body = block(self.authen, "\nstatic void session_new_username(")
        reset = set(re.findall(r"session->(\w+)(?:\[i\])? = ", body)) | set(re.findall(r"str_set\(&session->(\w+),", body)) \
            | set(re.findall(r"mem_free\(session->mem, &session->(\w+)\)", body))
        self.assertTrue(set(KEPT_FOR_THE_SESSION) <= reset, set(KEPT_FOR_THE_SESSION) - reset)
        self.assertEqual(self.copied, (reset - set(KEPT_FOR_THE_SESSION)) | set(OF_THE_ATTEMPT_ONLY))

    def test_each_line_of_session_new_username_has_a_known_form(self):
        """test_copy_has_each_value_of_a_user_name sees a reset only in these forms: another form must fail here."""
        known = re.compile(r"(?:str_set\(&session->\w+, (?:(?! = )[^;])*\);"
                           r"|session->\w+(?:\[i\])? = (?:(?! = )[^;])*;"
                           r"|mem_free\(session->mem, &session->\w+\);"
                           r"|for \(size_t i = 0; .*\)"
                           r"|if \(session->password(?:_new)?\)"
                           r"|cleanse_string\(session->password(?:_new)?\);)$")
        body = block(self.authen, "\nstatic void session_new_username(")
        lines = [line.strip() for line in body.split("\n")[3:] if line.strip()]
        self.assertEqual([line for line in lines if not known.match(line)], [])

    def test_copy_has_each_script_value(self):
        body = block(self.authen, "\nstruct script_state {\n", "\n};\n")
        script = set(re.findall(r"(\w+)(?:\[[^\]]*\])?\)?;", re.sub(r"/\*.*?\*/", "", body)))
        self.assertTrue(script)
        self.assertEqual(script - self.copied, set())

    def test_each_session_field_has_a_class(self):
        other = [name for names in OTHER_FIELDS.values() for name in names.split()]
        classes = sorted(self.copied) + sorted(KEPT_FOR_THE_SESSION) + other
        self.assertEqual(len(classes), len(set(classes)), [n for n in classes if classes.count(n) > 1])
        self.assertEqual(session_fields(self.header), set(classes))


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


class AsciiLoginRetry(DaemonTestCase):
    """The second attempt of an ASCII login: the values that the scripts set for the failed first attempt are gone.

    The device script or the password ACL sets a value for the password "first"; the second attempt has the right password.
    """

    CONFIG = None
    TOP = "\tpassword max-attempts = 2\n"

    def login(self, body, user="alice", passwords=("first", "second")):
        self.d = self.start_daemon(self.TOP + body)
        with self.d.connect() as c:
            return c.ascii_login(user, list(passwords))

    def device_script(self, script):
        return """
	device local {
		address = 127.0.0.1
		key = tactest
		script { %s }
	}
	user alice { password login = clear second }
""" % script

    def test_custom_attribute_of_a_failed_attempt(self):
        d = self.start_daemon(self.TOP + Stub.module(childs=(1, 1)) + """
	user backend = mavis
	login backend = mavis
	acl pw { if (password == first) { custom_0 = "of-first" custom_1 = "of-first" custom_2 = "of-first" custom_3 = "of-first" } permit }
	password acl = pw
	ruleset { rule { script { permit } } }
""")
        stub = Stub(d)
        stub.set(users={"alice": {"password": "second"}})
        with d.connect() as c:
            r = c.ascii_login("alice", ["first", "second"])
        self.assertEqual(r.statuses, ["GETPASS", "GETPASS", "PASS"], r)
        self.assertEqual([(e["result"], e["custom"]) for e in stub.requests(type="AUTH")],
                         [("NAK", ["of-first"] * 4), ("ACK", [None] * 4)])

    def test_label_of_a_failed_attempt(self):
        r = self.login(self.device_script('if (password == first) { label = first }') + """
	ruleset { rule { script { if ("$${label}" == first) deny permit } } }
""")
        self.assertEqual(r.statuses, ["GETPASS", "GETPASS", "PASS"], r)

    def test_context_of_a_failed_attempt(self):
        r = self.login(self.device_script('if (password == first) { context = first }') + """
	ruleset { rule { script { if (context == first) deny permit } } }
""")
        self.assertEqual(r.statuses, ["GETPASS", "GETPASS", "PASS"], r)

    def test_motd_of_a_failed_attempt(self):
        r = self.login(self.device_script('if (password == first) { motd banner = "from first" }') + """
	ruleset { rule { script { permit } } }
""")
        self.assertEqual(r.statuses, ["GETPASS", "GETPASS", "PASS"], r)
        self.assertNotIn("from first", r.server_msg)

    def test_user_name_of_a_failed_attempt(self):
        """The ruleset of the first attempt rewrites alice to bob and denies: the second attempt is for alice again."""
        r = self.login("""
	user alice { password login = clear apw }
	user bob { password login = clear bpw }
	rewrite to-bob { rewrite /^alice$$/ bob }
	ruleset { rule { script { if (password == apw) { rewrite user = to-bob deny } permit } } }
""", passwords=("apw", "bpw"))
        self.assertEqual(r.statuses, ["GETPASS", "GETPASS", "FAIL"], r)
        self.d.wait_log("authentication", "\talice\ttty0\t127.0.0.1\tshell login failed")

    def test_profile_of_a_failed_attempt(self):
        """The backend accepts each password. The ruleset selects a profile that denies for the first password only."""
        d = self.start_daemon(self.TOP + Stub.module(childs=(1, 1)) + """
	user backend = mavis
	user alice { password login = mavis }
	profile p { acl { deny } }
	ruleset { rule { script { if (password == first) { profile = p } permit } } }
""")
        stub = Stub(d)
        stub.set(result={"AUTH": "ACK"})
        with d.connect() as c:
            r = c.ascii_login("alice", ["first", "second"])
        self.assertEqual(r.statuses, ["GETPASS", "GETPASS", "PASS"], r)
        self.assertEqual([e["result"] for e in stub.requests(type="AUTH")], ["ACK", "ACK"])
        d.wait_log("authentication", "\talice\ttty0\t127.0.0.1\tshell login denied by ACL")

    def test_backend_acl_of_the_user_name(self):
        """The backend ACL runs once for the user name: its rewrite, label and custom value stay for the second attempt."""
        d = self.start_daemon(self.TOP + Stub.module(childs=(1, 1)) + """
	user backend = mavis
	login backend = mavis
	rewrite upper { rewrite /^alice$$/ ALICE }
	acl backend { rewrite user = upper label = via-backend custom_1 = via-backend permit }
	mavis backend acl = backend
	ruleset { rule { script { if ("$${label}" == via-backend) permit deny } } }
""")
        stub = Stub(d)
        stub.set(users={"ALICE": {"password": "second"}})
        with d.connect() as c:
            r = c.ascii_login("alice", ["first", "second"])
        self.assertEqual(r.statuses, ["GETPASS", "GETPASS", "PASS"], r)
        self.assertEqual([(e["user"], e["result"], e["custom"][1]) for e in stub.requests(type="AUTH")],
                         [("ALICE", "NAK", "via-backend"), ("ALICE", "ACK", "via-backend")])

    def test_backend_user_of_a_rewritten_attempt(self):
        """The first password rewrites alias to alice and the ruleset denies alice; the retry is for alias."""
        d = self.start_daemon(self.TOP + Stub.module(childs=(1, 1)) + """
	user backend = mavis
	login backend = mavis
	rewrite to-alice { rewrite /^alias$$/ alice }
	acl pw { if (password == first) { rewrite user = to-alice } permit }
	password acl = pw
	ruleset { rule { script { if (user == alice) deny permit } } }
""")
        stub = Stub(d)
        stub.set(users={"alice": {"password": "first"}, "alias": {"password": "second"}})
        with d.connect() as c:
            r = c.ascii_login("alias", ["first", "second"])
        self.assertEqual(r.statuses, ["GETPASS", "GETPASS", "PASS"], r)
        self.assertEqual([(e["type"], e["user"], e["result"]) for e in stub.requests()],
                         [("AUTH", "alice", "ACK"), ("AUTH", "alias", "ACK")])

    def test_backend_user_of_a_filtered_attempt(self):
        """The user filter rewrites alias to alice for each request, no cache; passwords P (denied), Q, P: each attempt asks the back-end."""
        d = self.start_daemon("\tpassword max-attempts = 3\n" + Stub.module(childs=(1, 1)) + """
	user backend = mavis
	login backend = mavis
	mavis cache timeout = 0
	rewrite to-alice { rewrite /^alias$$/ alice }
	acl filter { rewrite user = to-alice permit }
	mavis user filter = filter
	ruleset { rule { script { if (password == pw) deny permit } } }
""")
        stub = Stub(d)
        stub.set(users={"alice": {"password": "pw"}})
        with d.connect() as c:
            r = c.ascii_login("alias", ["pw", "other", "pw"])
        self.assertEqual(r.statuses, ["GETPASS", "GETPASS", "GETPASS", "FAIL"], r)
        self.assertEqual([(e["type"], e["user"], e["result"]) for e in stub.requests()],
                         [("AUTH", "alice", "ACK"), ("AUTH", "alice", "NAK"), ("AUTH", "alice", "ACK")])

    def test_info_attributes_after_a_failed_auth(self):
        """The NAK of the first AUTH request has other attributes: the password ACL of the retry reads those of the INFO answer."""
        d = self.start_daemon(self.TOP + Stub.module(childs=(1, 1)) + """
	user backend = mavis
	login backend = mavis prefetch
	acl pw { if (memberof == "cn=ok") permit deny }
	password acl = pw
	ruleset { rule { script { permit } } }
""")
        stub = Stub(d)
        stub.set(users={"alice": {"password": "second", "memberof": ["cn=ok"], "non_ack": {"memberof": '"cn=other"'}}})
        with d.connect() as c:
            r = c.ascii_login("alice", ["first", "second"])
        self.assertEqual(r.statuses, ["GETPASS", "GETPASS", "PASS"], r)
        self.assertEqual([(e["type"], e["result"]) for e in stub.requests()], [("INFO", "ACK"), ("AUTH", "NAK"), ("AUTH", "ACK")])

    def test_user_filter_of_the_info_request(self):
        """The INFO request goes out once for the user name: the label of the user filter stays for the second attempt."""
        d = self.start_daemon(self.TOP + Stub.module(childs=(1, 1)) + """
	user backend = mavis
	login backend = mavis prefetch
	acl filter { label = filtered permit }
	mavis user filter = filter
	ruleset { rule { script { if ("$${label}" == filtered) permit deny } } }
""")
        stub = Stub(d)
        stub.set(users={"alice": {"profile": "{ password login = clear second }"}})
        with d.connect() as c:
            r = c.ascii_login("alice", ["first", "second"])
        self.assertEqual(r.statuses, ["GETPASS", "GETPASS", "PASS"], r)
        self.assertEqual([e["type"] for e in stub.requests()], ["INFO"])

    def test_user_filter_of_the_challenge_request(self):
        """The CHAL request goes out once: the label of the user filter stays for the password ACL of the second attempt."""
        d = self.start_daemon(self.TOP + Stub.module(childs=(1, 1)) + """
	user backend = mavis
	login backend = mavis chalresp
	user alice { password login = mavis }
	acl filter { label = filtered permit }
	mavis user filter = filter
	acl pw { if ("$${label}" == filtered) permit deny }
	password acl = pw
	ruleset { rule { script { permit } } }
""")
        stub = Stub(d)
        stub.set(users={"alice": {"password": "second", "challenge": "next response"}})
        with d.connect() as c:
            r = c.ascii_login("alice", ["first", "second"])
        self.assertEqual(r.statuses, ["GETPASS", "GETPASS", "PASS"], r)
        self.assertEqual([(e["type"], e["result"]) for e in stub.requests()], [("CHAL", "ACK"), ("AUTH", "NAK"), ("AUTH", "ACK")])


@needs_loopback_net
class MandatoryChange(DaemonTestCase):
    """A login that needs a password change: the change starts without the values of the login checks."""

    def test_request_has_the_login_name(self):
        d = self.start_daemon(Stub.module(childs=(1, 1), script="""
        script out {
            if ($$TACTYPE == CHPW) { unset $$PASSWORD_MUSTCHANGE }
        }
""") + CHPASS + """
	rewrite to-alice2 { rewrite /^alice$$/ alice2 }
	ruleset { rule { script { rewrite user = to-alice2 permit } } }
""")
        stub = Stub(d)
        stub.set(users={"alice": {"password": "old", "new_password": "new", "mustchange": True}})
        with d.connect() as c:
            r = c.ascii_login("alice", "old", data=["new", "new"])
        self.assertEqual(r.status_name, "PASS", r)
        self.assertEqual([(e["user"], e["result"]) for e in stub.requests(type="CHPW")], [("alice", "ACK")])

    def test_device_script_after_the_auth_answer(self):
        """The device script rewrites the name once it sees the old password, on the AUTH answer: the CHPW request has the name of the AUTH request."""
        d = self.start_daemon(Stub.module(childs=(1, 1), script="""
        script out {
            if ($$TACTYPE == CHPW) { unset $$PASSWORD_MUSTCHANGE }
        }
""") + CHPASS + """
	rewrite to-alice2 { rewrite /^alice$$/ alice2 }
	device local {
		address = 127.0.0.1
		key = tactest
		script { if (password == old) { rewrite user = to-alice2 } }
	}
	ruleset { rule { script { permit } } }
""")
        stub = Stub(d)
        stub.set(users={"alice": {"password": "old", "new_password": "new", "mustchange": True}})
        with d.connect() as c:
            r = c.ascii_login("alice", "old", data=["new", "new"])
        self.assertEqual(r.status_name, "PASS", r)
        self.assertEqual([(e["type"], e["user"], e["result"]) for e in stub.requests()],
                         [("AUTH", "alice", "ACK"), ("CHPW", "alice", "ACK")])

    def test_request_has_the_name_of_the_auth_request(self):
        """The password ACL rewrites the name for the AUTH request: the CHPW request has the same name."""
        d = self.start_daemon(Stub.module(childs=(1, 1), script="""
        script out {
            if ($$TACTYPE == CHPW) { unset $$PASSWORD_MUSTCHANGE }
        }
""") + CHPASS + """
	rewrite to-alice { rewrite /^alias$$/ alice }
	acl pw { if (password == old) { rewrite user = to-alice } permit }
	password acl = pw
	ruleset { rule { script { permit } } }
""")
        stub = Stub(d)
        stub.set(users={"alice": {"password": "old", "new_password": "new", "mustchange": True}})
        with d.connect() as c:
            r = c.ascii_login("alias", "old", data=["new", "new"])
        self.assertEqual(r.status_name, "PASS", r)
        self.assertEqual([(e["type"], e["user"], e["result"]) for e in stub.requests()],
                         [("AUTH", "alice", "ACK"), ("CHPW", "alice", "ACK")])

    def test_request_has_the_label_of_the_user_filter(self):
        """The user filter sets a label at the AUTH request; the ruleset needs it for the change."""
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

    def test_request_has_the_name_of_the_second_attempt(self):
        """The first attempt fails; the password ACL of the second attempt rewrites the name."""
        d = self.start_daemon("\tpassword max-attempts = 2\n" + Stub.module(childs=(1, 1), script="""
        script out {
            if ($$TACTYPE == CHPW) { unset $$PASSWORD_MUSTCHANGE }
        }
""") + CHPASS + """
	rewrite to-alice { rewrite /^alias$$/ alice }
	acl pw { if (password == old) { rewrite user = to-alice } permit }
	password acl = pw
	ruleset { rule { script { permit } } }
""")
        stub = Stub(d)
        stub.set(users={"alias": {"password": "other"},
                        "alice": {"password": "old", "new_password": "new", "mustchange": True}})
        with d.connect() as c:
            r = c.ascii_login("alias", ["wrong", "old"], data=["new", "new"])
        self.assertEqual(r.status_name, "PASS", r)
        self.assertEqual([(e["type"], e["user"], e["result"]) for e in stub.requests()],
                         [("AUTH", "alias", "NAK"), ("AUTH", "alice", "ACK"), ("CHPW", "alice", "ACK")])

    def test_request_has_the_custom_value_of_the_user_filter(self):
        """The user filter sets custom_0 for the old password and the login ruleset replaces it: the CHPW request has the value of the filter."""
        d = self.start_daemon(Stub.module(childs=(1, 1), script="""
        script out {
            if ($$TACTYPE == CHPW) { unset $$PASSWORD_MUSTCHANGE }
        }
""") + CHPASS + """
	acl filter { if (password == old) { custom_0 = "from-filter" } permit }
	mavis user filter = filter
	ruleset { rule { script { custom_0 = "from-ruleset" permit } } }
""")
        stub = Stub(d)
        stub.set(users={"alice": {"password": "old", "new_password": "new", "mustchange": True}})
        with d.connect() as c:
            r = c.ascii_login("alice", "old", data=["new", "new"])
        self.assertEqual(r.status_name, "PASS", r)
        self.assertEqual([(e["type"], e["custom"][0]) for e in stub.requests()], [("AUTH", "from-filter"), ("CHPW", "from-filter")])

    def test_password_acl_of_the_new_password_rewrites_the_request(self):
        """The login ruleset rewrites the name; the password ACL of the new password can still rewrite it for the CHPW request."""
        d = self.start_daemon(Stub.module(childs=(1, 1), script="""
        script out {
            if ($$TACTYPE == CHPW) { unset $$PASSWORD_MUSTCHANGE }
        }
""") + CHPASS + """
	rewrite to-alice2 { rewrite /^alice$$/ alice2 }
	rewrite to-alice3 { rewrite /^alice$$/ alice3 }
	acl pw { if (password == new) { rewrite user = to-alice3 } permit }
	password acl = pw
	ruleset { rule { script { rewrite user = to-alice2 permit } } }
""")
        stub = Stub(d)
        stub.set(users={"alice": {"password": "old", "mustchange": True}, "alice3": {"password": "old", "new_password": "new"}})
        with d.connect() as c:
            r = c.ascii_login("alice", "old", data=["new", "new"])
        self.assertEqual(r.status_name, "PASS", r)
        self.assertEqual([(e["type"], e["user"], e["result"]) for e in stub.requests()],
                         [("AUTH", "alice", "ACK"), ("CHPW", "alice3", "ACK")])

    def test_context_of_the_login_checks(self):
        """The login ruleset sets a context: the check before the CHPW starts without it."""
        d = self.start_daemon(Stub.module(childs=(1, 1), script=NO_MUSTCHANGE_AT_CHPW) + CHPASS + """
	ruleset { rule { script {
		if (context == of-login) deny
		if (password == old) { context = of-login }
		permit
	} } }
""")
        stub = Stub(d)
        stub.set(users={"alice": {"password": "old", "new_password": "new", "mustchange": True}})
        with d.connect() as c:
            r = c.ascii_login("alice", "old", data=["new", "new"])
        self.assertEqual(r.status_name, "PASS", r)
        self.assertEqual(journal(stub), [("AUTH", "alice", "ACK"), ("CHPW", "alice", "ACK")])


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


@needs_loopback_net
class AugmentedEnable(DaemonTestCase):
    """The line of an augmented enable is a new user name: it starts without the values of the placeholder user."""

    CONFIG = Stub.module(childs=(1, 1)) + """
	user backend = mavis
	login backend = mavis
	device augmented {
		address = 127.0.0.92
		key = tactest
		enable 15 = login
		augmented-enable = permit
	}
	acl placeholder { if (user =~ "^[$$]enable[$$]$$") { custom_0 = of-acl label = of-acl permit } deny }
	enable user acl = placeholder
	ruleset { rule { script { if ("$${label}" == of-acl) deny permit } } }
"""

    def test_line_gets_the_backend_acl_result_of_its_user_name(self):
        """The backend ACL runs for the user name of the line: each user name gets its own custom value."""
        d = self.start_daemon(self.CONFIG + """
	acl backend { if (user == alice) { custom_1 = for-alice } permit }
	mavis backend acl = backend
""")
        stub = Stub(d)
        stub.set(users={"alice": {"password": "apw"}, "bob": {"password": "bpw"}})
        for line in ("alice apw", "bob bpw"):
            r = self.connect(source="127.0.0.92", daemon=d).enable(line, user="$enable$")
            self.assertEqual(r.statuses, ["GETPASS", "PASS"], r)
        self.assertEqual([(e["user"], e["custom"][1]) for e in stub.requests(type="AUTH")], [("alice", "for-alice"), ("bob", None)])

    def test_line_starts_without_the_values_of_the_enable_user_acl(self):
        stub = Stub(self.daemon)
        stub.set(users={"alice": {"password": "apw"}})
        r = self.connect(source="127.0.0.92").enable("alice apw", user="$enable$")
        self.assertEqual(r.statuses, ["GETPASS", "PASS"], r)
        self.assertEqual([(e["user"], e["custom"][0]) for e in stub.requests(type="AUTH")], [("alice", None)])


class PromptPass(DaemonTestCase):
    """The prompt pass of the ruleset runs one time, before the first password: its prompt stays for each retry prompt."""

    CONFIG = None

    def test_prompt_of_the_ruleset_stays(self):
        d = self.start_daemon("\tpassword max-attempts = 4\n" + """
	user alice { password login = clear fourth }
	ruleset { rule { script { message PASSWORD = "OTP: " if (password == fourth) permit deny } } }
""")
        with d.connect() as c:
            r = c.ascii_login("alice", ["first", "second", "third", "fourth"])
        self.assertEqual(r.statuses, ["GETPASS"] * 4 + ["PASS"], r)
        self.assertEqual([p.endswith("OTP: ") for p in r.prompts], [True] * 4, r.prompts)


class BackendAnswerOfAFailedAttempt(DaemonTestCase):
    """The back-end answer of a failed attempt (user, message, must-change, VERDICT, cached password) does not decide the next attempt."""

    CONFIG = None

    def open(self, d, user="alice"):
        c = d.connect()
        self.addCleanup(c.close)
        s = c.session()
        r = s.start(user=user, authen_type=tacacs.AUTHEN_TYPE_ASCII)
        self.assertEqual(r.status_name, "GETPASS", r)
        return s

    def test_backend_message_of_a_failed_attempt(self):
        d = self.start_daemon(TOP + Stub.module(childs=(1, 1)) + MAVIS + PERMIT)
        stub = Stub(d)
        stub.set(users={"alice": {"password": "second"}}, message="of the first answer")
        s = self.open(d)
        self.assertEqual(s.cont("first").status_name, "GETPASS")
        stub.set(users={"alice": {"password": "second"}}, message="of the second answer")
        r = s.cont("second")
        self.assertEqual(r.status_name, "PASS", r)
        self.assertIn("of the second answer", r.server_msg)
        self.assertNotIn("of the first answer", r.server_msg)

    def test_must_change_of_a_failed_attempt(self):
        d = self.start_daemon(TOP + Stub.module(childs=(1, 1)) + CHPASS + """
	ruleset { rule { script { if (password == first) deny permit } } }
""")
        stub = Stub(d)
        stub.set(users={"alice": {"password": "first", "mustchange": True}})
        s = self.open(d)
        self.assertEqual(s.cont("first").status_name, "GETPASS")
        stub.set(users={"alice": {"password": "second"}})
        r = s.cont("second")
        self.assertEqual(r.status_name, "PASS", r)
        self.assertEqual([(e["type"], e["result"]) for e in stub.requests()], [("AUTH", "ACK"), ("AUTH", "ACK")])

    def test_verdict_of_a_failed_attempt(self):
        d = self.start_daemon(TOP + Stub.module(childs=(1, 1), script="""
        script out {
            if ($$TACTYPE == AUTH && $$PASSWORD == first) { set $$VERDICT = "TRUE" }
        }
""") + MAVIS + """
	mavis noauthcache
	ruleset { rule { script { deny } } }
""")
        stub = Stub(d)
        stub.set(users={"alice": {"password": "first", "profile": "{ valid until = 2001-01-01 }"}})
        s = self.open(d)
        self.assertEqual(s.cont("first").status_name, "GETPASS")
        stub.set(users={"alice": {"password": "second"}})
        r = s.cont("second")
        self.assertEqual(r.status_name, "FAIL", r)
        self.assertEqual([(e["type"], e["result"]) for e in stub.requests()], [("AUTH", "ACK"), ("AUTH", "ACK")])
        d.wait_log("authentication", "\talice\ttty0\t127.0.0.1\tshell login denied by ACL")

    def test_backend_user_of_a_rewritten_attempt_with_a_cache(self):
        for timeout in (0, 60):
            with self.subTest(timeout=timeout):
                d = self.start_daemon(TOP + Stub.module(childs=(1, 1)) + MAVIS + """
	rewrite to-alice { rewrite /^alias$$/ alice }
	acl pw { if (password == first) { rewrite user = to-alice } permit }
	password acl = pw
	ruleset { rule { script { if (user == alice) deny permit } } }
""", template=config.BASE.replace("mavis cache timeout = 0", "mavis cache timeout = %d" % timeout), name="cache%d" % timeout)
                stub = Stub(d)
                stub.set(users={"alice": {"password": "first"}, "alias": {"password": "second"}})
                with d.connect() as c:
                    r = c.ascii_login("alias", ["first", "second"])
                self.assertEqual(r.statuses, ["GETPASS", "GETPASS", "PASS"], r)
                self.assertEqual([(e["type"], e["user"], e["result"]) for e in stub.requests()],
                                 [("AUTH", "alice", "ACK"), ("AUTH", "alias", "ACK")])

    def test_repeated_password_after_a_denied_attempt(self):
        """After an ACK and a ruleset deny, the same password again does not end the login: the third password passes."""
        d = self.start_daemon("\tpassword max-attempts = 3\n" + Stub.module(childs=(1, 1)) + MAVIS + """
	ruleset { rule { script { if (password == first) deny permit } } }
""")
        stub = Stub(d)
        stub.set(result={"AUTH": "ACK"})
        with d.connect() as c:
            r = c.ascii_login("alice", ["first", "first", "second"])
        self.assertEqual(r.statuses[-1], "PASS", r)


@needs_loopback_net
class MandatoryChangeOfALocalPassword(DaemonTestCase):
    CONFIG = None

    def test_change_after_a_local_password(self):
        """Prefetch, a local password and MUSTCHANGE: no AUTH request. The CHPW has the name of the password ACL, and
        not the label of the login ruleset."""
        d = self.start_daemon(Stub.module(childs=(1, 1), script=NO_MUSTCHANGE_AT_CHPW) + """
	user backend = mavis
	login backend = mavis prefetch chpass
	mavis format custom_0 = "label=$${label}"
	rewrite to-alice { rewrite /^alias$$/ alice }
	acl pw { if (password == old) { rewrite user = to-alice } permit }
	password acl = pw
	ruleset { rule { script { if (type == authen) { label = from-ruleset } permit } } }
""")
        stub = Stub(d)
        stub.set(users={"alias": {"profile": "{ password login = clear old }", "mustchange": True},
                        "alice": {"password": "old", "new_password": "new"}})
        with d.connect() as c:
            r = c.ascii_login("alias", "old", data=["new", "new"])
        self.assertEqual(r.status_name, "PASS", r)
        self.assertEqual([(e["type"], e["user"], e["result"], e["custom"][0]) for e in stub.requests()],
                         [("INFO", "alias", "ACK", "label="), ("CHPW", "alice", "ACK", "label=")])


def journal(stub):
    return [(e["type"], e["user"], e["result"]) for e in stub.requests()]


def read_when(path, text, timeout=5.0):
    deadline = time.monotonic() + timeout
    while True:
        content = ""
        if os.path.exists(path):
            with open(path, errors="replace") as f:
                content = f.read()
        if text in content or time.monotonic() > deadline:
            return content
        time.sleep(0.05)


class BackendAclRuns(DaemonTestCase):
    """A configured user with "password login = permit": the check runs in the START call, without a Password: prompt.
    The copy of that call must come after the module choice ("mavis backend acl") of the same call."""

    CONFIG = None

    def test_backend_acl_runs_once_without_a_password(self):
        """Without a Password: prompt before the check: the backend ACL runs one time, and each failed attempt has its label."""
        d = self.start_daemon(TOP + '\tdebug redirect = "$tmp/report.log"\n\tdebug = ACL\n' + Stub.module(childs=(1, 1)) + MAVIS + """
	log values {
		destination = "$tmp/values.log"
		authentication format = "V $${user} label=$${label}"
	}
	authentication log = values
	user alice { password login = permit }
	acl backend { label = via-backend permit }
	mavis backend acl = backend
	ruleset { rule { script { deny } } }
""")
        with d.connect() as c:
            r = c.ascii_login("alice", ["x", "y"])
        values = d.wait_log("values", "V alice label=via-backend")
        time.sleep(0.5)
        values = d.read_log("values")
        report = read_when(os.path.join(d.tmp, "report.log"), "via-backend")
        runs = report.count("'via-backend'")
        self.assertEqual(r.statuses, ["GETPASS", "FAIL"], r)
        self.assertEqual([line.split(" V ", 1)[1] for line in values.splitlines()], ["alice label=via-backend"] * 2)
        self.assertEqual(runs, 1, "the backend ACL runs for one user name")

    def test_backend_acl_runs_once_with_a_password(self):
        """The usual path (a Password: prompt before the check): the backend ACL runs one time for two attempts."""
        d = self.start_daemon(TOP + '\tdebug redirect = "$tmp/report.log"\n\tdebug = ACL\n' + Stub.module(childs=(1, 1)) + MAVIS + """
	log values {
		destination = "$tmp/values.log"
		authentication format = "V $${user} label=$${label}"
	}
	authentication log = values
	user alice { password login = clear second }
	acl backend { label = via-backend permit }
	mavis backend acl = backend
	ruleset { rule { script { permit } } }
""")
        with d.connect() as c:
            r = c.ascii_login("alice", ["first", "second"])
        d.wait_log("values", "V alice label=via-backend")
        time.sleep(0.5)
        values = d.read_log("values")
        report = read_when(os.path.join(d.tmp, "report.log"), "via-backend")
        runs = report.count("'via-backend'")
        self.assertEqual(r.statuses, ["GETPASS", "GETPASS", "PASS"], r)
        self.assertEqual([line.split(" V ", 1)[1] for line in values.splitlines()], ["alice label=via-backend"] * 2)
        self.assertEqual(runs, 1, "the backend ACL runs for one user name")


@needs_loopback_net
class ConnectionContext(DaemonTestCase):
    """The failed attempt sets a context for alice and then rewrites the name; the second attempt passes."""

    CONFIG = TOP + """
	rewrite to-bob { rewrite /^alice$$/ bob }
	device lab {
		address = 127.0.0.16
		key = tactest
		single-connection = yes
		script { if (password == first) { context = leaked rewrite user = to-bob } }
	}
	user alice { password login = clear second }
	user bob { password login = clear second }
	profile shell { script { permit } }
	ruleset { rule { script {
		if (type == author) { if (context == leaked) { profile = shell permit } deny }
		profile = shell
		permit
	} } }
"""

    def test_context_of_a_failed_attempt_does_not_reach_the_connection(self):
        c = self.connect(source="127.0.0.16")
        c.single_connect = True
        with c:
            r = c.ascii_login("alice", ["first", "second"])
            self.assertEqual(r.statuses, ["GETPASS", "GETPASS", "PASS"], r)
            a = c.author("alice", ["service=shell", "cmd="])
            b = c.author("bob", ["service=shell", "cmd="])
            self.assertEqual((a.status_name, b.status_name), ("FAIL", "FAIL"))


@needs_loopback_net
class BackendAclLabel(DaemonTestCase):
    """A configured user with "password login = permit": the second attempt has the label of the backend ACL."""

    CONFIG = TOP + Stub.module(childs=(1, 1)) + MAVIS + """
	device lab {
		address = 127.0.0.15
		key = tactest
		single-connection = yes
	}
	user alice { password login = permit }
	acl backend { label = via-backend permit }
	mavis backend acl = backend
	profile shell { script { permit } }
	ruleset { rule { script {
		if (type == author) { context = open profile = shell permit }
		if ("$${label}" == via-backend) { if (context == open) { profile = shell permit } }
		deny
	} } }
"""

    def test_second_attempt_has_the_label(self):
        c = self.connect(source="127.0.0.15")
        c.single_connect = True
        with c:
            login = c.session()
            r = login.start(user="alice", authen_type=tacacs.AUTHEN_TYPE_ASCII)
            self.assertEqual(r.status_name, "GETPASS", r)
            self.assertEqual(c.author("alice", ["service=shell", "cmd="]).status_name, "PASS_ADD")
            r = login.cont("x")
            self.assertEqual(r.status_name, "PASS", r)


@needs_loopback_net
class BackendAclResult(DaemonTestCase):
    """A configured user with "password login = permit": the result of "mavis backend acl" stays for all attempts (manual: "The result stays
    until a different user name starts a new identity in the session, or until the session ends"). Between the two
    attempts, an authorization on the connection sets a context that the ACL reads."""

    CONFIG = TOP + Stub.module(childs=(1, 1)) + MAVIS + """
	device lab {
		address = 127.0.0.17
		key = tactest
		single-connection = yes
	}
	log values {
		destination = "$tmp/values.log"
		authentication format = "V $${user} label=$${label}"
	}
	authentication log = values
	user alice { password login = permit }
	acl backend { if (context == open) { label = second-run permit } label = first-run permit }
	mavis backend acl = backend
	profile shell { script { permit } }
	ruleset { rule { script {
		if (type == author) { context = open profile = shell permit }
		deny
	} } }
"""

    def test_result_of_the_first_lookup_stays(self):
        c = self.connect(source="127.0.0.17")
        c.single_connect = True
        with c:
            login = c.session()
            r = login.start(user="alice", authen_type=tacacs.AUTHEN_TYPE_ASCII)
            self.assertEqual(r.status_name, "GETPASS", r)
            self.assertEqual(c.author("alice", ["service=shell", "cmd="]).status_name, "PASS_ADD")
            r = login.cont("x")
            self.assertEqual(r.status_name, "FAIL", r)
        self.wait_log("values", "V alice label=")
        time.sleep(0.5)
        labels = [line.split(" V ", 1)[1] for line in self.daemon.read_log("values").splitlines()]
        self.assertEqual(labels, ["alice label=first-run"] * 2)


class Retry(DaemonTestCase):
    CONFIG = None

    def open(self, d, user="alice"):
        c = d.connect()
        self.addCleanup(c.close)
        s = c.session()
        r = s.start(user=user, authen_type=tacacs.AUTHEN_TYPE_ASCII)
        self.assertEqual(r.status_name, "GETPASS", r)
        return s

    def test_filtered_attempt_with_prefetch(self):
        """The user filter with prefetch: the INFO user stays, each attempt sends its own AUTH request, no second INFO."""
        d = self.start_daemon("\tpassword max-attempts = 3\n" + Stub.module(childs=(1, 1)) + """
	user backend = mavis
	login backend = mavis prefetch
	rewrite to-alice { rewrite /^alias$$/ alice }
	acl filter { rewrite user = to-alice permit }
	mavis user filter = filter
	ruleset { rule { script { if (password == pw) deny permit } } }
""")
        stub = Stub(d)
        stub.set(users={"alice": {"password": "pw"}})
        with d.connect() as c:
            r = c.ascii_login("alias", ["pw", "other", "pw"])
        self.assertEqual(r.statuses, ["GETPASS", "GETPASS", "GETPASS", "FAIL"], (r, journal(stub)))
        self.assertEqual(journal(stub), [("INFO", "alice", "ACK"), ("AUTH", "alice", "ACK"), ("AUTH", "alice", "NAK"),
                                         ("AUTH", "alice", "ACK")])

    def test_retry_after_a_refused_auth_profile(self):
        """The AUTH answer of the first attempt has a profile that the daemon refuses: the retry starts with the INFO user again."""
        d = self.start_daemon(TOP + Stub.module(childs=(1, 1), script="""
        script out {
            if ($$TACTYPE == AUTH && $$PASSWORD == first) { set $$TACPROFILE = "{ password login = clear x }" }
        }
""") + """
	user backend = mavis
	login backend = mavis prefetch
	acl pw { if (memberof == "cn=ok") permit deny }
	password acl = pw
""" + PERMIT)
        stub = Stub(d)
        stub.set(result={"AUTH": "ACK"}, users={"alice": {"password": "any", "memberof": ["cn=ok"]}})
        with d.connect() as c:
            r = c.ascii_login("alice", ["first", "second"])
        self.assertEqual(r.statuses, ["GETPASS", "GETPASS", "PASS"], r)
        self.assertEqual(journal(stub), [("INFO", "alice", "ACK"), ("AUTH", "alice", "ACK"), ("AUTH", "alice", "ACK")])

    def test_lost_cache_entry_at_the_third_attempt(self):
        """prefetch with a cache period; each ACK has MUSTCHANGE and expires the cache entry; the ruleset denies the first
        two passwords. The INFO answer of the second attempt arrives in the call of its password: the copy has the cached
        user and flag_mavis_info. The third attempt must ask for INFO again (packet.c, lost cache entry)."""
        d = self.start_daemon("\tpassword max-attempts = 3\n" + Stub.module(childs=(1, 1), script=NO_MUSTCHANGE_AT_INFO) + """
	user backend = mavis
	login backend = mavis prefetch chpass
	ruleset { rule { script { if (password == first) deny if (password == second) deny permit } } }
""", template=CACHE60)
        stub = Stub(d)
        stub.set(users={"alice": {"password": "first", "mustchange": True}})
        s = self.open(d)
        self.assertEqual(s.cont("first").status_name, "GETPASS")
        stub.set(users={"alice": {"password": "second", "mustchange": True}})
        self.assertEqual(s.cont("second").status_name, "GETPASS")
        stub.set(users={"alice": {"password": "third", "mustchange": True}})
        r = s.cont("third")
        self.assertEqual(r.status_name, "GETDATA", r)
        self.assertEqual([(t, res) for t, _, res in journal(stub)], [("INFO", "ACK"), ("AUTH", "ACK")] * 3)


    def test_cached_answer_of_a_failed_attempt(self):
        """Manual text: with a cache period and no PASSWORD_ONESHOT, the cache keeps the answer (user and password) of
        a denied attempt. The next attempt for the same name gets no AUTH request: the cached password decides."""
        d = self.start_daemon(TOP + Stub.module(childs=(1, 1)) + MAVIS + """
	ruleset { rule { script { if (password == first) deny permit } } }
""", template=CACHE60)
        stub = Stub(d)
        stub.set(result={"AUTH": "ACK"})
        with d.connect() as c:
            r = c.ascii_login("alice", ["first", "second"])
        self.assertEqual(r.statuses, ["GETPASS", "GETPASS", "FAIL"], r)
        self.assertEqual(journal(stub), [("AUTH", "alice", "ACK")])


def auth_lines(d):
    """The authentication log: (user, text) of each line."""
    out = []
    for line in d.read_log("authentication").splitlines():
        f = line.split("\t")
        out.append((f[-4], f[-1]) if len(f) >= 4 else ("?", line))
    return out


class Log(DaemonTestCase):
    """The restore is after report_auth(), so the log line of a failed attempt has the values of that attempt."""

    CONFIG = None

    def test_log_line_of_a_failed_attempt_has_its_name(self):
        d = self.start_daemon(TOP + """
	user alias { password login = clear second }
	user alice { password login = clear other }
	rewrite to-alice { rewrite /^alias$$/ alice }
	acl pw { if (password == first) { rewrite user = to-alice } permit }
	password acl = pw
""" + PERMIT)
        with d.connect() as c:
            r = c.ascii_login("alias", ["first", "second"])
        self.assertEqual(r.statuses, ["GETPASS", "GETPASS", "PASS"], r)
        d.wait_log("authentication", "shell login succeeded")
        lines = auth_lines(d)
        self.assertEqual([u for u, _ in lines], ["alice", "alias"], lines)

    def test_log_line_of_a_failed_attempt_has_its_label(self):
        d = self.start_daemon(TOP + """
	log values {
		destination = "$tmp/values.log"
		authentication format = "V $${user} label=$${label} end"
	}
	authentication log = values
	user alice { password login = clear second }
	device local {
		address = 127.0.0.1
		key = tactest
		script { if (password == first) { label = of-first } }
	}
""" + PERMIT)
        with d.connect() as c:
            r = c.ascii_login("alice", ["first", "second"])
        self.assertEqual(r.statuses, ["GETPASS", "GETPASS", "PASS"], r)
        d.wait_log("values", "V alice label= end")
        lines = [line.split("V ", 1)[1] for line in d.read_log("values").splitlines()]
        self.assertEqual(lines, ["alice label=of-first end", "alice label= end"], lines)


class Mfa(DaemonTestCase):
    """The second factor after a retry: one MFA request, for the attempt that passed."""

    CONFIG = None
    BODY = TOP + Stub.module(childs=(1, 1)) + MAVIS + """
	acl mfa-all { permit }
	mavis mfa acl = mfa-all
"""

    def test_mfa_after_a_denied_attempt(self):
        """The back-end accepts each password; the ruleset denies the first one: no MFA request for the denied attempt."""
        d = self.start_daemon(self.BODY + """
	ruleset { rule { script { if (password == first) deny permit } } }
""")
        stub = Stub(d)
        stub.set(result={"AUTH": "ACK", "MFA": "ACK"})
        with d.connect() as c:
            r = c.ascii_login("alice", ["first", "second"])
        self.assertEqual(r.statuses, ["GETPASS", "GETPASS", "PASS"], r)
        self.assertEqual(journal(stub), [("AUTH", "alice", "ACK"), ("AUTH", "alice", "ACK"), ("MFA", "alice", "ACK")])


class Dialog(DaemonTestCase):
    """The password change dialog that an empty password starts in the second attempt."""

    CONFIG = None

    def test_change_dialog_after_a_rewritten_attempt(self):
        """The password ACL rewrites the name for the first password (NAK). The empty password of the second attempt
        starts the change dialog for the name of the login."""
        d = self.start_daemon(TOP + Stub.module(childs=(1, 1)) + CHPASS + """
	rewrite to-alice { rewrite /^alias$$/ alice }
	acl pw { if (password == first) { rewrite user = to-alice } permit }
	password acl = pw
""" + PERMIT)
        stub = Stub(d)
        stub.set(users={"alias": {"password": "old", "new_password": "new"}, "alice": {"password": "zzz"}})
        with d.connect() as c:
            r = c.ascii_login("alias", ["first", ""], data=["old", "new", "new"])
        self.assertEqual(r.status_name, "PASS", r)
        self.assertEqual(journal(stub), [("AUTH", "alice", "NAK"), ("CHPW", "alias", "ACK")])


