"""USER_RESPONSE of a module that gives the request to the next module: the next module does not get it, and the
client gets it only if no module below gives an answer of its own."""

from tactest import DaemonTestCase
from tactest.mavis_stub import Stub
from test_mavis import BACKEND, PERMIT


def earlier(result="NFD"):
    """a module that gives the request on with result and the message "earlier" ("$$": a literal "$")"""
    return (f'\tmavis module = null {{\n\t\tscript in {{\n\t\t\tset $$RESULT = {result}\n'
            '\t\t\tset $$USER_RESPONSE = "earlier"\n\t\t}\n\t}\n')


NULL = "\tmavis module = null { }\n"
REJECT = "\t\taction not-found = reject"


class UserResponse(DaemonTestCase):
    CONFIG = None

    def login(self, modules, user="alice", password="alicepw", **state):
        """PAP login through the chain of modules; gives (status, message) and the stub"""
        d = self.start_daemon("".join(modules) + BACKEND + PERMIT)
        stub = Stub(d)
        stub.set(users={"alice": {"password": "alicepw"}}, **state)
        with d.connect() as c:
            r = c.pap(user, password)
        # the daemon ends a message with a newline
        return (r.status_name, r.server_msg), stub

    def test_modules_without_an_answer_keep_the_message(self):
        self.assertEqual(self.login([earlier(), NULL, NULL])[0], ("FAIL", "earlier\n"))

    def test_next_module_answers_ack(self):
        answer, stub = self.login([earlier(), Stub.module()])
        self.assertEqual(answer, ("PASS", ""))
        self.assertEqual([(e["in_result"], e["in_user_response"]) for e in stub.requests("AUTH")], [("NFD", None)])

    def test_next_module_gives_the_request_on(self):
        for after in ([], [NULL]):
            with self.subTest(after=bool(after)):
                answer, stub = self.login([earlier(), Stub.module()] + after, result={"*": "DOWN"})
                self.assertEqual(answer, ("FAIL", "earlier\n"))
                self.assertEqual([e["in_user_response"] for e in stub.requests("AUTH")], [None])

    def test_next_module_does_not_know_the_user(self):
        self.assertEqual(self.login([earlier(), Stub.module()], user="mallory")[0], ("FAIL", "earlier\n"))

    def test_next_module_refuses_without_a_message(self):
        self.assertEqual(self.login([earlier(), Stub.module()], password="wrong")[0], ("FAIL", ""))

    def test_next_module_gives_its_own_message(self):
        for message in ("own", "earlier"):
            with self.subTest(message=message):
                self.assertEqual(self.login([earlier(), Stub.module()], password="wrong", message=message)[0],
                                 ("FAIL", message + "\n"))

    def test_next_module_accepts_and_gives_the_request_on(self):
        self.assertEqual(self.login([earlier(), Stub.module()], result={"*": "ACK_DOWN"})[0], ("PASS", ""))

    def test_refusal_given_on(self):
        """a FAIL with a message that goes to the next module (ldapmavis-mt does this for a wrong password)"""
        self.assertEqual(self.login([earlier("NAK"), Stub.module()])[0], ("PASS", ""))
        self.assertEqual(self.login([earlier("NAK"), NULL])[0], ("FAIL", "earlier\n"))

    def test_reject_module_answers_its_own_nfd(self):
        """"action not-found = reject" makes the NFD of the module FAIL, without the message of the earlier NFD"""
        answer, stub = self.login([earlier(), Stub.module(script=REJECT)], user="mallory")
        self.assertEqual(answer, ("FAIL", ""))
        self.assertEqual([e["in_result"] for e in stub.requests("AUTH")], [None])

    def test_reject_module_gives_the_request_on(self):
        answer = self.login([earlier(), Stub.module(script=REJECT)], result={"*": "DOWN"})[0]
        self.assertEqual(answer, ("FAIL", "earlier\n"))

    def test_final_nfd_of_the_next_module(self):
        """a final NFD goes on as MAVIS_DOWN does ("action not-found = continue"), or ends the chain"""
        for after in ([NULL], []):
            with self.subTest(after=bool(after)):
                answer = self.login([earlier(), Stub.module(), *after], user="mallory",
                                    result={"*": "NOTFOUND_FINAL"})[0]
                self.assertEqual(answer, ("FAIL", "earlier\n"))

    def test_module_above_keeps_the_message_of_the_answer(self):
        """a groups module above the back-end: the NFD answer keeps the message of the back-end"""
        groups = "\tmavis module = groups {\n\t\tgroups filter = /^ops$$/\n\t}\n"
        answer = self.login([groups, Stub.module()], user="mallory", message="m")[0]
        self.assertEqual(answer, ("FAIL", "m\n"))

    def test_script_unsets_the_message(self):
        unset = "\tmavis module = null {\n\t\tscript in {\n\t\t\tunset $$USER_RESPONSE\n\t\t}\n\t}\n"
        self.assertEqual(self.login([earlier(), unset, NULL])[0], ("FAIL", ""))
