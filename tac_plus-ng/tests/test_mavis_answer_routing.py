"""The answer of a module that answers later goes up through the modules above once: a limit module sees it once,
and only the answer at the end of the chain."""

import glob
import os
import shutil
import socket
import sys
import tempfile
import threading
import unittest

from tactest import DaemonTestCase, prefix
from tactest.mavis_stub import Stub
from test_mavis import BACKEND, PERMIT, TEE_IDS

HAS_MT = os.path.exists(os.path.join(prefix(), "lib", "mavis", "libmavis_external-mt.so"))

NULL = "\tmavis module = null { }\n"
# a module that answers ACK at once
ACK = "\tmavis module = null {\n\t\tscript in { set $$RESULT = ACK return }\n\t}\n"
# a module that makes an ACK answer from below a NAK
ACK_TO_NAK = "\tmavis module = null {\n\t\tscript interim { if ($$RESULT == ACK) set $$RESULT = NAK }\n\t}\n"
# a module that answers NAK at once
NAK = "\tmavis module = null {\n\t\tscript in { set $$RESULT = NAK return }\n\t}\n"

# external-mt back-end: each answer has RESULT argv[1] (empty: no RESULT), the result code argv[2] and, if set,
# DBPASSWORD argv[3]
MT_BACKEND = r"""
import os, struct, sys

def exact(n):
    buf = b""
    while len(buf) < n:
        part = os.read(0, n - len(buf))
        if not part:
            sys.exit(0)
        buf += part
    return buf

while True:
    magic, length, _ = struct.unpack("!III", exact(12))
    av = dict(line.split(b" ", 1) for line in exact(length).split(b"\n") if line)
    av.pop(b"6", None)
    if len(sys.argv) > 3:
        av[b"36"] = sys.argv[3].encode()
    if sys.argv[1]:
        av[b"6"] = sys.argv[1].encode()
    out = b"".join(b"%s %s\n" % kv for kv in av.items())
    out = struct.pack("!III", magic, len(out), int(sys.argv[2])) + out
    while out:
        out = out[os.write(1, out):]
"""


class AnswerRouting(DaemonTestCase):
    CONFIG = None

    def tacauth_limit(self, count=1):
        self.directory = tempfile.mkdtemp(prefix="tacauth-", dir="/tmp")
        self.addCleanup(shutil.rmtree, self.directory)
        return (f'\tmavis module = tacauth_limit {{\n\t\tdirectory = "{self.directory}"\n'
                f'\t\tblacklist count = {count}\n\t\t{TEE_IDS}\n\t}}\n')

    @staticmethod
    def limit(count=1):
        return f"\tmavis module = limit {{\n\t\tblacklist count = {count}\n\t}}\n"

    def counts(self):
        """the first line of each count file of tacauth_limit"""
        files = glob.glob(os.path.join(glob.escape(self.directory), "*", "*"))
        lines = []
        for path in files:
            with open(path) as f:
                lines.append(f.readline())
        return lines

    def tee(self, direction):
        """a tee module that writes the requests (in) or the answers (out) to a file; gives the module and the path"""
        path = os.path.join(os.path.dirname(self.scratch_file("empty", "")), f"tee-{direction}.log")
        return f'\tmavis module = tee {{ path {direction} = "{path}" {TEE_IDS} }}\n', path

    @staticmethod
    def records(path):
        """the RESULT of each record in a tee file (None: no RESULT)"""
        results, av = [], {}
        with open(path, "rb") as f:
            for line in f.read().split(b"\n"):
                if line == b"=":  # the end of a record
                    results.append(av.get(b"6", b"").decode() or None)
                    av = {}
                elif b" " in line:
                    key, value = line.split(b" ", 1)
                    av[key] = value
        return results

    def remote(self, result):
        """a remote module and its UDP peer: each answer has RESULT result, None: the peer does not answer"""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        sock.settimeout(0.1)
        stop = threading.Event()
        requests = []

        def serve():
            while not stop.is_set():
                try:
                    data, addr = sock.recvfrom(65536)
                except TimeoutError:
                    continue
                av = dict(line.split(b" ", 1) for line in data.split(b"\n") if b" " in line)
                requests.append(av[b"49"].decode())
                if result is None:
                    continue
                av.pop(b"8", None)
                av[b"6"] = result.encode()
                sock.sendto(b"".join(b"%s %s\n" % item for item in av.items()), addr)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        self.addCleanup(sock.close)
        self.addCleanup(thread.join)
        self.addCleanup(stop.set)
        module = (f"\tmavis module = remote {{\n\t\tserver {{ address = 127.0.0.1 port = {sock.getsockname()[1]} }}\n"
                  "\t\ttimeout = 1\n\t\ttries = 1\n\t}\n")
        return module, requests

    def external_mt(self, result, code, dbpassword=None):
        script = self.scratch_file("backend.py", MT_BACKEND)
        extra = f' "{dbpassword}"' if dbpassword else ""
        return (f'\tmavis module = external-mt {{\n\t\texec = "{sys.executable}" "{sys.executable}" "{script}" '
                f'"{result}" "{code}"{extra}\n\t}}\n')

    def start(self, modules, stub_module=None, **state):
        d = self.start_daemon("".join(modules).replace("@STUB@", stub_module or Stub.module(childs=(1, 1)))
                              + BACKEND + PERMIT)
        stub = Stub(d)
        stub.set(users={"bob": {"password": "bobpw"}}, **state)
        return d, stub

    def login(self, d, user, password):
        with d.connect(timeout=10.0) as c:
            return c.pap(user, password)

    def test_limit_module_above_a_later_answer_and_a_module_below(self):
        """A1: an unknown user, a module below the back-end that gives the request on: the login ends."""
        for name, top in (("tacauth_limit", self.tacauth_limit), ("limit", self.limit)):
            with self.subTest(top=name):
                d, stub = self.start([top(), "@STUB@", NULL])
                self.assertEqual(self.login(d, "mallory", "x").status_name, "FAIL")
                self.assertEqual(len(stub.requests("AUTH")), 1)

    @unittest.skipUnless(HAS_MT, "configure builds external-mt only if it finds pthread")
    def test_limit_module_above_external_mt_and_a_module_below(self):
        """A1 for external-mt: it answers NFD and gives the request on."""
        for name, top in (("tacauth_limit", self.tacauth_limit), ("limit", self.limit)):
            with self.subTest(top=name):
                d, _ = self.start([top(), self.external_mt("NFD", 16), NULL])
                self.assertEqual(self.login(d, "mallory", "x").status_name, "FAIL")

    def test_one_count_for_one_failed_login(self):
        """A2: a wrong password counts once, with and without a module below the back-end."""
        for below in ((), (NULL,)):
            with self.subTest(below=bool(below)):
                d, stub = self.start([self.tacauth_limit(count=5), "@STUB@", *below])
                self.assertEqual(self.login(d, "bob", "wrong").status_name, "FAIL")
                self.assertEqual(self.counts(), ["count = 1\n"])
                self.assertEqual(len(stub.requests("AUTH")), 1)

    def test_one_count_for_a_failed_login_answered_at_once(self):
        """A2 for a module that answers NAK at once."""
        d, _ = self.start([self.tacauth_limit(count=5), NAK])
        self.assertEqual(self.login(d, "bob", "bobpw").status_name, "FAIL")
        self.assertEqual(self.counts(), ["count = 1\n"])

    def test_final_nfd_then_ack_of_the_next_module(self):
        """A3: a final NFD (as a remote module answers) goes to the next module, which answers ACK: no count, no
        blacklist."""
        for name, top in (("tacauth_limit", self.tacauth_limit), ("limit", self.limit)):
            with self.subTest(top=name):
                d, stub = self.start([top(), "@STUB@", ACK], result={"mallory": "NOTFOUND_FINAL"})
                for _ in range(2):
                    self.assertEqual(self.login(d, "mallory", "x").status_name, "PASS")
                if name == "tacauth_limit":
                    self.assertEqual(self.counts(), [])
                self.assertEqual(len(stub.requests("AUTH")), 2)

    def test_modules_above_get_only_the_last_answer(self):
        """A final NFD, then the ACK of the next module: a module above gets one answer, the ACK."""
        tee, path = self.tee("out")
        d, stub = self.start([tee, "@STUB@", ACK], result={"mallory": "NOTFOUND_FINAL"})
        self.assertEqual(self.login(d, "mallory", "x").status_name, "PASS")
        self.assertEqual(self.records(path), ["ACK"])
        self.assertEqual(len(stub.requests("AUTH")), 1)

    def test_final_nfd_of_remote_then_ack_of_the_next_module(self):
        """A3 for remote, which gives each answer as final: no count, no blacklist."""
        for name, top in (("tacauth_limit", self.tacauth_limit), ("limit", self.limit)):
            with self.subTest(top=name):
                module, requests = self.remote("NFD")
                d, _ = self.start([top(), module, ACK])
                for _ in range(2):
                    self.assertEqual(self.login(d, "mallory", "x").status_name, "PASS")
                if name == "tacauth_limit":
                    self.assertEqual(self.counts(), [])
                self.assertEqual(requests, ["AUTH", "AUTH"])

    def test_one_count_for_a_final_nfd_of_remote_then_nak(self):
        """A final NFD of remote, then the NAK of the next module: one count."""
        module, _ = self.remote("NFD")
        d, _ = self.start([self.tacauth_limit(count=5), module, NAK])
        self.assertEqual(self.login(d, "mallory", "x").status_name, "FAIL")
        self.assertEqual(self.counts(), ["count = 1\n"])

    def test_answer_without_result_counts(self):
        """An answer without RESULT at the end of the chain counts as NFD: a failed login."""
        d, _ = self.start([self.tacauth_limit(count=5), "@STUB@"], result={"mallory": "DOWN"})
        self.assertEqual(self.login(d, "mallory", "x").status_name, "FAIL")
        self.assertEqual(self.counts(), ["count = 1\n"])

    def test_next_module_answers_later_too(self):
        """A final NFD goes to a next module that answers later (remote): its ACK goes up once."""
        tee, path = self.tee("out")
        module, requests = self.remote("ACK")
        d, stub = self.start([self.tacauth_limit(), tee, "@STUB@", module], result={"mallory": "NOTFOUND_FINAL"})
        self.assertEqual(self.login(d, "mallory", "x").status_name, "PASS")
        self.assertEqual(self.counts(), [])
        self.assertEqual(self.records(path), ["ACK"])
        self.assertEqual((len(stub.requests("AUTH")), requests), (1, ["AUTH"]))

    def test_timeout_does_not_go_to_the_next_module(self):
        """No answer of remote: the next module gets nothing."""
        tee, path = self.tee("in")
        module, requests = self.remote(None)
        d, _ = self.start([self.tacauth_limit(), module, tee, ACK])
        self.assertNotEqual(self.login(d, "mallory", "x").status_name, "PASS")
        self.assertEqual(requests, ["AUTH"])
        self.assertEqual(self.records(path), [])

    def test_later_error_then_ack_of_the_next_module(self):
        """A5: "action error = continue": a later ERR goes to the next module, which answers ACK."""
        stub_module = Stub.module(childs=(1, 1), script="\t\taction error = continue")
        tee, path = self.tee("out")
        d, stub = self.start([self.tacauth_limit(), tee, "@STUB@", ACK], stub_module=stub_module,
                             result={"mallory": "ERROR"})
        self.assertEqual(self.login(d, "mallory", "x").status_name, "PASS")
        self.assertEqual(self.counts(), [])
        self.assertEqual(self.records(path), ["ACK"])
        self.assertEqual(len(stub.requests("AUTH")), 1)

    def test_answer_without_result_is_nfd(self):
        """A4: an answer that ends the chain without RESULT: the limit module handles it as an NFD (a failed AUTH)."""
        blacklisted = []
        for result in ("DOWN", "NOTFOUND"):
            with self.subTest(result=result):
                d, _ = self.start([self.limit(), "@STUB@"], result={"mallory": result})
                self.assertEqual(self.login(d, "mallory", "x").status_name, "FAIL")
                blacklisted.append(self.login(d, "bob", "bobpw").status_name)
        self.assertEqual(blacklisted, ["FAIL", "FAIL"])

    def test_script_interim_of_a_module_without_recv_out(self):
        """"script interim" of a module above gets the answer at the end of the chain, at once and later."""
        for name, modules, state in (("later", ["@STUB@", ACK], {"result": {"mallory": "NOTFOUND_FINAL"}}),
                                     ("at once", [ACK], {})):
            with self.subTest(answer=name):
                d, _ = self.start([ACK_TO_NAK, *modules], **state)
                self.assertEqual(self.login(d, "mallory", "x").status_name, "FAIL")

    @unittest.skipUnless(HAS_MT, "configure builds external-mt only if it finds pthread")
    def test_later_final_answer_without_result(self):
        """A final answer without RESULT stays final, as an answer at once: the auth module above checks DBPASSWORD,
        and the next module does not get it."""
        for name, top in (("auth", "\tmavis module = auth { }\n"), ("none", "")):
            with self.subTest(top=name):
                d, _ = self.start([top, self.external_mt("", 0, dbpassword="dbpw"), ACK])
                self.assertEqual([self.login(d, "mallory", pw).status_name for pw in ("dbpw", "x")],
                                 ["PASS", "FAIL"] if top else ["FAIL", "FAIL"])
