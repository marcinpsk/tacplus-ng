"""After the end of a session, the worker keeps no copy of the password in its memory.

The tests read the memory of the worker through /proc/<pid>/mem. The worker
is a child of the daemon that the test starts, so the read works also with
Yama ptrace_scope 1. The password is long: the allocator writes its free list
pointers over the start of a freed block, so the tests look for the end of
the password.
"""

import errno
import os
import re
import signal
import socket
import subprocess
import sys
import time
import unittest

from tactest import LINUX, DaemonTestCase, Stub, features, needs_loopback_net, needs_udp_diag, radius, tacacs, tls
from tactest.daemon import free_udp_port, prefix, sanitizer_env, sigstop, udp_sockets
from tactest.failing_alloc import FailingAlloc
from test_mavis import TEE_IDS
from test_mavis_dtls import PSK, require_dtls
from test_mavis_refused_answer import BACKEND, Peer, built
from test_radius import DICTIONARY, SECRET
from test_shadowmavis import sha512
from test_tls import TLS_REALM, TlsTestCase, wait_for

PASSWORD = "Qx7mZp2Kd9LwR4tVy8NcB3hJ5gFe1sAa"
# the password above, crypt(3) SHA-512: the configuration holds no copy of it
PASSWORD_CRYPT = "$$6$$tactestsalt$$QlYgLtuidkP12O.p29VeMPevmUZk495Q.I0fbjR4xnrd01n7OqmK6ZKic9L2h0bBlQLdgs.fLd8GNV9KSnmha0"
NEW_PASSWORD = "Dq7Qzy6jjKnNX0CPg4dDUPfLtOYwVm3o"
WRONG_PASSWORD = "Wz3Hq8Lk2Np6Rt9Vx4Bc7Df1Gh5Jm0Ks"
NAS = "127.0.0.6"
SHA512_CRYPT = re.compile(rb"\$6\$[./0-9A-Za-z]{16}\$[./0-9A-Za-z]{86}")
SCAN_TIMEOUT = 5.0
DEBUG_ACL = 1 << 9
PAGE_SIZE = os.sysconf("SC_PAGE_SIZE")
# /proc/<pid>/pagemap (Linux 6.15 and later): the page is a guard region of madvise(MADV_GUARD_INSTALL)
PM_GUARD_REGION = 1 << 58


def guard_page(pid, address):
    """The page of address in pid is a guard page of madvise(MADV_GUARD_INSTALL)."""
    with open("/proc/%d/pagemap" % pid, "rb", 0) as pagemap:
        pagemap.seek(address // PAGE_SIZE * 8)
        return bool(int.from_bytes(pagemap.read(8), "little") & PM_GUARD_REGION)


def read_region(pid, mem, start, end):
    """The bytes of [start, end) of pid; a guard page reads as zeros (glibc 2.42 and later put them in thread stacks)."""
    mem.seek(start)
    try:
        data = mem.read(end - start)
    except OSError as e:
        if e.errno != errno.EIO:
            raise
        data = b""
    if len(data) == end - start:
        return data
    # the kernel stops the read at the first page it cannot read
    data = bytearray()
    for address in range(start, end, PAGE_SIZE):
        mem.seek(address)
        try:
            data += mem.read(PAGE_SIZE)
        except OSError as e:
            if e.errno != errno.EIO:
                raise
            assert guard_page(pid, address), "%#x: no guard page" % address
            data += bytes(PAGE_SIZE)
    return bytes(data)


def until_clean(scan, timeout=SCAN_TIMEOUT):
    """The result of scan() when it finds nothing, else after the process ran timeout between the scans."""
    left = timeout
    while True:
        begin = time.monotonic()
        found = scan()
        if not found or left <= 0:
            return found
        # a scan stops the process, and a scan of a sanitizer build can take longer than SCAN_TIMEOUT
        pause = min(left, max(0.1, time.monotonic() - begin))
        time.sleep(pause)
        left -= pause


def copies(pid, *passwords):
    """[(password, address)] for each copy of the last 16 bytes of a password (str or bytes) in the writable memory of pid."""
    needles = {(p if isinstance(p, bytes) else p.encode())[-16:]: p for p in passwords}
    pattern = re.compile(b"|".join(re.escape(n) for n in needles))
    return [(needles[match], address) for match, address in scan(pid, pattern)]


def scan(pid, pattern):
    """[(match, address)] for each match of the bytes pattern in the writable memory of pid."""
    found = []
    # stopped, the process cannot unmap a region between the read of its maps and the read of the region
    sigstop(pid)
    try:
        with open("/proc/%d/maps" % pid) as f:
            maps = f.read().splitlines()
        with open("/proc/%d/mem" % pid, "rb", 0) as mem:
            for line in maps:
                fields = line.split(None, 5)
                path = fields[5] if len(fields) > 5 else ""
                start, end = (int(x, 16) for x in fields[0].split("-"))
                # the heap, the stacks and anonymous memory; not the files, and not the large reserved areas of ASan
                if not fields[1].startswith("rw") or path not in ("", "[heap]", "[stack]") or end - start > 1 << 28:
                    continue
                data = read_region(pid, mem, start, end)
                # a scan with a gap would find nothing there
                assert len(data) == end - start, line
                found += [(m.group(), hex(start + m.start())) for m in pattern.finditer(data)]
    finally:
        os.kill(pid, signal.SIGCONT)
    return found


@unittest.skipUnless(LINUX, "the memory of the worker from /proc")
class PasswordCopiesCase(DaemonTestCase):
    """Login helpers; a subclass has the configuration and the tests."""

    def assert_no_copies(self, d=None, passwords=(PASSWORD, NEW_PASSWORD, WRONG_PASSWORD), timeout=SCAN_TIMEOUT):
        """The worker erases each password when the session ends; the end of the session follows the close.

        timeout=0: one scan, for a state that is final: after a final reply (the worker erases its own copies before it
        sends the reply), or after the worker counts the connection no more.
        """
        (pid,) = (d or self.daemon).workers()
        self.assertEqual(until_clean(lambda: copies(pid, *passwords), timeout), [])


# raw mmap(2), because CPython 3.13 and later name the regions of its mmap module ("[anon:...]") and copies() skips them
CHURN = """
import ctypes, random, sys
libc = ctypes.CDLL(None)
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
kept = ctypes.create_string_buffer(sys.argv[1].encode(), 4096)
sys.stdout.write("ready\\n")
sys.stdout.flush()
while True:
    # PROT_READ | PROT_WRITE and PROT_READ in turn: the kernel does not merge the regions
    regions = [libc.mmap(None, 1 << 16, 3 if i % 2 else 1, 0x22, -1, 0) for i in range(64)]
    random.shuffle(regions)
    for region in regions:
        libc.munmap(region, 1 << 16)
"""


# a password behind a guard page in the middle of one anonymous region
GUARD = """
import ctypes, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
libc.madvise.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
page = int(sys.argv[2])
region = libc.mmap(None, 3 * page, 3, 0x22, -1, 0)
ctypes.memmove(region + 2 * page, sys.argv[1].encode(), len(sys.argv[1]))
# MADV_GUARD_INSTALL
if libc.madvise(region + page, page, 102):
    sys.stdout.write("error %d\\n" % ctypes.get_errno())
else:
    sys.stdout.write("ready %d\\n" % region)
sys.stdout.flush()
sys.stdin.read()
"""


@unittest.skipUnless(LINUX, "madvise(MADV_GUARD_INSTALL) of Linux")
class ScanAroundAGuardPage(unittest.TestCase):
    def test_copy_behind_a_guard_page(self):
        """copies() reads the pages of a region before and after its guard page; the guard page reads as zeros."""
        p = subprocess.Popen([sys.executable, "-c", GUARD, PASSWORD, str(PAGE_SIZE)], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE)
        self.addCleanup(p.wait)
        self.addCleanup(p.stdin.close)
        self.addCleanup(p.stdout.close)
        state, value = p.stdout.readline().split()
        if state == b"error":
            self.assertEqual(int(value), errno.EINVAL)
            self.skipTest("no madvise(MADV_GUARD_INSTALL): Linux 6.12 or earlier")
        if tuple(int(n) for n in re.match(r"(\d+)\.(\d+)", os.uname().release).groups()) < (6, 15):
            self.skipTest("no PM_GUARD_REGION in /proc/<pid>/pagemap: Linux 6.13 and 6.14")
        region = int(value)
        self.assertTrue(guard_page(p.pid, region + PAGE_SIZE))
        self.assertFalse(guard_page(p.pid, region))
        # the argv of the child has the password too
        behind = hex(region + 2 * PAGE_SIZE + len(PASSWORD) - 16)
        self.assertIn(behind, [address for _, address in copies(p.pid, PASSWORD)])


@unittest.skipUnless(LINUX, "/proc/<pid>/mem")
class ScanOfAChangingProcess(unittest.TestCase):
    def test_regions_unmapped_during_the_scan(self):
        """A region that the process unmaps after the read of its maps gave EIO or a short read (musl unmaps freed memory)."""
        p = subprocess.Popen([sys.executable, "-c", CHURN, PASSWORD], stdout=subprocess.PIPE)
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        self.addCleanup(p.stdout.close)
        self.assertEqual(p.stdout.readline(), b"ready\n")
        deadline = time.monotonic() + 2
        scans = 0
        while time.monotonic() < deadline:
            self.assertEqual({password for password, _ in copies(p.pid, PASSWORD)}, {PASSWORD})
            scans += 1
        self.assertGreater(scans, 10)


class LocalUser(PasswordCopiesCase):
    CONFIG = """
	include = "%s"
	device nas {
		address = %s
		radius.key = %s
	}
	user alice {
		password login = crypt %s
		password pap = login
	}
	password max-attempts = 2
	ruleset { rule { script { permit } } }
""" % (DICTIONARY, NAS, SECRET, PASSWORD_CRYPT)
    UDP = True

    def test_pap(self):
        """The password is in the START packet."""
        with self.connect() as c:
            self.assertEqual(c.pap("alice", PASSWORD).status_name, "PASS")
        with self.connect() as c:
            self.assertEqual(c.pap("alice", WRONG_PASSWORD).status_name, "FAIL")
        self.assert_no_copies()

    def test_pap_error_before_the_check(self):
        """An error reply to the START (no user name, a priv_lvl above 15) comes before the password check."""
        for user, kw in (("", {}), ("alice", {"priv_lvl": 16})):
            with self.subTest(user=user, **kw):
                with self.connect() as c:
                    self.assertEqual(c.pap(user, PASSWORD, **kw).status_name, "ERROR")
                self.assert_no_copies()

    def test_packet_cut_off_by_the_close(self):
        """The client closes the connection inside a packet: the end of the connection erases the bytes read so far."""
        start = tacacs.Packet.authen_start(user="alice", authen_type=tacacs.AUTHEN_TYPE_PAP, data=PASSWORD,
                                           flags=tacacs.FLAG_UNENCRYPTED)
        with self.connect() as c:
            c.send_raw(start.encode("", length=len(start.body) + 100))
            c.sock.shutdown(socket.SHUT_WR)
            # the daemon closes its end in cleanup(); the erase follows in context_free()
            try:
                self.assertEqual(c.sock.recv(1), b"")
            except ConnectionResetError:
                pass
        # free_ended() erases the packet before the next poll of io_main(): a reply on a new connection comes after the erase
        with self.connect() as c:
            self.assertEqual(c.pap("", "x").status_name, "ERROR")
        self.assert_no_copies(timeout=0)

    def test_ascii_login(self):
        """The password is in a CONTINUE packet; the first password is wrong."""
        with self.connect() as c:
            r = c.ascii_login("alice", [WRONG_PASSWORD, PASSWORD])
        self.assertEqual(r.statuses, ["GETPASS", "GETPASS", "PASS"], r)
        self.assert_no_copies()

    def test_password_with_a_nul(self):
        """The daemon erases all bytes of the field, also the bytes after a NUL that ends the password string."""
        with self.connect() as c:
            self.assertEqual(c.pap("alice", b"x\0" + PASSWORD.encode()).status_name, "FAIL")
        self.assert_no_copies()
        with self.connect() as c:
            r = c.ascii_login("alice", [b"x\0" + WRONG_PASSWORD.encode(), b"y\0" + NEW_PASSWORD.encode()])
        self.assertEqual(r.statuses, ["GETPASS", "GETPASS", "FAIL"], r)
        self.assert_no_copies()

    @needs_loopback_net
    def test_radius_pap(self):
        """RADIUS PAP over UDP and TCP: User-Password."""
        for tcp in (False, True):
            with self.subTest(tcp=tcp):
                c = self.radius(SECRET, tcp=tcp, source=NAS)
                r = c.access_request("alice", PASSWORD, message_authenticator=True)
                c.close()
                self.assertEqual(r.code_name, "Access-Accept", r)
        self.assert_no_copies()

    @needs_loopback_net
    def test_radius_pap_with_a_nul(self):
        """The daemon erases all bytes of the decoded User-Password, also the bytes after a NUL."""
        for tcp in (False, True):
            with self.subTest(tcp=tcp):
                c = self.radius(SECRET, tcp=tcp, source=NAS)
                r = c.access_request("alice", b"x\0" + PASSWORD.encode(), message_authenticator=True)
                c.close()
                self.assertEqual(r.code_name, "Access-Reject", r)
        self.assert_no_copies()


@unittest.skipUnless("crypto" in features(), "MS-CHAP needs WITH_CRYPTO")
class MsChapUser(PasswordCopiesCase):
    """The configuration has the MS-CHAP password in clear text, so the scan looks for its UTF-16LE form only."""

    CONFIG = """
	user carol { password ms-chap = clear %s }
	user dave { password ms-chap = clear "%s\\377" }
	ruleset { rule { script { permit } } }
""" % (PASSWORD, NEW_PASSWORD)

    def test_nt_hash(self):
        """mschap_nthash() converts the password to UTF-16LE for MD4."""
        for version in (1, 2):
            with self.subTest(version=version), self.connect() as c:
                self.assertEqual(c.mschap("carol", PASSWORD, version=version).status_name, "PASS")
        self.assert_no_copies(passwords=(PASSWORD.encode("utf-16-le"),))

    def test_nt_hash_of_a_password_that_is_not_utf8(self):
        """utf8_to_utf16le() stops at the byte 0xFF after it converted the start of the password."""
        with self.connect() as c:
            self.assertEqual(c.mschap("dave", NEW_PASSWORD).status_name, "FAIL")
        self.assert_no_copies(passwords=(NEW_PASSWORD.encode("utf-16-le"),))


class MavisUser(PasswordCopiesCase):
    """The stub back-end answers with the attributes of the request, the passwords too."""

    CONFIG = None

    def start(self, settings="", script="", debug=None):
        d = self.start_daemon(Stub.module(childs=(1, 1), script=script) + """
	user backend = mavis
	login backend = mavis chpass
	pap backend = mavis
%s	ruleset { rule { script { permit } } }
""" % settings, debug=debug)
        Stub(d).set(users={"bob": {"password": PASSWORD, "new_password": NEW_PASSWORD}})
        return d

    def test_pap(self):
        d = self.start()
        for user, password, status in (("bob", PASSWORD, "PASS"), ("bob", WRONG_PASSWORD, "FAIL"),
                                       ("nobody", PASSWORD, "FAIL")):
            with self.subTest(user=user, password=password), d.connect() as c:
                self.assertEqual(c.pap(user, password).status_name, status)
        self.assert_no_copies(d)

    @unittest.skipUnless(sha512("x", "$6$tactest$").startswith("$6$"), "the crypt() of the C library has no SHA-512")
    def test_cache_keeps_a_sha512_hash(self):
        """mavis_lookup_final() keeps a crypt() hash with a "$6$" salt of the password for "mavis cache timeout"."""
        d = self.start("\tmavis cache timeout = 120\n")
        for password, status in ((PASSWORD, "PASS"), (PASSWORD, "PASS"), (WRONG_PASSWORD, "FAIL")):
            with self.subTest(password=password), d.connect() as c:
                self.assertEqual(c.pap("bob", password).status_name, status)
        self.assertEqual([e["type"] for e in Stub(d).requests()], ["AUTH"], "the cache did not answer")
        self.assert_no_copies(d)
        (pid,) = d.workers()
        hashes = {h.decode() for h, _ in scan(pid, SHA512_CRYPT)}
        self.assertTrue([h for h in hashes if sha512(PASSWORD, h[:20]) == h], hashes)

    def assert_script_set(self, debug=None):
        d = self.start(script='\t\tscript in { if ($$PASSWORD =~ /^(.*)$$/) set $$PASSWORD = "$$1" }', debug=debug)
        with d.connect() as c:
            self.assertEqual(c.pap("bob", PASSWORD).status_name, "PASS")
        self.assert_no_copies(d)

    def test_script_set(self):
        """A "set" in a MAVIS script builds the value, here the password, in a buffer of its own."""
        self.assert_script_set()

    def test_script_set_debug_output(self):
        """The DEBUG_ACL output of the "set" escapes the value into one more buffer."""
        self.assert_script_set(DEBUG_ACL)

    def test_ascii_login_of_an_unknown_user(self):
        """The back-end does not know the user. The reject erases the password before the dialog asks again."""
        d = self.start("\tpassword max-attempts = 2\n")
        with d.connect() as c:
            s = c.session()
            self.assertEqual(s.start(user="nobody", authen_type=tacacs.AUTHEN_TYPE_ASCII).status_name, "GETPASS")
            self.assertEqual(s.cont(WRONG_PASSWORD).status_name, "GETPASS")
            self.assert_no_copies(d)
            self.assertEqual(s.cont(PASSWORD).status_name, "FAIL")
        self.assert_no_copies(d)

    def test_password_change(self):
        """The old password, the new one and its confirmation of the ASCII login dialog."""
        d = self.start()
        with d.connect() as c:
            r = c.ascii_login("bob", "", data=[PASSWORD, NEW_PASSWORD, NEW_PASSWORD])
        self.assertEqual(r.statuses, ["GETPASS", "GETDATA", "GETDATA", "GETDATA", "PASS"], r)
        # the back-end got the new password
        self.assertEqual([(e["result"], e["new_password"]) for e in Stub(d).requests(type="CHPW")], [("ACK", True)])
        self.assert_no_copies(d)

    def test_password_change_confirmation_with_a_nul(self):
        """The confirmation matches up to its NUL; the bytes after the NUL go too."""
        d = self.start()
        with d.connect() as c:
            r = c.ascii_login("bob", "", data=[PASSWORD, NEW_PASSWORD, NEW_PASSWORD.encode() + b"\0" + WRONG_PASSWORD.encode()])
        self.assertEqual(r.statuses, ["GETPASS", "GETDATA", "GETDATA", "GETDATA", "PASS"], r)
        self.assert_no_copies(d)

    def test_password_change_dialog_after_a_nul(self):
        """A password that starts with a NUL is an empty one and starts the password change dialog."""
        d = self.start()
        with d.connect() as c:
            r = c.ascii_login("bob", b"\0" + WRONG_PASSWORD.encode(), data=[PASSWORD, NEW_PASSWORD, NEW_PASSWORD])
        self.assertEqual(r.statuses, ["GETPASS", "GETDATA", "GETDATA", "GETDATA", "PASS"], r)
        self.assert_no_copies(d)

    def test_even_packet_while_the_session_waits(self):
        """A CONTINUE with an even number ends the waiting session; it comes without obfuscation, so its password is in clear text."""
        d = self.start()
        stub = Stub(d)
        stub.set(users={"bob": {"password": PASSWORD, "new_password": NEW_PASSWORD}}, hold=1)
        c = d.connect(single_connect=True)
        self.addCleanup(c.close)
        s = c.session()
        self.assertEqual(s.start(user="bob").status_name, "GETPASS")
        s.send(tacacs.Packet.authen_continue(PASSWORD))
        deadline = time.monotonic() + SCAN_TIMEOUT
        while stub.count() < 1 and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertEqual(stub.count(), 1, stub.requests())
        even = tacacs.Packet.authen_continue(WRONG_PASSWORD, seq_no=4, session_id=s.session_id)
        even.flags = tacacs.FLAG_UNENCRYPTED
        c.send(even)
        self.assertTrue(c.silent(1.0), "a reply to the even packet")
        stub.release(1)
        self.assert_no_copies(d, passwords=(WRONG_PASSWORD,))

    def test_password_change_confirmation_differs(self):
        d = self.start()
        with d.connect() as c:
            r = c.ascii_login("bob", "", data=[PASSWORD, NEW_PASSWORD, WRONG_PASSWORD])
        self.assertEqual(r.statuses, ["GETPASS", "GETDATA", "GETDATA", "GETDATA", "FAIL"], r)
        self.assertTrue(r.server_msg.startswith("Passwords do not match"), r)
        self.assertEqual(Stub(d).requests(type="CHPW"), [])
        self.assert_no_copies(d)


# answers ACK with the attributes of the request; for bob also a large comment, so that the external module grows its buffer
LARGE_ANSWER_BACKEND = r"""
import sys
lines = []
for line in sys.stdin.buffer:
    if line == b"=\n":
        av = dict(l.split(b" ", 1) for l in lines)
        av[b"6"] = b"ACK"
        if av[b"4"] == b"bob":
            av[b"17"] = b"x" * 300000
        sys.stdout.buffer.write(b"".join(b"%s %s\n" % kv for kv in av.items()) + b"=0\n")
        sys.stdout.buffer.flush()
        lines = []
    else:
        lines.append(line.rstrip(b"\n"))
"""


class EchoBackend(PasswordCopiesCase):
    """external, external-mt and remote, with a back-end that answers ACK with the attributes of the request."""

    CONFIG = None
    POLICY = """
	user backend = mavis
	pap backend = mavis
	ruleset { rule { script { permit } } }
"""

    def external(self, module):
        backend = self.scratch_file("backend.py", BACKEND)
        answers = self.scratch_file("answers", "")
        mode = "mt" if module == "external-mt" else "plain"
        return f"""
	mavis module = {module} {{
		exec = "{sys.executable}" "{sys.executable}" "-u" "{backend}" "{mode}" "" "{answers}"
	}}
"""

    def assert_login(self, module):
        d = self.start_daemon(module + self.POLICY)
        with d.connect() as c:
            self.assertEqual(c.pap("bob", PASSWORD).status_name, "PASS")
        self.assert_no_copies(d)

    def test_external(self):
        self.assert_login(self.external("external"))

    def test_external_large_answer(self):
        """The answer is larger than the buffer of 64 KB; the password is at its start.

        The small answer to carol makes the buffer first, so the large answer cannot grow it in place at the top of the heap.
        """
        backend = self.scratch_file("large.py", LARGE_ANSWER_BACKEND)
        d = self.start_daemon(f"""
	mavis module = external {{
		exec = "{sys.executable}" "{sys.executable}" "-u" "{backend}"
	}}
""" + self.POLICY)
        with d.connect() as c:
            self.assertEqual(c.pap("carol", WRONG_PASSWORD).status_name, "PASS")
        with d.connect() as c:
            self.assertEqual(c.pap("bob", PASSWORD).status_name, "PASS")
        self.assert_no_copies(d)

    @unittest.skipUnless(built("external-mt"), "configure builds external-mt only if it finds pthread")
    def test_external_mt(self):
        self.assert_login(self.external("external-mt"))

    def test_remote(self):
        self.assert_login(Peer(self).module())

    def test_tee(self):
        """The tee module writes the request to a file from a buffer on the stack."""
        path = os.path.join(os.path.dirname(self.scratch_file("empty", "")), "requests.log")
        self.assert_login(f'\tmavis module = tee {{ path in = "{path}" {TEE_IDS} }}\n' + self.external("external"))
        with open(path) as f:
            self.assertIn(f"\n8 {PASSWORD}\n", f.read())

    def test_tee_write_error(self):
        """The tee module erases the text also after a failed write (/dev/full)."""
        self.assert_login(f'\tmavis module = tee {{ path in = "/dev/full" {TEE_IDS} }}\n' + self.external("external"))


MAVISD = os.path.join(prefix(), "sbin", "mavisd")


@unittest.skipUnless(os.path.exists(MAVISD), "no installed mavisd")
@needs_udp_diag
class Mavisd(PasswordCopiesCase):
    """mavisd with the echo back-end of EchoBackend; tac_plus-ng logs in through the remote module. The test scans mavisd."""

    CONFIG = None

    def mavisd(self, acl="", tls=""):
        """Start mavisd on 127.0.0.1; give its process and its port."""
        port = free_udp_port("127.0.0.1")
        backend = self.scratch_file("backend.py", BACKEND)
        answers = self.scratch_file("answers", "")
        tmp = os.path.dirname(backend)
        # the coredump directory keeps mavisd dumpable, so the test can read its memory
        cfg = self.scratch_file("mavisd.cfg", f"""coredump directory = "{tmp}"
id = mavisd {{
{acl}	listen = {{ address = 127.0.0.1 port = {port} {tls} }}
	mavis module = external {{
		exec = "{sys.executable}" "{sys.executable}" "-u" "{backend}" "plain" "" "{answers}"
	}}
}}
""")
        with open(os.path.join(tmp, "mavisd.out"), "wb") as out:
            p = subprocess.Popen([MAVISD, cfg], stdin=subprocess.DEVNULL, stdout=out, stderr=out, env=sanitizer_env(tmp))
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        self.assertTrue(wait_for(lambda: udp_sockets("127.0.0.1", port) or p.poll() is not None, 10), "mavisd did not bind")
        self.assertIsNone(p.poll(), "mavisd exited")
        return p, port

    def login(self, port, password, tls=""):
        d = self.start_daemon(f"""
	mavis module = remote {{
		timeout = 5
		server {{ address = 127.0.0.1 port = {port} {tls} }}
	}}
""" + EchoBackend.POLICY)
        with d.connect() as c:
            self.assertEqual(c.pap("bob", password).status_name, "PASS")

    def send_plain(self, source, port):
        """A plain request with WRONG_PASSWORD after an attribute longer than the requests of a login, which so do not
        overwrite it."""
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind((source, 0))
            s.sendto(b"0 TACPLUS\n21 1\n4 carol\n17 %s\n8 %s\n" % (b"x" * 8000, WRONG_PASSWORD.encode()), ("127.0.0.1", port))

    def assert_no_copies_in(self, pid, password):
        deadline = time.monotonic() + SCAN_TIMEOUT
        while (found := copies(pid, password)) and time.monotonic() < deadline:
            time.sleep(0.1)
        self.assertEqual(found, [])

    def test_request(self):
        """The request datagram with the password stays in the receive buffer of client_io()."""
        p, port = self.mavisd()
        self.login(port, PASSWORD)
        self.assert_no_copies_in(p.pid, PASSWORD)

    @needs_loopback_net
    def test_request_of_a_denied_client(self):
        """mavisd ignores a request from 127.0.0.2; the login from 127.0.0.1 after it shows that mavisd read it."""
        p, port = self.mavisd("\tdeny 127.0.0.2/32\n\tpermit 0.0.0.0/0\n")
        self.send_plain("127.0.0.2", port)
        self.login(port, PASSWORD)
        self.assert_no_copies_in(p.pid, WRONG_PASSWORD)

    def test_plain_request_to_a_dtls_listener(self):
        """The DTLS listener drops a plain request; the DTLS login after it shows that mavisd read it."""
        require_dtls(self)
        p, port = self.mavisd(tls=PSK)
        self.send_plain("127.0.0.1", port)
        self.login(port, PASSWORD, PSK)
        self.assert_no_copies_in(p.pid, WRONG_PASSWORD)


class TlsRecordsCase(TlsTestCase, PasswordCopiesCase):
    """OpenSSL decrypts each record in place in its read buffer; SSL_OP_CLEANSE_PLAINTEXT erases the plaintext after the read."""

    BODY = TLS_REALM + """
	include = "%s"
	device certnas.tactest {
	}
	user alice {
		password login = crypt %s
		password pap = login
	}
	ruleset { rule { script { permit } } }
""" % (DICTIONARY, PASSWORD_CRYPT)

    def radius_pap(self, c):
        """An Access-Accept for alice; returns the User-Password. RADIUS/1.0 over TLS and DTLS hides the password with a known secret."""
        req = radius.Packet(radius.ACCESS_REQUEST)
        hidden = radius.encrypt_password(PASSWORD, c.secret, req.authenticator)
        req.attributes = [(radius.USER_NAME, b"alice"), (radius.USER_PASSWORD, hidden)]
        self.assertEqual(c.exchange(req).code_name, "Access-Accept")
        return hidden


class TlsRecords(TlsRecordsCase):
    LISTEN = {"tls": "tls = yes"}

    def assert_no_copies_after_ssl_free(self, passwords):
        """The worker counts the connection until after SSL_free() (main.c)."""
        (pid,) = self.daemon.workers()
        self.assertTrue(wait_for(lambda: self.daemon.users(pid) == 0, SCAN_TIMEOUT), "the worker keeps the connection")
        self.assert_no_copies(passwords=passwords, timeout=0)

    # the first scan comes with the connection open, before SSL_free(); the worker erases its own copies before the reply
    def test_tacacs(self):
        """RFC 9887: no obfuscation, the record has the password in clear text."""
        with self.connect_tls() as c:
            self.assertEqual(c.pap("alice", PASSWORD).status_name, "PASS")
            self.assert_no_copies(passwords=(PASSWORD,), timeout=0)
        self.assert_no_copies_after_ssl_free((PASSWORD,))

    def test_radius(self):
        with self.radius("radsec", listener="tls", tls=self.context("certnas")) as c:
            hidden = self.radius_pap(c)
            self.assert_no_copies(passwords=(PASSWORD, hidden), timeout=0)
        self.assert_no_copies_after_ssl_free((PASSWORD, hidden))


class DtlsRecords(TlsRecordsCase):
    UDP = True
    LISTEN = {"dtls": "protocol = UDP tls = yes aaa.protocol = radius.dtls"}
    VERSION = "-dtls1_2"    # the s_client option

    @classmethod
    def setUpClass(cls):
        if not tls.dtls_client_available(cls.VERSION):
            raise unittest.SkipTest("openssl s_client has no %s or no -bind" % cls.VERSION)
        super().setUpClass()

    def test_radius_dtls(self):
        """The session stays open: s_client ends without a close_notify. The erase follows the read of the record."""
        sock = tls.DtlsSocket((self.daemon.address, self.daemon.ports["dtls"]), self.ca.cert, self.certs["certnas"], timeout=10.0,
                              version=self.VERSION)
        with self.radius("radius/dtls", listener="dtls", sock=sock, timeout=10.0) as c:
            hidden = self.radius_pap(c)
            self.assert_no_copies(passwords=(PASSWORD, hidden), timeout=0)


class Dtls13Records(DtlsRecords):
    """DTLS 1.3 (RFC 9147) has a record format of its own; OpenSSL has it from 4.1 on."""

    VERSION = "-dtls1_3"

    @classmethod
    def setUpClass(cls):
        if "dtls1.3" not in features():
            raise unittest.SkipTest("tac_plus-ng built without DTLS 1.3 (OpenSSL 4.1 or later)")
        super().setUpClass()


class WipeRecordWithoutMemory(DaemonTestCase):
    """Without memory for the erase record of a password copy, the worker exits with EX_OSERR; a new worker serves."""

    CONFIG = None

    def test_pap(self):
        alloc = FailingAlloc("calloc", 16, nth=2)      # sizeof(struct wipe_span); the 1st is the memlist_t of the session memory
        self.addCleanup(alloc.remove)
        with alloc.environ():
            d = self.start_daemon("""
	user alice {
		password login = crypt %s
		password pap = login
	}
	ruleset { rule { script { permit } } }
""" % PASSWORD_CRYPT)
        with self.connect(daemon=d) as c:
            self.assertEqual(c.pap("alice", PASSWORD).status_name, "PASS")     # the worker has read its configuration
        alloc.arm()
        with self.connect(daemon=d) as c, self.assertRaises(tacacs.Closed):
            c.pap("alice", PASSWORD)
        pid = alloc.failed()
        d.baseline.forget(pid)
        self.assertEqual(alloc.exit_code(pid), os.EX_OSERR)
        with self.connect(daemon=d) as c:
            self.assertEqual(c.pap("alice", PASSWORD).status_name, "PASS")
        self.assertNotIn(pid, d.workers())


if __name__ == "__main__":
    unittest.main()
