"""DTLS between the MAVIS remote module and mavisd ("tls" statements of a remote "server" block and of a mavisd
"listen" block), end to end with the installed programs: mavisd with the test stub as its backend, tac_plus-ng (the
module in an event loop) and mavistest (the module without an event loop).

mavisd and the modules log to syslog: a test that reads log lines runs again in a namespace where /dev/log is a socket
of the test (syslog_outside()). mavisd writes a STAT line each second ("stat period = 1"), with a "STAT DTLS" line for
each DTLS listener.
"""

import contextlib
import ctypes
import functools
import os
import re
import select
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import types
import unittest

from tactest import LINUX, DaemonTestCase, Syslog, features, needs_syslog, needs_udp_diag, prefix, syslog_outside, tacacs
from tactest.daemon import free_udp_port, sanitizer_env, sanitizers, scratch_dir, udp_sockets
from tactest.mavis_stub import HERE as STUB, Stub
from tactest.tls import CA, dtls_client_available, openssl_available
from test_dtls_cookie import client_hello, fragment, record
from test_eap import crl_names
from test_mavis import BACKEND, CONNECTION_LOG, PERMIT
from test_radius_udp_queue import SpawndHook, c_compiler

MAVISD = os.path.join(prefix(), "sbin", "mavisd")
MAVISTEST = os.path.join(prefix(), "bin", "mavistest")
LIBMAVIS = os.path.join(prefix(), "lib", "libmavis.so")
KEY = "00112233445566778899aabbccddeeff"
OTHER_KEY = "ffeeddccbbaa99887766554433221100"
PASSWORD = "tactest-password-7f3a"
USERS = {"alice": {"password": PASSWORD, "member": ["admins"]}}
MTU = 1232                  # the largest datagram of both sides
PSK = f'tls psk id = "tactest" tls psk key = {KEY}'
V12 = "tls version = DTLSv1.2"
V13 = "tls version = DTLSv1.3"
# a key share of X25519MLKEM768: the first ClientHello of the module is in two datagrams, whatever the defaults are
SPLIT_HELLO_CNF = ("openssl_conf = init\n[init]\nssl_conf = ssl_sect\n[ssl_sect]\nsystem_default = sys\n[sys]\n"
                   "Groups = ?*X25519MLKEM768:X25519\n")


def dtls13():
    return "dtls1.3" in features()


def psk():
    return "psk" in features()


def wait_until(condition, timeout=10):
    deadline = time.monotonic() + timeout
    while not condition():
        if time.monotonic() > deadline:
            return False
        time.sleep(0.02)
    return True


@functools.cache
def hello13():
    """The first datagram of "openssl s_client -dtls1_3": a DTLS 1.3 ClientHello in one datagram (one key share)."""
    if not dtls_client_available("-dtls1_3"):
        return None
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        s.settimeout(10)
        p = subprocess.Popen(["openssl", "s_client", "-dtls1_3", "-groups", "X25519", "-quiet", "-connect",
                              "127.0.0.1:%d" % s.getsockname()[1]], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
        try:
            return s.recv(65536)
        finally:
            p.kill()
            p.wait()


@functools.cache
def split_hello():
    """With SPLIT_HELLO_CNF, the first datagram of the module holds only a part of its DTLS 1.3 ClientHello."""
    tmp = scratch_dir("split")
    try:
        cnf, cfg = os.path.join(tmp, "split.cnf"), os.path.join(tmp, "m.cfg")
        with open(cnf, "w") as f:
            f.write(SPLIT_HELLO_CNF)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind(("127.0.0.1", 0))
            s.settimeout(10)
            with open(cfg, "w") as f:
                f.write("id = test {\n\tmavis module = remote {\n\t\tserver { address = 127.0.0.1 port = %d %s %s }\n"
                        "\t\ttimeout = 1\n\t\ttries = 1\n\t}\n}\n" % (s.getsockname()[1], PSK, V13))
            p = subprocess.Popen([MAVISTEST, cfg, "test", "TACPLUS", "alice", PASSWORD], stdout=subprocess.DEVNULL,
                                 stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
                                 env=dict(sanitizer_env(), OPENSSL_CONF=cnf))
            try:
                d = s.recv(65536)
            except TimeoutError:
                d = b""
            finally:
                try:
                    err = p.communicate(timeout=30)[1]
                except subprocess.TimeoutExpired:
                    p.kill()
                    err = p.communicate()[1]
        err = err.decode(errors="replace")
        # record header (13 bytes), then the handshake header: type, length, message sequence, offset, fragment length
        msg_len, frag_len = int.from_bytes(d[14:17], "big"), int.from_bytes(d[22:25], "big")
        if (p.returncode or sanitizer_report(err) or len(d) < 25 or d[0] != 22 or d[13] != 1
                or int.from_bytes(d[11:13], "big") != len(d) - 13 or d[17:22] != bytes(5)
                or not 0 < frag_len == len(d) - 25 <= msg_len):
            raise AssertionError("no ClientHello from mavistest (exit %s): %r\n%s" % (p.returncode, d[:25], err[-3000:]))
        return frag_len < msg_len
    finally:
        shutil.rmtree(tmp, True)


@functools.cache
def mavis_dtls():
    """The build has the tls statements: OpenSSL 3.2 or later (BIO_s_dgram_mem()), not LibreSSL or BoringSSL."""
    out = subprocess.run([os.path.join(prefix(), "sbin", "tac_plus-ng"), "-v"], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, env=sanitizer_env(), check=False).stdout.decode(errors="replace")
    m = re.search(r"/OpenSSL (\d+)\.(\d+)", out)
    return bool(m) and (int(m.group(1)), int(m.group(2))) >= (3, 2) and "BoringSSL" not in out


def require_dtls(test, probe=lambda: PSK):
    """Skip without OpenSSL 3.2, and without TLS PSK for PSK; with them, mavisd must take the tls statements probe()."""
    if not mavis_dtls():
        test.skipTest("no OpenSSL 3.2 or later: no tls statements")
    # probe() after the first skip: the probe of CertCase reads the CA, which a build without DTLS does not make
    tls = probe()
    if tls == PSK and not psk():
        test.skipTest("the build has no TLS PSK")
    tmp = scratch_dir("dtls-probe")
    test.addCleanup(shutil.rmtree, tmp, True)
    p = parse_only(MAVISD, tmp, f"id = mavisd {{\n\tlisten = {{ address = 127.0.0.1 port = 0 {tls} }}\n"
                                "\tmavis module = null { }\n}\n")
    test.assertEqual(p.returncode, 0, p.stdout)


class Parsed:
    def __init__(self, returncode, stdout):
        self.returncode, self.stdout = returncode, stdout


def parse_only(program, tmp, text, args=()):
    cfg = os.path.join(tmp, "parse.cfg")
    with open(cfg, "w") as f:
        f.write(text)
    p = subprocess.run([program, "-P", cfg] + list(args), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       stdin=subprocess.DEVNULL, env=sanitizer_env(tmp), timeout=60, check=False)
    return Parsed(p.returncode, p.stdout.decode(errors="replace"))


def stub_module(tmp):
    return ("\tmavis module = external {\n"
            f'\t\texec = "{sys.executable}" "{sys.executable}" "-u" "{STUB}" "{os.path.join(prefix(), "lib", "mavis")}"\n'
            f'\t\tsetenv TACTEST_STUB_STATE = "{tmp}/stub.json"\n'
            f'\t\tsetenv TACTEST_STUB_LOG = "{tmp}/stub.log"\n'
            "\t}\n")


def bound(port):
    """A socket is on 127.0.0.1:port. No test bind: mavisd binds once, and a test socket on the port makes that fail."""
    return bool(udp_sockets("127.0.0.1", port))


def sanitizer_report(text):
    return [line for line in text.splitlines() if "Sanitizer" in line or "runtime error" in line]


class Mavisd:
    """mavisd with one listener on 127.0.0.1 and the stub as its backend (users USERS)."""

    def __init__(self, test, listen, top="", modules=None, port=None):
        self.test = test
        self.tmp = scratch_dir("mavisd")
        test.addCleanup(shutil.rmtree, self.tmp, True)
        self.port = port or free_udp_port("127.0.0.1")
        self.stub = Stub(self)
        self.stub.set(users=USERS)
        self.cfg = os.path.join(self.tmp, "mavisd.cfg")
        self.out_path = os.path.join(self.tmp, "mavisd.out")
        with open(self.cfg, "w") as f:
            f.write("id = mavisd {\n\tlisten = { address = 127.0.0.1 port = %d %s }\n\tstat period = 1\n%s%s}\n"
                    % (self.port, listen, top, stub_module(self.tmp) if modules is None else modules))
        self.proc = None

    def start(self):
        with open(self.out_path, "ab") as out:
            self.proc = subprocess.Popen([MAVISD, self.cfg], stdin=subprocess.DEVNULL, stdout=out, stderr=out,
                                         env=sanitizer_env(self.tmp))
        self.test.addCleanup(self.stop)
        deadline = time.monotonic() + 10
        while not bound(self.port):
            if self.proc.poll() is not None:
                self.test.fail("mavisd exited with %d: %s" % (self.proc.returncode, self.output()))
            self.test.assertLess(time.monotonic(), deadline, "mavisd did not bind its port")
            time.sleep(0.02)
        return self

    def output(self):
        with open(self.out_path, errors="replace") as f:
            return f.read()

    def stop(self, sig=signal.SIGTERM, timeout=20):
        if self.proc is None:
            return
        proc, self.proc = self.proc, None
        code = proc.poll()
        if code is None:
            proc.send_signal(sig)
            try:
                proc.wait(timeout)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                self.test.fail("mavisd did not end %s s after signal %d: %s" % (timeout, sig, self.output()[-3000:]))
        self.test.assertIsNone(code, "mavisd ended before its stop (exit %s): %s" % (code, self.output()[-3000:]))
        self.test.assertEqual(sanitizer_report(self.output()), [], self.output()[-3000:])

    def restart(self, sig=signal.SIGTERM):
        self.stop(sig)
        deadline = time.monotonic() + 10
        while bound(self.port):     # the external children can hold a copy of the socket for a moment
            self.test.assertLess(time.monotonic(), deadline, "the port of mavisd stays bound after its stop")
            time.sleep(0.02)
        return self.start()


class Relay:
    """A UDP relay to 127.0.0.1:port with one upstream socket for each client. It keeps each datagram as (direction,
    bytes), "up" to the server, "down" to the client. change(direction, data) gives the datagrams to send in place of
    data (an empty list drops it), or None: send data."""

    def __init__(self, test, port, change=None):
        self.target = ("127.0.0.1", port)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.change = change
        self.datagrams = []
        self.ups, self.clients = {}, {}
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()
        test.addCleanup(self.close)

    def forward(self, direction, data, send):
        self.datagrams.append((direction, data))
        out = self.change(direction, data) if self.change else None
        for d in [data] if out is None else out:
            try:
                send(d)
            except OSError:
                pass

    def run(self):
        while not self.stop.is_set():
            ready, _, _ = select.select([self.sock] + list(self.clients), [], [], 0.05)
            for s in ready:
                try:
                    data, addr = s.recvfrom(65536)
                except OSError:     # ECONNREFUSED of an upstream socket: mavisd is not there
                    continue
                if s is self.sock:
                    up = self.ups.get(addr)
                    if up is None:
                        up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                        up.bind(("127.0.0.1", 0))
                        up.connect(self.target)
                        self.ups[addr], self.clients[up] = up, addr
                    self.forward("up", data, up.send)
                else:
                    self.forward("down", data, lambda d, a=self.clients[s]: self.sock.sendto(d, a))

    def close(self):
        self.stop.set()
        self.thread.join()
        for s in [self.sock] + list(self.clients):
            s.close()

    def largest(self):
        return max(len(d) for _, d in self.datagrams)

    def count(self, direction):
        return sum(1 for d, _ in self.datagrams if d == direction)


def application_data(data):
    """The datagram starts with a record of application data: DTLS 1.2 content type 23, or a DTLS 1.3 unified header
    of epoch 3 (RFC 9147 4)."""
    return data[0] == 23 or (data[0] & 0xe0 == 0x20 and data[0] & 3 == 3)


def nth(direction, n, action, select=lambda data: True):
    """A change hook for Relay: action(data) for the datagram number n (from 0) in direction that select() takes."""
    seen = [0]

    def change(d, data):
        if d != direction or not select(data):
            return None
        seen[0] += 1
        return action(data) if seen[0] == n + 1 else None
    return change


def answer_records(n, action):
    """A change hook for Relay: action(data) for the datagram number n (from 0) of application data from mavisd after
    the first one from the client (the ACK of a DTLS 1.3 handshake comes before it)."""
    state = {"request": False, "seen": 0}

    def change(d, data):
        if not application_data(data):
            return None
        if d == "up":
            state["request"] = True
            return None
        if not state["request"]:
            return None
        state["seen"] += 1
        return action(data) if state["seen"] == n + 1 else None
    return change


def combine(*hooks):
    """One change hook of several: the first hook that changes a datagram decides; each hook sees each datagram."""
    def change(d, data):
        results = [h(d, data) for h in hooks]
        return next((r for r in results if r is not None), None)
    return change


def flip(data):
    return [data[:-1] + bytes([data[-1] ^ 1])]


def logged(test):
    """The test runs in a namespace with a syslog socket of its own: self.log has the messages."""
    @functools.wraps(test)
    def run(self):
        if syslog_outside(self):
            return
        self.log = Syslog(self)
        test(self)
    return needs_syslog(run)


def dtls13_only(test):
    """Before logged(): a skip in the namespace fails the test outside."""
    @functools.wraps(test)
    def run(self):
        if not dtls13():
            self.skipTest("no DTLS 1.3 (OpenSSL 4.1 or later)")
        test(self)
    return run


@contextlib.contextmanager
def renewing(socks, data, port):
    """Sends data from socks at once and then each second: a repeated first ClientHello renews its waiting entry for
    5 s (at most 30 s after the first)."""
    stop, errors = threading.Event(), []

    def renew():
        try:
            while True:
                for sock in socks:
                    sock.sendto(data, ("127.0.0.1", port))
                if stop.wait(1):
                    return
        except Exception as e:  # raised again in the test thread
            errors.append(e)
    renewer = threading.Thread(target=renew)
    renewer.start()
    try:
        yield
    finally:
        stop.set()
        renewer.join()
        if errors:
            raise errors[0]


def split_hello_only(test):
    @functools.wraps(test)
    def run(self):
        if not psk():
            self.skipTest("the probe of the split ClientHello needs TLS PSK")
        if not split_hello():
            self.skipTest("the module of this build sends its DTLS 1.3 ClientHello in one datagram (no X25519MLKEM768)")
        test(self)
    return run


def needs_psk(test):
    """Before logged(), for a test with PSK in a class with certificates."""
    @functools.wraps(test)
    def run(self):
        if not psk():
            self.skipTest("the build has no TLS PSK")
        test(self)
    return run


def hook_compiler(test):
    """Before logged(), for a test with SpawndHook: a skip in the namespace fails the test outside."""
    @functools.wraps(test)
    def run(self):
        if not c_compiler():
            self.skipTest("no C compiler for the LD_PRELOAD hook")
        test(self)
    return run


def hello13_only(test):
    @functools.wraps(test)
    def run(self):
        if not dtls13() or not hello13():
            self.skipTest("no DTLS 1.3 in this build or in openssl s_client")
        test(self)
    return run


@needs_udp_diag
class DtlsCase(DaemonTestCase):
    CONFIG = None

    def setUp(self):
        super().setUp()
        require_dtls(self, self.probe)

    def probe(self):
        """The tls statements of the probe of setUp(): with PSK, the test skips in a build without TLS PSK."""
        return PSK

    def mavisd(self, listen, **kw):
        return Mavisd(self, listen, **kw).start()

    # syslog

    def messages(self, start=0):
        return [m.decode(errors="replace") for m in list(self.log.messages)[start:]]

    def mark(self):
        return len(self.log.messages)

    def wait_msg(self, pattern, timeout=10, start=0):
        deadline = time.monotonic() + timeout
        while True:
            for m in self.messages(start):
                match = re.search(pattern, m)
                if match:
                    return match
            if time.monotonic() > deadline:
                lines = [m for m in self.messages(start) if "STAT" not in m]
                self.fail("no log line %r in:\n%s" % (pattern, "\n".join(lines[-40:])))
            time.sleep(0.05)

    def no_msg(self, pattern, start=0):
        self.assertEqual([m for m in self.messages(start) if re.search(pattern, m)], [])

    def stat(self, port, timeout=5):
        """The counters of the next STAT DTLS line of the listener on port."""
        m = self.wait_msg(r"STAT DTLS 127\.0\.0\.1:%d: (.*)" % port, timeout, self.mark())
        return {k: int(v) for k, v in re.findall(r"(\w+)=(\d+)", m.group(1))}

    def wait_stat(self, port, condition, what, timeout=15):
        deadline = time.monotonic() + timeout
        while True:
            s = self.stat(port)
            if condition(s):
                return s
            self.assertLess(time.monotonic(), deadline, "%s: %s" % (what, s))

    # clients

    def mavistest(self, server, timeout=2, tries=3, user="alice", password=PASSWORD, extra="", name="client",
                  split_hello=False):
        """mavistest through the remote module: (the answer attributes or None, seconds)."""
        cfg = self.scratch_file(name + ".cfg", "id = test {\n\tmavis module = remote {\n\t\tserver { %s }\n"
                                "\t\ttimeout = %d\n\t\ttries = %d\n%s\t}\n}\n" % (server, timeout, tries, extra))
        env = sanitizer_env()
        if split_hello:
            env["OPENSSL_CONF"] = self.scratch_file("split.cnf", SPLIT_HELLO_CNF)
        start = time.monotonic()
        p = subprocess.run([MAVISTEST, cfg, "test", "TACPLUS", user, password], stdout=subprocess.DEVNULL,
                           stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, env=env, timeout=300, check=False)
        took = time.monotonic() - start
        err = p.stderr.decode(errors="replace")
        self.assertEqual((p.returncode, sanitizer_report(err)), (0, []), err[-3000:])
        parts = err.split("\nOutput ", 1)
        return (dict(re.findall(r"^(\w+) +(.*)$", parts[1], re.M)) if len(parts) == 2 else None), took

    def tac_plus(self, server, timeout=2, tries=3, top="", backend=BACKEND, hook=None):
        return (hook or self).start_daemon(top + f"""
	mavis module = remote {{
		server {{ {server} }}
		timeout = {timeout}
		tries = {tries}
	}}
""" + backend + PERMIT)

    def login(self, d, user="alice", password=PASSWORD):
        with d.connect(timeout=60) as c:
            return c.pap(user, password).status_name

    @staticmethod
    def server(port, tls=PSK):
        return f"address = 127.0.0.1 port = {port} {tls}"


WARNING12 = (r"Warning: remote: 127\.0\.0\.1:%d answered with DTLS 1\.2, but tls version of its server block is "
             r"DTLSv1\.3: the server has DTLS 1\.2 only \(set the same tls version on both sides, or on neither\), or its "
             r"table of waiting handshakes is full\.")


class PskLogins(DtlsCase):
    """PSK: logins through the module in tac_plus-ng (event loop), in mavistest and in a mavisd chain (no event loop)."""

    def test_longest_identity(self):
        tls = f'tls psk id = "{"i" * 128}" tls psk key = {KEY}'
        answer, _ = self.mavistest(self.server(self.mavisd(tls).port, tls))
        self.assertEqual(answer["RESULT"], "ACK", answer)

    @logged
    def test_event_loop(self):
        m = self.mavisd(PSK)
        relay = Relay(self, m.port)
        d = self.tac_plus(self.server(relay.port))
        self.assertEqual(self.login(d), "PASS")
        self.assertEqual(self.login(d, password="wrong"), "FAIL")
        self.assertEqual(self.login(d, user="bob"), "FAIL")
        self.assertEqual([(r["user"], r["result"]) for r in m.stub.requests("AUTH")],
                         [("alice", "ACK"), ("alice", "NAK"), ("bob", "NOTFOUND")])
        self.assertTrue(relay.datagrams)
        for _, data in relay.datagrams:
            self.assertNotIn(b"alice", data)
            self.assertNotIn(PASSWORD.encode(), data)
        self.assertLessEqual(relay.largest(), MTU)
        s = self.stat(m.port)
        # one association for the three requests
        self.assertEqual((s["ok12"] + s["ok13"], s["failed"], s["now_up"]), (1, 0, 1), s)
        self.assertEqual(s["ok13"], 1 if dtls13() else 0, s)

    @logged
    def test_mavistest(self):
        m = self.mavisd(PSK)
        answer, _ = self.mavistest(self.server(m.port))
        self.assertEqual((answer["RESULT"], answer["TACMEMBER"]), ("ACK", '"admins"'), answer)
        answer, _ = self.mavistest(self.server(m.port), password="wrong")
        self.assertEqual(answer["RESULT"], "NAK", answer)
        s = self.stat(m.port)
        self.assertEqual((s["ok12"] + s["ok13"], s["failed"]), (2, 0), s)

    @logged
    def test_mavisd_chain(self):
        """mavistest -> plain mavisd A -> remote -> DTLS mavisd B. A sends its STAT request to the remote module, which
        logs its plain STAT line and a DTLS line for the server."""
        b = self.mavisd(PSK)
        a = self.mavisd("", modules=f"\tmavis module = remote {{\n\t\tserver {{ {self.server(b.port)} }}\n"
                                    "\t\ttimeout = 2\n\t\ttries = 3\n\t}\n")
        answer, _ = self.mavistest(f"address = 127.0.0.1 port = {a.port}")
        self.assertEqual(answer["RESULT"], "ACK", answer)
        self.assertEqual(len(b.stub.requests("AUTH")), 1)
        self.wait_msg(r"STAT remote: \[127\.0\.0\.1\]:%d O=\d+ I=1 " % b.port, start=self.mark())
        m = self.wait_msg(r"STAT remote: DTLS \[127\.0\.0\.1\]:%d: (.*)" % b.port, start=self.mark())
        self.assertRegex(m.group(1), r"^handshakes=1 ok=1 failed=0 retired=0 active=DTLSv1\.[23] retiring=0$")

    def test_no_ffdhe_in_dtls12(self):
        """A DTLS 1.2 client with only the DHE-PSK ciphers gets no handshake (RFC 10015 3), one with ECDHE-PSK gets one."""
        if not dtls_client_available("-dtls1_2"):
            self.skipTest("no DTLS 1.2 in openssl s_client")
        m = self.mavisd(PSK)
        for cipher, want in (("DHE-PSK-AES256-GCM-SHA384:DHE-PSK-AES128-GCM-SHA256", "(NONE)"),
                             ("ECDHE-PSK-CHACHA20-POLY1305", "ECDHE-PSK-CHACHA20-POLY1305")):
            with self.subTest(cipher=cipher):
                p = subprocess.run(["openssl", "s_client", "-dtls1_2", "-timeout", "-connect", "127.0.0.1:%d" % m.port,
                                    "-bind", "127.0.0.1:%d" % free_udp_port("127.0.0.1"), "-psk_identity", "tactest",
                                    "-psk", KEY, "-cipher", cipher], input=b"", stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, timeout=60, check=False)
                out = p.stdout.decode(errors="replace")
                self.assertRegex(out, r"\nNew, \S+, Cipher is %s\n" % re.escape(want), out[-3000:])
        self.assertEqual(m.stub.requests(), [])


class LargeMessages(DtlsCase):
    """A message goes in chunks of 1024 bytes, each in one record: no datagram above 1232 bytes."""

    @logged
    def test_large_answer_and_request(self):
        m = self.mavisd(PSK)
        member, password = "m" * 60000, "p" * 60000
        m.stub.set(users={"alice": {"password": password, "member": member}})
        relay = Relay(self, m.port)
        answer, _ = self.mavistest(self.server(relay.port), password=password, timeout=5)
        self.assertEqual((answer["RESULT"], answer["TACMEMBER"]), ("ACK", member))
        self.assertLessEqual(relay.largest(), MTU)
        self.assertGreater(relay.count("down"), 58)
        self.assertGreater(relay.count("up"), 58)
        # tac_plus-ng: the large answer in the event loop
        d = self.tac_plus(self.server(relay.port))
        m.stub.set(users={"alice": {"password": PASSWORD, "member": member}})
        self.assertEqual(self.login(d), "PASS")
        self.assertLessEqual(relay.largest(), MTU)

    def test_request_above_the_limit(self):
        """A request text of more than 65533 bytes is not sent, as with the other transports: no wait for an answer."""
        m = self.mavisd(PSK)
        answer, took = self.mavistest(self.server(m.port), password="p" * 65600, timeout=10, tries=2)
        self.assertIsNone(answer)
        self.assertLess(took, 5)
        self.assertEqual(m.stub.requests(), [])


class SizeLimit(DtlsCase):
    """The longest text is 65533 bytes (65534 with the NUL, as with the other transports): 64 chunks."""

    LONGEST = 65533

    def plain_request(self, password):
        """The plain datagram of the remote module for this password: the request text."""
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind(("127.0.0.1", 0))
            self.mavistest(f"address = 127.0.0.1 port = {s.getsockname()[1]}", password=password, timeout=1, tries=1,
                           name="capture")
            s.settimeout(1)
            return s.recv(65535)

    def edge(self, probe, n):
        self.assertGreater(n, 63 * 1024)
        self.assertEqual((probe(n), probe(n + 1)), (True, False), n)

    def test_request(self):
        m = self.mavisd(PSK)
        n = self.LONGEST - (len(self.plain_request("p" * 100)) - 100)

        def probe(k):
            answer, took = self.mavistest(self.server(m.port), password="p" * k, timeout=3, tries=1, name="r%d" % k)
            return answer is not None
        self.edge(probe, n)
        answer, took = self.mavistest(self.server(m.port), password="p" * (n + 1), timeout=10, tries=1, name="above")
        self.assertEqual((answer, took < 5, m.stub.count()), (None, True, 1))  # the module does not send it

    @logged
    def test_answer(self):
        m, plain = self.mavisd(PSK), self.mavisd("")
        plain.stub.set(users={"alice": {"password": PASSWORD, "member": "m" * 100}})
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(5)
            s.sendto(self.plain_request(PASSWORD), ("127.0.0.1", plain.port))
            n = self.LONGEST - (len(s.recv(65535)) - 100)

        def probe(k):
            m.stub.set(users={"alice": {"password": PASSWORD, "member": "m" * k}})
            answer, _ = self.mavistest(self.server(m.port), timeout=1, tries=1, name="a%d" % k)
            return answer is not None and answer["TACMEMBER"] == "m" * k
        self.edge(probe, n)
        # the answer that is too long is not counted as answered
        stat = self.wait_msg(r"mavisd\[%d\]: STAT: Q=(\d+) A=(\d+)" % m.proc.pid, start=self.mark())
        self.assertEqual(stat.groups(), ("2", "1"))


class Refresh(DtlsCase):
    """The association of an idle client stays until a handshake can start."""

    @logged
    def test_idle_with_a_long_timeout(self):
        m = self.mavisd(PSK)
        d = self.tac_plus(self.server(m.port), timeout=70, tries=2)
        self.assertEqual(self.login(d), "PASS")
        time.sleep(61)
        start = time.monotonic()
        self.assertEqual(self.login(d), "PASS")
        self.assertLess(time.monotonic() - start, 5)
        s = self.stat(m.port)
        self.assertEqual((s["ok12"] + s["ok13"], s["now_up"]), (1, 1), s)


class IdleRefresh(DtlsCase):
    """After 60 s without a record, the next request makes a new association (a class of its own: it runs in parallel)."""

    @logged
    def test_idle_with_a_short_timeout(self):
        m = self.mavisd(PSK)
        d = self.tac_plus(self.server(m.port), timeout=2, tries=2)
        self.assertEqual(self.login(d), "PASS")
        time.sleep(61)
        self.assertEqual(self.login(d), "PASS")
        s = self.wait_stat(m.port, lambda s: s["now_up"] == 1 and s["ok12"] + s["ok13"] == 2, "a new association")
        self.assertEqual((s["failed"], s["closed"], s["expired"]), (0, 1, 0), s)  # the module closed the old one


class BusyRefresh(DtlsCase):
    """3600 s after the handshake, the next request makes a new association also while a request waits for its answer
    on the old one. The old association takes that answer. The hook sets the clock of tac_plus-ng."""

    def refresh(self, timeout=20):
        """A login each 50 s up to 3590 s, then a request that the relay holds, then at 3601 s a login on a new
        association. answer() sends the held request to mavisd and gives the result of its login. old_port: the
        local port of the first association in the module."""
        hook = SpawndHook(self)
        m = self.mavisd(PSK)
        held, hold = [], threading.Event()

        def change(direction, data):
            if direction == "up" and hold.is_set() and application_data(data):
                held.append(data)
                return []
            return None
        relay = Relay(self, m.port, change)
        d = self.tac_plus(self.server(relay.port), timeout=timeout, tries=2, hook=hook)
        clock = hook.path("realtime-at")
        self.addCleanup(lambda: os.path.exists(clock) and os.unlink(clock))
        start = int(time.time())

        def at(seconds):
            with open(clock + ".new", "w") as f:
                f.write(str((start + seconds) * 1000000))
            os.replace(clock + ".new", clock)
        for t in range(0, 3600, 50):    # a login each 50 s: never 60 s without a record
            at(t)
            self.assertEqual(self.login(d), "PASS", t)
        at(3590)
        hold.set()
        waiting = []
        login = threading.Thread(target=lambda: waiting.append(self.login(d)))
        login.start()
        (old,) = relay.ups.items()

        def answer():
            while held:
                old[1].send(held.pop(0))
            login.join(60)
            return waiting
        self.addCleanup(answer)     # also after a failed check: the login ends before the stop of tac_plus-ng
        self.assertTrue(wait_until(lambda: held), "the request did not come to the relay")
        hold.clear()
        at(3601)    # before the timer of the waiting request (3590 s + timeout)
        self.assertEqual(self.login(d), "PASS")
        self.assertEqual(len(relay.ups), 2, "no new association")
        return types.SimpleNamespace(m=m, d=d, relay=relay, hook=hook, at=at, old_port=old[0][1], answer=answer)

    def login_thread(self, d):
        result = []
        t = threading.Thread(target=lambda: result.append(self.login(d)))
        t.start()
        self.addCleanup(t.join, 60)
        return t, result

    @hook_compiler
    @logged
    def test_refresh_while_a_request_waits(self):
        r = self.refresh()
        self.assertEqual(r.answer(), ["PASS"])
        s = self.wait_stat(r.m.port, lambda s: s["closed"] == 1, "the module closes the old association")
        self.assertEqual((s["ok12"] + s["ok13"], s["now_up"]), (2, 1), s)

    @hook_compiler
    @logged
    def test_refresh_while_an_older_association_waits(self):
        """timeout = 60: the retry of the waiting request at 3650 s gets EAGAIN (the hook), so the request stays on the
        first association until 3710 s. At 3662 s the second association had no record for 60 s: the next request
        makes a third association. The first one still takes the answer of the waiting request."""
        r = self.refresh(timeout=60)
        r.hook.arm("full-write-udp")
        r.at(3651)
        with r.d.connect(timeout=10):   # an event for the worker: its timers run
            pass
        self.assertTrue(wait_until(lambda: os.path.exists(r.hook.path("full-written-udp"))), "no retry")
        os.unlink(r.hook.path("full-write-udp"))
        r.at(3662)
        self.assertEqual(self.login(r.d), "PASS")
        self.wait_stat(r.m.port, lambda s: s["ok12"] + s["ok13"] == 3, "no third association")
        self.assertEqual(r.answer(), ["PASS"])
        s = self.wait_stat(r.m.port, lambda s: s["closed"] == 2, "the module closes the two earlier associations")
        self.assertEqual((s["ok12"] + s["ok13"], s["now_up"]), (3, 1), s)

    @hook_compiler
    @logged
    def test_socket_error_on_the_old_association(self):
        """The hook fails the next recv() of the old association with ECONNREFUSED. The old association stays, and its
        next read takes the answer of the waiting request."""
        r = self.refresh()
        arm = r.hook.path("fail-recv-udp")
        with open(arm + ".new", "w") as f:
            f.write(str(r.old_port))
        os.replace(arm + ".new", arm)
        self.assertEqual(r.answer(), ["PASS"])
        self.assertTrue(os.path.exists(r.hook.path("recv-failed")), "no socket error on the old association")
        s = self.wait_stat(r.m.port, lambda s: s["closed"] == 1, "the module closes the old association")
        self.assertEqual((s["ok12"] + s["ok13"], s["now_up"]), (2, 1), s)

    @hook_compiler
    @logged
    def test_socket_error_on_the_new_association(self):
        """The hook fails a recv() of the new association with ECONNREFUSED (as after ICMP port unreachable) before
        it reads the answer of a second login: the new association retires too, and takes no new request. The old one
        stays and takes the answer of the waiting request. A third login waits for a handshake after the time limit of
        the last one (3621 s)."""
        r = self.refresh()
        (new_port,) = [addr[1] for addr in r.relay.ups if addr[1] != r.old_port]
        arm = r.hook.path("fail-recv-udp")
        with open(arm + ".new", "w") as f:
            f.write(str(new_port))
        os.replace(arm + ".new", arm)
        self.assertEqual(self.login(r.d), "PASS")   # the retiring new association reads the answer after the error
        self.assertTrue(os.path.exists(r.hook.path("recv-failed")), "no socket error on the new association")
        self.assertTrue(bound(r.old_port), "the module closed the old association before its answer")
        third, third_result = self.login_thread(r.d)
        self.assertFalse(wait_until(lambda: third_result, 2), "a request on the new association after its error")
        self.assertEqual(r.answer(), ["PASS"])
        s = self.stat(r.m.port)
        self.assertEqual(s["ok12"] + s["ok13"], 2, s)
        r.at(3622)
        self.assertEqual(self.login(r.d), "PASS")
        third.join(60)
        self.assertEqual(third_result, ["PASS"])
        s = self.wait_stat(r.m.port, lambda s: s["closed"] == 2, "the module closes the two earlier associations")
        self.assertEqual((s["ok12"] + s["ok13"], s["now_up"]), (3, 1), s)


class LostAndRepeated(DtlsCase):
    """Lost, repeated and early datagrams, through the relay."""

    def test_lost_datagrams(self):
        """A lost first datagram of each side: the DTLS timer sends it again after 1 s, and the login completes."""
        for direction, n in (("up", 0), ("down", 0), ("down", 1)):
            with self.subTest(direction=direction, n=n):
                m = self.mavisd(PSK)
                relay = Relay(self, m.port, nth(direction, n, lambda data: []))
                answer, took = self.mavistest(self.server(relay.port), timeout=3, tries=1, name="%s%d" % (direction, n))
                self.assertEqual(answer["RESULT"], "ACK", answer)
                self.assertGreater(took, 0.9)
                self.assertLess(took, 2.5)

    def test_changed_datagrams(self):
        """A changed byte in a request or in an answer: DTLS drops the record, and the next try gets the answer."""
        for direction, change, requests in (("up", nth("up", 0, flip, application_data), 1),
                                            ("down", answer_records(0, flip), 2)):
            with self.subTest(direction):
                m = self.mavisd(PSK)
                relay = Relay(self, m.port, change)
                answer, took = self.mavistest(self.server(relay.port), timeout=1, tries=3, name=direction)
                self.assertEqual(answer["RESULT"], "ACK", answer)
                self.assertGreater(took, 0.9)
                self.assertEqual(len(m.stub.requests("AUTH")), requests)

    def test_lost_and_reordered_chunks(self):
        """A lost chunk of an answer: the next try gets the answer. Two chunks in the other order: the first try."""
        member = "m" * 60000
        for name, action, tries in (("lost", lambda data: [], 2), ("reordered", None, 1)):
            with self.subTest(name):
                m = self.mavisd(PSK)
                m.stub.set(users={"alice": {"password": PASSWORD, "member": member}})
                if action is None:
                    held = []

                    def hold(data):
                        held.append(data)
                        return []
                    relay = Relay(self, m.port, combine(answer_records(9, hold), answer_records(10, lambda data: [data] + held)))
                else:
                    relay = Relay(self, m.port, answer_records(9, action))
                answer, took = self.mavistest(self.server(relay.port), timeout=2, tries=tries, name=name)
                self.assertEqual((answer["RESULT"], answer["TACMEMBER"]), ("ACK", member))
                self.assertEqual(len(m.stub.requests("AUTH")), tries)
                if action is None:
                    self.assertLess(took, 1.5)

    def test_replayed_datagrams(self):
        """The datagrams of a login again, from the same source while the association is up: no new request."""
        m = self.mavisd(PSK)
        relay = Relay(self, m.port)
        d = self.tac_plus(self.server(relay.port))
        self.assertEqual(self.login(d), "PASS")
        (up,) = relay.ups.values()
        for direction, data in list(relay.datagrams):
            if direction == "up":
                up.send(data)
        self.assertEqual(self.login(d), "PASS")
        time.sleep(0.5)
        self.assertEqual(len(m.stub.requests("AUTH")), 2)

    @logged
    def test_mavisd_starts_later(self):
        """A login while mavisd is down: the module logs the refusal, and the login completes when mavisd starts."""
        m = Mavisd(self, PSK)
        d = self.tac_plus(self.server(m.port), timeout=2, tries=3)
        result = []
        t = threading.Thread(target=lambda: result.append(self.login(d)))
        t.start()
        self.wait_msg(r"remote: DTLS handshake with 127\.0\.0\.1:%d failed: Connection refused" % m.port)
        m.start()
        t.join(30)
        self.assertEqual(result, ["PASS"])


class WrongKeys(DtlsCase):
    """A wrong key or an unknown PSK identity: no request reaches the backend, and each side logs the failure."""

    @logged
    def test_wrong_key_dtls12(self):
        """DTLS 1.2 gives no alert for a wrong PSK: the handshake ends at the time limit, and the log line says why."""
        m = self.mavisd(PSK + " " + V12)
        answer, took = self.mavistest(self.server(m.port, f'tls psk id = "tactest" tls psk key = {OTHER_KEY}'),
                                      timeout=1, tries=2)
        self.assertIsNone(answer)
        self.assertGreater(took, 1.9)
        self.assertLess(took, 4)
        self.wait_msg(r"remote: DTLS handshake with 127\.0\.0\.1:%d failed: no handshake in 1 seconds \(with DTLS 1\.2, "
                      r"a wrong PSK gives no alert: check the PSK on both sides\)" % m.port)
        self.assertEqual(m.stub.requests(), [])

    @dtls13_only
    @logged
    def test_wrong_key_dtls13(self):
        m = self.mavisd(PSK)
        answer, took = self.mavistest(self.server(m.port, f'tls psk id = "tactest" tls psk key = {OTHER_KEY}'),
                                      timeout=1, tries=2)
        self.assertIsNone(answer)
        self.assertGreater(took, 1.9)
        self.assertLess(took, 4)
        self.wait_msg(r"remote: DTLS handshake with 127\.0\.0\.1:%d failed: .*decrypt" % m.port)
        self.wait_msg(r"DTLS handshake with 127\.0\.0\.1:\d+ failed: ")
        self.no_msg(r"check the PSK")
        self.assertEqual(m.stub.requests(), [])

    @logged
    def test_unknown_identity(self):
        """An alert on both sides, with the default versions and with DTLS 1.2, and no hint about a wrong PSK."""
        for version in ("", V12):
            with self.subTest(version=version):
                start = self.mark()
                m = self.mavisd(PSK + " " + version)
                answer, _ = self.mavistest(self.server(m.port, f'tls psk id = "other" tls psk key = {KEY} {version}'),
                                           timeout=1, tries=2, name="v%d" % len(version))
                self.assertIsNone(answer)
                self.wait_msg(r"remote: DTLS handshake with 127\.0\.0\.1:%d failed: .*alert" % m.port, start=start)
                self.wait_msg(r"mavisd\[%d\]: DTLS handshake with 127\.0\.0\.1:\d+ failed: " % m.proc.pid, start=start)
                self.no_msg(r"check the PSK", start=start)
                self.assertEqual(m.stub.requests(), [])

    def test_listener_with_two_identities(self):
        m = self.mavisd(f'tls psk id = "east" tls psk key = {OTHER_KEY} tls psk id = "west" tls psk key = {KEY}')
        for name, key in (("east", OTHER_KEY), ("west", KEY)):
            with self.subTest(name):
                answer, _ = self.mavistest(self.server(m.port, f'tls psk id = "{name}" tls psk key = {key}'), name=name)
                self.assertEqual(answer["RESULT"], "ACK", answer)

    def test_plain_client_to_dtls_listener(self):
        """A plain request to a DTLS listener gets no answer, and does not reach the backend."""
        m = self.mavisd(PSK)
        answer, _ = self.mavistest(f"address = 127.0.0.1 port = {m.port}", timeout=1, tries=1)
        self.assertIsNone(answer)
        answer, _ = self.mavistest(f"address = 127.0.0.1 port = {m.port} blowfish key = tactest", timeout=1, tries=1)
        self.assertIsNone(answer)
        self.assertEqual(m.stub.requests(), [])

    def test_dtls_client_to_plain_listener(self):
        m = self.mavisd("")
        answer, _ = self.mavistest(self.server(m.port), timeout=1, tries=1)
        self.assertIsNone(answer)


class CertCase(DtlsCase):
    """A CA with the server certificate of mavisd and a client certificate."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        if not mavis_dtls():
            return
        if not openssl_available():
            raise unittest.SkipTest("no openssl command to make certificates")
        cls.ca = CA("dtls-ca")
        cls.client = cls.ca.issue("client", "/O=tactest/CN=client", san="DNS:client.example")

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "ca"):
            cls.ca.remove()
        super().tearDownClass()

    def probe(self):
        return self.listener()

    def listener(self, extra=""):
        return (f'tls cert-file = "{self.ca.server[0]}" tls key-file = "{self.ca.server[1]}" tls ca-file = "{self.ca.cert}" '
                f'{extra}')

    def client_tls(self, cert=None, ca=None, extra=""):
        cert = cert or self.client
        return f'tls cert-file = "{cert[0]}" tls key-file = "{cert[1]}" tls ca-file = "{ca or self.ca.cert}" {extra}'


class Certificates(CertCase):
    """Mutual certificates: the client checks the name of the server, mavisd takes each client certificate of its CA
    (and, with "tls peer name", only one with that name)."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        if not mavis_dtls():
            return
        cls.other_ca = CA("dtls-other-ca")
        cls.other_client = cls.other_ca.issue("client", "/O=tactest/CN=client", san="DNS:client.example")

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "other_ca"):
            cls.other_ca.remove()
        super().tearDownClass()

    def test_login(self):
        m = self.mavisd(self.listener())
        answer, _ = self.mavistest(self.server(m.port, self.client_tls()))
        self.assertEqual(answer["RESULT"], "ACK", answer)
        d = self.tac_plus(self.server(m.port, self.client_tls()))
        self.assertEqual(self.login(d), "PASS")

    @logged
    def test_server_name(self):
        """The client checks the address text, or "tls peer name"."""
        m = self.mavisd(self.listener())
        answer, _ = self.mavistest(self.server(m.port, self.client_tls(extra="tls peer name = localhost")), name="dns")
        self.assertEqual(answer["RESULT"], "ACK", answer)
        answer, _ = self.mavistest(self.server(m.port, self.client_tls(extra="tls peer name = other.example")),
                                   timeout=1, tries=1, name="other")
        self.assertIsNone(answer)
        self.wait_msg(r"remote: DTLS handshake with 127\.0\.0\.1:%d failed: certificate verify failed" % m.port)
        self.assertEqual(len(m.stub.requests()), 1)

    def test_passphrase(self):
        key = self.scratch_file("client.key", "")
        subprocess.run(["openssl", "pkey", "-in", self.client[1], "-aes256", "-passout", "pass:tactest phrase", "-out", key],
                       check=True, capture_output=True)
        m = self.mavisd(self.listener())
        answer, _ = self.mavistest(self.server(m.port, self.client_tls((self.client[0], key),
                                                                       extra='tls passphrase = "tactest phrase"')))
        self.assertEqual(answer["RESULT"], "ACK", answer)
        server = self.server(m.port, self.client_tls((self.client[0], key), extra='tls passphrase = "wrong"'))
        p = parse_only(MAVISTEST, os.path.dirname(key), "id = test {\n\tmavis module = remote {\n\t\tserver { %s }\n\t}\n}\n"
                       % server, args=("test", "TACPLUS", "alice"))
        self.assertEqual(p.returncode, 78, p.stdout)
        self.assertIn("tls key-file", p.stdout)

    @logged
    def test_refused_client_certificates(self):
        """An expired certificate, and a certificate without clientAuth: mavisd refuses each with a log line."""
        expired = self.ca.issue("expired", "/O=tactest/CN=client", san="DNS:client.example", expired=True)
        for name, cert, reason in (("expired", expired, "certificate has expired"),
                                   ("purpose", self.ca.server, "unsuitable certificate purpose")):
            with self.subTest(name):
                m = self.mavisd(self.listener())
                answer, _ = self.mavistest(self.server(m.port, self.client_tls(cert)), timeout=1, tries=1, name=name)
                self.assertIsNone(answer)
                self.wait_msg(r"mavisd\[%d\]: DTLS handshake with 127\.0\.0\.1:\d+ failed: certificate verify failed: %s"
                              % (m.proc.pid, reason))
                self.assertEqual(m.stub.requests(), [])

    @logged
    def test_listener_peer_name(self):
        m = self.mavisd(self.listener("tls peer name = client.example"))
        answer, _ = self.mavistest(self.server(m.port, self.client_tls()))
        self.assertEqual(answer["RESULT"], "ACK", answer)
        other = self.mavisd(self.listener("tls peer name = other.example"))
        answer, _ = self.mavistest(self.server(other.port, self.client_tls()), timeout=1, tries=1, name="other")
        self.assertIsNone(answer)
        self.wait_msg(r"mavisd\[%d\]: DTLS handshake with 127\.0\.0\.1:\d+ failed: certificate verify failed"
                      % other.proc.pid)
        self.assertEqual(other.stub.requests(), [])

    @logged
    def test_client_of_another_ca(self):
        m = self.mavisd(self.listener())
        answer, _ = self.mavistest(self.server(m.port, self.client_tls(self.other_client)), timeout=1, tries=1)
        self.assertIsNone(answer)
        self.wait_msg(r"mavisd\[%d\]: DTLS handshake with 127\.0\.0\.1:\d+ failed: " % m.proc.pid)
        self.assertEqual(m.stub.requests(), [])

    def chain_file(self, name, size):
        """A cert-chain file: the Certificate message of the client has at least size bytes. Returns the file and the
        largest possible message size (with the 2 extension bytes of each DTLS 1.3 entry)."""
        def der(path):
            with open(path) as f:
                return len(ssl.PEM_cert_to_DER_cert(f.read()))
        path = self.scratch_file(name + ".pem", "")
        low = 4 + 3 + der(self.client[0])
        high = low + 2
        with open(path, "w") as out:
            while low < size:
                cert, _ = self.ca.issue("%s%d" % (name, low), "/O=tactest/CN=intermediate %d" % low, ca=True)
                with open(cert) as f:
                    out.write(f.read())
                low, high = low + 3 + der(cert), high + 5 + der(cert)
        return path, high

    @logged
    def test_chain_limit(self):
        """A peer certificate chain of more than 16384 bytes ends the handshake. Above the largest DTLS handshake
        message of OpenSSL (about 17700 bytes), the handshake also ends, but OpenSSL gives no reason."""
        m = self.mavisd(self.listener())
        chain, high = self.chain_file("near", 16600)
        self.assertLess(high, 17600)
        answer, _ = self.mavistest(self.server(m.port, self.client_tls(extra=f'tls cert-chain = "{chain}"')),
                                   timeout=1, tries=1, name="near")
        self.assertIsNone(answer)
        self.wait_msg(r"mavisd\[%d\]: DTLS handshake with 127\.0\.0\.1:\d+ failed: excessive message size" % m.proc.pid)
        chain, _ = self.chain_file("far", 24000)
        answer, _ = self.mavistest(self.server(m.port, self.client_tls(extra=f'tls cert-chain = "{chain}"')),
                                   timeout=1, tries=1, name="far")
        self.assertIsNone(answer)
        # the listener logs one failed handshake each 10 s
        s = self.wait_stat(m.port, lambda s: s["failed"] == 2, "two failed handshakes")
        self.assertEqual((s["ok12"], s["ok13"], s["now_up"]), (0, 0, 0), s)
        self.assertEqual(m.stub.requests(), [])

    @needs_psk
    @logged
    def test_psk_client_and_certificate_listener(self):
        """A PSK client takes no handshake with a certificate: no request reaches the listener."""
        m = self.mavisd(self.listener())
        answer, _ = self.mavistest(self.server(m.port), timeout=1, tries=1)
        self.assertIsNone(answer)
        self.wait_msg(r"remote: DTLS handshake with 127\.0\.0\.1:%d failed: " % m.port)
        self.assertEqual(m.stub.requests(), [])


class Revocation(CertCase):
    """tls crl-dir: a file <crl-dir>/<AKI>/<serial> refuses that certificate, on each side."""

    def crl_dir(self, *revoked):
        d = scratch_dir("crl")
        self.addCleanup(shutil.rmtree, d, True)
        for cert in revoked:
            aki, serial = crl_names(cert)
            os.makedirs(os.path.join(d, aki), exist_ok=True)
            open(os.path.join(d, aki, serial), "w").close()
        return d

    @logged
    def test_revoked_client_certificate(self):
        m = self.mavisd(self.listener(f'tls crl-dir = "{self.crl_dir(self.client)}"'))
        answer, _ = self.mavistest(self.server(m.port, self.client_tls()), timeout=1, tries=1)
        self.assertIsNone(answer)
        self.wait_msg(r"mavisd\[%d\]: DTLS handshake with 127\.0\.0\.1:\d+ failed: certificate verify failed: "
                      r"certificate revoked" % m.proc.pid)
        self.assertEqual(m.stub.requests(), [])
        other = self.ca.issue("other", "/O=tactest/CN=other", san="DNS:other.example")
        answer, _ = self.mavistest(self.server(m.port, self.client_tls(other)), name="other")
        self.assertEqual(answer["RESULT"], "ACK", answer)

    @logged
    def test_revoked_server_certificate(self):
        m = self.mavisd(self.listener())
        crl = self.crl_dir(self.ca.server)
        answer, _ = self.mavistest(self.server(m.port, self.client_tls(extra=f'tls crl-dir = "{crl}"')), timeout=1, tries=1)
        self.assertIsNone(answer)
        self.wait_msg(r"remote: DTLS handshake with 127\.0\.0\.1:%d failed: certificate verify failed: certificate revoked"
                      % m.port)
        self.assertEqual(m.stub.requests(), [])

    @logged
    def test_lookup_error(self):
        """A file in place of the directory of an issuer: no check is possible, so the certificate is refused."""
        crl = self.crl_dir()
        aki, _ = crl_names(self.client)
        open(os.path.join(crl, aki), "w").close()
        m = self.mavisd(self.listener(f'tls crl-dir = "{crl}"'))
        answer, _ = self.mavistest(self.server(m.port, self.client_tls()), timeout=1, tries=1)
        self.assertIsNone(answer)
        self.wait_msg(r"mavisd\[%d\]: DTLS revocation check: %s/%s/[0-9a-f]+: Not a directory" % (m.proc.pid, re.escape(crl), aki))
        self.wait_msg(r"mavisd\[%d\]: DTLS handshake with 127\.0\.0\.1:\d+ failed: certificate verify failed: "
                      r"unable to get certificate CRL" % m.proc.pid)
        self.assertEqual(m.stub.requests(), [])


class Versions(DtlsCase):
    """tls version: the default is DTLS 1.2 and the newest version of the build (DTLS 1.3 with OpenSSL 4.1)."""

    def check(self, client, listener, version):
        m = self.mavisd(PSK + " " + listener)
        answer, _ = self.mavistest(self.server(m.port, PSK + " " + client))
        self.assertEqual(answer["RESULT"], "ACK", answer)
        s = self.stat(m.port)
        self.assertEqual((s["ok12"], s["ok13"]), (1, 0) if version == 12 else (0, 1), s)
        return s

    @logged
    def test_defaults(self):
        self.check("", "", 13 if dtls13() else 12)

    @logged
    def test_pinned_dtls12(self):
        for client, listener in ((V12, ""), ("", V12), (V12, V12)):
            with self.subTest(client=client, listener=listener):
                s = self.check(client, listener, 12)
                self.assertEqual(s["pending"], 0, s)

    @dtls13_only
    @logged
    def test_pinned_dtls13(self):
        s = self.check(V13, V13, 13)
        self.assertEqual(s["hvr"], 0, s)

    @dtls13_only
    @split_hello_only
    @logged
    def test_client_dtls13_listener_dtls12(self):
        """The client logs a warning: pin both sides, or neither. The listener sends the HelloVerifyRequest to the
        first fragment of the ClientHello."""
        m = self.mavisd(PSK + " " + V12)
        answer, took = self.mavistest(self.server(m.port, PSK + " " + V13), timeout=1, tries=2, split_hello=True)
        self.assertIsNone(answer)
        self.wait_msg(r"remote: DTLS handshake with 127\.0\.0\.1:%d failed: " % m.port)
        self.wait_msg(WARNING12 % m.port)
        self.assertEqual(m.stub.requests(), [])

    @dtls13_only
    @logged
    def test_client_dtls12_listener_dtls13(self):
        m = self.mavisd(PSK + " " + V13)
        answer, _ = self.mavistest(self.server(m.port, PSK + " " + V12), timeout=1, tries=2)
        self.assertIsNone(answer)
        self.wait_msg(r"remote: DTLS handshake with 127\.0\.0\.1:%d failed: no handshake in 1 seconds" % m.port)
        self.no_msg(r"Warning: remote")
        s = self.stat(m.port)
        self.assertEqual((s["handshakes"], s["hvr"], s["pending"]), (0, 0, 0), s)
        self.assertGreater(s["dropped"], 0, s)


class Cookie(CertCase):
    """The first datagrams of a peer: a DTLS 1.2 ClientHello without a cookie gets a HelloVerifyRequest and leaves no
    state; a DTLS 1.3 ClientHello waits in a table of at most 256 entries. A listener with certificates: a PSK
    listener ends the handshake of a ClientHello without its PSK at once."""

    def hellos(self, port, data, count, then=None, after=0):
        """data from count sockets: the first reply of each socket, or None. With then: the call then(sockets) after
        the first `after` replies (at most 3 s), and 1 s for the other replies after it; else 1 s."""
        socks, replies = [], {}

        def collect(until, seconds):
            deadline = time.monotonic() + seconds
            while len(replies) < until and (left := deadline - time.monotonic()) > 0:
                ready, _, _ = select.select([s for s in socks if s not in replies], [], [], min(0.05, left))
                for s in ready:
                    replies[s] = s.recv(65536)
        try:
            for _ in range(count):
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                socks.append(s)
                s.bind(("127.0.0.1", 0))
                s.sendto(data, ("127.0.0.1", port))
            if then:
                collect(after, 3)
                then(socks)
            collect(count, 1)
            return [replies.get(s) for s in socks]
        finally:
            for s in socks:
                s.close()

    @needs_psk
    @logged
    def test_hello_verify_request(self):
        m = self.mavisd(PSK)
        replies = self.hellos(m.port, client_hello(versions=None), 20)
        self.assertEqual([len(r) if r else r for r in replies], [60] * 20)
        s = self.stat(m.port)
        self.assertEqual((s["hvr"], s["handshakes"], s["pending"], s["now_handshake"], s["now_up"]), (20, 0, 0, 0, 0), s)

    @needs_psk
    @logged
    def test_refused_address_gets_nothing(self):
        m = self.mavisd(PSK, top="\tdeny 127.0.0.1\n")
        self.assertEqual(self.hellos(m.port, client_hello(versions=None), 1), [None])
        self.wait_msg(r"Ignoring query from 127\.0\.0\.1")
        self.assertEqual(self.stat(m.port)["hvr"], 0)

    @needs_psk
    @logged
    def test_full_handshake_table(self):
        """300 DTLS 1.2 peers that stop after the cookie exchange: at most 256 handshakes wait, the oldest are freed,
        and a real client completes."""
        m = self.mavisd(PSK)
        hello = client_hello(versions=None, ciphers=(0xccac,))   # ECDHE-PSK-CHACHA20-POLY1305
        socks = []
        try:
            for _ in range(300):
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                socks.append(sock)
                sock.bind(("127.0.0.1", 0))
                sock.settimeout(5)
                sock.sendto(hello, ("127.0.0.1", m.port))
                hvr = sock.recv(65536)
                cookie = hvr[28:28 + hvr[27]]
                sock.sendto(client_hello(versions=None, cookie=cookie, ciphers=(0xccac,)), ("127.0.0.1", m.port))
            st = self.wait_stat(m.port, lambda st: st["handshakes"] == 300, "300 handshakes")
            self.assertEqual((st["now_handshake"], st["freed"], st["hvr"]), (256, 44, 300), st)
            answer, _ = self.mavistest(self.server(m.port))  # the sockets stay open: the client gets another port
            self.assertEqual(answer["RESULT"], "ACK", answer)
            st = self.stat(m.port)
        finally:
            for sock in socks:
                sock.close()
        self.assertEqual((st["ok12"] + st["ok13"], st["now_handshake"], st["freed"]), (1, 255, 45), st)

    @hello13_only
    @logged
    def test_gate(self):
        """A waiting entry sends to its peer at most the bytes that it got from it (the HRR resends are dropped), and
        ends after 5 s."""
        m = self.mavisd(self.listener())
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind(("127.0.0.1", 0))
            s.sendto(hello13(), ("127.0.0.1", m.port))
            got, deadline = [], time.monotonic() + 6.5
            while time.monotonic() < deadline:
                s.settimeout(max(0.01, deadline - time.monotonic()))
                try:
                    got.append(s.recv(65536))
                except TimeoutError:
                    break
        self.assertTrue(got)
        self.assertLessEqual(sum(len(d) for d in got), len(hello13()))
        st = self.stat(m.port)
        self.assertEqual((st["pending"], st["pending_expired"], st["now_pending"]), (1, 1, 0), st)
        self.assertGreater(st["gated"], 0, st)

    @dtls13_only
    @needs_psk
    @logged
    def test_cookie13_hello_of_an_unknown_peer(self):
        """A DTLS 1.3 ClientHello with a cookie extension, but no entry for its peer: no reply, nothing kept."""
        m = self.mavisd(PSK)
        for kw in ({"msg_seq": 0}, {"msg_seq": 1}, {"cut": 63}, {"cut": 57}):  # cut: a first fragment with the extension
            self.assertEqual(self.hellos(m.port, client_hello(cookie13=True, **kw), 3), [None] * 3, kw)
        st = self.wait_stat(m.port, lambda st: st["dropped"] == 12, "12 ClientHellos dropped")
        self.assertEqual((st["handshakes"], st["pending"], st["hvr"], st["now_pending"], st["now_handshake"], st["now_up"]),
                         (0, 0, 0, 0, 0, 0), st)

    @hello13_only
    @logged
    def test_full_pending_table(self):
        """300 DTLS 1.3 ClientHellos that get no answer: 256 wait, the others count as "full". While the table is full, a
        real client gets the DTLS 1.2 cookie and completes in DTLS 1.2. The entries end 5 s after their datagram."""
        m = self.mavisd(self.listener())
        hello, answers = hello13(), []

        def client(socks):  # the sockets stay open: the client gets another port
            with renewing(socks[:256], hello, m.port):
                s = self.wait_stat(m.port, lambda s: s["now_pending"] == 256 and s["pending"] + s["full"] >= 300,
                                   "256 entries wait")
                self.assertEqual((s["pending"], s["full"], s["dropped"], s["hvr"], s["pending_freed"]),
                                 (256, 44, 44, 0, 0), s)
                answers.append(self.mavistest(self.server(m.port, self.client_tls()), timeout=2, tries=2)[0])
        replies = self.hellos(m.port, hello, 300, client, after=256)
        self.assertEqual(replies[256:], [None] * 44)
        self.assertEqual(answers[0]["RESULT"], "ACK", answers)
        s = self.wait_stat(m.port, lambda s: s["now_pending"] == 0, "the entries end", timeout=20)
        self.assertEqual((s["ok12"], s["ok13"], s["pending_expired"], s["pending_freed"]), (1, 0, 256, 0), s)

    @hello13_only
    @split_hello_only
    @logged
    def test_dtls13_client_at_a_full_pending_table(self):
        """While the table is full, a ClientHello with only DTLS 1.3 in one datagram gets no reply. The first fragment
        of a longer one (the module with a key share of X25519MLKEM768) gets the DTLS 1.2 cookie: the warning."""
        m = self.mavisd(self.listener())
        hello, answers = hello13(), []

        def probe(socks):
            with renewing(socks[:256], hello, m.port):
                s = self.wait_stat(m.port, lambda s: s["now_pending"] == 256 and s["pending"] + s["full"] >= 300,
                                   "300 ClientHellos counted")
                self.assertEqual((s["pending"], s["full"], s["dropped"]), (256, 44, 44), s)  # no datagram lost
                answers.append(self.mavistest(self.server(m.port, self.client_tls() + " " + V13), timeout=1, tries=1,
                                              split_hello=True)[0])
        replies = self.hellos(m.port, hello, 300, probe, after=256)
        self.assertEqual(answers, [None])
        self.wait_msg(WARNING12 % m.port)
        self.assertNotIn(None, replies[:256])
        self.assertEqual(replies[256:], [None] * 44)
        s = self.stat(m.port)
        self.assertEqual((s["ok12"], s["ok13"], s["hvr"], s["pending"]), (0, 0, 1, 256), s)

    @hello13_only
    @logged
    def test_full_pending_table_of_a_dtls13_listener(self):
        """Without DTLS 1.2, a new ClientHello frees the oldest entry."""
        m = self.mavisd(self.listener(V13))
        answers = []

        def client(socks):  # the sockets stay open: the client gets another port
            s = self.wait_stat(m.port, lambda s: s["pending"] == 300, "300 entries")
            self.assertEqual((s["now_pending"], s["pending_freed"]), (256, 44), s)
            answers.append(self.mavistest(self.server(m.port, self.client_tls()), timeout=2, tries=2)[0])
        self.hellos(m.port, hello13(), 300, client, after=256)
        self.assertEqual(answers[0]["RESULT"], "ACK", answers)
        s = self.stat(m.port)
        self.assertEqual((s["ok13"], s["hvr"]), (1, 0), s)

    @hello13_only
    @logged
    def test_pending_filter(self):
        """A waiting entry takes only ClientHello records: other datagrams of its peer count as "filtered"."""
        m = self.mavisd(self.listener())
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind(("127.0.0.1", 0))
            s.sendto(hello13(), ("127.0.0.1", m.port))
            for i in range(10):
                s.sendto(record(fragment(11, bytes(8), 8, 0, msg_seq=2)), ("127.0.0.1", m.port))
                s.sendto(b"\x2c\x00\x07\x00\x20" + bytes(32), ("127.0.0.1", m.port))
            st = self.wait_stat(m.port, lambda st: st["filtered"] == 20, "20 datagrams filtered")
        self.assertEqual((st["pending"], st["handshakes"]), (1, 0), st)


class Restart(DtlsCase):
    """After a restart of mavisd, the next request of the module gets a new association and its answer."""

    def check(self, sig):
        m = self.mavisd(PSK)
        d = self.tac_plus(self.server(m.port), timeout=2, tries=3)
        self.assertEqual(self.login(d), "PASS")
        m.restart(sig)
        start = time.monotonic()
        self.assertEqual(self.login(d), "PASS")
        self.assertLess(time.monotonic() - start, 6)
        answer, _ = self.mavistest(self.server(m.port))
        self.assertEqual(answer["RESULT"], "ACK", answer)

    def test_sigterm(self):
        self.check(signal.SIGTERM)

    def test_chain(self):
        """mavistest -> plain mavisd A -> remote -> DTLS mavisd B, B restarts: the next request through A gets its answer."""
        b = self.mavisd(PSK)
        a = self.mavisd("", modules=f"\tmavis module = remote {{\n\t\tserver {{ {self.server(b.port)} }}\n"
                                    "\t\ttimeout = 2\n\t\ttries = 3\n\t}\n")
        for sig in (None, signal.SIGKILL, signal.SIGTERM):
            with self.subTest(sig=sig and sig.name):
                if sig:
                    b.restart(sig)
                answer, took = self.mavistest(f"address = 127.0.0.1 port = {a.port}", timeout=10, tries=1)
                self.assertEqual(answer["RESULT"], "ACK", answer)
                self.assertLess(took, 6)

    def test_sigkill(self):
        self.check(signal.SIGKILL)


@unittest.skipUnless(LINUX, "LD_PRELOAD of a Linux build")
class PasswordChange(DtlsCase):
    """A password change through the module in tac_plus-ng."""

    def test_unsent_change_ends_with_the_session(self):
        """The copy of the change is not written (EAGAIN): the end of the session ends the change at once. The worker
        keeps no record of the change, so it caches the next login of the user."""
        hook = SpawndHook(self)
        m = self.mavisd(PSK)
        m.stub.set(users=dict(USERS, bob={"password": PASSWORD}))
        d = self.tac_plus(self.server(m.port), top="\tmavis cache timeout = 120\n", hook=hook,
                          backend=BACKEND.replace("login backend = mavis", "login backend = mavis chpass") + CONNECTION_LOG)
        self.assertEqual(self.login(d), "PASS")     # the association is up
        hook.arm("full-write-udp")
        with d.connect(timeout=60) as c:
            change = c.session()
            self.assertEqual(change.start(user="bob").status_name, "GETPASS")
            self.assertEqual(change.cont("").status_name, "GETDATA")
            self.assertIn(change.cont(PASSWORD).status_name, ("GETPASS", "GETDATA"))
            self.assertIn(change.cont("new").status_name, ("GETPASS", "GETDATA"))
            change.send(tacacs.Packet.authen_continue("new"))
            self.assertTrue(wait_until(lambda: os.path.exists(hook.path("full-written-udp"))), "no write of the change")
            port = c.sock.getsockname()[1]
        d.wait_log("connection", "CONN-STOP %d\n" % port, timeout=10)
        os.unlink(hook.path("full-write-udp"))
        for _ in range(2):
            with d.connect(timeout=60) as c:
                self.assertEqual(c.ascii_login("bob", PASSWORD).status_name, "PASS")
        self.assertEqual((len(m.stub.requests("AUTH", "bob")), m.stub.requests("CHPW")), (1, []))


class SlowBackend(DtlsCase):
    """mavisd gives its modules no event loop: while its backend works, mavisd reads no datagram, so no new handshake
    completes. The answer comes on the association of the last copy, which the module keeps until the request ends."""

    def test_answer_after_two_timeouts(self):
        m = self.mavisd(PSK)
        m.stub.set(users=USERS, hold=1)
        self.addCleanup(m.stub.release, 100)
        d = self.tac_plus(self.server(m.port), timeout=2, tries=4)
        result = []
        login = threading.Thread(target=lambda: result.append(self.login(d)))
        login.start()
        try:
            self.assertTrue(wait_until(lambda: m.stub.count("AUTH")), "no request at the backend")
            m.stub.set(users=USERS, hold=1, result={"alice:AUTH": "NAK"})   # only the held answer gives PASS
            time.sleep(4.5)     # two timeouts: the module retired the association and tried a new handshake
        finally:
            m.stub.release(1)
            login.join(60)
        self.assertEqual(result, ["PASS"])


class Harness(DtlsCase):
    """The helpers of these tests."""

    def test_stop_after_an_early_end(self):
        """An end of mavisd before its stop (a crash) fails the test."""
        m = self.mavisd(PSK)
        m.proc.kill()
        m.proc.wait(20)
        with self.assertRaisesRegex(AssertionError, r"mavisd ended before its stop \(exit -9\)"):
            m.stop()

    def test_stop_reaps_a_mavisd_that_does_not_end(self):
        """stop() of a mavisd that does not end on SIGTERM: the test fails, and no mavisd stays."""
        m = self.mavisd(PSK)
        proc = m.proc
        self.addCleanup(lambda: proc.poll() is None and (proc.kill(), proc.wait()))
        os.kill(proc.pid, signal.SIGSTOP)
        with self.assertRaisesRegex(AssertionError, "mavisd did not end"):
            m.stop(timeout=0.5)
        self.assertEqual(proc.returncode, -signal.SIGKILL)


class NoPskBuild(unittest.TestCase):
    """A build with the tls statements but without TLS PSK refuses tls psk with a text."""

    def test_psk_refused(self):
        if not mavis_dtls() or psk():
            self.skipTest("no tls statements, or a build with TLS PSK")
        tmp = scratch_dir("dtls-parse")
        self.addCleanup(shutil.rmtree, tmp, True)
        for program, text in ((MAVISD, f"id = mavisd {{\n\tlisten = {{ address = 127.0.0.1 port = 0 {PSK} }}\n"
                                       "\tmavis module = null { }\n}\n"),
                              (MAVISTEST, f"id = test {{\n\tmavis module = remote {{\n\t\tserver {{ address = 127.0.0.1 "
                                          f"port = 9 {PSK} }}\n\t}}\n}}\n")):
            with self.subTest(program):
                p = parse_only(program, tmp, text, args=() if program == MAVISD else ("test", "TACPLUS", "alice"))
                self.assertEqual(p.returncode, 78, p.stdout)
                self.assertIn("tls psk needs a build with TLS PSK", p.stdout)


class NoDtlsBuild(unittest.TestCase):
    """A build without OpenSSL 3.2 or later refuses a tls statement with a text."""

    def test_tls_refused(self):
        if mavis_dtls():
            self.skipTest("a build with the tls statements")
        tmp = scratch_dir("dtls-parse")
        self.addCleanup(shutil.rmtree, tmp, True)
        want = "tls needs a build with OpenSSL 3.2 or later" if "openssl" in features() else "tls needs a build with OpenSSL"
        for program, text in ((MAVISD, f"id = mavisd {{\n\tlisten = {{ address = 127.0.0.1 port = 0 {PSK} }}\n"
                                       "\tmavis module = null { }\n}\n"),
                              (MAVISTEST, f"id = test {{\n\tmavis module = remote {{\n\t\tserver {{ address = 127.0.0.1 {PSK} }}\n"
                                          "\t}\n}\n")):
            with self.subTest(program):
                p = parse_only(program, tmp, text, args=() if program == MAVISD else ("test", "TACPLUS", "alice"))
                self.assertEqual(p.returncode, 78, p.stdout)
                self.assertIn(want, p.stdout)


class ParseErrors(unittest.TestCase):
    """Errors of the tls statements stop the start (EX_CONFIG 78) with a text, for mavisd and for the remote module."""

    def setUp(self):
        require_dtls(self)
        self.tmp = scratch_dir("dtls-parse")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def listen(self, options, top=""):
        return parse_only(MAVISD, self.tmp, "id = mavisd {\n%s\tlisten = { address = 127.0.0.1 port = 0 %s }\n"
                                            "\tmavis module = null { }\n}\n" % (top, options))

    def remote(self, servers):
        body = "".join("\t\tserver { %s }\n" % s for s in servers)
        return parse_only(MAVISTEST, self.tmp, "id = test {\n\tmavis module = remote {\n%s\t}\n}\n" % body,
                          args=("test", "TACPLUS", "alice"))

    def check(self, p, text):
        self.assertEqual(p.returncode, 78, p.stdout)
        self.assertIn(text, p.stdout)

    def test_listener(self):
        keyfile = os.path.join(self.tmp, "key")
        with open(keyfile, "w") as f:
            f.write(KEY + "\n")
        self.assertEqual(self.listen(f'tls psk id = "a" tls psk keyfile = "{keyfile}"').returncode, 0)
        for options, text in (
                (f"{PSK} blowfish key = x", "tls and blowfish in one listen block"),
                (f'tls psk key = {KEY}', "tls psk key: no tls psk id before it"),
                ('tls psk id = "a" tls psk id = "b"', 'tls psk id "a" has no tls psk key'),
                (f'{PSK} tls psk key = {KEY}', 'tls psk id "tactest" has a key already'),
                (f'{PSK} tls psk id = "tactest"', 'tls psk id "tactest" twice'),
                ('tls psk id = "a"', 'tls psk id "a" has no tls psk key'),
                ('tls psk id = "a" tls psk key = 0011zz', "tls psk key: "),
                (f"{PSK} tls cert-file = /nonexistent", "tls: PSK and certificate statements in one block"),
                ("tls cert-file = /nonexistent", "tls needs tls psk id and tls psk key, or tls cert-file and tls ca-file"),
                (f"{PSK} tls cert-file = pkcs11:token=x", "a PKCS#11 URI is not possible here"),
                (f"{PSK} tls version = DTLSv1.2 tls version = DTLSv1.2", "tls version: one in each block"),
                (f"{PSK} tls version = DTLSv1.2,DTLSv1.2", "tls version: 'DTLSv1.2' twice"),
                (f"{PSK} tls version = TLSv1.2", "Expected 'DTLSv1.2' or 'DTLSv1.3', but got 'TLSv1.2'"),
                (f"{PSK} tls crl-dir = /nonexistent", 'tls crl-dir "/nonexistent": No such file or directory'),
                (f"{PSK} tls colour = red", "Expected 'ca-file', 'cert-chain', "),
                ("colour = red", "Expected 'address', 'blowfish', 'groupid', 'mode', 'path', 'port', 'tls' or 'userid', "
                                 "but got 'colour'"),
                ('tls psk id = "a" tls psk keyfile = /nonexistent', 'tls psk keyfile "/nonexistent": No such file'),
        ):
            with self.subTest(options):
                self.check(self.listen(options), text)

    def test_listener_address(self):
        for address in ("0.0.0.0", "::", "224.0.0.1", "::ffff:0.0.0.0", "::ffff:224.0.0.1"):
            with self.subTest(address):
                p = parse_only(MAVISD, self.tmp, f"id = mavisd {{\n\tlisten = {{ address = {address} port = 0 {PSK} }}\n"
                                                 "\tmavis module = null { }\n}\n")
                self.check(p, "tls needs a unicast address, not a wildcard or multicast address")
        p = parse_only(MAVISD, self.tmp, f'id = mavisd {{\n\tlisten = {{ path = "{self.tmp}/s" {PSK} }}\n'
                                         "\tmavis module = null { }\n}\n")
        self.check(p, "tls needs an IP address, not a path")

    def test_version_of_the_build(self):
        p = self.listen(f"{PSK} tls version = DTLSv1.3")
        if dtls13():
            self.assertEqual(p.returncode, 0, p.stdout)
        else:
            self.check(p, "DTLSv1.3 needs a build with DTLS 1.3 (OpenSSL 4.1 or later)")
            self.check(self.remote([f"address = 127.0.0.1 {PSK} tls version = DTLSv1.3"]),
                       "DTLSv1.3 needs a build with DTLS 1.3 (OpenSSL 4.1 or later)")

    def test_remote(self):
        server = f"address = 127.0.0.1 port = 9 {PSK}"
        self.assertEqual(self.remote([server, server]).returncode, 0)
        longest = f'address = 127.0.0.1 port = 9 tls psk id = "{"i" * 128}" tls psk key = {KEY}'
        self.assertEqual(self.remote([longest]).returncode, 0)
        for servers, text in (
                ([server, "address = 127.0.0.1 port = 9"], "tls in one server block of a remote module needs tls in each server block"),
                ([f"{server} blowfish key = x"], "tls and blowfish in one server block"),
                ([f'path = "{self.tmp}/s" {PSK}'], "tls needs an IP address, not a path"),
                ([f"port = 9 {PSK}"], "tls needs an address"),
                ([f'{server} tls psk id = "b" tls psk key = {KEY}'], "tls psk id: one in each server block"),
                ([f"address = 127.0.0.1 port = 99999 {PSK}"], "tls: address or port unparsable"),
                ([f"address = name.invalid port = 9 {PSK}"], "tls: address or port unparsable"),
                ([server, f"address = name.invalid port = 9 {PSK}"], "tls: address or port unparsable"),
                ([f'address = 127.0.0.1 port = 9 tls psk id = "{"i" * 129}" tls psk key = {KEY}'],
                 "tls psk id: 1 to 128 characters"),
        ):
            with self.subTest(servers):
                self.check(self.remote(servers), text)


class TimeDecisions(unittest.TestCase):
    """The time decisions of the associations, called in the installed libmavis.so."""

    @classmethod
    def setUpClass(cls):
        if not mavis_dtls():
            raise unittest.SkipTest("no OpenSSL 3.2 or later: no DTLS in libmavis.so")
        if sanitizers("lib/libmavis.so"):
            raise unittest.SkipTest("a sanitizer build of libmavis.so needs the sanitizer runtime of the daemon")
        if ctypes.sizeof(ctypes.c_long) != 8:
            raise unittest.SkipTest("the time_t arguments are a long only on LP64")
        cls.lib = ctypes.CDLL(LIBMAVIS)
        for name in ("av_dtls_client_should_refresh", "av_dtls_server_should_expire"):
            getattr(cls.lib, name).argtypes = (ctypes.c_long, ctypes.c_long, ctypes.c_long)

    def test_client_refresh(self):
        """60 s without an authenticated record, or 3600 s after the handshake."""
        f = self.lib.av_dtls_client_should_refresh
        now = 100000
        self.assertEqual([f(now, now - idle, now - age) for idle, age in ((0, 0), (59, 3599), (60, 0), (0, 3600), (61, 3601))],
                         [0, 0, 1, 1, 1])

    def test_server_expiry(self):
        """300 s without an authenticated record, or 3900 s after the handshake."""
        f = self.lib.av_dtls_server_should_expire
        now = 100000
        self.assertEqual([f(now, now - idle, now - age) for idle, age in ((0, 0), (299, 3899), (300, 0), (0, 3900))],
                         [0, 0, 1, 1])


if __name__ == "__main__":
    unittest.main()
