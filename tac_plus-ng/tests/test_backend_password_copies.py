"""After a request, a MAVIS back-end process keeps no copy of the password in its memory.

The tests log in through tac_plus-ng and read the memory of the back-end
process through /proc/<pid>/mem, as test_password_copies.py reads the
memory of the worker. The back-end is a descendant of the daemon that the
test starts, so the read works also with Yama ptrace_scope 1.

The libraries of the back-ends keep copies that the back-ends cannot
erase: libldap frees the encoded bind, password modify and unicodePwd
modify requests without an erase, and radcli keeps the password in its
stack frames. library_copy() tells these copies from the copies of the
back-end.
"""

import os
import signal
import struct
import unittest

import test_ldapmavis as ldap
import test_radmavis as rad
from tactest import LINUX, DaemonTestCase
from tactest.daemon import sigstop
from test_password_copies import NEW_PASSWORD, PASSWORD, WRONG_PASSWORD, copies, guard_page, until_clean

PASSWORDS = (PASSWORD, NEW_PASSWORD, WRONG_PASSWORD)
# the requestName of an LDAP password modify request
PASSWORD_MODIFY = b"1.3.6.1.4.1.4203.1.11.1"
# the memory before a copy that library_copy() reads
BEFORE = 512
# the libraries that keep the password in their stack frames (radcli)
STACK_LIBRARIES = ("libradcli",)
# the largest guard page of a thread stack that stack() accepts
GUARD = 1 << 16
# a password that is longer than each attribute after it in the request (radcli takes at most 112 bytes)
LONG_PASSWORD = "".join(f"{i:03d}" for i in range(36))


def backend_pids(d, program):
    """The process IDs of the back-end processes of daemon d that run program."""
    pids = []
    for pid in d.descendants():
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                if program.encode() in f.read().split(b"\0"):
                    pids.append(pid)
        except OSError:
            continue
    return pids


def ber_length(data, i):
    """(length, index of the content) of the BER length at data[i]; None if it is not a definite length."""
    if i >= len(data):
        return None
    if data[i] < 0x80:
        return data[i], i + 1
    n = data[i] & 0x7F
    if not 0 < n <= 2 or i + 1 + n > len(data):
        return None
    return int.from_bytes(data[i + 1:i + 1 + n], "big"), i + 1 + n


def unicode_pwd(password):
    """The unicodePwd value of password for Active Directory: the quoted password in UTF-16LE."""
    return f'"{password}"'.encode("utf-16-le")


def in_ldap_request(data, start, size):
    """data[start:start + size] is the password of an LDAP bind, password modify or unicodePwd modify request of libldap.

    AddressSanitizer writes over the start of a freed block, so the LDAPMessage header can be gone. The simple
    credentials of a BindRequest follow the version (INTEGER 3) and the name. The passwords of a password modify
    request are in the requestValue after the requestName of the ExtendedRequest. A unicodePwd value of a
    ModifyRequest is an OCTET STRING shortly after the attribute name.
    """
    if size < 128 and data[:start].endswith(b"\x04" + bytes([size])) and b"unicodePwd" in data[start - 64:start]:
        return True
    if size < 128 and data[:start].endswith(b"\x80" + bytes([size])):
        name_end = start - 2
        # the content and the tag of INTEGER 3, then the tag and the length of the name
        for n in range(min(name_end - 4, 127) + 1):
            if data[name_end - n - 4:name_end - n] == b"\x01\x03\x04" + bytes([n]):
                return True
    name = b"\x80" + bytes([len(PASSWORD_MODIFY)]) + PASSWORD_MODIFY
    i = data.rfind(name, 0, start)
    if i < 0 or data[i + len(name):i + len(name) + 1] != b"\x81":
        return False
    value = ber_length(data, i + len(name) + 1)
    return value is not None and start + size <= value[1] + value[0]


def size(m):
    """The size of the region m (a line of maps, split)."""
    low, high = (int(x, 16) for x in m[0].split("-"))
    return high - low


def stack(pid, maps, region):
    """region (a line of maps, split) is the stack of the main thread or of a thread: below it is a guard page.

    A heap region after a small inaccessible region also passes; the guard is at most GUARD bytes. glibc 2.42 and
    later put the guard of a thread stack in its first page (madvise(MADV_GUARD_INSTALL)) where the kernel can.
    """
    if len(region) > 5:
        return region[5] == "[stack]"
    start = region[0].split("-")[0]
    return (any(m[0].split("-")[1] == start and m[1].startswith("---") and size(m) <= GUARD for m in maps)
            or guard_page(pid, int(start, 16)))


def library_copy(pid, password, address):
    """The copy of password (str or bytes) whose last 16 bytes are at address (hex) belongs to a library of the back-end.

    A copy in an LDAP bind, password modify or unicodePwd modify request is in a buffer of libldap. A copy on a stack
    is in a frame of the function whose code the first code address below the copy names (the return address of a call
    that the function made): a function of a library in STACK_LIBRARIES.
    """
    end = int(address, 16) + 16
    start = end - len(password)
    sigstop(pid)
    try:
        with open(f"/proc/{pid}/maps") as f:
            maps = [line.split(None, 5) for line in f.read().splitlines()]
        with open(f"/proc/{pid}/mem", "rb", 0) as mem:
            # the region of the address that copies() found; it can be gone since that scan
            region = next((m for m in maps if int(m[0].split("-")[0], 16) <= end - 16 < int(m[0].split("-")[1], 16)),
                          None)
            if region is None or start < int(region[0].split("-")[0], 16):
                return False
            low = max(int(region[0].split("-")[0], 16), start - BEFORE)
            mem.seek(low)
            data = mem.read(end - low)
    finally:
        os.kill(pid, signal.SIGCONT)
    if in_ldap_request(data, start - low, len(password)):
        return True
    if not stack(pid, maps, region):
        return False
    # the stack words below the copy, at 8-byte aligned addresses
    for i in range((start & ~7) - 8 - low, -1, -8):
        value = struct.unpack_from("<Q", data, i)[0]
        code = next((m[5] for m in maps if len(m) > 5 and "x" in m[1]
                     and int(m[0].split("-")[0], 16) <= value < int(m[0].split("-")[1], 16)), None)
        if code:
            return os.path.basename(code).startswith(STACK_LIBRARIES)
    return False


def assert_no_backend_copies(test, d, program, passwords=PASSWORDS):
    """Each back-end process of program of daemon d erases the passwords after its answer; the answer can come first."""
    pids = backend_pids(d, program)
    test.assertTrue(pids, f"no process of {program}")
    test.assertEqual(until_clean(lambda: [(pid, password, address) for pid in pids
                                          for password, address in copies(pid, *passwords)
                                          if not library_copy(pid, password, address)]), [])


def ldif():
    """wendy with PASSWORD; she can change her password (ACCESS of test_ldapmavis.py)."""
    return (f"\ndn: uid=wendy,ou=people,{ldap.BASE}\nobjectClass: inetOrgPerson\nuid: wendy\ncn: wendy\nsn: wendy\n"
            f"userPassword: {PASSWORD}\n")


@unittest.skipUnless(LINUX, "the memory of the back-end from /proc")
@unittest.skipUnless(os.access(ldap.SLAPD, os.X_OK), "no OpenLDAP slapd")
@unittest.skipUnless(os.path.exists(ldap.LDAPMAVIS), "the build has no ldapmavis-mt (OpenLDAP or pthreads missing)")
class LdapMt(ldap.LdapHarness, DaemonTestCase):
    """ldapmavis-mt with external-mt (MAVIS_EXT_MAGIC_V1) and with external (the legacy protocol)."""

    CONFIG = None

    def start(self, module):
        slapd = self.slapd(ldif())
        env = {"LDAP_USER": ldap.READER, "LDAP_PASSWD": "readerpw", "LDAP_SKIP_STARTTLS": "1"}
        body = ldap.POLICY.substitute(module=ldap.MODULE.substitute(
            module=module, url=slapd.url, base=ldap.BASE, uid="%s", extra=ldap.setenv(env),
            exec=f'{ldap.slapd_arg(ldap.LDAPMAVIS)} "ldapmavis-mt"'), staff=ldap.STAFF, base=ldap.BASE,
            last=ldap.WIDE - 1)
        return self.start_daemon(body)

    def assert_logins(self, module):
        d = self.start(module)
        for user, password, status in (("wendy", PASSWORD, "PASS"), ("wendy", WRONG_PASSWORD, "FAIL"),
                                       ("nobody", PASSWORD, "FAIL")):
            with self.subTest(user=user, password=password), d.connect(timeout=15.0) as c:
                self.assertEqual(c.pap(user, password).status_name, status)
        assert_no_backend_copies(self, d, "ldapmavis-mt")
        with d.connect(timeout=15.0) as c:
            r = c.ascii_login("wendy", "", data=[PASSWORD, NEW_PASSWORD, NEW_PASSWORD])
        self.assertEqual(r.statuses, ["GETPASS", "GETDATA", "GETDATA", "GETDATA", "PASS"], r)
        with d.connect(timeout=15.0) as c:
            self.assertEqual(c.pap("wendy", NEW_PASSWORD).status_name, "PASS")
        assert_no_backend_copies(self, d, "ldapmavis-mt")

    def test_external_mt(self):
        self.assert_logins("external-mt")

    def test_external(self):
        self.assert_logins("external")


@unittest.skipUnless(LINUX, "the memory of the back-end from /proc")
@unittest.skipUnless(os.path.exists(ldap.LDAPMAVIS), "the build has no ldapmavis-mt (OpenLDAP or pthreads missing)")
class AdMt(DaemonTestCase):
    """ldapmavis-mt with a peer that acts as Active Directory: the password change modifies unicodePwd."""

    CONFIG = None

    def assert_logins(self, module):
        peer = ldap.AdPeer()
        self.addCleanup(peer.stop)
        peer.down = False
        peer.passwords.add(PASSWORD.encode())
        env = {"LDAP_USER": ldap.READER, "LDAP_PASSWD": "readerpw", "LDAP_SKIP_STARTTLS": "1"}
        d = self.start_daemon(ldap.POLICY.substitute(module=ldap.MODULE.substitute(
            module=module, url=peer.url, base=ldap.BASE, uid="%s", extra=ldap.setenv(env),
            exec=f'{ldap.slapd_arg(ldap.LDAPMAVIS)} "ldapmavis-mt"').replace("(uid=%s)", "(sAMAccountName=%s)"),
            staff=ldap.STAFF, base=ldap.BASE, last=ldap.WIDE - 1))
        for password, status in ((PASSWORD, "PASS"), (WRONG_PASSWORD, "FAIL")):
            with self.subTest(password=password), d.connect(timeout=15.0) as c:
                self.assertEqual(c.pap("alice", password).status_name, status)
        with d.connect(timeout=15.0) as c:
            r = c.ascii_login("alice", "", data=[PASSWORD, NEW_PASSWORD, NEW_PASSWORD])
        self.assertEqual(r.statuses, ["GETPASS", "GETDATA", "GETDATA", "GETDATA", "PASS"], r)
        (modify,) = peer.modifies
        utf16 = tuple(unicode_pwd(p) for p in (PASSWORD, NEW_PASSWORD))
        for value in utf16:
            self.assertIn(value, modify)
        assert_no_backend_copies(self, d, "ldapmavis-mt", PASSWORDS + utf16)

    def test_external_mt(self):
        self.assert_logins("external-mt")

    def test_external(self):
        self.assert_logins("external")


class RadmavisCase(rad.RadmavisTestCase):
    """Logins through a radmavis back-end; a RADIUS responder of the test answers."""

    def assert_logins(self, module, backend):
        conf = self.radcli_conf(self.responder((rad.ACCESS_ACCEPT, [])).port)
        name = os.path.basename(backend)
        a = self.start_daemon(rad.CLIENT.substitute(module=rad.MODULE.substitute(
            module=module, path=backend, name=name, conf=conf, args="")))
        for password in (PASSWORD, WRONG_PASSWORD, LONG_PASSWORD):
            with self.subTest(password=password), a.connect() as c:
                self.assertEqual(c.pap("alice", password).status_name, "PASS")
        assert_no_backend_copies(self, a, name, PASSWORDS + (LONG_PASSWORD,))


@unittest.skipUnless(LINUX, "the memory of the back-end from /proc")
@unittest.skipUnless(os.path.exists(rad.RADMAVIS_MT), "the build has no radmavis-mt (radcli or pthreads missing)")
class RadmavisMt(RadmavisCase):
    """radmavis-mt with external-mt and with external (the legacy protocol)."""

    def test_external_mt(self):
        self.assert_logins("external-mt", rad.RADMAVIS_MT)

    def test_external(self):
        self.assert_logins("external", rad.RADMAVIS_MT)


@unittest.skipUnless(LINUX, "the memory of the back-end from /proc")
@unittest.skipUnless(os.path.exists(rad.RADMAVIS), "the build has no radmavis (radcli missing)")
class Radmavis(RadmavisCase):
    """radmavis with external."""

    BACKEND = rad.RADMAVIS

    def test_external(self):
        self.assert_logins("external", rad.RADMAVIS)


if __name__ == "__main__":
    unittest.main()
