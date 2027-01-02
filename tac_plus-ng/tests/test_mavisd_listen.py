"""mavisd stops when it cannot bind a listener, and "-P" does not bind."""

import errno
import os
import shutil
import socket
import stat
import subprocess
import tempfile
import time
import unittest

from tactest import DaemonTestCase
from tactest.daemon import LINUX, catches_sigterm, free_udp_port, prefix, sanitizer_env

MAVISD = os.path.join(prefix(), "sbin", "mavisd")


def bind_udp(family, address, port):
    """A UDP socket without SO_REUSEADDR on (address, port), or None if the host cannot bind the address."""
    try:
        s = socket.socket(family, socket.SOCK_DGRAM)
    except OSError as e:
        if e.errno == errno.EAFNOSUPPORT:
            return None
        raise
    try:
        if family == socket.AF_INET6:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        s.bind((address, port))
        return s
    except OSError as e:
        s.close()
        if e.errno == errno.EADDRNOTAVAIL:  # mavisd cannot bind it either
            return None
        raise


def hold_port(addresses):
    """Sockets on one UDP port of each (family, address) that this host can bind."""
    for _ in range(20):
        held = []
        port = free_udp_port("127.0.0.1")  # the run gives each port once: no other test takes it
        try:
            for family, address in addresses:
                s = bind_udp(family, address, port)
                if s:
                    held.append(s)
            if held:
                return port, held
            raise AssertionError("the host can bind none of %s" % addresses)
        except OSError as e:
            for s in held:
                s.close()
            if e.errno != errno.EADDRINUSE:
                raise
    raise AssertionError("no UDP port free on all addresses")


def localhost_addresses():
    """(family, address) of localhost in the order of getaddrinfo(), without duplicates."""
    resolved = []
    for ai in socket.getaddrinfo("localhost", None, type=socket.SOCK_DGRAM):
        if ai[0] in (socket.AF_INET, socket.AF_INET6) and (ai[0], ai[4][0]) not in resolved:
            resolved.append((ai[0], ai[4][0]))
    return resolved


@unittest.skipUnless(os.path.exists(MAVISD), "no installed mavisd")
class MavisdListenerBindFails(DaemonTestCase):
    CONFIG = None

    def run_mavisd(self, listen, *options):
        cfg = self.scratch_file("mavisd.cfg", """id = mavisd {
	listen = { %s }
	mavis module = null { }
}
""" % listen)
        tmp = os.path.dirname(cfg)
        p = subprocess.Popen([MAVISD, *options, cfg], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, env=sanitizer_env(tmp))
        try:
            out, err = p.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            p.kill()
            p.communicate()
            self.fail("mavisd still runs without a listener (%s)" % listen)
        return p.returncode, err.decode(errors="replace")

    def check_exits(self, address, held_addresses):
        port, held = hold_port(held_addresses)
        try:
            rc, err = self.run_mavisd("address = %s port = %d" % (address, port))
        finally:
            for s in held:
                s.close()
        self.assertEqual(rc, os.EX_TEMPFAIL, err)
        self.assertIn('FATAL: "bind to %s:%d" failed. Exiting.' % (address, port), err)

    def test_literal_address(self):
        """su_pton() takes the address: mavisd binds only 127.0.0.1."""
        self.check_exits("127.0.0.1", [(socket.AF_INET, "127.0.0.1")])

    def test_host_name(self):
        """getaddrinfo() gives the addresses of localhost: mavisd cannot bind any of them."""
        self.check_exits("localhost", localhost_addresses())

    def check_binds(self, skip):
        """The port is in use on the first skip addresses of localhost: mavisd binds the next one only and runs."""
        port, held = hold_port(localhost_addresses())
        resolved = [(s.family, s.getsockname()[0]) for s in held]
        if skip >= len(resolved):
            for s in held:
                s.close()
            self.skipTest("localhost has less than %d addresses that this host can bind" % (skip + 1))
        for s in held[skip:]:  # the port stays free on the addresses after the first skip ones
            s.close()
        held = held[:skip]
        try:
            cfg = self.scratch_file("mavisd.cfg", """id = mavisd {
	listen = { address = localhost port = %d }
	mavis module = null { }
}
""" % port)
            p = subprocess.Popen([MAVISD, cfg], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, env=sanitizer_env(os.path.dirname(cfg)))
            self.addCleanup(p.wait)
            self.addCleanup(p.kill)
            deadline = time.monotonic() + 10
            while not catches_sigterm(p.pid):  # setup_signals() runs after the configuration set up the listener
                self.assertIsNone(p.poll(), "mavisd exited, exit status %s" % p.returncode)
                self.assertLess(time.monotonic(), deadline, "mavisd did not start")
                time.sleep(0.05)
            family, address = resolved[skip]
            with self.assertRaises(OSError) as cm:
                bind_udp(family, address, port).close()
            self.assertEqual(cm.exception.errno, errno.EADDRINUSE, "mavisd does not hold %s port %d" % (address, port))
            for family, address in resolved[skip + 1:]:
                bind_udp(family, address, port).close()  # mavisd skipped the rest
        finally:
            for s in held:
                s.close()

    @unittest.skipUnless(LINUX, "catches_sigterm() reads /proc")
    def test_host_name_first_address(self):
        """All addresses of localhost are free: mavisd binds the first one only."""
        self.check_binds(0)

    @unittest.skipUnless(LINUX, "catches_sigterm() reads /proc")
    def test_host_name_next_address(self):
        """The first address of localhost is in use: mavisd binds the next one."""
        self.check_binds(1)

    def test_parse_only_does_not_bind(self):
        """"-P" checks the configuration only: it does not replace the file at the path of the listener."""
        tmp = tempfile.mkdtemp(prefix="tactest-mavisd-", dir="/tmp")  # short: sun_path has 104 or 108 bytes
        self.addCleanup(shutil.rmtree, tmp)
        path = os.path.join(tmp, "keep")
        open(path, "w").close()
        before = os.stat(path)
        rc, err = self.run_mavisd("path = %s" % path, "-P")
        self.assertEqual(rc, 0, err)
        after = os.stat(path)
        self.assertTrue(stat.S_ISREG(after.st_mode), "the path is no regular file after -P")
        self.assertEqual(after.st_ino, before.st_ino)

    def test_closed_stderr(self):
        """No reader on stderr: mavisd still exits with EX_TEMPFAIL, not on SIGPIPE."""
        port, held = hold_port([(socket.AF_INET, "127.0.0.1")])
        try:
            cfg = self.scratch_file("mavisd.cfg", """id = mavisd {
	listen = { address = 127.0.0.1 port = %d }
	mavis module = null { }
}
""" % port)
            r, w = os.pipe()
            os.close(r)  # before the start: mavisd cannot write before the reader is gone
            try:
                p = subprocess.Popen([MAVISD, cfg], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                     stderr=w, env=sanitizer_env(os.path.dirname(cfg)))
            finally:
                os.close(w)
            try:
                rc = p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
                self.fail("mavisd still runs without a listener")
        finally:
            for s in held:
                s.close()
        self.assertEqual(rc, os.EX_TEMPFAIL)
