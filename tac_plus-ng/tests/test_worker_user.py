"""The shipped setup runs the workers as the user of tac_plus-ng/extra/tac_plus-ng.sysusers.

The samples set "userid" and "groupid" of the spawn section to that user,
except the samples whose PAM back-end needs workers as root. If the user
does not exist, spawnd ends at the start and starts no worker. The tests
read the name from the sysusers file, and check that the samples and the
manuals use the same name.
"""

import grp
import os
import pwd
import re
import shlex
import shutil
import socket
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

from tactest import (LINUX, SOURCE, WORKER_ID, DaemonError, DaemonTestCase, needs_syslog, run_with_worker_user,
                     sample)
from tactest.daemon import binary, parse_only
from test_exec_ids import proc_ids
from test_parse import check_samples, samples

SIMPLE = "sample/tac_plus-ng-simple.cfg"
LISTENER = ("listen { port = 4949 aaa.protocol = tacacs.tcp }",
            "listen { address = $address port = $port aaa.protocol = tacacs.tcp }\n$spawnd")
# pam_unix in the PAM back-end of these samples needs workers as root
ROOT_WORKERS = ("sample/tac_plus-ng.cfg", "sample/tac_plus-ng-multivendor.cfg")
FRAGMENT = "sample/radius-dict.cfg"
IDS = re.compile(r"\b(userid|groupid)\s*=\s*([A-Za-z_][\w.-]*|\d+)")
SPAWN = re.compile(r"\bspawn\s*=?\s*\{[^{}]*\}")
# the user and group names in the commands and messages of the manuals
NAME = r"([a-z_][\w-]*|\d+)"
MANUAL_NAMES = [re.compile(p % NAME, re.M) for p in (r"(?:groupadd|useradd|addgroup|adduser)\b[^<]*\s%s<",
                                                     r"(?:--gid|-G|-g) %s", r"/(?:Users|Groups)/%s", r"UNIX user '%s'",
                                                     r"^(?:User|Group)=%s")]
MANUALS = ("tac_plus-ng/doc/manual.xml", "spawnd/doc/manual.xml")


def maps(kind, value):
    """True if the user namespace of the test maps the id value ("uid" or "gid")."""
    with open(f"/proc/self/{kind}_map") as f:
        return any(int(inner) <= value < int(inner) + int(count) for inner, _, count in map(str.split, f))


def others_can_search(path):
    """True if a user that is neither the owner nor in the group can pass each directory up to path."""
    path = os.path.abspath(path)
    while os.stat(path).st_mode & stat.S_IXOTH:
        if path == os.path.dirname(path):
            return True
        path = os.path.dirname(path)
    return False


def syslog_here(test):
    """In a mount namespace of test: a socket of test on /dev/log."""
    # /tmp: the path of an AF_UNIX socket has at most 107 bytes
    tmp = tempfile.mkdtemp(prefix="tactest-syslog-", dir="/tmp")
    test.addCleanup(shutil.rmtree, tmp)
    log = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    test.addCleanup(log.close)
    log.bind(os.path.join(tmp, "log"))
    log.setblocking(False)
    subprocess.run(["mount", "--bind", os.path.join(tmp, "log"), "/dev/log"], check=True)
    test.addCleanup(subprocess.run, ["umount", "/dev/log"], check=True)
    return log


def received(log):
    """The messages that log has now."""
    out = []
    while True:
        try:
            out.append(log.recv(1 << 16))
        except BlockingIOError:
            return out


def active(text):
    """text without its comments."""
    return "\n".join(line.split("#", 1)[0] for line in text.splitlines())


class SysusersFile(unittest.TestCase):
    def test_format(self):
        """Comments and one "u" line: type, name, id "-" (systemd picks one), description in quotes."""
        with open(sample.SYSUSERS) as f:
            lines = [line for line in f.read().splitlines() if line.strip() and not line.lstrip().startswith("#")]
        self.assertEqual(len(lines), 1, lines)
        fields = shlex.split(lines[0])
        self.assertEqual(len(fields), 4, fields)
        self.assertEqual(fields[0], "u")
        self.assertRegex(fields[1], r"\A[a-z_][a-z0-9_-]{0,30}\Z")
        self.assertEqual(fields[2], "-")
        self.assertEqual(sample.worker_user(), fields[1])

    @unittest.skipUnless(shutil.which("systemd-sysusers"), "no systemd-sysusers")
    def test_systemd_sysusers_reads_it(self):
        user = sample.worker_user()
        usage = subprocess.run(["systemd-sysusers", "--help"], capture_output=True, text=True, timeout=60, check=True)
        if "--dry-run" not in usage.stdout:
            self.skipTest("systemd-sysusers without --dry-run (systemd before 250)")
        # the "Creating" lines are info messages
        env = dict(os.environ, SYSTEMD_LOG_LEVEL="info")
        with tempfile.TemporaryDirectory() as root:
            os.mkdir(os.path.join(root, "etc"))
            p = subprocess.run(["systemd-sysusers", "--dry-run", "--root=" + root, sample.SYSUSERS],
                               capture_output=True, text=True, timeout=60, check=False, env=env)
        out = p.stdout + p.stderr
        self.assertEqual(p.returncode, 0, out)
        self.assertIn(f"Creating group '{user}'", out)
        self.assertIn(f"Creating user '{user}'", out)


class SamplesUseTheWorkerUser(unittest.TestCase):
    def test_spawn_section(self):
        """Each sample with workers sets "userid" and "groupid" to the user; the PAM samples say why they do not."""
        user = sample.worker_user()
        for name in samples():
            with self.subTest(sample=name):
                with open(os.path.join(SOURCE, "tac_plus-ng", name)) as f:
                    text = f.read()
                self.assertEqual({n for _, n in IDS.findall(text)} - {user}, set(), "another user name")
                ids = sorted(IDS.findall(" ".join(SPAWN.findall(active(text)))))
                self.assertEqual(len(IDS.findall(active(text))), len(ids), "ids outside the spawn section")
                single = re.search(r"\bsingle process = yes\b", active(text))
                if name == FRAGMENT or single:
                    self.assertEqual(ids, [], "no spawned workers: the ids have no effect")
                elif name in ROOT_WORKERS:
                    self.assertEqual(ids, [])
                    self.assertTrue("pam_unix needs root" in text, "no reason for the root workers")
                    self.assertTrue('run pammavis in mavisd, and use "mavis module = remote"' in text,
                                    "no way to workers without root")
                else:
                    self.assertEqual(ids, [("groupid", user), ("userid", user)])

    def test_manuals_use_the_same_name(self):
        """The ids, the commands that make the user and the message for a missing user."""
        user = sample.worker_user()
        for name in MANUALS:
            with self.subTest(manual=name):
                with open(os.path.join(SOURCE, name)) as f:
                    text = f.read()
                found = [p.findall(text) for p in MANUAL_NAMES]
                if name.startswith("tac_plus-ng/"):
                    self.assertTrue(all(found), [p.pattern for p, f in zip(MANUAL_NAMES, found) if not f])
                names = [n for _, n in IDS.findall(text)] + [n for f in found for n in f]
                self.assertNotEqual(names, [])
                self.assertEqual(set(names), {user})


class ShippedSamples(unittest.TestCase):
    def test_samples_parse(self):
        """The samples as they are, with the user on the host (test_parse.py checks them on any host)."""
        if run_with_worker_user(self):
            return
        check_samples(self, os.path.join(SOURCE, "tac_plus-ng"))


class SampleWorkerIds(DaemonTestCase):
    """sample/tac_plus-ng-simple.cfg as it is, except the listener."""

    CONFIG = None
    KEY = "demo"
    TEMPLATE = sample.template(SIMPLE, [LISTENER], worker_ids=True)

    @unittest.skipUnless(LINUX, "the ids come from /proc")
    def test_worker_runs_as_the_user(self):
        """As root, spawnd gives the worker the ids of the user (of the host, else of a namespace), and no
        supplementary groups."""
        user = sample.worker_user()
        try:
            uid, gid = pwd.getpwnam(user).pw_uid, grp.getgrnam(user).gr_gid
        except KeyError:
            uid = gid = WORKER_ID
        if os.geteuid() or not (maps("uid", uid) and maps("gid", gid)):
            self.skipTest("only root with the ids %d:%d in its user namespace can give them to the workers"
                          % (uid, gid))
        work = os.path.abspath(os.environ.get("TACTEST_WORKDIR") or tempfile.gettempdir())
        for path in (os.path.dirname(binary()), work):
            if not others_can_search(path):
                self.skipTest("the worker cannot reach %s (a umask such as 077)" % path)
        if uid == WORKER_ID and run_with_worker_user(self, unshare=["unshare", "--mount"]):
            return
        # the worker reads the configuration and writes the logs in the scratch directory
        # without CAP_SYS_PTRACE, root cannot read /proc/<pid>/fd of a worker with another user
        d = self.start_daemon(key=self.KEY, owner=(uid, gid), sockets=False)
        with d.connect() as c:
            self.assertEqual(c.pap("demo", "demo").status_name, "PASS")
        (worker,) = d.workers()
        self.assertEqual(proc_ids(worker), (uid, uid, gid, gid))
        with open(f"/proc/{worker}/status") as f:
            self.assertEqual(next(line for line in f if line.startswith("Groups:")).split(), ["Groups:"])

    def test_missing_user_stops_spawnd(self):
        """spawnd ends with EX_CONFIG before it starts a worker. The check with -P names the user."""
        if run_with_worker_user(self, present=False):
            return
        with self.assertRaises(DaemonError) as cm:
            self.start_daemon(check=False)
        self.assertIn("exited with code 78 during startup", str(cm.exception))
        code, out = parse_only(self._scratch[-1].cfg)
        self.assertEqual(code, 78, out)
        self.assertIn(f"UNIX user '{sample.worker_user()}' not found.", out)

    @needs_syslog
    def test_missing_user_in_syslog(self):
        """At the start, the configuration check of spawnd names the user in syslog."""
        if run_with_worker_user(self, present=False):
            return
        log = syslog_here(self)
        env = {k: v for k, v in os.environ.items() if k != "TACTEST_DEBUG"}     # -D sends the message to stderr
        with mock.patch.dict(os.environ, env, clear=True), self.assertRaises(DaemonError):
            self.start_daemon(check=False)
        message = f"UNIX user '{sample.worker_user()}' not found.".encode()
        self.assertTrue([m for m in received(log) if message in m], received(log))
