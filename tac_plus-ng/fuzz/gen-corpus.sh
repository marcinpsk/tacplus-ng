#!/bin/sh
# Write the seed corpus of each harness to OUTDIR/fuzz_profile and OUTDIR/fuzz_tacacs.
# fuzz_profile: the user, device, profile and dACL blocks of the configurations in tac_plus-ng/sample
#   and tac_plus-ng/tests, and the MAVIS profiles of the tests.
# fuzz_tacacs: dialogs with the users of fuzz_tacacs.c, built with tests/tactest/tacacs.py.
# usage: gen-corpus.sh OUTDIR [TREE]
# TREE: the source tree with the configurations and tests to read (default: the tree of this script).
#   The packet code always comes from the tree of this script.
# Environment: PYTHON (default: python3; the standard library is sufficient)
set -eu

[ $# -ge 1 ] && [ $# -le 2 ] || {
	echo "usage: $0 OUTDIR [TREE]" >&2
	exit 2
}
ng=$(cd "$(dirname "$0")/.." && pwd)
data=$(cd "${2:-$ng/..}/tac_plus-ng" && pwd)
mkdir -p "$1/fuzz_profile" "$1/fuzz_tacacs"

# shellcheck disable=SC2086
${PYTHON:-python3} - "$ng" "$data" "$1" <<'EOF'
import ast
import glob
import hashlib
import os
import re
import struct
import sys

ng, data, out = sys.argv[1], sys.argv[2], sys.argv[3]
sys.path.insert(0, os.path.join(ng, "tests"))
from tactest import tacacs as t  # noqa: E402

MAX_SEED = 16384


def write(harness, data):
    if isinstance(data, str):
        data = data.encode()
    if len(data) > MAX_SEED:
        return
    with open(os.path.join(out, harness, hashlib.sha1(data).hexdigest()[:16]), "wb") as f:
        f.write(data)


def read(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read()


def block_end(text, start):
    """Index after the "}" that closes the "{" at start; quotes and comments hold no braces."""
    depth, i, quote = 0, start, None
    while i < len(text):
        c = text[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == quote:
                quote = None
        elif c == '"':
            quote = c
        elif c == "#":
            while i < len(text) and text[i] != "\n":
                i += 1
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return None


# the selector byte of fuzz_profile.c, and how the block body becomes the profile text
FORMS = {"user": ("u{", "}"), "device": ("h{", "}"), "host": ("h{", "}"),
         "profile": ("u{ profile {", "} }"), "dacl": ("d{", "}")}
BLOCK = re.compile(r'\b(user|device|host|profile|dacl)\s+(?:"[^"\n]*"|[^\s{}=]+)\s*(?:=\s*)?\{')

texts = [read(p) for p in sorted(glob.glob(os.path.join(data, "sample", "*.cfg")) +
                                 glob.glob(os.path.join(data, "tests", "configs", "*.cfg")))]
profiles = []
for p in sorted(glob.glob(os.path.join(data, "tests", "*.py")) + glob.glob(os.path.join(data, "tests", "tactest", "*.py"))):
    s = read(p)
    texts += [m.group(1) for m in re.finditer(r'"""(.*?)"""', s, re.S)]
    for m in re.finditer(r'''["']profile["']\s*:\s*("(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*')''', s):
        profiles.append(ast.literal_eval(m.group(1)))

for text in texts:
    for m in BLOCK.finditer(text):
        end = block_end(text, m.end() - 1)
        if end:
            head, tail = FORMS[m.group(1)]
            write("fuzz_profile", head + text[m.end():end - 1] + tail)
for profile in profiles:
    write("fuzz_profile", "u" + profile)
for value in ("admin", "admin,ops,noc", '"admin", "new group"', "nosuchgroup"):
    write("fuzz_profile", "m" + value)
for value in ("MD5:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff", "SHA256:" + "A" * 43, "a,b"):
    write("fuzz_profile", "s" + value)
write("fuzz_profile", "ikey-1,key-2")


def frame(pkt, new_session=False):
    """A packet as fuzz_tacacs.c reads it: version, type, flags, body length, body."""
    flags = pkt.flags | (0x80 if new_session else 0)
    return bytes([pkt.version, pkt.type, flags]) + struct.pack("!H", len(pkt.body)) + pkt.body


def chap(user, secret, ppp_id=1, challenge=bytes(range(16))):
    response = hashlib.md5(bytes([ppp_id]) + secret + challenge).digest()
    return t.Packet.authen_start(user=user, data=bytes([ppp_id]) + challenge + response, authen_type=t.AUTHEN_TYPE_CHAP,
                                 service=t.AUTHEN_SVC_PPP, version=t.VERSION_ONE)


P = t.Packet
ascii_start = dict(authen_type=t.AUTHEN_TYPE_ASCII)
dialogs = [
    [P.authen_start(user="alice", data="alicepap", authen_type=t.AUTHEN_TYPE_PAP, version=t.VERSION_ONE)],
    [P.authen_start(user="bob", data="wrong", authen_type=t.AUTHEN_TYPE_PAP, version=t.VERSION_ONE)],
    [P.authen_start(user="alice", **ascii_start), P.authen_continue("alice")],
    [P.authen_start(user="", **ascii_start), P.authen_continue("bob"), P.authen_continue("bob")],
    [P.authen_start(user="carol", **ascii_start), P.authen_continue("", flags=t.CONTINUE_FLAG_ABORT)],
    [P.authen_start(user="alice", service=t.AUTHEN_SVC_ENABLE, priv_lvl=15, **ascii_start), P.authen_continue("enable15")],
    [P.authen_start(user="alice", service=t.AUTHEN_SVC_ENABLE, priv_lvl=14, **ascii_start), P.authen_continue("alice14")],
    [chap("alice", b"alicechap")],
    [P.authen_start(user="alice", data=bytes(66), authen_type=t.AUTHEN_TYPE_MSCHAPV2, service=t.AUTHEN_SVC_PPP,
                    version=t.VERSION_ONE)],
    [P.author_request("alice", ["service=shell", "cmd="])],
    [P.author_request("alice", ["service=shell", "cmd=show", "cmd-arg=version", "cmd-arg=<cr>"], priv_lvl=15)],
    [P.author_request("alice", ["service=ppp", "protocol=ip", "addr*"])],
    [P.author_request("alice", ["service=raccess"])],
    [P.author_request("bob", ["service=shell", "cmd=", "priv-lvl=1"], rem_addr="10.1.2.3")],
    [P.author_request("carol", ["service=shell", "cmd=configure", "cmd-arg=terminal"])],
    [P.acct_request("alice", ["task_id=1", "service=shell", "start_time=1700000000"])],
    [P.acct_request("alice", ["task_id=1", "service=shell", "cmd=show version", "elapsed_time=5"], flags=t.ACCT_FLAG_STOP)],
]
for packets in dialogs:
    write("fuzz_tacacs", b"".join(frame(p) for p in packets))
# a login, then authorization and accounting in new sessions of the same connection
login = P.authen_start(user="alice", data="alicepap", authen_type=t.AUTHEN_TYPE_PAP, version=t.VERSION_ONE,
                       flags=t.FLAG_SINGLE_CONNECT)
write("fuzz_tacacs", frame(login) + frame(dialogs[10][0], True) + frame(dialogs[16][0], True))
EOF
