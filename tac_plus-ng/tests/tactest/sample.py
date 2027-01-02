"""A configuration shipped in tac_plus-ng/sample or tac_plus-ng/extra as the template of a test daemon.

The sample stays as it is, except for the edits a test gives: each one is
an (old, new) pair, "old" is text of the sample and must occur exactly
once, "new" is template text ($address, $port, $tmp, $spawnd, see
config.py). So a change of the sample that a test depends on fails that
test instead of testing something else. A "$" in the sample is literal.

Two lines are added for the harness: the debug-cmd of config.BASE and the
user tactest-generation-$generation, which the hang detector sends an
authorization request for. A sample whose rules deny that user still answers the probe.

"userid" and "groupid" with the worker user (worker_user()) go, because
the test daemon runs as the user of the test: test_worker_user.py checks
them. worker_ids=True keeps them.
"""

import html
import os
import re
import shlex
import textwrap

from .config import DEBUG_CMD
from .daemon import TOP

COMPONENT = os.path.join(TOP, "tac_plus-ng")
HEAD = DEBUG_CMD
GENERATION_USER = "\n\tuser tactest-generation-$generation {\n\t\tpassword pap = clear tactest\n\t}\n"
SYSUSERS = os.path.join(COMPONENT, "extra", "tac_plus-ng.sysusers")


def path(name):
    """name: relative to tac_plus-ng, e.g. "sample/tac_plus-ng.cfg"."""
    return os.path.join(COMPONENT, name)


def worker_user():
    """The user and group of the workers in the shipped setup: the name of the one "u" line of SYSUSERS."""
    with open(SYSUSERS) as f:
        lines = [shlex.split(line) for line in f if line.strip() and not line.lstrip().startswith("#")]
    users = [fields[1] for fields in lines if fields[0] == "u"]
    if len(users) != 1:
        raise ValueError("%s: %d \"u\" lines, not one" % (SYSUSERS, len(users)))
    return users[0]


def template(name, edits=(), worker_ids=False):
    with open(path(name)) as f:
        text = f.read().replace("$", "$$")
    if not worker_ids:
        text = re.sub(r"\b(userid|groupid) = %s\b" % re.escape(worker_user()), "", text)
    for old, new in edits:
        old = old.replace("$", "$$")
        count = text.count(old)
        if count != 1:
            raise ValueError("%s: %r occurs %d times, not once" % (name, old, count))
        text = text.replace(old, new)
    # the "=" after "id" is optional in the configuration syntax
    found = list(re.finditer(r"\bid\s*=?\s*tac_plus-ng\s*\{", text))
    if len(found) != 1:
        raise ValueError("%s: \"id = tac_plus-ng {\" occurs %d times, not once" % (name, len(found)))
    return HEAD + text[:found[0].end()] + GENERATION_USER + text[found[0].end():]


def manual_screen(component, marker):
    """The <screen> example of <component>/doc/manual.xml that contains marker, as template text."""
    with open(os.path.join(TOP, component, "doc", "manual.xml")) as f:
        screens = [html.unescape(m) for m in re.findall(r"<screen[^>]*>(.*?)</screen>", f.read(), re.S)]
    found = [m for m in screens if marker in m]
    if len(found) != 1:
        raise ValueError("%s/doc/manual.xml: %d examples contain %r, not one" % (component, len(found), marker))
    return textwrap.dedent(found[0]).replace("$", "$$") + "\n"
