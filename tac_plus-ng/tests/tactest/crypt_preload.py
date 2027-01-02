"""LD_PRELOAD libraries whose crypt() gives the results of other crypt(3) versions, for the password compares."""

import os
import re
import shutil
import subprocess
import unittest

from .daemon import sanitizer_env

# Each crypt() makes the file CRYPT_MARK, so a test sees that the library is in use and that a field got to crypt().

# crypt() returns NULL for a setting that does not start with "$", as some crypt(3) versions do for a setting that
# they do not know
NULL_CRYPT = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>

char *crypt(const char *key, const char *setting)
{
    static char *(*next)(const char *, const char *);
    close(open(getenv("CRYPT_MARK"), O_CREAT | O_WRONLY, 0600));
    if (setting[0] != '$')
	return NULL;
    if (!next)
	next = (char *(*)(const char *, const char *)) dlsym(RTLD_NEXT, "crypt");
    return next(key, setting);
}
"""

# crypt() returns "" for an empty setting, as some crypt(3) versions do: their DES result starts with the NUL byte of
# the setting
EMPTY_CRYPT = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>

char *crypt(const char *key, const char *setting)
{
    static char *(*next)(const char *, const char *);
    close(open(getenv("CRYPT_MARK"), O_CREAT | O_WRONLY, 0600));
    if (!setting[0])
	return "";
    if (!next)
	next = (char *(*)(const char *, const char *)) dlsym(RTLD_NEXT, "crypt");
    return next(key, setting);
}
"""


def crypt_preload_env(test, name, source):
    """The environment of a program whose crypt() comes from source; CRYPT_MARK is a path in the scratch dir."""
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if not cc:
        raise unittest.SkipTest("no C compiler for the LD_PRELOAD library")
    src = test.scratch_file(name + ".c", source)
    lib = os.path.join(os.path.dirname(src), name + ".so")
    if re.search(r"[\s:]", lib):
        raise unittest.SkipTest("LD_PRELOAD splits the path of the library at spaces and colons: " + lib)
    # dlsym() is in libc on OpenBSD and glibc 2.34 and later, else in libdl; cc -shared of OpenBSD adds no -lc
    for libs in (["-lc"], ["-ldl", "-lc"]):
        p = subprocess.run([cc, "-shared", "-fPIC", "-Wl,--no-undefined", "-o", lib, src, *libs], timeout=120,
                           stdin=subprocess.DEVNULL, capture_output=True, check=False)
        if not p.returncode:
            break
    test.assertEqual(p.returncode, 0, p.stderr.decode(errors="replace"))
    # a gcc build: the library comes before libasan
    return {"LD_PRELOAD": lib, "CRYPT_MARK": os.path.join(os.path.dirname(src), name + ".called"),
            "ASAN_OPTIONS": ":".join(filter(None, (sanitizer_env().get("ASAN_OPTIONS"), "verify_asan_link_order=0")))}
