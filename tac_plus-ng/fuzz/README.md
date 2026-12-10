# Fuzz harnesses for tac_plus-ng

These harnesses run parts of tac_plus-ng in one process, many thousand inputs per second, with
AddressSanitizer and UndefinedBehaviorSanitizer. They build with the normal `configure` and
`make` of the tree and need no change to the product code.

| Harness | Code under test | Input |
|---|---|---|
| `fuzz_profile` | The profile text of a MAVIS answer, parsed as `tac_plus-ng/mavis.c` parses it: `parse_user_profile_fmt()`, `parse_user_profile_list()`, `parse_host_profile()`, `parse_dacl_fmt()`, with the parse-error recovery of each | One selector byte, then the attribute value |
| `fuzz_tacacs` | TACACS+ packets after the decryption: `tac_read()`, the `*_pak_looks_bogus()` checks, `authen()`, `author()` and `accounting()` | A list of packets |

## fuzz_profile

The harness reads a small configuration once (a device, groups, a profile, a time range and a
RADIUS vendor dictionary). Then for each input it does what the daemon does with a MAVIS answer:

| First byte | Attribute | Daemon function |
|---|---|---|
| `h` | TACPROFILE of a host answer | `mavis_ctx_lookup_final()` |
| `d` | TACPROFILE of a dACL answer | `mavis_dacl_lookup_final()` |
| `m`, `s`, `i`, `k` | TACMEMBER, SSHKEYHASH, SSHKEYID, SSHKEY of a user answer | `mavis_lookup_final()` |
| any other byte | TACPROFILE of a user answer | `mavis_lookup_final()` |

The value ends at the first NUL byte, as a value from `av_get()` does. A newline is a valid
character: the MAVIS protocol sends it as a carriage return, and the daemon changes it back.

After each input the harness releases the user or the host memory, as the daemon does at the end
of a session or a connection. It also removes the groups that the input added to the realm, so
that each input starts from the same state.

The configuration has only a vendor RADIUS dictionary. Thus `radius[<vendor>:<attribute>]` parses
typed values, and an attribute without a vendor finds no dictionary, as in a configuration
without RADIUS.

## fuzz_tacacs

The harness reads a configuration once (a device, users with clear-text passwords, profiles with
scripts, a ruleset). Then for each input it makes a connection context as
`accept_control_common()` does, but without a socket and without a key. The packets go through
`ctx->inject_buf` into `tac_read()`, the path of a RADIUS/UDP datagram.

Each packet in the input is 5 bytes and the body:

| Byte | Field |
|---|---|
| 0 | version |
| 1 | type |
| 2 | flags; bit 0x80 starts a new session and does not go into the packet |
| 3, 4 | body length, big endian (the rest of the input if it is shorter) |

The harness sets the session ID, the sequence number (1 for a new session, then 2 more for each
packet) and the length field of the header. The replies go nowhere. When the daemon would close
the connection, the harness stops.

## Build

Requirements: clang with libFuzzer (for example clang 19), GNU make, Perl (for `configure`), and
AFL++ for an AFL++ build.

```sh
tac_plus-ng/fuzz/build.sh          # libFuzzer, output in build/fuzz-libfuzzer
tac_plus-ng/fuzz/build.sh -a       # AFL++ (afl-clang-fast), output in build/fuzz-afl
tac_plus-ng/fuzz/build.sh -o DIR   # another output directory
tac_plus-ng/fuzz/build.sh -s TREE  # another source tree, with the harnesses of this directory
```

`build.sh` copies the source tree to `OUTDIR/src` and runs `configure --minimum` and `make`
there with the sanitizer flags, so it does not change the normal build. `harness.mk` then links
each harness with the objects and libraries of `tac_plus-ng/Makefile.obj`. The harnesses go to
`OUTDIR/bin`. Set `FUZZ_CONFIGURE` for more `configure` arguments, `CC` or `AFL_CC` for another
compiler.

Sanitizer settings:

- `tests/sanitizer-ignorelist.txt` applies, as in the CI sanitizer build.
- A UBSan error stops the run. The entries of `tests/ubsan.supp` become compile-time ignore
  entries, because a fatal UBSan error ignores runtime suppressions.
- `-fno-sanitize=function`: the code calls callbacks through casts to other function types.
- `coverage-ignorelist.txt` removes the memory pool code from the coverage feedback: its trees
  have pointer keys, and their shape changes with the addresses that `malloc()` gives.
- LeakSanitizer checks each input. To ignore a known leak until its fix is on main, give a
  suppressions file: `LSAN_OPTIONS=suppressions=FILE`.
- A known bug that is not fixed yet stops each fuzzing job that finds it again. To ignore it, give
  a clang sanitizer ignorelist in `FUZZ_IGNORELIST`, for example `[signed-integer-overflow]` and
  then `fun:<function>`.

## Dictionary and seed corpus

```sh
tac_plus-ng/fuzz/gen-dict.sh > tacplus.dict
tac_plus-ng/fuzz/gen-corpus.sh seeds     # writes seeds/fuzz_profile and seeds/fuzz_tacacs
```

Both scripts read the files of their own source tree, or of the tree that a last argument gives.

`gen-dict.sh` takes the keywords from `mavis/token.pl`. `gen-corpus.sh` takes the user, device,
profile and dACL blocks of the configurations in `tac_plus-ng/sample` and `tac_plus-ng/tests`,
and the MAVIS profiles of the tests. It builds the packets with `tests/tactest/tacacs.py`. It
needs Python 3 (only the standard library); set `PYTHON` for another interpreter command.

## Run

Run a harness in a sandbox without network. Example with bwrap and libFuzzer, one job:

```sh
bwrap --ro-bind / / --dev /dev --proc /proc --tmpfs /tmp --tmpfs /run --bind "$PWD" "$PWD" \
    --unshare-net --die-with-parent -- \
    build/fuzz-libfuzzer/bin/fuzz_profile -fork=1 -ignore_crashes=1 -max_len=16384 \
    -dict=tacplus.dict -artifact_prefix=crashes/ corpus/fuzz_profile seeds/fuzz_profile
```

AFL++:

```sh
afl-fuzz -i seeds/fuzz_tacacs -o out -x tacplus.dict -- build/fuzz-afl/bin/fuzz_tacacs
```

A harness binary with file arguments runs each file once. Set `FUZZ_DEBUG` to the debug flags
of `tac_plus-ng -d` (for example `FUZZ_DEBUG=46` for authentication, authorization, accounting and
packets) to see the messages of the daemon on stderr.

## Regression inputs

`regressions/<harness>/` holds one input for each bug that a harness found, named by its
behavior. `replay.sh` runs a harness over them. It exits with status 1 if an input crashes or
leaks memory:

```sh
tac_plus-ng/fuzz/replay.sh build/fuzz-libfuzzer/bin/fuzz_profile
```

These inputs crash until their fix is on main:

| Input | Fixed by (fork pull request) |
|---|---|
| `fuzz_profile/long-script-condition` | 288 |
| `fuzz_profile/deeply-nested-script-condition` | 288 |
| `fuzz_profile/time-with-more-than-five-fields` | 366 |
| `fuzz_profile/radius-attribute-without-a-dictionary` | 366 |
| `fuzz_profile/empty-block-in-a-script` | 366 |
| `fuzz_profile/two-time-entries-in-a-user-profile` | 367 |
| `fuzz_profile/time-entry-with-a-parse-error-in-a-user-profile` | 367 |

Remove a line of this table when its fix is on main.

## Fuzz a pull request

```sh
tac_plus-ng/fuzz/run-pr.sh PR [MINUTES]
```

`run-pr.sh` extracts the head of the pull request into a temporary directory. It puts the
`tac_plus-ng/fuzz` directory of its own branch into that tree, in place of the one of the pull
request. Then it builds the harnesses,
replays the regression inputs, and fuzzes each harness for MINUTES (default 10). The two
harnesses run at the same time with one libFuzzer job each (two CPU cores). At the end the
script prints each new crash with its first stack line, and removes the source tree and the
build.

Threat model: the pull request can come from anyone. Its code (`configure`, `make`, the harness
binaries) runs only in a bwrap sandbox with no network, no secrets (an empty `$HOME` and an empty
environment except a short allowlist), and write access only to its own work directory. All its
output is untrusted: the script prints it without control characters, and reads crash files only
from copies that the sandbox cannot change. The scripts that run are those of this directory,
not those of the pull request.

The script keeps its data in `FUZZ_WORK` (default `${XDG_CACHE_HOME:-$HOME/.cache}/tacplus-ng-fuzz`):

- `fuzz-corpus/<harness>/`: the corpus. The fuzzers get a copy. After the run, a merge in the
  sandbox writes the old corpus and the new inputs to an empty directory, and that directory
  becomes the corpus.
- `fuzz-crashes/pr-<PR>/<harness>/`: the inputs of the new crashes.
- `lsan.supp` and `ignorelist.txt` (optional): known bugs to ignore, as `LSAN_OPTIONS`
  suppressions and as `FUZZ_IGNORELIST` (see Build).

The fuzzing starts from the inputs of the corpus and the seeds that do not crash. A crash is new
if its kind and its first two stack frames in the tree are not those of a regression input.

Until the fixes in the table above are on main, `fuzz_profile` finds those bugs again in a few
inputs, and each one ends a fuzzing job. Thus on a branch without these fixes, `fuzz_profile`
does few runs.

## From a finding to a fix

1. Minimize the input (`-minimize_crash=1` with libFuzzer, `afl-tmin` with AFL++) and find
   where the daemon gets such data: the configuration file, a MAVIS answer, or the network.
2. Write an end-to-end test in `tac_plus-ng/tests` that fails without the fix. For a MAVIS
   answer, the stub backend of `tests/tactest/mavis_stub.py` gives the text to a running daemon
   (see `test_mavis.py`). For a packet, use `tests/tactest/tacacs.py`.
3. Fix the bug. The test passes, and `replay.sh` passes for the input.
4. Add the input to `regressions/<harness>/` in the same pull request, named by its behavior,
   and add a line for it to the table above.

## Lessons from fuzzing the whole process

An earlier run fuzzed `tac_plus-ng -P <file>` with AFL++, one process for each input. It found
bugs, but at about 150 inputs per second. These points apply to such a run:

- **The datagram socket of `-P`.** `tac_plus-ng -P` parses its `id = tac_plus-ng` section only
  when file descriptor 0 is a datagram socket. Else it starts as spawnd, which forks and starts
  the daemon as a child. A wrapper must give the target a datagram socket on file descriptor 0.
  On a parse error, `cfg_read_config()` sends a message to file descriptor 0. If the wrapper keeps
  the other end of the socket open and does not read it, the queue fills and the next send
  blocks: the fuzzer reports false hangs. Close the other end.
- **MAVIS modules and the fork server.** A `dlopen()` of an instrumented MAVIS module after the
  AFL++ fork server started stops the target. Preload all modules (`LD_PRELOAD` of the
  `libmavis_*.so` files) for the target only, and add seeds with `mavis module`.
- **Shared include directories.** The fuzzer finds `include *`. If two fuzzer instances share
  their working directory or `$CONFDIR`, each one reads the inputs of the other, and the
  stability goes down. Give each instance its own directory with only its input and the files
  that the seeds include.
- **Sandbox.** Run the target with bwrap: `/usr` and the fuzzing directory read-only, a tmpfs
  `/tmp`, a new `/dev` without `/dev/log`, and `--unshare-net`. With AFL++, do not unshare the
  PID or IPC namespace: AFL++ needs System V shared memory and the real PIDs for its timeouts.
- **Leaks at exit.** Each configuration error leaks memory at exit. Set `detect_leaks=0` for a
  whole-process target.
- **Restarts.** A harness fix needs a restart of the fuzzer. Keep the output directory and resume
  with `-i -`. Set `AFL_NO_FASTRESUME=1`: the fast resume stops when the coverage map is larger.

The in-process harnesses here avoid the first three points: no process start, no socket, no
MAVIS module, no include. They run at about 5,000 to 30,000 inputs per second on one core.

## Limits and open items

- The build uses `--minimum`: no OpenSSL, so no TLS and no SSH keys (`k` gives a parse error).
  A build with OpenSSL is an open item.
- RADIUS packets: `rad_read()` reads through the same inject buffer, but it needs a dictionary,
  a RADIUS key and correct authenticators. A RADIUS harness is an open item.
- Some parser state stays from one input to the next, for example the table of tag names in
  `config.c`. The harness cannot reset it without a product change, so `fuzz_profile` is less
  stable with AFL++ (about 92 percent) than `fuzz_tacacs` (about 99.5 percent).
- `fuzz_tacacs` uses no MAVIS module and no log destination.
