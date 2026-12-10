#!/bin/sh
# Build the tac_plus-ng fuzz harnesses with ASan and UBSan, for libFuzzer (default) or AFL++ (-a).
# usage: build.sh [-a] [-o OUTDIR] [-s SRCDIR]
# The build runs in a copy of the source tree, OUTDIR/src (default OUTDIR: build/fuzz-<mode>
# in the source tree), so that it does not change the normal build. The harnesses go to OUTDIR/bin.
# SRCDIR: the source tree to build (default: the tree of this script). The harnesses always come
# from the directory of this script.
# Environment: CC (libFuzzer), AFL_CC (AFL++), FUZZ_CONFIGURE (more configure arguments), MAKE,
#   FUZZ_IGNORELIST (a clang sanitizer ignorelist, for known bugs that are not fixed yet).
set -eu

usage() {
	echo "usage: $0 [-a] [-o OUTDIR] [-s SRCDIR]" >&2
	exit 2
}

fuzz=$(cd "$(dirname "$0")" && pwd)
mode=libfuzzer
out=
top=
while getopts ao:s: opt; do
	case $opt in
	a) mode=afl ;;
	o) out=$OPTARG ;;
	s) top=$OPTARG ;;
	*) usage ;;
	esac
done
shift $((OPTIND - 1))
[ $# -eq 0 ] || usage
top=$(cd "${top:-$fuzz/../..}" && pwd)
out=${out:-$top/build/fuzz-$mode}
mkdir -p "$out/src" "$out/bin"
out=$(cd "$out" && pwd)
case $out/ in
"$top"/build/*) ;;
"$top"/*) echo "$0: OUTDIR must be outside the source tree or in its build directory" >&2; exit 2 ;;
esac
MAKE=${MAKE:-$(command -v gmake || echo make)}

# a copy without the build directory and .git: its build directory has no branch suffix
(cd "$top" && tar --exclude=./build --exclude=./.git -cf - .) | (cd "$out/src" && tar -xf -)
src=$out/src
# the harnesses of this directory, not those of SRCDIR
rm -rf "$src/tac_plus-ng/fuzz"
cp -R "$fuzz" "$src/tac_plus-ng/fuzz"

# A UBSan error stops the run (AFL++ adds -fno-sanitize-recover=undefined in any case). A fatal
# error ignores runtime suppressions, so the entries of tests/ubsan.supp ("<check>:<function>")
# become compile-time ignore entries.
awk -F: '/^[a-z-]+:/ { printf "[%s]\nfun:%s\n", $1, $2 }' "$src/tac_plus-ng/tests/ubsan.supp" >"$out/ubsan-ignorelist.txt"
# -fno-sanitize=function: the code calls its callbacks through casts to other function types
# (see tests/sanitizer-ignorelist.txt); that finding would stop most inputs that free a tree.
san="-g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-sanitize=function"
san="$san -fsanitize-ignorelist=$src/tac_plus-ng/tests/sanitizer-ignorelist.txt -fsanitize-ignorelist=$out/ubsan-ignorelist.txt"
san="$san -fsanitize-coverage-ignorelist=$src/tac_plus-ng/fuzz/coverage-ignorelist.txt"
rm -f "$out/known-bugs-ignorelist.txt"
if [ -n "${FUZZ_IGNORELIST-}" ]; then
	cp "$FUZZ_IGNORELIST" "$out/known-bugs-ignorelist.txt"
	san="$san -fsanitize-ignorelist=$out/known-bugs-ignorelist.txt"
fi
if [ "$mode" = afl ]; then
	cc=${AFL_CC:-afl-clang-fast}
	cflags=$san
	AFL_LLVM_DENYLIST=$src/tac_plus-ng/fuzz/coverage-ignorelist.txt
	export AFL_LLVM_DENYLIST
else
	cc=${CC:-clang}
	cflags="$san -fsanitize=fuzzer-no-link"
fi
# both drivers: libFuzzer's, or the libFuzzer-compatible one of AFL++
ldflags="-fsanitize=fuzzer"

run() {
	log=$1
	shift
	if ! "$@" >"$log" 2>&1; then
		tail -n 40 "$log" >&2
		echo "$0: failed, see $log" >&2
		exit 1
	fi
}

cd "$src"
# configure keeps only the compiler name of --with-cc: the flags go to make as CC
# shellcheck disable=SC2086
run "$out/configure.log" ./configure --minimum --with-cc="$cc" ${FUZZ_CONFIGURE-} tac_plus-ng
od=$src/$("$MAKE" -s --no-print-directory print-builddir)
# make does not see other flags in CC: a build with other flags starts from clean
stamp="$cc $cflags ${FUZZ_CONFIGURE-} $(cat "$out/known-bugs-ignorelist.txt" 2>/dev/null || true)"
if [ "$(cat "$out/build-flags" 2>/dev/null)" != "$stamp" ]; then
	rm -rf "$od"
	echo "$stamp" >"$out/build-flags"
fi
run "$out/make.log" "$MAKE" CC="$cc $cflags"
# the libmavis of this build, also where configure points the run path to an installed one
run "$out/harness.log" "$MAKE" -r -f "$src/tac_plus-ng/fuzz/harness.mk" -C "$od/tac_plus-ng" BASE="$src" \
	CC="$cc $cflags" FUZZ_LDFLAGS="$ldflags -Wl,-rpath,$od/mavis" fuzz_profile fuzz_tacacs
cp "$od/tac_plus-ng/fuzz_profile" "$od/tac_plus-ng/fuzz_tacacs" "$out/bin/"
echo "$out/bin/fuzz_profile"
echo "$out/bin/fuzz_tacacs"
