#!/bin/sh
# Fuzz a pull request: build its head with the harnesses of this directory, replay the regression
# inputs, fuzz each harness for MINUTES (default 10), and print each new crash with a stack line.
# usage: run-pr.sh PR [MINUTES]
# The code of the pull request (configure, make, the harness binaries) runs only in a bwrap sandbox:
# no network, $HOME not visible, write access only to $FUZZ_WORK/fuzz-pr-<PR>. The scripts of this
# directory do all steps; no script of the pull request runs.
# The two harnesses run at the same time with one libFuzzer job each (two CPU cores). The corpus of
# a harness stays in $FUZZ_WORK/fuzz-corpus/<harness>/: the fuzzers get a copy, and a merge in the
# sandbox gives the new corpus. The inputs of new crashes go to $FUZZ_WORK/fuzz-crashes/pr-<PR>/.
# The source tree and the build are removed at the end.
# Environment: FUZZ_WORK (default ${XDG_CACHE_HOME:-$HOME/.cache}/tacplus-ng-fuzz),
#   FUZZ_REMOTE (git remote of the pull request, default origin).
# Known bugs that are not fixed yet: LeakSanitizer suppressions in $FUZZ_WORK/lsan.supp, and a clang
#   sanitizer ignorelist in $FUZZ_WORK/ignorelist.txt (see build.sh). Both are optional.
set -eu

usage() {
	echo "usage: $0 PR [MINUTES]" >&2
	exit 2
}
[ $# -ge 1 ] && [ $# -le 2 ] || usage
pr=$1
minutes=${2:-10}
case $pr$minutes in *[!0-9]*) usage ;; esac
command -v bwrap >/dev/null || {
	echo "$0: bwrap is necessary for the sandbox" >&2
	exit 1
}

fuzz=$(cd "$(dirname "$0")" && pwd)
top=$(git -C "$fuzz" rev-parse --show-toplevel)
work=${FUZZ_WORK:-${XDG_CACHE_HOME:-$HOME/.cache}/tacplus-ng-fuzz}
mkdir -p "$work"
work=$(cd "$work" && pwd)
harnesses="fuzz_profile fuzz_tacacs"
# the only directory that the sandbox can write
wt=$work/fuzz-pr-$pr
out=$wt/build/fuzz
# the files of this script: outside the sandbox, so that the code of the pull request cannot change them
run=$work/fuzz-pr-$pr.run
kept=$work/fuzz-crashes/pr-$pr
pids=

cleanup() {
	for p in $pids; do kill "$p" 2>/dev/null || true; done
	rm -rf "$wt" "$run"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
rm -rf "$wt" "$run"
mkdir -p "$wt" "$run"
wtp=$(cd "$wt" && pwd -P)
for h in $harnesses; do mkdir -p "$work/fuzz-corpus/$h"; done

# read-only in the sandbox (one path on each line); gen-corpus.sh imports tests/tactest of this branch
ro="$fuzz
$top/tac_plus-ng/tests
$run/tacplus.dict
$work/fuzz-corpus"
if [ -f "$work/lsan.supp" ]; then
	LSAN_OPTIONS="suppressions=$work/lsan.supp${LSAN_OPTIONS:+:$LSAN_OPTIONS}"
	export LSAN_OPTIONS
	ro="$ro
$work/lsan.supp"
fi
if [ -f "$work/ignorelist.txt" ]; then
	FUZZ_IGNORELIST=$work/ignorelist.txt
	export FUZZ_IGNORELIST
	ro="$ro
$work/ignorelist.txt"
fi

# copies of the crash files of the fuzzers: the sandbox can read them, not write them
crashes=$run/crashes
ro="$ro
$crashes"

# bwrap applies the mounts in order: / read-only, an empty $HOME, $wt writable, then the read-only paths.
# The environment is empty (--clearenv comes first) except for these variables: no tokens of this shell.
sandbox() {
	set -- --dev /dev --proc /proc --tmpfs /tmp --tmpfs /run --unshare-all --die-with-parent --new-session \
		--setenv PATH "$PATH" --setenv HOME "$HOME" --setenv TMPDIR /tmp \
		--setenv PYTHONDONTWRITEBYTECODE 1 -- "$@"
	for n in LANG CC MAKE FUZZ_CONFIGURE FUZZ_IGNORELIST ASAN_OPTIONS UBSAN_OPTIONS LSAN_OPTIONS; do
		eval "if [ -n \"\${$n+x}\" ]; then set -- --setenv $n \"\$$n\" \"\$@\"; fi"
	done
	ifs=$IFS
	IFS='
'
	for p in $ro; do set -- --ro-bind-try "$p" "$p" "$@"; done
	IFS=$ifs
	bwrap --clearenv --ro-bind / / --tmpfs "$HOME" --bind "$wt" "$wt" "$@"
}

# text from the sandbox or the pull request: only printable ASCII, tab and newline, so that it cannot drive the terminal
clean() {
	LC_ALL=C tr -cd '\011\012\040-\176'
}

# true for a path in $wt with no symbolic link in it (the sandbox can make links)
inside() {
	case $(realpath -e -- "$1" 2>/dev/null) in "$wtp"/*) true ;; *) false ;; esac
}

nl_glob=$(printf '*\n*x') nl_glob=${nl_glob%x}

# copy the regular files of the sandbox directory $1 to the directory $2 (which the sandbox cannot write)
copy_out() {
	mkdir -p "$2"
	inside "$1" && [ -d "$1" ] || return 0
	# a name with a newline would split into two lines: skip it
	find -P "$1" -mindepth 1 -maxdepth 1 -type f ! -name "$nl_glob" | while IFS= read -r f; do
		[ -f "$f" ] && [ ! -L "$f" ] && inside "$f" && cp -P -- "$f" "$2/"
	done
}

git -C "$top" fetch -q "${FUZZ_REMOTE:-origin}" "pull/$pr/head"
echo "PR $pr: $(git -C "$top" log -1 --format='%h %s' FETCH_HEAD | clean)"
# the tree of the pull request without .git, with the harnesses of this directory in place of its own
git -C "$top" archive FETCH_HEAD | sandbox tar -x -C "$wt"
# shellcheck disable=SC2016
sandbox sh -c 'rm -rf "$1/tac_plus-ng/fuzz" && cp -R "$2" "$1/tac_plus-ng/fuzz"' sh "$wt" "$fuzz"
sandbox "$fuzz/build.sh" -s "$wt" -o "$out" >"$run/build.log" 2>&1 || {
	tail -n 40 "$run/build.log" | clean >&2
	exit 1
}
sandbox "$fuzz/gen-dict.sh" "$wt" >"$run/tacplus.dict"
sandbox env PYTHON=python3 "$fuzz/gen-corpus.sh" "$out/seeds" "$wt" >"$run/seeds.log" 2>&1 || {
	tail -n 20 "$run/seeds.log" | clean >&2
	exit 1
}

# "<kind> <function> < <caller>" of the sanitizer report, from the frames in the tree
signature() {
	awk -v src="$out/src/" '
		/^SUMMARY: / && !kind { kind = $3; if ($0 ~ / leaked in /) kind = "leak" }
		/^ *#[0-9]+ 0x[0-9a-f]+ in / && index($0, src) && n < 2 {
			f[n++] = $4
			if (!line) { line = $0; sub(/^ */, "", line); i = index(line, src); line = substr(line, 1, i - 1) substr(line, i + length(src)) }
		}
		END {
			s = kind
			for (i = 0; i < n; i++) s = s (i ? " < " : " ") f[i]
			print s "\t" line
		}' | clean
}

: >"$run/known"
for h in $harnesses; do
	echo "== replay $h"
	sandbox "$fuzz/replay.sh" "$out/bin/$h" 2>&1 | clean
	for f in "$fuzz/regressions/$h"/*; do
		[ -f "$f" ] || continue
		sandbox "$out/bin/$h" "$f" 2>&1 | signature | cut -f 1 >>"$run/known"
	done
done

for h in $harnesses; do
	sandbox mkdir -p "$out/corpus/$h" "$out/merged/$h" "$out/crashes/$h"
	# a copy of the corpus without the inputs that crash: a fuzzing job stops at its first crash
	sandbox "$out/bin/$h" -merge=1 -artifact_prefix="$out/merge-" "$out/corpus/$h" "$work/fuzz-corpus/$h" \
		"$out/seeds/$h" >"$run/$h-start.log" 2>&1 || {
		tail -n 20 "$run/$h-start.log" | clean >&2
		exit 1
	}
	set -- -fork=1 -ignore_crashes=1 -ignore_timeouts=1 -ignore_ooms=1 -timeout=10 \
		-max_total_time=$((minutes * 60)) -dict="$run/tacplus.dict" -artifact_prefix="$out/crashes/$h/"
	[ "$h" = fuzz_profile ] && set -- "$@" -max_len=16384
	sandbox "$out/bin/$h" "$@" "$out/corpus/$h" >"$run/$h.log" 2>&1 &
	pids="$pids $!"
done
echo "== fuzzing $harnesses for $minutes minutes"
for p in $pids; do wait "$p" || true; done
pids=
# before the next sandbox run: later steps use only these copies
for h in $harnesses; do copy_out "$out/crashes/$h" "$crashes/$h"; done

for h in $harnesses; do
	corpus=$work/fuzz-corpus/$h
	echo "== $h: $(grep -E '^#[0-9]+: cov:' "$run/$h.log" | tail -n 1 | clean)"
	# the new corpus: a merge of the old corpus and the copy into an empty directory, regular files only
	if sandbox "$out/bin/$h" -merge=1 -artifact_prefix="$out/merge-" "$out/merged/$h" "$corpus" \
		"$out/corpus/$h" >"$run/$h-merge.log" 2>&1; then
		rm -rf "$corpus.new"
		copy_out "$out/merged/$h" "$corpus.new"
		if [ -n "$(ls "$corpus.new")" ]; then
			rm -rf "$corpus"
			mv "$corpus.new" "$corpus"
		else
			rm -rf "$corpus.new"
			echo "$h: the merge gave no inputs, the corpus stays as it was" >&2
		fi
	else
		echo "$h: the merge into the corpus failed:" >&2
		tail -n 20 "$run/$h-merge.log" | clean >&2
	fi
	cp "$run/known" "$run/seen-$h"
	for f in "$crashes/$h"/*; do
		[ -f "$f" ] || continue
		name=$(basename "$f")
		case $name in
		timeout-* | oom-* | slow-unit-*)
			mkdir -p "$kept/$h" && cp "$f" "$kept/$h/"
			echo "NEW    $h ${name%%-*}  $kept/$h/$name" | clean
			continue
			;;
		esac
		sig=$(sandbox "$out/bin/$h" "$f" 2>&1 | signature)
		key=$(printf '%s\n' "$sig" | cut -f 1)
		grep -qxF "$key" "$run/seen-$h" && continue
		echo "$key" >>"$run/seen-$h"
		mkdir -p "$kept/$h" && cp "$f" "$kept/$h/"
		echo "NEW    $h $key  $kept/$h/$name" | clean
		echo "       $(printf '%s\n' "$sig" | cut -f 2)"
	done
done
