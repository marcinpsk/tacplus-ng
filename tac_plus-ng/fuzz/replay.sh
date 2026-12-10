#!/bin/sh
# Run a harness binary (libFuzzer or AFL++ build) over its regression inputs, one process for each.
# usage: replay.sh HARNESS [DIR]
# DIR defaults to regressions/<name of HARNESS> next to this script.
# Exit status: 0 if no input crashes, 1 if one or more inputs crash.
set -eu

[ $# -ge 1 ] && [ $# -le 2 ] || {
	echo "usage: $0 HARNESS [DIR]" >&2
	exit 2
}
bin=$1
dir=${2:-$(cd "$(dirname "$0")" && pwd)/regressions/$(basename "$bin")}
log=$(mktemp)
trap 'rm -f "$log"' EXIT

fail=0
count=0
for f in "$dir"/*; do
	[ -f "$f" ] || continue
	count=$((count + 1))
	if "$bin" "$f" >"$log" 2>&1; then
		echo "ok     $(basename "$f")"
	else
		echo "CRASH  $(basename "$f")"
		{ grep -m 1 '^SUMMARY:' "$log" || grep -m 1 'ERROR:' "$log" || true; } | sed 's/^/       /'
		fail=1
	fi
done
echo "$(basename "$bin"): $count inputs in $dir"
exit $fail
