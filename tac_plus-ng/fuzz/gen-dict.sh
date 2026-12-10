#!/bin/sh
# Print a libFuzzer and AFL++ dictionary for both harnesses: the keywords of mavis/token.pl,
# and the operators and values of the configuration syntax that are not keywords.
# usage: gen-dict.sh [TREE] > tacplus.dict
# TREE: the source tree with the mavis/token.pl to read (default: the tree of this script).
set -eu

top=${1:-$(cd "$(dirname "$0")/../.." && pwd)}

# the __DATA__ lines of token.pl are "<keyword> <token>"; <string> and the like are no keywords
awk '/^__DATA__/ { data = 1; next }
	data && !/^#/ && NF >= 2 && $1 !~ /^<.*>$/ {
		gsub(/\\/, "\\\\", $1)
		gsub(/"/, "\\\"", $1)
		printf "\"%s\"\n", $1
	}' "$top/mavis/token.pl"

cat <<'EOF'
"=="
"!="
"=~"
"!~"
"\""
"'"
"\\"
"#"
"\x0a"
"\x00"
"${"
"${user}"
"%"
"/"
"/.*/"
"*"
"0"
"-1"
"65535"
"4294967296"
"127.0.0.1"
"::1"
"10.0.0.0/8"
"\"* * * * *\""
"radius["
"User-Name"
"Fuzz:Fuzz-Integer"
"Fuzz:Fuzz-IPv4"
"cisco-av-pair"
"service=shell"
"cmd="
"cmd-arg="
"priv-lvl=15"
"protocol=ip"
"alice"
"admin"
"fuzzuser"
EOF
