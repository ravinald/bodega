#!/usr/bin/env bash
#
# Fails when the test-freebsd job's go test line carries a -timeout other
# than the one the Makefile gives the Linux jobs. That job runs go test
# directly, because the make targets add -race, so its timeout is a second
# copy of GO_TEST_TIMEOUT that nothing else keeps in step.
#
# Usage: freebsd-timeout-check.sh <GO_TEST_TIMEOUT> [workflow file]

set -euo pipefail

if [ $# -lt 1 ] || [ -z "$1" ]; then
	echo "usage: $0 <GO_TEST_TIMEOUT> [workflow file]" >&2
	exit 2
fi
want=$1
workflow=${2:-.github/workflows/ci.yml}

if [ ! -r "$workflow" ]; then
	echo "$workflow: cannot read" >&2
	exit 1
fi

lines=$(awk '
	/^  test-freebsd:/ { in_job = 1; next }
	in_job && /^  [^ #]/ { in_job = 0 }
	in_job && $1 !~ /^#/ && /go test/ { print FNR ":" $0 }
' "$workflow")

if [ -z "$lines" ]; then
	echo "$workflow: no go test line in the test-freebsd job; the -timeout check has nothing to read" >&2
	exit 1
fi

rc=0
while IFS= read -r line; do
	got=$(printf '%s\n' "$line" | sed -nE 's/.*go test.*-timeout[= ]+([^ "'\'']+).*/\1/p')
	if [ -z "$got" ]; then
		echo "$workflow:${line%%:*}: test-freebsd runs go test with no -timeout, so it gets go test's 10m default; pass -timeout $want, the Makefile's GO_TEST_TIMEOUT" >&2
		rc=1
	elif [ "$got" != "$want" ]; then
		echo "$workflow:${line%%:*}: test-freebsd runs go test with -timeout $got, but the Makefile's GO_TEST_TIMEOUT is $want; change one to match the other" >&2
		rc=1
	fi
done <<<"$lines"
exit $rc
