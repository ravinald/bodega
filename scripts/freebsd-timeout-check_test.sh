#!/usr/bin/env bash
#
# Cases for freebsd-timeout-check.sh, each against a workflow fixture written
# here, so a case fails on the check's logic rather than on ci.yml's contents.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT=$ROOT/scripts/freebsd-timeout-check.sh
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

failures=0

workflow() {
	cat >"$WORK/ci.yml" <<YAML
jobs:
  test-server:
    steps:
      - run: go test -race -timeout 5m ./internal/server/...
  test-freebsd:
    timeout-minutes: 45
    steps:
      - uses: vmactions/freebsd-vm@0000000000000000000000000000000000000000 # v1.6.0
        with:
          # a comment naming go test is not the command
          run: |
            su -m ci -c 'sh -c "go version && $1"'
  reproducible:
    steps:
      - run: go test -timeout 1m ./...
YAML
}

expect() {
	local name=$1 want_rc=$2 want_msg=$3 timeout=$4
	local rc=0 out
	out=$("$SCRIPT" "$timeout" "$WORK/ci.yml" 2>&1) || rc=$?
	if [ "$rc" -ne "$want_rc" ]; then
		echo "FAIL $name: exit $rc, want $want_rc: $out"
		failures=$((failures + 1))
	elif [ -n "$want_msg" ] && [[ $out != *"$want_msg"* ]]; then
		echo "FAIL $name: output lacks '$want_msg': $out"
		failures=$((failures + 1))
	else
		echo "ok   $name"
	fi
}

workflow 'go test -count=1 -timeout 30m ./...'
expect "matching timeout passes" 0 "" 30m

workflow 'go test -count=1 -timeout=30m ./...'
expect "matching -timeout= form passes" 0 "" 30m

workflow 'go test -count=1 -timeout 20m ./...'
expect "mismatched timeout fails" 1 "-timeout 20m, but the Makefile's GO_TEST_TIMEOUT is 30m" 30m

workflow 'go test -count=1 -timeout 30m ./...'
expect "Makefile value changed alone fails" 1 "GO_TEST_TIMEOUT is 45m" 45m

workflow 'go test -count=1 ./...'
expect "missing timeout fails" 1 "no -timeout" 30m

workflow 'go version'
expect "no go test line fails" 1 "no go test line" 30m

expect "empty GO_TEST_TIMEOUT is a usage error" 2 "usage" ""

# The Makefile's comment on GO_TEST_TIMEOUT is where someone changing it
# learns there is a second copy, so it has to name the job holding it.
comment=$(awk '/^GO_TEST_TIMEOUT :=/ { print block; exit } /^#/ { block = block $0 "\n"; next } { block = "" }' "$ROOT/Makefile")
if [[ $comment == *test-freebsd* ]]; then
	echo "ok   Makefile GO_TEST_TIMEOUT comment names test-freebsd"
else
	echo "FAIL Makefile GO_TEST_TIMEOUT comment does not name test-freebsd, the job carrying a second copy"
	failures=$((failures + 1))
fi

if [ "$failures" -ne 0 ]; then
	echo "$failures case(s) failed"
	exit 1
fi
