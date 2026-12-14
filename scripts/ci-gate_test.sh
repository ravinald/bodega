#!/usr/bin/env bash
#
# A gate that passes when it should fail is invisible until an untested change
# reaches main, so every scope and every way a job can end is driven here with
# stub needs objects rather than waiting for CI to produce each one.

set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
gate="$here/ci-gate.sh"
fail=0

check() {
	if [ "$2" = "$3" ]; then
		echo "ok   $1"
	else
		echo "FAIL $1: got '$2', want '$3'"
		fail=1
	fi
}

scope() { printf '%s' "$1" | "$gate" scope; }

check "issue forms only" "$(scope $'.github/ISSUE_TEMPLATE/1-bug.yml\n.github/ISSUE_TEMPLATE/config.yml\n')" config
check "CODEOWNERS and dependabot" "$(scope $'.github/CODEOWNERS\n.github/dependabot.yml\n')" config
check "Markdown only" "$(scope $'CONTRIBUTING.md\ndocs/usage.md\n')" docs
check "Markdown and forms" "$(scope $'.github/ISSUE_TEMPLATE/1-bug.yml\nREADME.md\n')" docs
check "Go file" "$(scope $'internal/server/proxy.go\n')" code
check "ci.yml" "$(scope $'.github/workflows/ci.yml\n')" code
check "packaged file under docs" "$(scope $'docs/bodega.service\n')" code
check "Markdown and code" "$(scope $'README.md\ncmd/bodega/main.go\n')" code
check "lookalike path" "$(scope $'docs/.github/ISSUE_TEMPLATE/x.yml\n')" code
check "empty diff" "$(scope '')" code

verdict() {
	if NEEDS="$1" "$gate" verdict >/dev/null 2>&1; then echo pass; else echo fail; fi
}

ok='{"result":"success"}'
skip='{"result":"skipped"}'
bad='{"result":"failure"}'
changes() { printf '{"result":"success","outputs":{"scope":"%s"}}' "$1"; }
needs() { printf '{"changes":%s,"vet":%s,"test":%s,"test-server":%s,"harness":%s}' "$@"; }

check "code, all succeed" "$(verdict "$(needs "$(changes code)" "$ok" "$ok" "$ok" "$ok")")" pass
check "code, one failed" "$(verdict "$(needs "$(changes code)" "$ok" "$bad" "$ok" "$ok")")" fail
check "code, one skipped" "$(verdict "$(needs "$(changes code)" "$skip" "$ok" "$ok" "$ok")")" fail
check "docs, doc jobs ran, vet skipped" "$(verdict "$(needs "$(changes docs)" "$skip" "$ok" "$ok" "$ok")")" pass
check "docs, a doc job skipped" "$(verdict "$(needs "$(changes docs)" "$skip" "$ok" "$skip" "$ok")")" fail
check "docs, a doc job failed" "$(verdict "$(needs "$(changes docs)" "$skip" "$bad" "$ok" "$ok")")" fail
check "docs, vet ran and failed" "$(verdict "$(needs "$(changes docs)" "$bad" "$ok" "$ok" "$ok")")" fail
check "config, all skipped" "$(verdict "$(needs "$(changes config)" "$skip" "$skip" "$skip" "$skip")")" pass
check "config, one failed" "$(verdict "$(needs "$(changes config)" "$skip" "$bad" "$skip" "$skip")")" fail
check "changes failed" "$(verdict "$(needs '{"result":"failure","outputs":{}}' "$skip" "$skip" "$skip" "$skip")")" fail
check "changes gave no scope" "$(verdict "$(needs '{"result":"success","outputs":{}}' "$skip" "$skip" "$skip" "$skip")")" fail
check "unknown scope" "$(verdict "$(needs "$(changes weird)" "$ok" "$ok" "$ok" "$ok")")" fail
check "no changes job" "$(verdict "{\"vet\":$ok,\"test\":$ok}")" fail
check "changes alone" "$(verdict "{\"changes\":$(changes config)}")" fail
check "malformed needs" "$(verdict 'not json')" fail
check "empty needs" "$(verdict '')" fail

exit "$fail"
