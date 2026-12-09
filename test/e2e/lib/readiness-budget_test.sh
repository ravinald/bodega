#!/bin/bash
### shellcheck source=test/e2e/lib/bodega.sh
. ./test/e2e/lib/bodega.sh

### shellcheck disable=SC2329
e2e_on() {
	case "$2" in
	*/api/v1/status*) sleep 3 ;;
	esac
	return 0
}

failures=0
for helper in e2e_wait_for_health e2e_restart; do
	started=$(date +%s)
	rc=0
	"$helper" server 1 || rc=$?
	elapsed=$(($(date +%s) - started))
	printf '%s budget=1 returned=%s elapsed=%s\n' "$helper" "$rc" "$elapsed"
	if [ "$elapsed" -gt 1 ] && [ "$rc" -eq 0 ]; then
		printf 'FAIL: readiness after the deadline must time out\n'
		failures=$((failures + 1))
	fi
done
[ "$failures" -eq 0 ]
