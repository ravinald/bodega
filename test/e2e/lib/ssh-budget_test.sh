#!/bin/bash
### shellcheck source=test/e2e/lib/remote.sh
E2E_HOSTS_ENV=/dev/null
. ./test/e2e/lib/remote.sh
### shellcheck source=test/e2e/lib/bodega.sh
. ./test/e2e/lib/bodega.sh

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cat >"$work/ssh" <<'STUB'
#!/bin/sh
case "$*" in
*"$TEST_DELAY_PATH"*) sleep 4 ;;
esac
printf '{"apt":{"mirror_rewrites_ready":true}}\n'
STUB
chmod +x "$work/ssh"
export PATH="$work:$PATH"
E2E_SERVER_HOST=fixture
E2E_SSH_CTL_DIR="$work"
E2E_SSH_TIMEOUT=300
### shellcheck disable=SC2329 # e2e_on calls the transcript hook.
e2e_log_transcript() { :; }

failures=0
for TEST_DELAY_PATH in /healthz /api/v1/status; do
	export TEST_DELAY_PATH
	for helper in e2e_wait_for_health e2e_restart; do
		started=$SECONDS
		rc=0
		"$helper" server 1 || rc=$?
		elapsed=$((SECONDS - started))
		printf '%s path=%s budget=1 returned=%s elapsed=%s\n' "$helper" "$TEST_DELAY_PATH" "$rc" "$elapsed"
		if [ "$elapsed" -gt 2 ]; then
			printf 'FAIL: one SSH attempt outlasted the whole readiness budget\n'
			failures=$((failures + 1))
		fi
	done
done
[ "$failures" -eq 0 ]
