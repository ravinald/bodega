# shellcheck shell=bash
#
# bodega-specific plumbing the suites share: running the CLI on a guest,
# reading and writing config, and getting the service back to a known state.

[ -n "${E2E_LIB_BODEGA:-}" ] && return 0
E2E_LIB_BODEGA=1

# e2e_bodega <alias> <args...> — run the CLI as root and repair ownership.
#
# Every bodega command run as root leaves the files it touched owned by root,
# and the service runs as its own user. The failure is not a refusal: the cache
# write logs `permission denied` at WARN and the request still succeeds from
# upstream, so an install serves correctly for weeks while caching nothing. The
# unit's own header calls for the ownership pass; doing it here means no suite
# can forget it.
e2e_bodega() {
	local alias="$1"
	shift
	e2e_on "$alias" "sudo bodega $* ; rc=\$?; sudo chown -R ${E2E_SERVICE_USER:-bodega} /var/lib/bodega /var/log/bodega 2>/dev/null; exit \$rc"
}

# e2e_bodega_user <alias> <args...> — run the CLI unprivileged.
# The posture checks read differently without root, which is a property worth
# measuring rather than working around.
e2e_bodega_user() {
	local alias="$1"
	shift
	e2e_on "$alias" "bodega $*"
}

# e2e_config_get <alias> <jq-filter>
e2e_config_get() {
	e2e_on "$1" "sudo jq -r '$2' /etc/bodega/config.json"
}

# e2e_config_set <alias> <jq-program>
#
# Followed by a restart, never a reload: SIGHUP re-reads manifests, ACLs and
# profiles, and config.json is not among them. A reload after a config edit
# leaves the old value in force and the file on disk saying otherwise, which
# reads as the setting having no effect.
e2e_config_set() {
	local alias="$1" prog="$2"
	e2e_on "$alias" "sudo jq '$prog' /etc/bodega/config.json > /tmp/e2e-cfg.json && \
		sudo install -o root -g ${E2E_SERVICE_USER:-bodega} -m 0640 /tmp/e2e-cfg.json /etc/bodega/config.json"
}

# E2E_READY_BUDGET is the default wait of e2e_restart and e2e_wait_for_health:
# the unit's TimeoutStartSec (docs/bodega.service) plus 30. systemctl restart
# returns at READY=1, which comes before the mirrored apt rewrites are read, so
# the time systemd used to spend blocked in the restart is now spent in the
# readiness poll. A 30-second default sends a suite on while a mirrored group
# still answers 503 and doctor refuses to write its stanza.
E2E_READY_BUDGET=210

# e2e_restart <alias> [seconds] — restart and wait for the listener to answer and
# the mirrored apt rewrites to publish (see e2e_wait_for_health).
e2e_restart() {
	local alias="$1" budget="${2:-$E2E_READY_BUDGET}"
	# reset-failed first, always. systemd's default start limit is 5 starts in
	# 10 seconds and a suite walking several postures reaches that on a healthy
	# service; once the limit trips, every later restart in the run is refused
	# before the process is even forked. The suite then reports a config change
	# that never took effect as a server that will not start, which sends the
	# reader to the wrong half of the system. A unit that genuinely cannot start
	# still fails the health poll below, so nothing is masked.
	e2e_on "$alias" "sudo systemctl reset-failed bodega; sudo systemctl restart bodega" || return 1
	e2e_wait_for_health "$alias" "$budget"
}

# e2e_reload <alias> — SIGHUP, for the things reload does cover.
e2e_reload() {
	e2e_on "$1" "sudo systemctl reload bodega"
}

# e2e_http <alias> <path> — status code of a GET against the server under test.
e2e_http() {
	e2e_on "$1" "curl -s -o /dev/null -w '%{http_code}' --max-time ${E2E_HTTP_TIMEOUT:-60} '${E2E_BASE_URL}$2'"
}

# e2e_body <alias> <path> — response body.
e2e_body() {
	e2e_on "$1" "curl -s --max-time ${E2E_HTTP_TIMEOUT:-60} '${E2E_BASE_URL}$2'"
}

# e2e_reset_store <alias> — drop every manifest and artifact, keep the config.
#
# `bodega reset` wants an interactive confirmation word, so a suite that needs a
# clean store removes the trees directly. The confirmation itself is what
# 95-destructive asserts.
e2e_reset_store() {
	e2e_on "$1" "sudo systemctl stop bodega; \
		sudo rm -rf /var/lib/bodega/manifests /var/lib/bodega/repos /var/lib/bodega/pypi \
			/var/lib/bodega/gomod /var/lib/bodega/packages /var/lib/bodega/cargo \
			/var/lib/bodega/binaries /var/lib/bodega/npm /var/lib/bodega/charts \
			/var/lib/bodega/freebsd; \
		sudo chown -R ${E2E_SERVICE_USER:-bodega} /var/lib/bodega; \
		sudo systemctl start bodega"
}

# e2e_apt_version — the guest's candidate version for the apt fixture, resolved
# once and cached in E2E_APT_VERSION.
#
# Read from the guest rather than pinned in a fixture: an apt version is a
# property of the suite the guest tracks, and a constant goes stale at the next
# point release and fails as "no candidate", which reads as a bodega defect.
e2e_apt_version() {
	if [ -z "${E2E_APT_VERSION:-}" ]; then
		e2e_on server "apt-cache policy hello | awk '/Candidate:/{print \$2}'" || true
		E2E_APT_VERSION="$E2E_OUT"
		export E2E_APT_VERSION
	fi
	printf '%s' "$E2E_APT_VERSION"
}

# e2e_wait_for_health <alias> [seconds] — poll /healthz until it answers, then
# /api/v1/status until apt.mirror_rewrites_ready is true, both inside one budget.
#
# Used after a deliberate kill, where the question is whether the supervisor
# brings the process back and how long it takes. A fixed sleep answers neither:
# too short and a working restart reads as a failure, too long and a unit that
# never comes back costs the budget anyway.
#
# The server answers /healthz before it has read the mirrored apt upstreams, and
# until it has, a mirrored group hosts hold a bodega-signed rewrite of answers
# 503. A suite fetching one right after a restart wants the rewrite.
e2e_wait_for_health() {
	local alias="$1" budget="${2:-$E2E_READY_BUDGET}" healthy=no deadline left
	# One deadline on the shell's clock, so the time each ssh and curl takes is
	# spent from the budget, not only the sleeps between them, and a ready
	# answer that lands after it is a timeout. Each ssh runs under the time
	# left as its E2E_SSH_TIMEOUT, because a session that is slow to start
	# would otherwise spend up to the default 300 seconds past the deadline.
	deadline=$((SECONDS + budget))
	while left=$((deadline - SECONDS)) && [ "$left" -gt 0 ]; do
		if [ "$healthy" = no ]; then
			if E2E_SSH_TIMEOUT=$(e2e_budget_cap "$left") e2e_on "$alias" "curl -sf -o /dev/null --max-time $left http://127.0.0.1:8080/healthz" >/dev/null 2>&1; then
				healthy=yes
				continue
			fi
		elif E2E_SSH_TIMEOUT=$(e2e_budget_cap "$left") e2e_on "$alias" "curl -s --max-time $left http://127.0.0.1:8080/api/v1/status | grep -Eq '\"mirror_rewrites_ready\": *true'" >/dev/null 2>&1; then
			if [ "$SECONDS" -le "$deadline" ]; then
				return 0
			fi
			return 1
		fi
		left=$((deadline - SECONDS))
		[ "$left" -gt 0 ] || break
		sleep 1
	done
	return 1
}

# e2e_budget_cap <seconds> — the smaller of <seconds> and E2E_SSH_TIMEOUT, so a
# wait's remaining budget never raises the per-command ssh limit.
e2e_budget_cap() {
	local cap="${E2E_SSH_TIMEOUT:-300}"
	if [ "$1" -lt "$cap" ]; then
		printf '%s' "$1"
	else
		printf '%s' "$cap"
	fi
}

# e2e_apt_mirror_groups <apt_upstreams JSON> — one line per stanza the banner
# prints for mirrored codenames: the codenames, a tab, the Components: value.
#
# The grouping is mirroredStanzas' (internal/server/apt.go): codenames sorted,
# components the union of every upstream's in config order with empty names
# dropped, Ubuntu's four when none remain, grouped on the set rather than the
# spelling. A stanza has one Components: line, so a server mirroring Ubuntu and
# Debian together prints two stanzas, and an expectation that wants one fails a
# server that serves both correctly.
#
# Codenames bodega rewrites to drop a hidden version are grouped as if
# proxied: their stanza depends on the loaded snapshot, which this config read
# cannot see. The banner takes a rewritten group's components in the upstream
# Release's order, so the check compares components as a set
# (e2e_apt_components_equal), never as the string this prints.
e2e_apt_mirror_groups() {
	printf '%s' "$1" | jq -r --arg default "main restricted universe multiverse" '
		to_entries | sort_by(.key)
		| map({
			codename: .key,
			comps: (reduce ([.value[]? | .components[]? | select(. != "")][]) as $c
				([]; if any(.[]; . == $c) then . else . + [$c] end))
		})
		| map(if (.comps | length) == 0 then .comps = ($default | split(" ")) else . end)
		| reduce .[] as $e ({order: [], g: {}};
			($e.comps | unique | join(" ")) as $k
			| if .g[$k] then .g[$k].suites += [$e.codename]
			  else .order += [$k] | .g[$k] = {suites: [$e.codename], comps: $e.comps} end)
		| .order[] as $k | .g[$k]
		| "\(.suites | join(" "))\t\(.comps | join(" "))"'
}

# e2e_apt_components_equal <a> <b> — exits 0 when the two space-separated
# component lists name the same set. apt reads Components: as a set, and a
# group bodega rewrites prints the Release's order rather than the config's.
e2e_apt_components_equal() {
	[ "$(printf '%s' "$1" | tr -s '[:blank:]' '\n' | sed '/^$/d' | sort -u)" = \
		"$(printf '%s' "$2" | tr -s '[:blank:]' '\n' | sed '/^$/d' | sort -u)" ]
}

# e2e_apt_components_wrong <suites> <want> <got> — prints SHIP-APT-02's
# failure text and exits 0 when <got> names a different set than <want>; exits
# 1 when they match. Both lists print as given, so the reader sees the
# banner's own order.
e2e_apt_components_wrong() {
	e2e_apt_components_equal "$3" "$2" && return 1
	printf 'Components: %s under Suites: %s (got: %s)\n' "$2" "$1" "${3:-none}"
}

# e2e_apt_stanza_components <banner> <suites> — the Components: value of the
# stanza whose Suites: line names exactly <suites>. Exits 1 when no line does.
#
# Matched from "Suites: " to the end of the line, so a journal prefix is
# ignored and a stanza naming one more codename is not taken for this one.
e2e_apt_stanza_components() {
	printf '%s\n' "$1" | awk -v want="Suites: $2" '
		done { next }
		{ sub(/[ \t\r]+$/, "") }
		found {
			i = index($0, "Components: ")
			if (i) print substr($0, i + 12)
			done = 1
			next
		}
		{ i = index($0, "Suites: "); if (i && substr($0, i) == want) found = 1 }
		END { exit !found }'
}
