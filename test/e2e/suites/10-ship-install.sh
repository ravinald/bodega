# shellcheck shell=bash
# shellcheck source-path=SCRIPTDIR
#
# Ships HEAD to both guests and puts the server on an address the client can
# reach. Everything after this measures the commit under test; without the
# version assertion a run measures whatever was installed last, which on both
# guests was a binary 35 commits old built with bare `go build`.
#
# This suite mutates the guests: it installs a binary, rewrites
# /etc/bodega/config.json and appends to /etc/hosts. Originals land in the
# run's artifacts/ directory.

# shellcheck source=../lib/assert.sh
. "${E2E_DIR:?run.sh sets E2E_DIR}/lib/assert.sh"
# shellcheck source=../lib/remote.sh
. "${E2E_DIR:?}/lib/remote.sh"
# shellcheck source=../lib/bodega.sh
. "${E2E_DIR:?}/lib/bodega.sh"

E2E_BASE_URL=""
E2E_SERVICE_USER="bodega"
export E2E_BASE_URL E2E_SERVICE_USER

if [ "${E2E_DRY_RUN:-no}" != yes ] &&
	{ [ "${E2E_SERVER_UP:-no}" != yes ] || [ "${E2E_CLIENT_UP:-no}" != yes ]; }; then
	E2E_HOST=local
	e2e_block SHIP-BLOCK "ship and install" "preflight could not reach a guest"
	return 0
fi

# e2e_wait_for <alias> <seconds> <shell test>
# Polls instead of sleeping a fixed interval: a restart that takes 400ms and one
# that takes 9s both pass, and a hung one fails at a known bound rather than
# intermittently.
e2e_wait_for() {
	local alias="$1" budget="$2" probe="$3" waited=0
	while [ "$waited" -lt "$budget" ]; do
		if e2e_on "$alias" "$probe" >/dev/null 2>&1; then return 0; fi
		sleep 1
		waited=$((waited + 1))
	done
	return 1
}

# ---- build -----------------------------------------------------------------

E2E_HOST=local
if ! srv_arch="$(e2e_goarch server)" || ! cli_arch="$(e2e_goarch client)"; then
	e2e_block SHIP-BLOCK-ARCH "install on both guests" "a guest reported an architecture no build target maps to"
	return 0
fi
if ! srv_os="$(e2e_goos server)" || ! cli_os="$(e2e_goos client)"; then
	e2e_block SHIP-BLOCK-OS "install on both guests" "a guest reported an operating system no build target maps to"
	return 0
fi
ship_targets="$srv_os/$srv_arch"
[ "$cli_os/$cli_arch" = "$ship_targets" ] || ship_targets="$ship_targets $cli_os/$cli_arch"
BIN="$REPO_ROOT/dist/bodega-$srv_os-$srv_arch"

if [ "${E2E_SHIP:-yes}" = yes ]; then
	e2e_local make -C "$REPO_ROOT" cross "CROSS_TARGETS=$ship_targets" || true
	check_eq SHIP-01 "make cross builds each guest's binary" 0 "$E2E_RC" \
		"Makefile" "make cross CROSS_TARGETS=$ship_targets" "$E2E_RC"
else
	e2e_skip SHIP-01 "make cross builds each guest's binary" "--no-ship"
fi

if [ -f "$BIN" ] || [ "${E2E_DRY_RUN:-no}" = yes ]; then
	e2e_local file "$BIN" || true
	check_contains SHIP-02 "the server's binary is $srv_arch" "$(e2e_file_arch "$srv_arch")" "$E2E_OUT" \
		"test/e2e/README.md" "file dist/bodega-$srv_os-$srv_arch"
else
	e2e_record SHIP-02 FAIL "the server's binary is $srv_arch" "dist/bodega-$srv_os-$srv_arch exists" "missing" "file $BIN" 1 ""
	e2e_block SHIP-BLOCK-BIN "install on both guests" "no binary to ship"
	return 0
fi

# ---- install ---------------------------------------------------------------

for h in server client; do
	E2E_HOST="$h"
	n="$([ "$h" = server ] && echo 3 || echo 4)"
	if [ "${E2E_SHIP:-yes}" = yes ]; then
		h_bin="$REPO_ROOT/dist/bodega-$([ "$h" = server ] && echo "$srv_os-$srv_arch" || echo "$cli_os-$cli_arch")"
		# FreeBSD has no root group; root's primary group there is wheel.
		root_group="$([ "$(e2e_goos "$h")" = freebsd ] && echo wheel || echo root)"
		if e2e_put "$h" "$h_bin" /tmp/bodega-under-test &&
			e2e_on "$h" "sudo install -o root -g $root_group -m 0755 /tmp/bodega-under-test /usr/local/bin/bodega"; then
			e2e_record "SHIP-0$n" PASS "$h takes the new binary" "installed" "installed" "install /usr/local/bin/bodega" 0 ""
		else
			e2e_record "SHIP-0$n" FAIL "$h takes the new binary" "installed" "$E2E_ERR" "install /usr/local/bin/bodega" "$E2E_RC" ""
		fi
	else
		e2e_skip "SHIP-0$n" "$h takes the new binary" "--no-ship"
	fi
done

# The stamp is the whole point of shipping through make: a bare `go build`
# leaves main.version at "unit-test", and a guest carrying that cannot tell you
# what it is running.
for h in server client; do
	E2E_HOST="$h"
	n="$([ "$h" = server ] && echo 5 || echo 6)"
	e2e_on "$h" "bodega --version" || true
	check_contains "SHIP-0$n" "$h runs the commit under test" \
		"$E2E_COMMIT" "$E2E_OUT" "Makefile" "bodega --version"
done

# A version string can be stamped on a tree missing half its commands. The
# command list is the second, independent read of the same question.
E2E_HOST=server
e2e_on server "bodega --help" || true
help_out="$E2E_OUT"
missing=""
for want in acl apt audit build discover doctor identity init pkg policy profile repair reset serve shell show status token; do
	case "$help_out" in
	*"  $want "*) ;;
	*) missing="$missing $want" ;;
	esac
done
check_eq SHIP-07 "the installed binary registers every top-level command" \
	"" "$missing" "cmd/bodega/main.go:173" "bodega --help"

# ---- names -----------------------------------------------------------------
#
# The guests resolve through 8.8.8.8 and 1.1.1.1 and cannot see the internal
# zone, so guest-to-guest traffic by name needs /etc/hosts. The addresses come
# from this workstation's resolver at run time rather than from a constant: a
# hardcoded address in the repo is wrong the first time DHCP disagrees.

for h in server client; do
	E2E_HOST="$h"
	sed_inplace="sed -i"
	[ "$(e2e_goos "$h")" = freebsd ] && sed_inplace="sed -i ''"
	e2e_on "$h" "sudo $sed_inplace '/# bodega-e2e\$/d' /etc/hosts && \
		printf '%s %s # bodega-e2e\n%s %s # bodega-e2e\n' \
		'$E2E_SERVER_ADDR' '$E2E_SERVER_HOST' \
		'$E2E_CLIENT_ADDR' '$E2E_CLIENT_HOST' | sudo tee -a /etc/hosts >/dev/null" || true
done

# The FreeBSD guests reach the server by name too, and suite 46 does so before
# 47 and 49 write their own entry. A guest carrying a line from an earlier run
# hid that order; a fresh one fails 46's fetch as an unresolvable host. BSD sed
# takes the in-place suffix as a separate argument.
#
# Only this server's line is replaced. Several host maps name the same two
# FreeBSD guests, and deleting every tagged line took another running pass's
# server out of /etc/hosts in the middle of its suite.
for h in freebsd freebsd-server; do
	E2E_HOST="$h"
	e2e_on "$h" "sudo sed -i '' '/ $E2E_SERVER_HOST # bodega-e2e\$/d' /etc/hosts && \
		printf '%s %s # bodega-e2e\n' '$E2E_SERVER_ADDR' '$E2E_SERVER_HOST' | sudo tee -a /etc/hosts >/dev/null" || true
done

E2E_HOST=client
e2e_on client "getent hosts $E2E_SERVER_HOST | awk '{print \$1; exit}'" || true
check_eq SHIP-08 "the client resolves the server by name" \
	"$E2E_SERVER_ADDR" "$E2E_OUT" "test/e2e/README.md" "getent hosts $E2E_SERVER_HOST"

# ---- listener --------------------------------------------------------------

# A FreeBSD server runs under docs/bodega.rc, which reads its account and log
# file from rc.conf. Its start returns once daemon(8) has forked, before the
# listener binds, so status alone says the supervisor is up and not that the
# server answers; the wait there polls loopback too.
E2E_HOST=server
if [ "$srv_os" = freebsd ]; then
	e2e_on server "sysrc -n bodega_user" || true
	svc_restart="service bodega restart"
	svc_ready="sudo service bodega status >/dev/null && curl -fsS -o /dev/null --max-time 2 http://127.0.0.1:8080/healthz"
	svc_unit="docs/bodega.rc"
else
	e2e_on server "systemctl show bodega -p User --value" || true
	svc_restart="systemctl restart bodega"
	svc_ready="systemctl is-active --quiet bodega"
	svc_unit="docs/bodega.service"
fi
[ -n "$E2E_OUT" ] && E2E_SERVICE_USER="$E2E_OUT"

e2e_on server "sudo cp -p /etc/bodega/config.json /etc/bodega/config.json.e2e-orig" || true
e2e_on server "sudo cat /etc/bodega/config.json" || true
printf '%s\n' "$E2E_OUT" >"$E2E_ARTIFACT_DIR/server-config.orig.json"

# Bound to every interface rather than to the guest's address: the address is a
# DHCP lease, and a listener pinned to one that changes fails at start with
# "cannot assign requested address" on a host that looks fine.
e2e_on server "sudo jq '.listen_addr = \"0.0.0.0:8080\"
	| .allow_plaintext = true
	| .public_url = \"http://$E2E_SERVER_HOST:8080\"' \
	/etc/bodega/config.json > /tmp/cfg.e2e && \
	sudo install -o root -g $E2E_SERVICE_USER -m 0640 /tmp/cfg.e2e /etc/bodega/config.json" || true
check_eq SHIP-09 "the server config takes a reachable listen address" 0 "$E2E_RC" \
	"internal/config/config.go" "jq .listen_addr=0.0.0.0:8080" "$E2E_RC"

if [ "$srv_os" = freebsd ]; then
	e2e_on server "sysrc -n bodega_logfile" || true
	svc_log="${E2E_OUT:-/var/log/bodega.log}"
	svc_tail="sudo tail -n 300 $svc_log"
	svc_last="sudo tail -n 20 $svc_log"
else
	svc_log="journalctl -u bodega"
	svc_tail="sudo journalctl -u bodega --no-pager -n 300"
	svc_last="sudo journalctl -u bodega -n 20 --no-pager"
fi

e2e_on server "sudo $svc_restart" || true
if e2e_wait_for server 30 "$svc_ready"; then
	e2e_record SHIP-10 PASS "the service comes back active" active active "$svc_restart" 0 "$svc_unit"
else
	e2e_on server "$svc_last" || true
	e2e_record SHIP-10 FAIL "the service comes back active" active "not active in 30s" "$svc_restart" 1 "$svc_unit"
fi

E2E_BASE_URL="http://$E2E_SERVER_HOST:8080"
export E2E_BASE_URL

E2E_HOST=client
e2e_status client "$E2E_BASE_URL/healthz" || true
check_eq SHIP-11 "the client reaches the server over the network" "200" "$E2E_OUT" \
	"internal/server/server.go:748" "curl $E2E_BASE_URL/healthz"

# ---- the stanza the operator is told to copy -------------------------------
#
# docs/usage.md tells the reader to paste what the banner prints, so the banner
# is a client configuration rather than a log line, and it is read back from the
# journal of the restart above. A codename mirrored from upstream serves whatever
# that archive publishes: a stanza naming only main installs everything up to the
# first package outside it, and "apt-get install redis-server" then 404s at the
# pool after apt update reported success.

# Read once and grouped locally by e2e_apt_mirror_groups, which follows
# mirroredStanzas: one stanza per distinct component set, so Ubuntu and Debian
# codenames mirrored together are two stanzas rather than one.
#
# A mirrored codename whose signing key the first upstream read decides is
# withheld from the startup banner, which bodega prints whole again once that
# read publishes. Wait for it, so the last banner is the complete one.
E2E_HOST=server
e2e_wait_for_health server 300 || true
e2e_on server "sudo jq -c '.apt_upstreams // {}' /etc/bodega/config.json" || true
mirrored_upstreams="${E2E_OUT:-}"
mirrored_n="$(printf '%s' "$mirrored_upstreams" | jq -r 'length' 2>/dev/null || true)"
mirrored_groups="$(e2e_apt_mirror_groups "$mirrored_upstreams" 2>/dev/null || true)"
# The last banner in the window, not the first: the journal or log holds every
# restart this guest has ever done, and an assertion over all of them measures
# history.
e2e_on server "$svc_tail | awk '/bodega.sources/{buf=\"\"} {buf=buf \$0 \"\\n\"} END{printf \"%s\", buf}'" || true
banner="$E2E_OUT"

if [ "${mirrored_n:-0}" -lt 2 ]; then
	e2e_skip SHIP-APT-01 "the banner collapses the mirrored codenames onto one stanza" \
		"this guest mirrors fewer than two codenames, so there is nothing to collapse" "internal/server/apt.go:1692"
	e2e_skip SHIP-APT-02 "the mirrored stanza names the components its codename serves" \
		"this guest mirrors no codename" "internal/aptsources/aptsources.go:189"
else
	want_suites="" missing_suites="" want_comps="" wrong_comps=""
	while IFS=$'\t' read -r group_suites group_comps; do
		[ -n "$group_suites" ] || continue
		want_suites="${want_suites:+$want_suites | }Suites: $group_suites"
		want_comps="${want_comps:+$want_comps | }Components: $group_comps under Suites: $group_suites"
		if ! got_comps="$(e2e_apt_stanza_components "$banner" "$group_suites")"; then
			missing_suites="${missing_suites:-Suites: $group_suites}"
			wrong_comps="${wrong_comps:-Suites: $group_suites (no such stanza)}"
		elif comps_wrong="$(e2e_apt_components_wrong "$group_suites" "$group_comps" "$got_comps")"; then
			wrong_comps="${wrong_comps:-$comps_wrong}"
		fi
	done <<<"$mirrored_groups"
	apt01_ref="internal/server/apt.go:1847; one Suites: line per component set, as mirroredStanzas prints; four codenames printed as four stanzas is four sources entries where apt wants one"
	apt02_ref="internal/aptsources/aptsources.go:189; each stanza names its own codenames' components, against Components: main which drops universe and multiverse"
	if [ -z "$missing_suites" ]; then
		e2e_record SHIP-APT-01 PASS "the banner collapses the mirrored codenames onto one stanza" \
			"contains: $want_suites" "$(e2e_excerpt "$banner")" "$svc_log | the last startup banner" 0 "$apt01_ref"
	else
		e2e_record SHIP-APT-01 FAIL "the banner collapses the mirrored codenames onto one stanza" \
			"contains: $missing_suites" "$(e2e_excerpt "$banner")" "$svc_log | the last startup banner" 0 "$apt01_ref"
	fi
	if [ -z "$wrong_comps" ]; then
		e2e_record SHIP-APT-02 PASS "the mirrored stanza names the components its codename serves" \
			"$want_comps" "$(e2e_excerpt "$banner")" "$svc_log | the last startup banner" 0 "$apt02_ref"
	else
		e2e_record SHIP-APT-02 FAIL "the mirrored stanza names the components its codename serves" \
			"$wrong_comps" "$(e2e_excerpt "$banner")" "$svc_log | the last startup banner" 0 "$apt02_ref"
	fi
	unset want_suites missing_suites want_comps wrong_comps comps_wrong group_suites group_comps got_comps apt01_ref apt02_ref
fi
unset mirrored_upstreams mirrored_n mirrored_groups banner

# ---- ownership -------------------------------------------------------------
#
# Every bodega command run as root leaves config.json and audit.db owned by
# root, and the service does not start on either. The unit's header calls for
# an ownership pass after any such command; this suite just ran several.

E2E_HOST=server
stat_user="stat -c '%U'" stat_group="stat -c '%G'" root_owner="root:root" stat_cmd="stat -c %U:%G"
if [ "$srv_os" = freebsd ]; then
	stat_user="stat -f '%Su'" stat_group="stat -f '%Sg'" root_owner="root:wheel" stat_cmd="stat -f %Su:%Sg"
fi
e2e_on server "sudo chown -R $E2E_SERVICE_USER /var/log/bodega /var/lib/bodega 2>/dev/null; \
	$stat_user /etc/bodega/config.json" || true
check_ne SHIP-12 "the config is not left owned by root alone" "$root_owner" "$E2E_OUT:$(
	e2e_on server "$stat_group /etc/bodega/config.json" >/dev/null 2>&1
	printf '%s' "$E2E_OUT"
)" "$svc_unit" "$stat_cmd /etc/bodega/config.json"

# ---- the type list ---------------------------------------------------------
#
# The stale binary served seven types here with cargo missing. manifest.AllTypes
# is the canonical list and the API is one of the surfaces B48 found had drifted
# from it.

E2E_HOST=client
e2e_curl client "$E2E_BASE_URL/api/v1/packages" || true
api_types="$E2E_OUT"
for t in apt git pypi binary gomod helm npm cargo freebsd; do
	check_contains "SHIP-13-$t" "the package API lists $t" "\"$t\"" "$api_types" \
		"internal/manifest/types.go:43" "curl $E2E_BASE_URL/api/v1/packages"
done

unset h n want missing help_out api_types t BIN h_bin srv_arch cli_arch srv_os cli_os ship_targets \
	root_group sed_inplace svc_restart svc_ready svc_unit svc_log svc_tail svc_last stat_user stat_group root_owner stat_cmd
