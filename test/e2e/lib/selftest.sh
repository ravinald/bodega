#!/usr/bin/env bash
# shellcheck source-path=SCRIPTDIR
#
# Tests the harness itself, with no guest reachable. `make check` runs this, so
# a broken verdict path fails the merge gate rather than silently turning every
# check in a real run into a PASS.
#
# It does not use assert.sh to check assert.sh: a bug that makes every verdict
# PASS would make such a suite pass too. The assertions here are hand-rolled.

set -euo pipefail

E2E_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=assert.sh
. "$E2E_DIR/lib/assert.sh"
# shellcheck source=remote.sh
. "$E2E_DIR/lib/remote.sh"
# shellcheck source=report.sh
. "$E2E_DIR/lib/report.sh"
# shellcheck source=bodega.sh
. "$E2E_DIR/lib/bodega.sh"

fails=0
cases=0

t_ok() {
	cases=$((cases + 1))
	if [ "$2" = "$3" ]; then
		printf 'ok   %s\n' "$1"
	else
		printf 'FAIL %s\n       want: %s\n       got:  %s\n' "$1" "$2" "$3"
		fails=$((fails + 1))
	fi
}

work="$(mktemp -d "${TMPDIR:-/tmp}/e2e-selftest.XXXXXX")"
trap 'rm -rf "$work"' EXIT

E2E_FINDINGS="$work/findings.jsonl"
E2E_KNOWN_FILE="$work/known.tsv"
E2E_LOG_DIR=""
E2E_SUITE="selftest"
E2E_HOST="local"
E2E_COMMIT="deadbee"
: >"$E2E_FINDINGS"
: >"$E2E_KNOWN_FILE"

# verdict_of <check-id> — the verdict recorded for that id.
verdict_of() { jq -r --arg id "$1" 'select(.id==$id) | .verdict' "$E2E_FINDINGS" | tail -1; }
field_of() { jq -rs --arg id "$1" --arg f "$2" 'map(select(.id==$id)) | last | .[$f]' "$E2E_FINDINGS"; }

# ---- verdict branches ------------------------------------------------------

check_eq SELF-01 "equal values pass" abc abc
t_ok "check_eq match -> PASS" PASS "$(verdict_of SELF-01)"

check_eq SELF-02 "different values fail" abc xyz
t_ok "check_eq mismatch -> FAIL" FAIL "$(verdict_of SELF-02)"

check_ne SELF-03 "unwanted absent" 404 200
t_ok "check_ne differs -> PASS" PASS "$(verdict_of SELF-03)"

check_ne SELF-04 "unwanted present" 404 404
t_ok "check_ne equal -> FAIL" FAIL "$(verdict_of SELF-04)"

check_contains SELF-05 "needle present" "cargo" "apt git cargo npm"
t_ok "check_contains hit -> PASS" PASS "$(verdict_of SELF-05)"

check_contains SELF-06 "needle absent" "cargo" "apt git npm"
t_ok "check_contains miss -> FAIL" FAIL "$(verdict_of SELF-06)"

check_lacks SELF-07 "forbidden absent" "secret" "nothing to see"
t_ok "check_lacks miss -> PASS" PASS "$(verdict_of SELF-07)"

check_lacks SELF-08 "forbidden present" "secret" "the secret token"
t_ok "check_lacks hit -> FAIL" FAIL "$(verdict_of SELF-08)"

check_matches SELF-09 "regex matches" '^bodega v?[0-9]' "bodega v0.1.0"
t_ok "check_matches hit -> PASS" PASS "$(verdict_of SELF-09)"

check_matches SELF-10 "regex misses" '^bodega v?[0-9]' "bodega dev"
t_ok "check_matches miss -> FAIL" FAIL "$(verdict_of SELF-10)"

e2e_skip SELF-11 "skipped by design" "helm not installed"
t_ok "e2e_skip -> SKIP" SKIP "$(verdict_of SELF-11)"

e2e_block SELF-12 "blocked by a prior failure" "SHIP-03 failed"
t_ok "e2e_block -> BLOCKED" BLOCKED "$(verdict_of SELF-12)"

# ---- known-issue mapping ---------------------------------------------------

printf '%s\t%s\t%s\n' SELF-20 319 "npm version-manifest route" >>"$E2E_KNOWN_FILE"
printf '%s\t%s\t%s\n' SELF-21 320 "tests read host paths" >>"$E2E_KNOWN_FILE"

check_eq SELF-20 "a mapped failure is expected" want got
t_ok "mapped FAIL -> XFAIL" XFAIL "$(verdict_of SELF-20)"
t_ok "XFAIL carries the issue number" 319 "$(field_of SELF-20 issue)"

check_eq SELF-21 "a mapped pass means it was fixed" same same
t_ok "mapped PASS -> XPASS" XPASS "$(verdict_of SELF-21)"

# A backlog id rather than a tracker number: tonumber on "B12" failed the jq
# that writes the record, so the check vanished from findings.jsonl instead of
# reading XFAIL.
printf '%s\t%s\t%s\n' SELF-24 B12 "filed as a backlog item" >>"$E2E_KNOWN_FILE"
check_eq SELF-24 "a failure mapped to a backlog item is expected" want got
t_ok "item-mapped FAIL -> XFAIL" XFAIL "$(verdict_of SELF-24)"
t_ok "XFAIL carries the item id" B12 "$(field_of SELF-24 issue)"

check_eq SELF-22 "an unmapped pass stays a pass" same same
t_ok "unmapped PASS -> PASS" PASS "$(verdict_of SELF-22)"
t_ok "unmapped check has a null issue" null "$(field_of SELF-22 issue)"

# A comment line in the TSV must not match an id.
printf '#%s\t%s\n' SELF-23 999 >>"$E2E_KNOWN_FILE"
check_eq SELF-23 "a commented mapping does not apply" a b
t_ok "commented mapping ignored" FAIL "$(verdict_of SELF-23)"

# ---- record integrity ------------------------------------------------------

nasty=$'line one\nline "two" \\ backslash\ttab\n$(whoami) `id`'
check_contains SELF-30 "output with quotes and newlines survives" "line one" "$nasty"
t_ok "hostile output stays valid JSON" PASS "$(verdict_of SELF-30)"
t_ok "hostile output round-trips" "$nasty" "$(field_of SELF-30 actual)"

t_ok "every record is one valid JSON object" ok \
	"$(jq -e -s 'all(type=="object")' "$E2E_FINDINGS" >/dev/null && echo ok || echo broken)"

long="$(head -c 3000 </dev/zero | tr '\0' 'x')"
check_contains SELF-31 "long output is excerpted" "x" "$long"
t_ok "excerpt is truncated" truncated \
	"$([ "${#long}" -gt "$(printf '%s' "$(field_of SELF-31 actual)" | wc -c | tr -d ' ')" ] && echo truncated || echo whole)"

t_ok "commit is stamped on every record" deadbee "$(field_of SELF-01 commit)"

# ---- guards ----------------------------------------------------------------

set +e
e2e_record SELF-40 NONSENSE "bogus verdict" "" "" "" 0 "" 2>/dev/null
rc=$?
set -e
t_ok "an unknown verdict is refused" 2 "$rc"

E2E_SERVER_HOST="server.example.com"
E2E_CLIENT_HOST="client.example.com"
t_ok "server alias resolves" "server.example.com" "$(e2e_host_for server)"
t_ok "client alias resolves" "client.example.com" "$(e2e_host_for client)"

set +e
e2e_host_for prod >/dev/null 2>&1
rc=$?
set -e
t_ok "an unknown alias is refused" 2 "$rc"

set +e
e2e_host_for bodega.example.com >/dev/null 2>&1
rc=$?
set -e
t_ok "a hostname is not an alias" 2 "$rc"

E2E_FREEBSD_HOST="freebsd.example.com"
E2E_FREEBSD_SERVER_HOST="freebsd-server.example.com"
t_ok "freebsd alias resolves E2E_FREEBSD_HOST" "freebsd.example.com" "$(e2e_host_for freebsd)"
t_ok "freebsd-server alias resolves its own variable" "freebsd-server.example.com" "$(e2e_host_for freebsd-server)"

# freebsd-client was the FreeBSD client's alias before freebsd replaced it. A
# suite still naming it must fail closed, not reach whatever it used to mean.
set +e
e2e_host_for freebsd-client >/dev/null 2>&1
rc=$?
set -e
t_ok "the retired freebsd-client alias is refused" 2 "$rc"

# run.sh's guards, driven end to end. ssh and every resolver are stubbed to
# leave a mark, so a guard that lets the run reach a host shows up as a mark
# rather than as whatever that host happens to answer.
mkdir -p "$work/bin"
for tool in ssh scp dig host getent dscacheutil; do
	printf '#!/bin/sh\ntouch "%s/contacted"\nexit 1\n' "$work" >"$work/bin/$tool"
	chmod +x "$work/bin/$tool"
done

# run_guard <expected-substring> [VAR=value ...] — runs run.sh --dry-run with
# only the named hosts configured and echoes "<rc>|<matched>|<contacted>".
run_guard() {
	local want="$1" out rc
	shift
	rm -f "$work/contacted"
	set +e
	out="$(env -u E2E_SERVER_HOST -u E2E_CLIENT_HOST -u E2E_FREEBSD_HOST \
		-u E2E_FREEBSD_SERVER_HOST -u E2E_FREEBSD_CLIENT_HOST -u E2E_ALLOWED_HOSTS \
		-u E2E_LIB_REMOTE -u E2E_LIB_ASSERT -u E2E_LIB_REPORT \
		E2E_HOSTS_ENV=/dev/null PATH="$work/bin:$PATH" "$@" \
		bash "$E2E_DIR/run.sh" --dry-run 2>&1)"
	rc=$?
	set -e
	printf '%s|%s|%s' "$rc" \
		"$(case "$out" in *"$want"*) echo matched ;; *) echo "missing: $out" ;; esac)" \
		"$([ -e "$work/contacted" ] && echo contacted || echo untouched)"
}

three=(E2E_SERVER_HOST=s.example E2E_CLIENT_HOST=c.example E2E_FREEBSD_SERVER_HOST=fs.example)
t_ok "an unset E2E_FREEBSD_HOST refuses by name before contact" "3|matched|untouched" \
	"$(run_guard "E2E_FREEBSD_HOST is unset" "${three[@]}" \
		E2E_ALLOWED_HOSTS="s.example c.example fs.example")"
t_ok "the retired variable name is refused with the rename" "3|matched|untouched" \
	"$(run_guard "the freebsd-client alias is now freebsd" "${three[@]}" \
		E2E_FREEBSD_CLIENT_HOST=f.example E2E_ALLOWED_HOSTS="s.example c.example fs.example f.example")"
t_ok "an unlisted freebsd host is refused before contact" "3|matched|untouched" \
	"$(run_guard "refusing to run: prod.example is not a dev guest" "${three[@]}" \
		E2E_FREEBSD_HOST=prod.example E2E_ALLOWED_HOSTS="s.example c.example fs.example f.example")"

# A dry run walks every suite to its last check and changes nothing on this
# workstation. Suite 48 once deleted its build output and then blocked on the
# missing file, so its plan stopped before the guest was touched and still
# exited 0. It runs from a copy under a scratch repo root, so the results it
# writes and the binary it must leave alone are both inside $work.
dry_root="$work/dry-repo"
mkdir -p "$dry_root/test" "$dry_root/dist" "$work/drybin"
(cd "$E2E_DIR" && tar --exclude ./results --exclude ./hosts.env -cf - .) |
	(mkdir -p "$dry_root/test/e2e" && cd "$dry_root/test/e2e" && tar -xf -)
printf 'an earlier build\n' >"$dry_root/dist/storage-freebsd-arm64.test"
chmod +x "$dry_root/dist/storage-freebsd-arm64.test"
printf '#!/bin/sh\necho deadbee\n' >"$work/drybin/git"
# run.sh's exit trap closes each host's control socket with `ssh -O exit`,
# which reaches a local socket and never a guest.
# shellcheck disable=SC2016  # $a expands in the stub, not here
printf '#!/bin/sh\nfor a; do [ "$a" = -O ] && exit 1; done\ntouch "%s/contacted"\nexit 1\n' \
	"$work" >"$work/drybin/ssh"
# Preflight resolves each name on this workstation even in a dry run. A lookup
# is not contact with a guest, so here it fails quietly instead of marking.
for tool in dig host getent dscacheutil; do
	printf '#!/bin/sh\nexit 1\n' >"$work/drybin/$tool"
	chmod +x "$work/drybin/$tool"
done
chmod +x "$work/drybin/git" "$work/drybin/ssh"
rm -f "$work/contacted"
set +e
env -u E2E_LIB_REMOTE -u E2E_LIB_ASSERT -u E2E_LIB_REPORT -u E2E_FREEBSD_CLIENT_HOST \
	E2E_HOSTS_ENV=/dev/null PATH="$work/drybin:$work/bin:$PATH" \
	E2E_SERVER_HOST=s.example E2E_CLIENT_HOST=c.example \
	E2E_FREEBSD_HOST=f.example E2E_FREEBSD_SERVER_HOST=fs.example \
	E2E_ALLOWED_HOSTS="s.example c.example f.example fs.example" \
	bash "$dry_root/test/e2e/run.sh" --dry-run --suite 48- >/dev/null 2>&1
dry_rc=$?
set -e
dry_dir="$(find "$dry_root/test/e2e/results" -mindepth 1 -maxdepth 1 -type d | head -1)"
dry_plan="$(cat "$dry_dir/dry-run-plan.txt" 2>/dev/null || true)"
dry_ids="$(jq -r 'select(.suite=="48-freebsd-server") | .id' "$dry_dir/findings.jsonl" 2>/dev/null || true)"
t_ok "a dry run of suite 48 exits 0" 0 "$dry_rc"
# A dry run records a block as DRY, so the id is what shows the suite stopped.
t_ok "a dry run of suite 48 blocks nothing" none \
	"$(printf '%s\n' "$dry_ids" | awk '/^FSRV-BLOCK-/ {b = b $0 " "} END {print (b ? b : "none")}')"
t_ok "a dry run of suite 48 reaches all 32 cells" 32 \
	"$(printf '%s\n' "$dry_ids" | awk '/^FSRV-(ZFS|UFS)-(USER|ROOT)-0[1-8]$/' | wc -l | tr -d ' ')"
t_ok "a dry run of suite 48 reaches its last check" yes \
	"$(printf '%s\n' "$dry_ids" | awk '$0 == "FSRV-05" {f = 1} END {print (f ? "yes" : "no")}')"
for want in 'local: rm -f' 'local: env GOOS=freebsd' 'mdconfig -a -t swap' \
	'storage.test -test.run' 'pw useradd' 'pw userdel' 'umount'; do
	t_ok "the suite 48 plan lists $want" yes \
		"$(case "$dry_plan" in *"$want"*) echo yes ;; *) echo no ;; esac)"
done
t_ok "a dry run leaves an existing build output alone" 'an earlier build' \
	"$(cat "$dry_root/dist/storage-freebsd-arm64.test" 2>/dev/null || echo deleted)"
t_ok "a dry run contacts no guest" untouched \
	"$([ -e "$work/contacted" ] && echo contacted || echo untouched)"

# Runs started together from one checkout each get a run directory of their
# own, so neither run's findings or report counts the other's checks.
dry_pair() {
	env -u E2E_LIB_REMOTE -u E2E_LIB_ASSERT -u E2E_LIB_REPORT -u E2E_FREEBSD_CLIENT_HOST \
		E2E_HOSTS_ENV=/dev/null PATH="$work/drybin:$work/bin:$PATH" \
		E2E_SERVER_HOST=s.example E2E_CLIENT_HOST=c.example \
		E2E_FREEBSD_HOST=f.example E2E_FREEBSD_SERVER_HOST=fs.example \
		E2E_ALLOWED_HOSTS="s.example c.example f.example fs.example" \
		bash "$dry_root/test/e2e/run.sh" --dry-run --no-ship --suite 00- >"$work/pair-$1.out" 2>&1
}
set +e
dry_pair a &
pair_a=$!
dry_pair b &
pair_b=$!
wait "$pair_a"
pair_a_rc=$?
wait "$pair_b"
pair_b_rc=$?
set -e
pair_report() { awk '$1 == "report:" {print $2}' "$work/pair-$1.out"; }
pair_own() {
	local mine theirs
	mine="$(dirname "$(pair_report "$1")")/findings.jsonl"
	theirs="$(dirname "$(pair_report "$2")")/findings.jsonl"
	if [ -s "$mine" ] && [ -z "$(jq -r .id "$mine" | sort | uniq -d)" ] &&
		[ "$(wc -l <"$mine")" = "$(wc -l <"$theirs")" ]; then
		echo own
	else
		echo "mixed: $(jq -r .id "$mine" 2>/dev/null | tr '\n' ' ')"
	fi
}
t_ok "two concurrent dry runs both exit 0" "0 0" "$pair_a_rc $pair_b_rc"
t_ok "two concurrent dry runs write different reports" differ \
	"$(
		a="$(pair_report a)" b="$(pair_report b)"
		[ -n "$a" ] && [ "$a" != "$b" ] && echo differ || echo "same: $a"
	)"
t_ok "the first concurrent run's findings are its own" own "$(pair_own a b)"
t_ok "the second concurrent run's findings are its own" own "$(pair_own b a)"

# Suite 48 names its scratch dataset from `zfs list` of the storage root's
# parent. The command runs here in a real shell, with sudo and zfs stubbed and
# zfs refusing a path that does not exist the way the guest's does, so a lookup
# ordered before the mkdir fails here as it did there.
# shellcheck source=freebsd.sh
. "$E2E_DIR/lib/freebsd.sh"
mkdir -p "$work/zfsbin"
printf '#!/bin/sh\nexec "$@"\n' >"$work/zfsbin/sudo"
# shellcheck disable=SC2016  # expands in the stub, not here
printf '#!/bin/sh\nfor a; do p="$a"; done\n[ -d "$p" ] || { echo "cannot open '"'"'$p'"'"'" >&2; exit 1; }\nprintf "%%s\\n" "${ZFS_STUB_OUT-zroot/var/tmp}"\n' \
	>"$work/zfsbin/zfs"
chmod +x "$work/zfsbin/sudo" "$work/zfsbin/zfs"
# zfs_of <path> [ZFS_STUB_OUT] echoes "<rc>|<dataset or error>".
zfs_of() {
	(
		# shellcheck disable=SC2329  # invoked by e2e_freebsd_zfs_dataset_of
		e2e_on() {
			shift
			set +e
			E2E_OUT="$(PATH="$work/zfsbin:$PATH" sh -c "$*" 2>"$work/zfs.err")"
			E2E_RC=$?
			set -e
			E2E_ERR="$(cat "$work/zfs.err")"
			return "$E2E_RC"
		}
		[ "$#" -gt 1 ] && export ZFS_STUB_OUT="$2"
		rc=0
		e2e_freebsd_zfs_dataset_of freebsd-server "$1" || rc=$?
		if [ "$rc" -eq 0 ]; then printf '0|%s' "$E2E_OUT"; else printf '%s|%s' "$rc" "$E2E_ERR"; fi
	)
}
t_ok "a storage root under an absent parent still names its dataset" "0|zroot/var/tmp" \
	"$(zfs_of "$work/absent/nested")"
t_ok "the absent parent exists after the lookup" yes \
	"$([ -d "$work/absent/nested" ] && echo yes || echo no)"
t_ok "an existing parent names its dataset" "0|zroot/var/tmp" "$(zfs_of "$work/absent/nested")"
t_ok "empty zfs output names no dataset" "1|zfs list named no single dataset for $work/e: empty output" \
	"$(zfs_of "$work/e" "")"
t_ok "a leading slash names no dataset" 1 "$(zfs_of "$work/s" "/bodega" | awk -F"|" 'NR == 1 {print $1}')"
t_ok "two lines name no dataset" 1 "$(zfs_of "$work/t" "$(printf 'a\nb')" | awk -F"|" 'NR == 1 {print $1}')"

# Suite 50 clears bodega's caches under a store the login shell cannot read.
# ref_clear_caches runs here from the suite's own text, with the store moved to
# a scratch directory left mode 000 and a sudo stub that opens it only for the
# command it runs. A glob the login shell expands reaches rm as a literal `*`
# and removes nothing, as it did on the guest.
store="$work/clear/bodega"
mkdir -p "$store/cargo/crates/itoa-1.0.11" "$store/pypi/wheels" "$work/clearbin"
touch "$store/pypi/wheels/toml-0.10.2-py2.py3-none-any.whl"
# shellcheck disable=SC2016  # expands in the stub, not here
printf '#!/bin/sh\nchmod 755 "%s"\n"$@"\nrc=$?\nchmod 000 "%s"\nexit "$rc"\n' "$store" "$store" \
	>"$work/clearbin/sudo"
# shellcheck disable=SC2016  # expands in the stub, not here
printf '#!/bin/sh\nprintf "%%s\\n" "$@" >>"%s"\nexec /bin/rm "$@"\n' "$work/clear/rm.args" \
	>"$work/clearbin/rm"
chmod +x "$work/clearbin/sudo" "$work/clearbin/rm"
# clear_caches echoes ref_clear_caches's exit code, run against the scratch store.
clear_caches() {
	(
		# shellcheck disable=SC2329  # invoked by ref_clear_caches
		e2e_on() {
			shift
			PATH="$work/clearbin:$PATH" sh -c "$*"
		}
		eval "$(awk '/^ref_clear_caches\(\) \{/ {f = 1} f {print} f && /^\}/ {exit}' \
			"$E2E_DIR/suites/50-policy.sh" | sed "s|/var/lib/bodega|$store|g")"
		chmod 000 "$store"
		rc=0
		ref_clear_caches || rc=$?
		chmod 755 "$store"
		echo "$rc"
	)
}
chmod 000 "$store"
if ls "$store" >/dev/null 2>&1; then
	# Under root, mode 000 hides nothing from the login shell, so both forms
	# expand the globs and the case cannot fail.
	printf 'skip ref_clear_caches: mode 000 does not hide the store from root\n'
	chmod 755 "$store"
else
	chmod 755 "$store"
	t_ok "ref_clear_caches exits 0" 0 "$(clear_caches)"
	t_ok "ref_clear_caches hands rm no literal glob" none \
		"$(awk '/\*/ {b = b $0 " "} END {print (b ? b : "none")}' "$work/clear/rm.args")"
	t_ok "ref_clear_caches removes the itoa crate and the toml wheel" "absent absent" \
		"$(for p in cargo/crates/itoa-1.0.11 pypi/wheels/toml-0.10.2-py2.py3-none-any.whl; do
			[ -e "$store/$p" ] && echo present || echo absent
		done | tr '\n' ' ' | sed 's/ $//')"
	t_ok "ref_clear_caches exits 0 when nothing matches" 0 "$(clear_caches)"

	# Suite 65's restore clears the filtered pypi wheel inline, so its line is
	# lifted from the suite's text the same way and run against the same store.
	touch "$store/pypi/wheels/iniconfig-2.0.0-py3-none-any.whl"
	: >"$work/clear/rm.args"
	filter_line="$(awk '/e2e_on server .*\/var\/lib\/bodega\/pypi\/wheels\/\$filter_pypi/ {print}' "$E2E_DIR/suites/65-proxy.sh")"
	t_ok "suite 65 has one wheel-clearing line" 1 "$(printf '%s\n' "$filter_line" | awk 'NF {n++} END {print n + 0}')"
	(
		# shellcheck disable=SC2329  # invoked by the eval'd suite line
		e2e_on() {
			shift
			PATH="$work/clearbin:$PATH" sh -c "$*"
		}
		# shellcheck disable=SC2034  # read by the eval'd suite line
		filter_pypi=iniconfig
		chmod 000 "$store"
		eval "$(printf '%s\n' "$filter_line" | sed -e "s|/tmp/e2e-filter-pypi.json|$work/clear/e2e-filter-pypi.json|g" -e "s|/var/lib/bodega|$store|g")"
		chmod 755 "$store"
	)
	t_ok "suite 65 hands rm no literal glob" none \
		"$(awk '/\*/ {b = b $0 " "} END {print (b ? b : "none")}' "$work/clear/rm.args")"
	t_ok "suite 65 removes the filtered iniconfig wheel" absent \
		"$([ -e "$store/pypi/wheels/iniconfig-2.0.0-py3-none-any.whl" ] && echo present || echo absent)"
fi

# ---- suite 47's pkg-configuration helper ----------------------------------
#
# Driven against scratch roots on this host. `state` stays out: its `stat -f`
# is BSD-only, and the Linux CI runner would fail it for reasons of its own.

pkgconf() { FBSD_PKGCONF_ROOT="$1" sh "$E2E_DIR/lib/pkgconf.sh" "${@:2}"; }
# pkgconf_ls <root> — every path under usr/local/etc/pkg, or "absent".
pkgconf_ls() {
	if [ -e "$1/usr/local/etc/pkg" ]; then
		(cd "$1" && find usr/local/etc/pkg | sort | tr '\n' ' ')
	else
		echo absent
	fi
}
repos=usr/local/etc/pkg/repos

pre="$work/pkgconf-present"
mkdir -p "$pre/$repos"
printf 'stanza as found\n' >"$pre/$repos/bodega.conf"
printf 'backup as found\n' >"$pre/$repos/bodega.conf.bodega-20250101T000000Z"
pre_found="$(pkgconf_ls "$pre")"
pkgconf "$pre" save found
printf 'stanza doctor wrote\n' >"$pre/$repos/bodega.conf"
printf 'stanza as found\n' >"$pre/$repos/bodega.conf.bodega-20260101T000000Z"
pkgconf "$pre" restore found
t_ok "pkgconf: a present stanza restores to the listing it was saved with" "$pre_found" "$(pkgconf_ls "$pre")"
t_ok "pkgconf: a backup written after the save is gone" gone \
	"$([ -e "$pre/$repos/bodega.conf.bodega-20260101T000000Z" ] && echo kept || echo gone)"
t_ok "pkgconf: the saved stanza comes back byte for byte" "stanza as found" "$(cat "$pre/$repos/bodega.conf")"
t_ok "pkgconf: a backup that predates the save comes back" "backup as found" \
	"$(cat "$pre/$repos/bodega.conf.bodega-20250101T000000Z")"

abs="$work/pkgconf-absent"
mkdir -p "$abs"
pkgconf "$abs" save found
pkgconf "$abs" seed
pkgconf "$abs" save seeded
abs_seeded="$(pkgconf_ls "$abs")"
printf 'stanza doctor wrote\n' >"$abs/$repos/bodega.conf"
printf 'seeded stanza\n' >"$abs/$repos/bodega.conf.bodega-20260101T000000Z"
pkgconf "$abs" restore seeded
t_ok "pkgconf: the seeded state restores without the backup written after it" "$abs_seeded" "$(pkgconf_ls "$abs")"
t_ok "pkgconf: the seeded listing carries no backup" none \
	"$(case "$abs_seeded" in *bodega.conf.bodega-*) echo present ;; *) echo none ;; esac)"
printf 'stanza doctor wrote\n' >"$abs/$repos/bodega.conf.bodega-20260101T000000Z"
pkgconf "$abs" restore found
t_ok "pkgconf: an absent stanza restores as absence" absent "$(pkgconf_ls "$abs")"
pkgconf "$abs" drop
t_ok "pkgconf: drop removes the saved copies" gone \
	"$([ -e "$abs/var/tmp/bodega-e2e-pkgconf" ] && echo kept || echo gone)"

# ---- osquery shipper -------------------------------------------------------
#
# The served shipper against a stub HTTP server: the server records each
# post's body and answers whatever status the test last wrote. What matters
# is the offset, because a shipper that advanced it on a failed post would
# drop those lines for good with nothing on the host to say so.

ship="$work/ship"
mkdir -p "$ship/posts" "$ship/state"
printf '202\n' >"$ship/status"
cat >"$ship/stub.py" <<'EOF'
import http.server, os, sys
d = sys.argv[1]
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        n = len(os.listdir(os.path.join(d, "posts")))
        with open(os.path.join(d, "posts", "%03d" % n), "wb") as f:
            f.write(body)
        with open(os.path.join(d, "auth"), "w") as f:
            f.write(self.headers.get("Authorization", "") + " " + self.path)
        code = int(open(os.path.join(d, "status")).read())
        self.send_response(code)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")
    def log_message(self, *a):
        pass
s = http.server.HTTPServer(("127.0.0.1", 0), H)
with open(os.path.join(d, "port.tmp"), "w") as f:
    f.write(str(s.server_address[1]))
os.rename(os.path.join(d, "port.tmp"), os.path.join(d, "port"))
s.serve_forever()
EOF
python3 -I "$ship/stub.py" "$ship" &
stub_pid=$!
trap 'kill "$stub_pid" 2>/dev/null || true; rm -rf "$work"' EXIT
for _ in $(seq 1 50); do
	[ -s "$ship/port" ] && break
	sleep 0.1
done
[ -s "$ship/port" ] || {
	echo "FAIL osquery shipper stub server did not start"
	exit 1
}
ship_url="http://127.0.0.1:$(cat "$ship/port")/api/v1/inventory/sources/osq-b"
printf 'bodega_ak_shiptest\n' >"$ship/token"
chmod 600 "$ship/token"
ship_log="$ship/results.log"
ship_state="$ship/state/offset"

ship_run() {
	sh "$E2E_DIR/../../internal/server/osquery_ship.sh" --endpoint "$ship_url" --allow-plaintext \
		--token-file "$ship/token" --log "$ship_log" --state "$ship_state" "$@" >"$ship/out" 2>&1
}
ship_posts() { find "$ship/posts" -type f | wc -l | tr -d ' '; }
ship_last() { cat "$(find "$ship/posts" -type f | sort | tail -1)"; }
ship_offset() { awk '{print $2}' "$ship_state"; }
size_of() { wc -c <"$1" | tr -d ' '; }

printf '{"n":1}\n{"n":2}\n{"n":3' >"$ship_log"
ship_run
t_ok "ship: new complete lines are posted" "$(printf '{"n":1}\n{"n":2}')" "$(ship_last)"
t_ok "ship: the partial line osqueryd is still writing stays behind" 16 "$(ship_offset)"
t_ok "ship: the token goes in a Bearer header to the results route" \
	"Bearer bodega_ak_shiptest /api/v1/inventory/sources/osq-b/results" "$(cat "$ship/auth")"

printf '}\n{"n":4}\n' >>"$ship_log"
ship_run
t_ok "ship: the next run starts at the recorded offset" "$(printf '{"n":3}\n{"n":4}')" "$(ship_last)"
t_ok "ship: the offset reaches the end of the log" "$(size_of "$ship_log")" "$(ship_offset)"

before="$(ship_posts)"
ship_run
t_ok "ship: nothing new posts nothing" "$before" "$(ship_posts)"

printf '500\n' >"$ship/status"
printf '{"n":5}\n' >>"$ship_log"
held="$(ship_offset)"
ship_exit=0
ship_run || ship_exit=$?
t_ok "ship: a failed post exits non-zero" 1 "$ship_exit"
t_ok "ship: a failed post does not advance the offset" "$held" "$(ship_offset)"
printf '202\n' >"$ship/status"
ship_run
t_ok "ship: the retry posts the lines the failure held back" '{"n":5}' "$(ship_last)"

# copytruncate: same inode, shorter file.
: >"$ship_log"
printf '{"r":1}\n' >>"$ship_log"
ship_run
t_ok "ship: a log that shrank is read from its start" '{"r":1}' "$(ship_last)"
t_ok "ship: the offset restarts with it" 8 "$(ship_offset)"

# A rename rotation: a new inode longer than the old offset still restarts.
mv "$ship_log" "$ship_log.1"
printf '{"rot":"aaaaaaaaaaaaaaaa"}\n{"rot":2}\n' >"$ship_log"
ship_run
t_ok "ship: a replaced log is read from its start" "$(printf '{"rot":"aaaaaaaaaaaaaaaa"}\n{"rot":2}')" "$(ship_last)"

printf '{"big":1}\n{"big":2}\n{"big":3}\n' >>"$ship_log"
ship_run --max-bytes 20
t_ok "ship: --max-bytes caps one post at whole lines" "$(printf '{"big":1}\n{"big":2}')" "$(ship_last)"
ship_run --max-bytes 20
t_ok "ship: the rest goes on the next run" '{"big":3}' "$(ship_last)"

chmod 644 "$ship/token"
before="$(ship_posts)"
printf '{"n":6}\n' >>"$ship_log"
ship_exit=0
ship_run || ship_exit=$?
t_ok "ship: a token file others can read is refused" "1 $before" "$ship_exit $(ship_posts)"
chmod 600 "$ship/token"

ship_exit=0
sh "$E2E_DIR/../../internal/server/osquery_ship.sh" --endpoint "${ship_url#http://}" \
	--token-file "$ship/token" --log "$ship_log" --state "$ship_state" >/dev/null 2>&1 || ship_exit=$?
t_ok "ship: an endpoint that is not a URL is refused" 1 "$ship_exit"

# ---- setup.sh's osquery system --------------------------------------------
#
# The served setup script against a stub plan, once per OS. Every host tool
# it drives is a stub on PATH that logs its arguments, so the run touches
# nothing outside $work: the plan's default flags path, the Linux defaults
# file its "from" line names and the secret all sit under $osq/root.

osq="$work/osq"
mkdir -p "$osq/srv/client" "$osq/root"
cat >"$osq/stub.py" <<'EOF'
import functools, http.server, os, sys
d = sys.argv[1]
class H(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass
s = http.server.HTTPServer(("127.0.0.1", 0), functools.partial(H, directory=os.path.join(d, "srv")))
with open(os.path.join(d, "port.tmp"), "w") as f:
    f.write(str(s.server_address[1]))
os.rename(os.path.join(d, "port.tmp"), os.path.join(d, "port"))
s.serve_forever()
EOF
python3 -I "$osq/stub.py" "$osq" &
osq_pid=$!
trap 'kill "$stub_pid" "$osq_pid" 2>/dev/null || true; rm -rf "$work"' EXIT
for _ in $(seq 1 50); do
	[ -s "$osq/port" ] && break
	sleep 0.1
done
[ -s "$osq/port" ] || {
	echo "FAIL setup.sh stub server did not start"
	exit 1
}
osq_url="http://127.0.0.1:$(cat "$osq/port")"
osq_secret=bodega_es_0123456789abcdefselftest

# State lives in a directory per OS so a second run sees what the first did.
# apt-get and pkg install exist only so a call to either shows in $osq/calls.
osq_stubs() {
	local bin="$1" st="$2"
	mkdir -p "$bin" "$st"
	# shellcheck disable=SC2016  # every $ here expands in the stub, not here
	{
		printf '#!/bin/sh\ncase $1 in -u) echo 0 ;; *) echo root ;; esac\n' >"$bin/id"
		printf '#!/bin/sh\necho "chown $*" >>"%s/calls"\n' "$osq" >"$bin/chown"
		printf '#!/bin/sh\necho Linux\n' >"$bin/uname.linux"
		printf '#!/bin/sh\necho FreeBSD\n' >"$bin/uname.freebsd"
		printf '#!/bin/sh\nif [ -e "%s/installed" ]; then printf "install ok installed"; else exit 1; fi\n' "$st" >"$bin/dpkg-query"
		printf '#!/bin/sh\necho "apt-get $*" >>"%s/calls"\n' "$osq" >"$bin/apt-get"
		printf '#!/bin/sh\ncase $1 in\nis-enabled) [ -e "%s/enabled" ] ;;\nis-active) [ -e "%s/active" ] ;;\nenable) echo "systemctl $*" >>"%s/calls"; : >"%s/enabled" ;;\nrestart) echo "systemctl $*" >>"%s/calls"; : >"%s/active" ;;\nesac\n' \
			"$st" "$st" "$osq" "$st" "$osq" "$st" >"$bin/systemctl"
		printf '#!/bin/sh\ncase "$1 $2" in\n"config abi") echo FreeBSD:15:aarch64 ;;\n"info -e") [ -e "%s/installed" ] ;;\n*) echo "pkg $*" >>"%s/calls" ;;\nesac\n' \
			"$st" "$osq" >"$bin/pkg"
		printf '#!/bin/sh\nif [ "$1" = -n ]; then cat "%s/$2" 2>/dev/null || exit 1; exit 0; fi\necho "sysrc $*" >>"%s/calls"\nprintf "%%s" "${1#*=}" >"%s/${1%%%%=*}"\n' \
			"$st" "$osq" "$st" >"$bin/sysrc"
		printf '#!/bin/sh\ncase $2 in\nstatus) [ -e "%s/running" ] ;;\nrestart) echo "service $*" >>"%s/calls"; : >"%s/running" ;;\nesac\n' \
			"$st" "$osq" "$st" >"$bin/service"
	}
	chmod +x "$bin/"*
}

osq_run() {
	local secret="$1" rc=0
	shift
	if [ "$secret" = - ]; then
		env -u BODEGA_OSQUERY_SECRET -u BODEGA_TOKEN PATH="$osq_bin:$PATH" \
			sh "$E2E_DIR/../../internal/server/client_setup.sh" --url "$osq_url" "$@" >"$osq/out" 2>&1 || rc=$?
	else
		env -u BODEGA_TOKEN BODEGA_OSQUERY_SECRET="$secret" PATH="$osq_bin:$PATH" \
			sh "$E2E_DIR/../../internal/server/client_setup.sh" --url "$osq_url" "$@" >"$osq/out" 2>&1 || rc=$?
	fi
	echo "$rc"
}
osq_has() { case "$(cat "$osq/out")" in *"$1"*) echo yes ;; *) echo no ;; esac }
osq_calls() { if [ -e "$osq/calls" ]; then sed "s#$(dirname "$osq_secret_file")/\.bodega-secret\.[A-Za-z0-9]*#SECRET#" "$osq/calls" | tr '\n' ';'; fi; }
osq_exists() { if [ -e "$1" ]; then echo present; else echo absent; fi; }
osq_same() { if cmp -s "$1" "$2"; then echo same; else diff "$1" "$2" | tr '\n' '|'; fi; }

osq_suite() {
	local os="$1" T="setup osquery $1" from defaults="" alt calls_apply
	osq_bin="$osq/bin-$os"
	local st="$osq/state-$os"
	osq_stubs "$osq_bin" "$st"
	cp "$osq_bin/uname.$os" "$osq_bin/uname"
	: >"$osq/calls"
	if [ "$os" = linux ]; then
		osq_flags="$osq/root/linux/etc/osquery/osquery.flags"
		osq_secret_file="$osq/root/linux/etc/osquery/bodega.secret"
		defaults="$osq/root/linux/etc/default/osqueryd"
		from="FLAG_FILE	$defaults"
		alt="$osq/root/linux/opt/osq/custom.flags"
		calls_apply="chown 0:0 SECRET;systemctl enable osqueryd;systemctl restart osqueryd;"
	else
		osq_flags="$osq/root/freebsd/usr/local/etc/osquery/osquery.flags"
		osq_secret_file="$osq/root/freebsd/usr/local/etc/osquery/bodega.secret"
		from="osqueryd_flagfile	sysrc"
		alt="$osq/root/freebsd/usr/local/etc/osq-custom.flags"
		calls_apply="chown 0:0 SECRET;service osqueryd restart;"
		# A host already running osquery has it enabled in rc.conf.
		printf YES >"$st/osqueryd_enable"
	fi
	printf 'from\t%s\nset\ttls_hostname\tbodega.example.com\nset\tenroll_secret_path\t%s\nset\tconfig_plugin\ttls\nset\tconfig_tls_endpoint\t/osq/config\ndefault\thost_identifier\tuuid\ndefault\tlogger_plugin\tfilesystem,tls\ninclude\tlogger_plugin\ttls\nset\tlogger_tls_endpoint\t/osq/log\n' \
		"$from" "$osq_secret_file" >"$osq/srv/client/osquery"
	local sum
	sum="$(sha256sum "$osq/srv/client/osquery" 2>/dev/null || shasum -a 256 "$osq/srv/client/osquery")"
	printf 'web-01\t-\tcidr:127.0.0.1/32\tosquery\tinstall\t%s\t%s/client/osquery?os=%s\t%s\t-\n' \
		"$osq_flags" "$osq_url" "$os" "${sum%% *}" >"$osq/srv/client/plan.txt"
	local fresh="$osq/want-fresh-$os"
	printf -- '--tls_hostname=bodega.example.com\n--enroll_secret_path=%s\n--config_plugin=tls\n--config_tls_endpoint=/osq/config\n--host_identifier=uuid\n--logger_plugin=filesystem,tls\n--logger_tls_endpoint=/osq/log\n' \
		"$osq_secret_file" >"$fresh"

	local install_path="https://osquery.io/downloads"
	# shellcheck disable=SC2016  # the message quotes the command in backticks
	[ "$os" = linux ] || install_path='`pkg install osquery`'
	t_ok "$T: no package, the dry run is refused" "1 yes" \
		"$(osq_run "$osq_secret" --systems osquery --allow-plaintext) $(osq_has "$install_path")"
	t_ok "$T: no package, apply is refused before writing or running anything" "1 yes absent absent " \
		"$(osq_run "$osq_secret" --systems osquery --allow-plaintext --apply) $(osq_has "$install_path") $(osq_exists "$osq_flags") $(osq_exists "$osq_secret_file") $(osq_calls)"
	: >"$st/installed"

	t_ok "$T: the dry run exits 0" 0 "$(osq_run "$osq_secret" --systems osquery --allow-plaintext)"
	t_ok "$T: the dry run shows the new file's diff" "yes yes" \
		"$(osq_has "+--enroll_secret_path=$osq_secret_file") $(osq_has "+--logger_plugin=filesystem,tls")"
	t_ok "$T: the dry run states a secret will be written" yes \
		"$(osq_has "$osq_secret_file: the enroll secret in BODEGA_OSQUERY_SECRET will be written, mode 0600")"
	t_ok "$T: the dry run names the service and no install or rc.conf step" "yes no no" \
		"$(osq_has "service    osquery") $(osq_has "install    osquery") $(osq_has "rc.conf")"
	t_ok "$T: the dry run prints no secret" no "$(osq_has "$osq_secret")"
	t_ok "$T: the dry run writes nothing and runs nothing" "absent absent " \
		"$(osq_exists "$osq_flags") $(osq_exists "$osq_secret_file") $(osq_calls)"

	t_ok "$T: apply exits 0" 0 "$(osq_run "$osq_secret" --systems osquery --allow-plaintext --apply)"
	t_ok "$T: a missing flags file is created with bodega's flags, filesystem,tls and uuid" same \
		"$(osq_same "$fresh" "$osq_flags")"
	t_ok "$T: apply writes the secret byte for byte, mode 0600, unprinted" "$osq_secret $osq_secret_file no" \
		"$(cat "$osq_secret_file" 2>/dev/null) $(find "$osq_secret_file" -type f -perm 600) $(osq_has "$osq_secret")"
	t_ok "$T: apply installs nothing, writes no rc.conf, and restarts" "$calls_apply" "$(osq_calls)"
	t_ok "$T: no temporary secret file is left behind" "" \
		"$(find "$(dirname "$osq_secret_file")" -name '.bodega-secret.*')"

	: >"$osq/calls"
	t_ok "$T: a second run is unchanged" "0 yes yes" \
		"$(osq_run "$osq_secret" --systems osquery --allow-plaintext) $(osq_has "unchanged  osquery    $osq_flags") $(osq_has "Nothing to change")"
	t_ok "$T: a second apply restarts nothing" "0 " \
		"$(osq_run "$osq_secret" --systems osquery --allow-plaintext --apply) $(osq_calls)"

	printf -- '# fleet baseline\n--host_identifier=specified\n--database_path=/var/osquery/osquery.db\n\n--tls_hostname old.example.com\n--logger_plugin=filesystem\n--watchdog_memory_limit=350\n' >"$osq_flags"
	local merged="$osq/want-merged-$os"
	printf -- '# fleet baseline\n--host_identifier=specified\n--database_path=/var/osquery/osquery.db\n\n--tls_hostname=bodega.example.com\n--logger_plugin=filesystem,tls\n--watchdog_memory_limit=350\n--enroll_secret_path=%s\n--config_plugin=tls\n--config_tls_endpoint=/osq/config\n--logger_tls_endpoint=/osq/log\n' \
		"$osq_secret_file" >"$merged"
	t_ok "$T: the dry run diffs the merge against the host's file" "0 yes yes yes" \
		"$(osq_run "$osq_secret" --systems osquery --allow-plaintext) $(osq_has "---tls_hostname old.example.com") $(osq_has "+--tls_hostname=bodega.example.com") $(osq_has "+--logger_plugin=filesystem,tls")"
	t_ok "$T: apply merges an existing file" 0 "$(osq_run "$osq_secret" --systems osquery --allow-plaintext --apply)"
	t_ok "$T: foreign lines, the comment and the identifier kept in order, --flag value replaced, filesystem gains tls" same \
		"$(osq_same "$merged" "$osq_flags")"
	t_ok "$T: the merged file is unchanged on a second run" "0 yes" \
		"$(osq_run "$osq_secret" --systems osquery --allow-plaintext) $(osq_has "Nothing to change")"

	printf -- '--logger_plugin=filesystem,tls\n' >"$osq_flags"
	osq_run "$osq_secret" --systems osquery --allow-plaintext --apply >/dev/null
	t_ok "$T: --logger_plugin=filesystem,tls is left as it was" "--logger_plugin=filesystem,tls 1" \
		"$(sed -n 1p "$osq_flags") $(awk '/logger_plugin=/ {n++} END {print n}' "$osq_flags")"

	rm -f "$osq_flags"
	if [ "$os" = linux ]; then
		mkdir -p "$(dirname "$defaults")"
		printf '# osqueryd defaults\nFLAG_FILE="%s"\nCONFIG_FILE="/etc/osquery/osquery.conf"\n' "$alt" >"$defaults"
	else
		printf '%s' "$alt" >"$st/osqueryd_flagfile"
	fi
	: >"$osq/calls"
	t_ok "$T: the flagfile the host names is the one written" "0 same absent" \
		"$(osq_run "$osq_secret" --systems osquery --allow-plaintext --apply) $(osq_same "$fresh" "$alt") $(osq_exists "$osq_flags")"
	t_ok "$T: writing the named flagfile sets nothing in rc.conf" no \
		"$(case "$(osq_calls)" in *sysrc*) echo yes ;; *) echo no ;; esac)"
}

osq_suite linux

t_ok "setup osquery: plain http without --allow-plaintext is refused" 1 "$(osq_run "$osq_secret" --systems osquery)"
t_ok "setup osquery: the refusal says the enroll secret would cross in clear" yes \
	"$(osq_has "the enroll secret would cross the network in clear")"
: >"$osq/calls"
t_ok "setup osquery: a run naming no systems leaves osquery out" "0 yes " \
	"$(osq_run "$osq_secret" --allow-plaintext --apply) $(osq_has "runs only when named: --systems osquery") $(osq_calls)"
# Everything else in place, the secret gone and none supplied: the missing
# secret is the one thing left to report, not "nothing to change".
rm -f "$osq_secret_file"
t_ok "setup osquery: a lost secret with none supplied is refused, not reported as unchanged" "1 yes no" \
	"$(osq_run - --systems osquery --allow-plaintext --apply) $(osq_has "BODEGA_OSQUERY_SECRET is unset") $(osq_has "Nothing to change")"

osq_suite freebsd

rm -f "$osq/state-freebsd/osqueryd_enable" "$osq/state-freebsd/running"
: >"$osq/calls"
t_ok "setup osquery freebsd: a host with osqueryd disabled gets osqueryd_enable and nothing else in rc.conf" \
	"0 sysrc osqueryd_enable=YES;service osqueryd restart;" \
	"$(osq_run "$osq_secret" --systems osquery --allow-plaintext --apply) $(osq_calls)"

# ---- local suites ----------------------------------------------------------

# Suites kept outside the repository under local/ bring their own cases, and
# a checkout without that directory runs only the cases above.
if [ -f "$E2E_DIR/local/selftest.sh" ]; then
	# shellcheck source=/dev/null
	. "$E2E_DIR/local/selftest.sh"
fi

# ---- counters --------------------------------------------------------------

t_ok "PASS counter agrees with the file" \
	"$(jq -rs '[.[]|select(.verdict=="PASS")]|length' "$E2E_FINDINGS")" "$E2E_N_PASS"
t_ok "FAIL counter agrees with the file" \
	"$(jq -rs '[.[]|select(.verdict=="FAIL")]|length' "$E2E_FINDINGS")" "$E2E_N_FAIL"

# ---- suite selection -------------------------------------------------------

selected() { e2e_suite_selected "$@" && echo run || echo skip; }
t_ok "filter 58, ship yes runs 00-preflight" run "$(selected 00-preflight 58 yes)"
t_ok "filter 58, ship yes runs 10-ship-install" run "$(selected 10-ship-install 58 yes)"
t_ok "filter 58, ship yes runs 58-x" run "$(selected 58-x 58 yes)"
t_ok "filter 58, ship yes skips 45-clients" skip "$(selected 45-clients 58 yes)"
t_ok "filter 58, ship no skips 10-ship-install" skip "$(selected 10-ship-install 58 no)"
t_ok "filter 58, ship no runs 00-preflight" run "$(selected 00-preflight 58 no)"
t_ok "no filter, ship no runs 10-ship-install" run "$(selected 10-ship-install "" no)"
t_ok "no filter runs 45-clients" run "$(selected 45-clients "" yes)"
t_ok "no filter runs 95-destructive" run "$(selected 95-destructive "" no)"

# ---- report ----------------------------------------------------------------

e2e_report "$E2E_FINDINGS" "$work/report.md" selftest-run
t_ok "report renders" yes "$([ -s "$work/report.md" ] && echo yes || echo no)"
t_ok "report names a failing check" yes \
	"$(grep -q 'SELF-02' "$work/report.md" && echo yes || echo no)"
t_ok "report has an XPASS section" yes \
	"$(grep -q 'Fixed (XPASS)' "$work/report.md" && echo yes || echo no)"
t_ok "report has a blocked section" yes \
	"$(grep -q '## Blocked' "$work/report.md" && echo yes || echo no)"
t_ok "a shipped run's report carries no not-shipped line" no \
	"$(grep -q '^not shipped:' "$work/report.md" && echo yes || echo no)"
printf '%s\n' "$E2E_NOT_SHIPPED_NOTE" >"$work/not-shipped"
e2e_report "$E2E_FINDINGS" "$work/report.md" selftest-run
t_ok "a run that did not ship says so in its report" yes \
	"$(grep -qx "$E2E_NOT_SHIPPED_NOTE" "$work/report.md" && echo yes || echo no)"
rm -f "$work/not-shipped"

# commit_row <findings> — every report line from the commit row up to the
# started row, so a commit cell broken across lines comes back as several.
commit_row() {
	e2e_report "$1" "$work/commit/report.md" selftest-run
	sed -n '/^| commit /,/^| started /{/^| started /!p;}' "$work/commit/report.md"
}
mkdir -p "$work/commit"
for n in 1 2 3; do
	jq -cn --arg n "$n" '{id: "C-\($n)", verdict: "PASS", suite: "s", ts: "t\($n)", commit: "deadbee"}'
done >"$work/commit/findings.jsonl"
# shellcheck disable=SC2016  # backticks are the markdown cell, not a substitution
t_ok "report's commit row is one line for three findings" '| commit | `deadbee` |' \
	"$(commit_row "$work/commit/findings.jsonl")"
: >"$work/commit/empty.jsonl"
# shellcheck disable=SC2016  # backticks are the markdown cell, not a substitution
t_ok "report's commit row reads unknown for no findings" '| commit | `unknown` |' \
	"$(commit_row "$work/commit/empty.jsonl")"

E2E_SEVERITY=M
# Captured to a variable rather than piped into grep -q: under `set -o pipefail`
# grep's early exit SIGPIPEs the producer, and the whole substitution reports
# failure for a match. The same shape would misread any suite that pipes a
# command's output into a short-circuiting reader.
dryrun="$(e2e_file_issues "$E2E_FINDINGS" selftest-run --dry-run)"
t_ok "issue filing dry-run names each failure" yes \
	"$(case "$dryrun" in *'would file: [SELF-02]'*) echo yes ;; *) echo no ;; esac)"
t_ok "issue filing dry-run skips mapped failures" yes \
	"$(case "$dryrun" in *SELF-20*) echo no ;; *) echo yes ;; esac)"

# The first line of a capture is taken by parameter expansion, never by a pipe
# into head: once the capture outgrows the pipe buffer, head's early exit
# SIGPIPEs the producer and pipefail turns a correct read into exit 141.
# 97-machine-readable reads the CSV header of an export this size.
big_csv="name,version,sha256"$'\n'"$(head -c 300000 /dev/zero | tr '\0' 'x')"
header_rc=0
header="$(
	set -euo pipefail
	E2E_OUT="$big_csv"
	printf '%s' "${E2E_OUT%%$'\n'*}" | tr ',' '\n' | sort | tr '\n' ' '
)" || header_rc=$?
t_ok "first line of a 300 KB capture: the subshell exits 0" 0 "$header_rc"
t_ok "first line of a 300 KB capture: the header's fields" "name sha256 version " "$header"

# A sed or grep stage between printf and head takes the SIGPIPE when head exits,
# so a filter chain over a capture never ends in an early-exiting reader. These
# cases run the suites' own assignments, extracted from the files, over a
# capture led by a line that does not match, so a read that takes the first
# input line instead of the first match fails too.
big_capture() { awk -v r="$1" 'BEGIN { print "noise"; for (i = 0; i < 20000; i++) print r }'; }
# A child bash rather than a subshell: errexit is ignored on the left of ||,
# and a subshell inherits that, so a 141 from the assignment would pass.
suite_read() {
	local code rc=0 got
	code="$(sed -n "s/^[[:space:]]*\($2=.*\)/\1/p" "$E2E_DIR/suites/$1")"
	# shellcheck disable=SC2016  # expanded by the child shell
	got="$(big_capture "$3" | bash -c 'set -euo pipefail; E2E_OUT="$(cat)"; eval "$1"; printf "%s" "${!2}"' \
		suite_read "$code" "$2")" || rc=$?
	printf '%s %s' "$rc" "$got"
}
fpr40="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
t_ok "40-serve-hosted wheel over a 520 KB index" "0 six.whl" \
	"$(suite_read 40-serve-hosted.sh wheel '<a href="six.whl">six</a>')"
t_ok "45-clients server_fpr over an 820 KB key listing" "0 $fpr40" \
	"$(suite_read 45-clients.sh server_fpr "$fpr40")"
t_ok "80-systemd fpr over an 820 KB key listing" "0 $fpr40" \
	"$(suite_read 80-systemd.sh fpr "$fpr40")"
t_ok "45-clients server_fpr with no fingerprint reads empty" "0 " \
	"$(suite_read 45-clients.sh server_fpr "no key here")"
t_ok "60-access E2E_TOKEN takes the first Token: line" "0 tok-1" \
	"$(suite_read 60-access.sh E2E_TOKEN "Token: tok-1")"

big_banner="Suites: trixie"$'\n'"Components: main"$'\n'"$(big_capture "Suites: trixie")"
stanza_rc=0
stanza="$(
	set -euo pipefail
	e2e_apt_stanza_components "$big_banner" trixie
)" || stanza_rc=$?
t_ok "stanza components over a 300 KB banner" "0 main" "$stanza_rc $stanza"

check_matches SELF-BIG "a match on the first line of a 300 KB value" '^name,' "$big_csv"
t_ok "check_matches over a 300 KB value: PASS" PASS "$(verdict_of SELF-BIG)"
check_matches SELF-EMPTY "an empty value matches no line" '^$' ""
t_ok "check_matches on an empty value -> FAIL" FAIL "$(verdict_of SELF-EMPTY)"
check_matches SELF-NL "a trailing newline adds no empty line" '^$' "x"$'\n'
t_ok "check_matches on a value ending in newline -> FAIL" FAIL "$(verdict_of SELF-NL)"

# ---- mirrored apt stanzas -------------------------------------------------
#
# SHIP-APT-01 and -02 build their expectation from these two helpers, so a
# grouping that disagreed with mirroredStanzas would fail a server serving
# correctly, or pass one that is not.

# stanza_lines <apt_upstreams JSON> — the Suites:/Components: pairs the banner
# should print, one pair per line.
stanza_lines() {
	e2e_apt_mirror_groups "$1" | while IFS=$'\t' read -r suites comps; do
		printf 'Suites: %s / Components: %s\n' "$suites" "$comps"
	done
}
ubuntu='{"resolute-updates":[{"url":"u"}],"resolute":[{"url":"u"}],"resolute-security":[{"url":"u"}],"resolute-backports":[{"url":"u"}]}'
t_ok "mirror groups: four Ubuntu codenames are one stanza" \
	"Suites: resolute resolute-backports resolute-security resolute-updates / Components: main restricted universe multiverse" \
	"$(stanza_lines "$ubuntu")"
debian='{"trixie-updates":[{"url":"d","components":["main","contrib","non-free","non-free-firmware"]}],
	"trixie":[{"url":"d","components":["main","contrib","non-free","non-free-firmware"]}],
	"trixie-security":[{"url":"s","components":["main","contrib","non-free","non-free-firmware"]}]}'
both="$(jq -cn --argjson a "$ubuntu" --argjson b "$debian" '$b + $a')"
t_ok "mirror groups: Ubuntu beside trixie is two stanzas" \
	"Suites: resolute resolute-backports resolute-security resolute-updates / Components: main restricted universe multiverse
Suites: trixie trixie-security trixie-updates / Components: main contrib non-free non-free-firmware" \
	"$(stanza_lines "$both")"
t_ok "mirror groups: an empty component name takes the default" \
	"Suites: noble resolute / Components: main restricted universe multiverse" \
	"$(stanza_lines '{"resolute":[{"url":"u","components":[""]}],"noble":[{"url":"u"}]}')"

# rewritten_group_comment <bodega.sh text> — "set+release" when the comment
# above e2e_apt_mirror_groups says a rewritten group's components compare as a
# set because the banner takes their order from the upstream Release.
rewritten_group_comment() {
	printf '%s\n' "$1" | awk '
		/^#/ { block = block " " substr($0, 2); next }
		/^e2e_apt_mirror_groups\(\)/ { print block; exit }
		{ block = "" }' | tr -s '[:space:]' ' ' |
		awk '/rewrit/ && /as a set/ && /upstream Release/ { print "set+release"; exit }'
}
t_ok "mirror groups: the comment says a rewritten group compares as a set in Release order" \
	"set+release" "$(rewritten_group_comment "$(cat "$E2E_DIR/lib/bodega.sh")")"
t_ok "mirror groups: a comment saying rewritten groups are not modeled is rejected" "" \
	"$(rewritten_group_comment '# Codenames bodega rewrites to drop a hidden version are not modeled: their
# stanza depends on the loaded snapshot, which this config read cannot see.
e2e_apt_mirror_groups() {')"

banner='Oct 24 bodega[1]: bodega.sources
Oct 24 bodega[1]: Suites: resolute resolute-backports resolute-security resolute-updates trixie
Oct 24 bodega[1]: Components: main
Oct 24 bodega[1]: Suites: trixie trixie-security trixie-updates
Oct 24 bodega[1]: Components: main contrib non-free non-free-firmware'
t_ok "stanza components: read under a journal prefix" "main contrib non-free non-free-firmware" \
	"$(e2e_apt_stanza_components "$banner" "trixie trixie-security trixie-updates")"
t_ok "stanza components: a Suites: line naming one more codename is not this stanza" 1 \
	"$(e2e_apt_stanza_components "$banner" "resolute resolute-backports resolute-security resolute-updates" >/dev/null && echo 0 || echo 1)"

# SHIP-APT-02 compares components as a set: a group bodega rewrites prints
# them in the upstream Release's order, which for Debian is not the config's.
debian_comps="main contrib non-free non-free-firmware"
# Each case asserts the helper's own exit status, so a missing helper (127)
# fails rather than reading as "unequal".
t_ok "stanza components: the same set in Release order compares equal" 0 \
	"$(
		e2e_apt_components_equal "main contrib non-free-firmware non-free" "$debian_comps"
		echo $?
	)"
t_ok "stanza components: a missing component compares unequal" 1 \
	"$(
		e2e_apt_components_equal "main contrib non-free" "$debian_comps"
		echo $?
	)"
t_ok "stanza components: an extra component compares unequal" 1 \
	"$(
		e2e_apt_components_equal "$debian_comps main-extra" "$debian_comps"
		echo $?
	)"
t_ok "stanza components: a reordered set is not a SHIP-APT-02 failure" "1:" \
	"$(
		out="$(e2e_apt_components_wrong "trixie" "$debian_comps" "non-free-firmware main non-free contrib")"
		printf '%s:%s' "$?" "$out"
	)"
t_ok "stanza components: the failure prints both lists as given" \
	"Components: $debian_comps under Suites: trixie (got: non-free-firmware main contrib)" \
	"$(e2e_apt_components_wrong "trixie" "$debian_comps" "non-free-firmware main contrib")"
t_ok "stanza components: an empty stanza prints none" \
	"Components: $debian_comps under Suites: trixie (got: none)" \
	"$(e2e_apt_components_wrong "trixie" "$debian_comps" "")"
unset debian_comps

# B213's review reproducer: the block above, run with both helpers removed,
# must report no case passing.
t_ok "stanza components: no case passes with the helpers absent" 0 \
	"$(
		cd "$E2E_DIR/../.." && bash >/dev/null 2>&1 <<'SH'
set -euo pipefail
. test/e2e/lib/bodega.sh
unset -f e2e_apt_components_equal e2e_apt_components_wrong
unexpected=0
t_ok() {
  case "$1" in
    'stanza components: a missing component compares unequal'|'stanza components: an extra component compares unequal'|'stanza components: a reordered set is not a SHIP-APT-02 failure')
      if [ "$2" = "$3" ]; then
        printf 'FAIL: %s passes with both helpers absent\n' "$1"
        unexpected=$((unexpected + 1))
      fi
      ;;
  esac
}
eval "$(sed -n '/^debian_comps=/,/^unset debian_comps/p' test/e2e/lib/selftest.sh)"
[ "$unexpected" -eq 0 ]
SH
		echo $?
	)"

# ---- suite 85's -race bound -----------------------------------------------
#
# The suite is sourced with every guest call stubbed, so what is asserted is the
# command it would send: go's -timeout and the ssh bound around it, or a block.

# gated_race <value|-> — "<ssh bound> <go -timeout>" per race run, or
# "BLOCK <id>" per block, space-separated. "-" leaves the override unset.
gated_race() {
	(
		# shellcheck disable=SC2329  # invoked by the sourced suite
		e2e_on() {
			E2E_RC=0
			case "$*" in
			*'test -race'*)
				printf '%s %s\n' "$E2E_SSH_TIMEOUT" "$(printf '%s\n' "$*" | sed -n 's/.*-timeout \([^ ]*\).*/\1/p')"
				;;
			esac
		}
		# shellcheck disable=SC2329
		e2e_local() { E2E_RC=0; }
		# shellcheck disable=SC2329
		e2e_put() { :; }
		# shellcheck disable=SC2329
		check_eq() { :; }
		# shellcheck disable=SC2329
		e2e_skip() { printf 'SKIP %s\n' "$1" >>"$work/gated.blocks"; }
		# shellcheck disable=SC2329
		e2e_block() {
			printf 'BLOCK %s\n' "$1" >>"$work/gated.blocks"
			printf '%s\n' "$3" >"$work/gated.reason"
		}
		: >"$work/gated.blocks"
		# shellcheck disable=SC2030  # each helper sets the override in its own subshell
		if [ "$1" = - ]; then unset E2E_GATED_RACE_TIMEOUT; else export E2E_GATED_RACE_TIMEOUT="$1"; fi
		E2E_SERVER_UP=yes REPO_ROOT="$work"
		# shellcheck source=../suites/85-gated.sh
		. "$E2E_DIR/suites/85-gated.sh"
		cat "$work/gated.blocks"
	) | tr '\n' ' ' | sed 's/ $//'
}
t_ok "suite 85: unset override runs both -race calls at 60m inside 4200s" "4200 60m 4200 60m" "$(gated_race -)"
t_ok "suite 85: 45m runs both -race calls inside 3300s" "3300 45m 3300 45m" "$(gated_race 45m)"
t_ok "suite 85: 1440m is the ceiling and runs" "87000 1440m 87000 1440m" "$(gated_race 1440m)"
t_ok "suite 85: elsewhere skips GAT-06 and GAT-07 and runs no -race call" "SKIP GAT-06 SKIP GAT-07" "$(gated_race elsewhere)"
for v in '' 0m 1441m 10000m 153722867280912930m 060m 1h 60 '60m;x' ' 60m'; do
	t_ok "suite 85: override <$v> blocks GAT-06 and GAT-07 and runs no -race call" \
		"BLOCK GAT-06 BLOCK GAT-07" "$(gated_race "$v")"
	t_ok "suite 85: the block for <$v> names the variable and its value" yes \
		"$(grep -qF "E2E_GATED_RACE_TIMEOUT=\"$v\"" "$work/gated.reason" && echo yes || echo no)"
done

# Every go test the suite sends carries its own -timeout at least 5m inside the
# ssh bound it runs under, so go's panic, which names the stuck test, lands
# before ssh's cut, which prints nothing. The walk covers whatever the suite
# emits rather than a list of ids, so a call added later with no bound fails.
gated_go_bounds() {
	(
		# shellcheck disable=SC2329  # invoked by the sourced suite
		e2e_on() {
			E2E_RC=0
			case "$*" in
			*'go test '*) printf '%s|%s\n' "${E2E_SSH_TIMEOUT:-300}" "$*" ;;
			esac
		}
		# shellcheck disable=SC2329
		e2e_local() { E2E_RC=0; }
		# shellcheck disable=SC2329
		e2e_put() { :; }
		# shellcheck disable=SC2329
		check_eq() { :; }
		# shellcheck disable=SC2329
		e2e_skip() { :; }
		# shellcheck disable=SC2329
		e2e_block() { :; }
		# shellcheck disable=SC2031  # each helper sets the override in its own subshell
		if [ "$1" = - ]; then unset E2E_GATED_RACE_TIMEOUT; else export E2E_GATED_RACE_TIMEOUT="$1"; fi
		E2E_SERVER_UP=yes REPO_ROOT="$work"
		# shellcheck source=../suites/85-gated.sh
		. "$E2E_DIR/suites/85-gated.sh"
	)
}
go_bound_violations() {
	awk -F'|' '{
		cmd = substr($0, length($1) + 2)
		if (!match(cmd, /-timeout[= ][0-9]+[hms]( |$)/)) { print "no parseable -timeout: " cmd; next }
		v = substr(cmd, RSTART + 9, RLENGTH - 9); sub(/ $/, "", v)
		n = substr(v, 1, length(v) - 1); u = substr(v, length(v))
		s = n * (u == "h" ? 3600 : u == "m" ? 60 : 1)
		if (s + 300 > $1 + 0) print "-timeout " v " is not 5m inside ssh bound " $1 ": " cmd
	}'
}
for v in - 45m 1440m; do
	bounds="$(gated_go_bounds "$v")"
	t_ok "suite 85 <$v>: every go test call carries -timeout 5m inside its ssh bound" "" \
		"$(printf '%s\n' "$bounds" | go_bound_violations)"
	t_ok "suite 85 <$v>: the walk saw all seven go test calls" 7 \
		"$(printf '%s\n' "$bounds" | awk 'NF { n++ } END { print n + 0 }')"
done
t_ok "go test bound check: a call with no -timeout is reported" 1 \
	"$(printf '900|/usr/local/go/bin/go test -count=1 ./internal/tui/\n' | go_bound_violations | awk 'END { print NR }')"
t_ok "go test bound check: a -timeout under 5m inside its bound is reported" 1 \
	"$(printf '1800|go test -timeout 26m ./x/\n' | go_bound_violations | awk 'END { print NR }')"
t_ok "go test bound check: -timeout=10m at 900s passes" "" \
	"$(printf '900|go test -timeout=10m ./x/\n' | go_bound_violations)"

# ---- restart readiness -----------------------------------------------------

# The server answers /healthz before it has read its mirrored apt upstreams.
# wait_of <healthz-after> <ready-after> <budget> [restart] runs the wait
# against a curl stub whose /healthz fails for the first <healthz-after> calls
# and whose status reports mirror_rewrites_ready false for the first
# <ready-after>, and echoes the return code and the calls each answered.
mkdir -p "$work/waitbin"
printf '#!/bin/sh
exit 0
' >"$work/waitbin/sudo"
cat >"$work/waitbin/curl" <<'STUB'
#!/bin/sh
case "$*" in
*/healthz*)
	n=$(($(cat "$WAIT_STATE/h" 2>/dev/null || echo 0) + 1)); echo "$n" >"$WAIT_STATE/h"
	[ "$n" -gt "$HEALTH_AFTER" ] ;;
*/api/v1/status*)
	n=$(($(cat "$WAIT_STATE/r" 2>/dev/null || echo 0) + 1)); echo "$n" >"$WAIT_STATE/r"
	ready=false; [ "$n" -gt "$READY_AFTER" ] && ready=true
	printf '{\n  "apt": {\n    "mirror_rewrites_ready": %s\n  }\n}\n' "$ready" ;;
esac
STUB
chmod +x "$work/waitbin/sudo" "$work/waitbin/curl"
wait_of() {
	(
		state="$(mktemp -d "$work/wait.XXXXXX")"
		export WAIT_STATE="$state" HEALTH_AFTER="$1" READY_AFTER="$2"
		# shellcheck disable=SC2329  # invoked by the functions under test
		e2e_on() {
			shift
			PATH="$work/waitbin:$PATH" sh -c "$*"
		}
		# The wait's budget runs on SECONDS, so the stub spends it instead
		# of the wall clock. Unset first: bash's SECONDS keeps counting real
		# time until it is, so a poll that crossed a wall-clock second would
		# change the counts these cases assert.
		unset SECONDS
		SECONDS=0
		# shellcheck disable=SC2329  # invoked by the functions under test
		sleep() { SECONDS=$((SECONDS + $1)); }
		rc=0
		if [ "${4:-}" = restart ]; then
			e2e_restart server "$3" || rc=$?
		else
			e2e_wait_for_health server "$3" || rc=$?
		fi
		printf '%s|%s|%s' "$rc" "$(cat "$state/h" 2>/dev/null || echo 0)" "$(cat "$state/r" 2>/dev/null || echo 0)"
	)
}
t_ok "wait: healthy and ready at once returns 0" "0|1|1" "$(wait_of 0 0 5)"
t_ok "wait: keeps polling status after /healthz answers until ready" "0|3|4" "$(wait_of 2 3 30)"
t_ok "wait: ready never reported fails inside the budget" "1|1|10" "$(wait_of 0 1000 10)"
t_ok "wait: /healthz never answering fails without a status poll" "1|10|0" "$(wait_of 1000 0 10)"
t_ok "restart: waits for mirror_rewrites_ready too" "0|1|3" "$(wait_of 0 2 30 restart)"
t_ok "restart: shares one budget between the two polls" "1|3|8" "$(wait_of 2 1000 10 restart)"
t_ok "restart: the default budget outlasts a two-minute rewrite" "0|1|151" "$(wait_of 0 150 "" restart)"
t_ok "wait: the default budget outlasts a two-minute rewrite" "0|1|151" "$(wait_of 0 150 "")"
t_ok "wait and restart: a ready answer after the deadline times out" 0 \
	"$(cd "$E2E_DIR/../.." && bash test/e2e/lib/readiness-budget_test.sh >/dev/null 2>&1 && echo 0 || echo 1)"
t_ok "wait and restart: one slow ssh attempt cannot outlast the budget" 0 \
	"$(cd "$E2E_DIR/../.." && bash test/e2e/lib/ssh-budget_test.sh >/dev/null 2>&1 && echo 0 || echo 1)"

# ---- verdict ---------------------------------------------------------------

printf '\n%d case(s), %d failure(s)\n' "$cases" "$fails"
[ "$fails" -eq 0 ]
