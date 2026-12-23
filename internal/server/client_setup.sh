#!/bin/sh
# bodega client setup. Served at GET /client/setup.sh.
#
# Applies the plan GET /client/plan.txt returns for this host. The script is
# the same bytes for every host and decides nothing itself: which files, where
# they go and what they hold all come from the plan, and every file is checked
# against the plan's SHA-256 before anything on this host changes. Compare
# this file's SHA-256 with client_setup_sha256 in /api/v1/status before
# running it.
#
# Needs only sh, curl or fetch(1), sha256sum or sha256(1), awk, diff and cmp.
# The osquery system also asks dpkg-query or pkg(8) whether osquery is
# installed, and runs systemctl or sysrc(8) and service(8).

set -eu
umask 022

prog=bodega-setup

usage() {
	cat <<'EOF'
usage: sh setup.sh --url <bodega base URL> [--apply] [--systems a,b] [--codename <suite>] [--allow-plaintext]

  --url <base>        where bodega answers, e.g. https://bodega.internal
                      (or set BODEGA_URL)
  --apply             back up each file that differs, then write it.
                      Without it the script prints a diff and writes nothing.
  --systems a,b       only these systems; the plan lists the rest
  --codename <suite>  the apt suite this host reads, in place of
                      VERSION_CODENAME from /etc/os-release
                      (or set BODEGA_CODENAME). A suite several archives
                      mirror is {archive}/{suite}, e.g. ubuntu/noble
  --allow-plaintext   permit an http:// URL. Without TLS the plan and the
                      files could be rewritten in transit, digests included.

A host identified by a token reads it from BODEGA_TOKEN, so the token never
appears in a process listing. A host bound by address needs none.

The osquery system runs only when --systems names it, on a host where osquery
is already installed. It merges bodega's flags into the flagfile osqueryd
reads, keeping every other line, writes the enroll secret from
BODEGA_OSQUERY_SECRET to a file only root can read, and enables and restarts
osqueryd. Mint the secret on the server with
`bodega osquery secret create <instance> <identity>`.

The oci system is left to `bodega doctor --configure oci`, which keeps the
container runtimes this host runs and merges daemon.json and config.toml.
EOF
}

die() {
	printf '%s: %s\n' "$prog" "$*" >&2
	exit 1
}

base=${BODEGA_URL:-}
token=${BODEGA_TOKEN:-}
# Kept in this shell only: nothing this script runs inherits it.
osq_secret=${BODEGA_OSQUERY_SECRET:-}
unset BODEGA_OSQUERY_SECRET
apply=no
plaintext=no
systems=
codename_set=${BODEGA_CODENAME:-}

while [ $# -gt 0 ]; do
	case $1 in
	--url)
		[ $# -ge 2 ] || die "--url needs a value, e.g. --url https://bodega.internal"
		base=$2
		shift
		;;
	--url=*) base=${1#--url=} ;;
	--systems)
		[ $# -ge 2 ] || die "--systems needs a comma-separated list, e.g. --systems pypi,npm"
		systems=$2
		shift
		;;
	--systems=*) systems=${1#--systems=} ;;
	--codename)
		[ $# -ge 2 ] || die "--codename needs a value, e.g. --codename noble"
		codename_set=$2
		shift
		;;
	--codename=*) codename_set=${1#--codename=} ;;
	--apply) apply=yes ;;
	--allow-plaintext) plaintext=yes ;;
	-h | --help)
		usage
		exit 0
		;;
	*) die "unknown argument: $1. Run with --help for the options" ;;
	esac
	shift
done

[ -n "$base" ] || die "no bodega URL. Pass --url https://bodega.internal, or set BODEGA_URL"
base=${base%/}

case $token in
*[!A-Za-z0-9_.-]*) die "BODEGA_TOKEN holds characters no bodega token has; check what was pasted into it" ;;
esac
# A suite name, or the spellings the server takes for a suite several archives
# mirror: {archive}/{suite}, and /{suite} for the default archive's.
codename_ok() {
	case $1 in
	*/*/*) return 1 ;;
	/*) set -- "${1#/}" ;;
	*/*)
		case ${1%%/*} in
		'' | [!A-Za-z]* | *[!A-Za-z0-9_-]*) return 1 ;;
		esac
		set -- "${1#*/}"
		;;
	esac
	case $1 in
	'' | *[!a-z0-9.+-]*) return 1 ;;
	esac
}
[ -z "$codename_set" ] || codename_ok "$codename_set" || die "codename $codename_set is not an apt suite name, which is lowercase letters, digits, '.', '+' and '-' ([a-z0-9.+-]), optionally after an archive name and '/' as the server spells a suite several archives mirror; pass the suite as the server lists it, e.g. --codename noble or --codename ubuntu/noble"
case $osq_secret in
*[!A-Za-z0-9_.-]*) die "BODEGA_OSQUERY_SECRET holds characters no bodega enroll secret has; check what was pasted into it" ;;
esac

# The same rule `bodega serve` applies: plain http only when asked for, and a
# token never over it unless asked for.
case $base in
https://*) ;;
http://*)
	if [ "$plaintext" != yes ]; then
		case ",$systems," in
		*,osquery,*)
			die "refusing osquery over plain http to $base: the flags file names the server osqueryd hands its enroll secret to, and anything on the path could rewrite it, so the enroll secret would cross the network in clear to whoever did. Use https, or pass --allow-plaintext on a link you trust"
			;;
		esac
		if [ -n "$token" ]; then
			die "refusing to send BODEGA_TOKEN to $base over plain http: anything on the path can read it. Use https, or pass --allow-plaintext on a link you trust"
		fi
		die "refusing plain http to $base: the plan and its files could be rewritten in transit, digests included. Use https, or pass --allow-plaintext on a link you trust"
	fi
	;;
*) die "$base is not an http:// or https:// URL. Pass --url https://bodega.internal" ;;
esac

# ---- what this host is -----------------------------------------------------
#
# The server cannot see these, so the host states them. lsb_release is absent
# from minimal images; /etc/os-release is not.

os=$(uname -s | tr '[:upper:]' '[:lower:]')
os_release=/etc/os-release
abi=
codename=
os_id=
os_version_id=

# os_release_value KEY: KEY's value in $os_release, unquoted, or nothing when
# it is unset or is not an os-release value (the server's own rule). bodega
# doctor sends the same.
os_release_value() {
	v=$(sed -n "s/^$1=//p" "$os_release" | tr -d "\"'" | sed -n 1p)
	case $v in
	'' | [!a-z0-9]* | *[!a-z0-9._-]*) return 0 ;;
	esac
	[ "${#v}" -gt 64 ] || printf '%s' "$v"
}

case $os in
linux)
	if [ -r "$os_release" ]; then
		# ID picks this host's distribution archive when its codename is
		# mirrored in several, and ID with VERSION_ID the files that depend on
		# the release. Sent as a pair, as doctor sends them.
		os_id=$(os_release_value ID)
		os_version_id=$(os_release_value VERSION_ID)
		if [ -z "$os_id" ] || [ -z "$os_version_id" ]; then
			os_id='' os_version_id=''
		fi
	fi
	if [ -n "$codename_set" ]; then
		codename=$codename_set
	elif [ -r "$os_release" ]; then
		codename=$(sed -n 's/^VERSION_CODENAME=//p' "$os_release" | tr -d "\"'" | sed -n 1p)
		case $codename in
		*[!a-z0-9.+-]*)
			printf '%s: ignoring VERSION_CODENAME=%s from /etc/os-release, which is not an apt suite name\n' "$prog" "$codename" >&2
			codename=
			;;
		esac
	fi
	;;
freebsd)
	# stdin closed: on a host where pkg is not bootstrapped yet, the stub asks
	# whether to install it and would otherwise wait for an answer.
	abi=$(pkg config abi </dev/null 2>/dev/null || true)
	case $abi in
	'' | *[!A-Za-z0-9:._-]*)
		printf '%s: pkg config abi gave no ABI, so the plan cannot name a pkg repository for this host\n' "$prog" >&2
		abi=
		;;
	esac
	;;
*) die "this host runs $(uname -s), and this script configures linux and freebsd. On macOS, run: bodega doctor --configure <systems> --url <base>" ;;
esac

query="os=$os"
[ "$(id -u)" != 0 ] || query="$query&root=1"
[ -z "$abi" ] || query="$query&abi=$abi"
[ -z "$codename" ] || query="$query&codename=$(printf '%s' "$codename" | sed 's/+/%2B/g')"
[ -z "$os_id" ] || query="$query&os_id=$os_id&os_version_id=$os_version_id"

# ---- tools -----------------------------------------------------------------

if command -v curl >/dev/null 2>&1; then
	fetcher=curl
elif command -v fetch >/dev/null 2>&1; then
	fetcher=fetch
else
	die "neither curl nor fetch is on PATH. Install curl; FreeBSD has fetch(1) in its base system"
fi
if command -v sha256sum >/dev/null 2>&1; then
	sha256_of() { sha256sum <"$1" | cut -d ' ' -f 1; }
elif command -v sha256 >/dev/null 2>&1; then
	sha256_of() { sha256 -q "$1"; }
else
	die "neither sha256sum nor sha256 is on PATH, so no file could be checked against the plan"
fi
for t in diff cmp; do
	command -v "$t" >/dev/null 2>&1 || die "$t is not on PATH; it ships in the base system of every host bodega configures"
done

work=$(mktemp -d "${TMPDIR:-/tmp}/bodega-setup.XXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM

# get <url> <file>. Every URL passes the plain-http rule, not only the base:
# the plan's URLs carry the server's public_url, which can differ from --url.
get() {
	case $1 in
	https://*) ;;
	http://*)
		[ "$plaintext" = yes ] ||
			die "the plan names $1, which is plain http, and --allow-plaintext is not set. Set public_url on the server to https, or pass --allow-plaintext on a link you trust"
		;;
	*) die "the plan names $1, which is not an http or https URL; refusing to fetch it" ;;
	esac
	if [ "$fetcher" = curl ]; then
		# The header goes in on stdin as curl configuration, so the token is
		# never an argument ps can show.
		if ! code=$(
			if [ -n "$token" ]; then printf 'header = "Authorization: Bearer %s"\n' "$token"; fi |
				curl --silent --show-error --proto =http,https --max-time 120 \
					--config - --output "$2" --write-out '%{http_code}' "$1"
		); then
			die "could not reach $1. Check that $base answers from this host"
		fi
		if [ "$code" != 200 ]; then
			printf '%s: GET %s answered %s:\n' "$prog" "$1" "$code" >&2
			sed -n '1,20s/^/  /p' "$2" >&2
			exit 1
		fi
	elif [ -n "$token" ]; then
		HTTP_AUTH="basic:*:bodega:$token" fetch -q -A -o "$2" "$1" ||
			die "GET $1 failed; fetch printed why above. Re-run with curl installed to see the server's own explanation"
	else
		fetch -q -A -o "$2" "$1" ||
			die "GET $1 failed; fetch printed why above. Re-run with curl installed to see the server's own explanation"
	fi
}

# dec reverses plan.txt's field encoding: "-" is empty, anything else is
# printf %b escapes.
dec() {
	if [ "$1" = - ]; then
		printf ''
	else
		printf '%b' "$1"
	fi
}

# keep <system> <existing> <planned> <out> writes planned to out with the credential
# `bodega doctor --write-credentials` placed in existing carried over, on the
# two files it shares with the plan: npm's fenced block or bare
# //host/npm/:_authToken= line, and helm's repository item named bodega when
# it carries a password. Without this the plan's whole-file write erases the
# token and npm and helm go on working unattributed. The result is what that
# writer would make of the planned file, so the two converge in either order.
# internal/clientconf KeepCredential is the same rule, held to it by a test.
keep() {
	case $1 in
	npm | helm) ;;
	maven)
		case $2 in
		*/.m2/settings.xml) mvn_merge "$2" "$3" "$4" ;;
		*) cat "$3" >"$4" ;;
		esac
		return
		;;
	*)
		cat "$3" >"$4"
		return
		;;
	esac
	if [ ! -s "$2" ]; then
		cat "$3" >"$4"
		return
	fi
	rc=0
	awk -v sys="$1" '
	function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
	function isbegin(s) { return index(trim(s), "# BEGIN bodega credential") == 1 }
	function isend(s) { return index(trim(s), "# END bodega credential") == 1 }
	function indent(s) { match(s, /^ */); return RLENGTH }
	function field(s) { s = trim(s); sub(/^-/, "", s); return trim(s) }
	# itemend(a, n, i): the index past the sequence item opening at a[i], or i.
	function itemend(a, n, i,    e, d) {
		if (substr(trim(a[i]), 1, 1) != "-") return i
		d = indent(a[i])
		for (e = i + 1; e <= n && trim(a[e]) != "" && indent(a[e]) > d; e++) ;
		return e
	}
	function named(a, i, e,    k, v) {
		for (k = i; k < e; k++) {
			v = field(a[k])
			if (index(v, "name:") == 1) {
				v = trim(substr(v, 6)); gsub(/^["\047]|["\047]$/, "", v)
				return v == "bodega"
			}
		}
		return 0
	}
	function haspw(a, i, e,    k) {
		for (k = i; k < e; k++) if (index(field(a[k]), "password:") == 1) return 1
		return 0
	}
	FILENAME == ARGV[1] { old[++n] = $0; next }
	{ plan[++m] = $0 }
	END {
		kc = 0
		if (sys == "npm") {
			for (i = 1; i <= n; i++) {
				if (isbegin(old[i])) {
					for (j = i + 1; j <= n && !isend(old[j]); j++) ;
					if (j <= n) { for (k = i; k <= j; k++) kept[++kc] = old[k]; i = j; continue }
				}
				if (trim(old[i]) ~ /^\/\/[^ \t]+\/npm\/:_authToken=/) kept[++kc] = old[i]
			}
			for (i = 1; i <= m; i++) out[++oc] = plan[i]
		} else {
			for (i = 1; i <= n; ) {
				e = itemend(old, n, i)
				if (e == i) { i++; continue }
				if (named(old, i, e) && haspw(old, i, e)) {
					s = i; t = e - 1
					if (i > 1 && e <= n && isbegin(old[i - 1]) && isend(old[e])) { s = i - 1; t = e }
					for (k = s; k <= t; k++) kept[++kc] = old[k]
					break
				}
				i = e
			}
			for (i = 1; i <= m; ) {
				e = itemend(plan, m, i)
				if (e == i) { out[++oc] = plan[i]; i++; continue }
				if (!named(plan, i, e)) for (k = i; k < e; k++) out[++oc] = plan[k]
				i = e
			}
		}
		if (kc == 0) exit 3
		for (i = 1; i <= oc; i++) print out[i]
		for (i = 1; i <= kc; i++) print kept[i]
	}' "$2" "$3" >"$4" || rc=$?
	case $rc in
	0) ;;
	3) cat "$3" >"$4" ;;
	*) die "could not read $2 to carry its credential over; nothing was written" ;;
	esac
}

# mvn_merge <existing> <planned> <out> writes existing with its <mirrors>
# element replaced by the planned file's, or that element added before
# </settings> when existing has none, keeping every other byte. The tags are
# found with <!-- --> comments masked out, so the commented examples Maven's
# own settings.xml ships with are not taken for the live element. An empty
# file, an unclosed <mirrors>, or one with neither <mirrors> nor </settings>
# gets the planned file. internal/clientconf MergeMavenSettings is the same
# rule, held to it by a test.
mvn_merge() {
	rc=0
	awk '
	function spaces(n,    r) { r = ""; while (n-- > 0) r = r " "; return r }
	function mask(s,    out, i, j, n, rest) {
		out = ""
		while ((i = index(s, "<!--")) > 0) {
			out = out substr(s, 1, i - 1)
			rest = substr(s, i)
			j = index(substr(rest, 5), "-->")
			n = j > 0 ? j + 6 : length(rest)
			out = out spaces(n)
			s = substr(rest, n + 1)
		}
		return out s
	}
	function lastindex(s, t,    i, p) {
		p = 0
		while ((i = index(substr(s, p + 1), t)) > 0) p += i
		return p
	}
	FILENAME == ARGV[1] { old = (no++ ? old "\n" : "") $0; next }
	{ plan = (np++ ? plan "\n" : "") $0 }
	END {
		if (old ~ /^[ \t\r\n]*$/) exit 3
		pi = index(plan, "<mirrors>")
		if (!pi) exit 3
		pj = index(substr(plan, pi), "</mirrors>")
		if (!pj) exit 3
		block = substr(plan, pi, pj + 9)
		m = mask(old)
		i = index(m, "<mirrors>")
		j = index(m, "<mirrors/>")
		if (i) {
			k = index(substr(m, i), "</mirrors>")
			if (!k) exit 3
			out = substr(old, 1, i - 1) block substr(old, i + k + 9)
		} else if (j) {
			out = substr(old, 1, j - 1) block substr(old, j + 10)
		} else {
			k = lastindex(m, "</settings>")
			if (!k) exit 3
			out = substr(old, 1, k - 1) "  " block "\n" substr(old, k)
		}
		print out
	}' "$1" "$2" >"$3" || rc=$?
	case $rc in
	0) ;;
	3) cat "$2" >"$3" ;;
	*) die "could not read $1 to merge bodega's mirror into it; nothing was written" ;;
	esac
}

# osq_merge <existing> <plan> <out> writes the existing flags file with the
# plan's flags merged in. The plan's lines are "<rule>\t<name>\t<value>": a
# set flag replaces every line setting it and is appended when none does; a
# default is appended only when no line sets it; an include adds its value,
# last, to the comma-separated list a line already holds. Every other line,
# comments and blank lines included, is kept as it was and where it was.
# osqueryd reads both --name=value and --name value, so both are matched;
# a line bodega rewrites is written in the first form.
osq_merge() {
	awk -F "$tab" '
	function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
	FILENAME == ARGV[1] {
		if ($1 == "set" || $1 == "default" || $1 == "include") {
			order[++m] = $2
			if ($1 == "include") inc[$2] = inc[$2] ? inc[$2] "," $3 : $3
			else { rule[$2] = $1; val[$2] = $3 }
		}
		next
	}
	{
		s = trim($0); name = ""
		if (substr(s, 1, 2) == "--" && match(substr(s, 3), /^[A-Za-z0-9_]+/)) {
			name = substr(s, 3, RLENGTH); rest = substr(s, 3 + RLENGTH)
			if (rest != "" && rest !~ /^[= \t]/) name = ""
		}
		if (name == "" || !(name in rule || name in inc)) { print; next }
		seen[name] = 1
		if ((name in rule) && rule[name] == "set") { print "--" name "=" val[name]; next }
		if (!(name in inc)) { print; next }
		v = rest; sub(/^=/, "", v); v = trim(v)
		n = split(inc[name], add, ","); changed = 0
		for (i = 1; i <= n; i++) {
			k = split(v, have, ","); found = 0
			for (j = 1; j <= k; j++) if (trim(have[j]) == add[i]) found = 1
			if (!found) { v = v == "" ? add[i] : v "," add[i]; changed = 1 }
		}
		if (changed) print "--" name "=" v
		else print
	}
	END {
		for (i = 1; i <= m; i++) {
			name = order[i]
			if (seen[name] || !(name in rule)) continue
			print "--" name "=" val[name]
			seen[name] = 1
		}
	}' "$2" "$1" >"$3" || die "could not read $1 to merge bodega's osquery flags into it; nothing was written"
}

# osq_flagfile <plan> <default> prints the flagfile osqueryd reads: the one
# the host's package configuration names, else the plan's default. The plan's
# "from" line says where to look: a variable in a shell-syntax file, as the
# deb's /etc/default/osqueryd sets FLAG_FILE, or "sysrc" for rc.conf.
osq_flagfile() {
	from_var=$(awk -F "$tab" '$1 == "from" {print $2; exit}' "$1")
	from_src=$(awk -F "$tab" '$1 == "from" {print $3; exit}' "$1")
	case $from_var in
	'' | *[!A-Za-z0-9_]*) die "the osquery plan names no variable for where osqueryd's flagfile is set; fetch the script again from $base/client/setup.sh. Nothing was written" ;;
	esac
	found=
	case $from_src in
	sysrc) found=$(sysrc -n "$from_var" 2>/dev/null || true) ;;
	/*)
		if [ -r "$from_src" ]; then
			found=$(awk -v n="$from_var" '
			{ sub(/^[ \t]*(export[ \t]+)?/, "") }
			index($0, n "=") == 1 {
				v = substr($0, length(n) + 2)
				if (v ~ /^"/) { v = substr(v, 2); sub(/".*$/, "", v) }
				else if (v ~ /^\047/) { v = substr(v, 2); sub(/\047.*$/, "", v) }
				else sub(/[ \t#].*$/, "", v)
			}
			END { print v }' "$from_src")
		fi
		;;
	*) die "the osquery plan says the flagfile is named in $from_src, which this script does not know how to read; fetch the script again from $base/client/setup.sh. Nothing was written" ;;
	esac
	if [ -z "$found" ]; then
		printf '%s\n' "$2"
		return
	fi
	case $found in
	*[!A-Za-z0-9/._-]* | [!/]*) die "$from_var in $from_src names $found as osqueryd's flagfile, which is not an absolute path this script will write. Nothing was written" ;;
	esac
	printf '%s\n' "$found"
}

# composer_home prints the directory Composer reads its global config.json
# from, as Composer 2's Factory::getHomeDir resolves it and as
# internal/clientconf ComposerHome does for doctor: COMPOSER_HOME when set;
# otherwise the first of ${XDG_CONFIG_HOME:-~/.config}/composer and
# ~/.composer that is a directory, where the XDG one is a candidate only when
# some XDG_ variable is set or /etc/xdg exists; else the first candidate.
# Writing the XDG directory beside an existing ~/.composer moves Composer's
# home there, and its auth.json and globally required tools drop out of view
# with no error.
composer_home() {
	if [ -n "${COMPOSER_HOME:-}" ]; then
		printf '%s\n' "$COMPOSER_HOME"
		return
	fi
	set -- "${HOME%/}/.composer"
	if awk 'BEGIN { for (k in ENVIRON) if (k ~ /^XDG_/) exit 0; exit 1 }' || [ -d /etc/xdg ]; then
		set -- "${XDG_CONFIG_HOME:-${HOME%/}/.config}/composer" "$@"
	fi
	for d in "$@"; do
		if [ -d "$d" ]; then
			printf '%s\n' "$d"
			return
		fi
	done
	printf '%s\n' "$1"
}

# npm_value prints the npm path option NGC_V as npm 11.20.0's parse-field.js
# reads it: trimmed, each ${NAME} or ${NAME?} replaced from the environment
# unless NGC_RAW is set (a set variable even when empty, an unset one left
# written unless optional), ~/ under NGC_HOME (npm_home), anything else made absolute
# against the physical working directory, as Node's process.cwd() reports it
# (PWD can name it through a symlink whose parent is another directory), then
# cleaned lexically as Node's path.resolve cleans it. A backslash before ${ is an escape this port does not carry, and is
# refused (exit 2); so is ~/ with no NGC_HOME (exit 5) and a relative path
# with no working directory (exit 4).
npm_value() {
	# The three are named on awk's own command line because an assignment
	# before a function call is a shell variable inside the function but is
	# exported to its commands only by some shells: dash does, FreeBSD's sh
	# does not, and awk then reads an empty ENVIRON.
	NGC_V=${NGC_V:-} NGC_RAW=${NGC_RAW:-} NGC_HOME=${NGC_HOME:-} LC_ALL=C awk -v ws="$npm_ws" '
	function clean(p,    n, i, parts, out, k) {
		n = split(p, parts, "/")
		k = 0
		for (i = 1; i <= n; i++) {
			if (parts[i] == "" || parts[i] == ".") continue
			if (parts[i] == "..") { if (k > 0) k--; continue }
			out[++k] = parts[i]
		}
		p = ""
		for (i = 1; i <= k; i++) p = p "/" out[i]
		return p == "" ? "/" : p
	}
	BEGIN {
		v = ENVIRON["NGC_V"]
		sub("^" ws "+", "", v)
		sub(ws "+$", "", v)
		if (ENVIRON["NGC_RAW"] == "") {
			r = ""
			while (match(v, /\$\{[^${}?]+\??\}/)) {
				pre = substr(v, 1, RSTART - 1)
				if (pre ~ /\\$/) exit 2
				name = substr(v, RSTART + 2, RLENGTH - 3)
				opt = name ~ /\?$/
				if (opt) name = substr(name, 1, length(name) - 1)
				if (name in ENVIRON) val = ENVIRON[name]
				else val = opt ? "" : "${" name "}"
				r = r pre val
				v = substr(v, RSTART + RLENGTH)
			}
			v = r v
		}
		if (substr(v, 1, 2) == "~/") {
			if (ENVIRON["NGC_HOME"] == "") exit 5
			v = ENVIRON["NGC_HOME"] "/" substr(v, 3)
		}
		if (substr(v, 1, 1) != "/") {
			if (ARGV[1] == "") exit 4
			v = ARGV[1] "/" v
		}
		print clean(v)
	}' "$(pwd -P 2>/dev/null)"
}

# npm_home sets ngc_home to the home @npmcli/config's Config.loadHome gives
# npm: HOME, else os.homedir(), which libuv answers from the effective uid's
# passwd entry once HOME is unset. Where that cannot be read, or HOME is set
# but empty (libuv then returns "" and npm resolves ~ under the cwd, a
# directory no operator means), ngc_home is empty and ngc_why says why, as
# internal/clientconf npmHome does.
npm_home() {
	ngc_home='' ngc_why=''
	if [ -n "${HOME:-}" ]; then
		ngc_home=$HOME
	elif [ "${HOME+set}" = set ]; then
		ngc_why="HOME is set but empty"
	else
		ngc_home=$(getent passwd "$(id -u)" 2>/dev/null | cut -d: -f6)
		case $ngc_home in
		/*) ;;
		*) ngc_home='' ngc_why="HOME is unset and the account's home cannot be read" ;;
		esac
	fi
}

# npm_path <what> prints npm_value's answer for the path option NGC_V, which
# <what> names, or dies saying why npm's resolution of it cannot be followed.
npm_path() {
	npm_home
	ngc_out=$(NGC_HOME=$ngc_home npm_value)
	case $? in
	0) printf '%s\n' "$ngc_out" ;;
	5) die "npm: $1 is under npm's home directory, which cannot be told: $ngc_why; set HOME, or $ngc_fix" ;;
	4) die "npm: $1 is relative and the working directory cannot be found; $ngc_fix" ;;
	*) die "npm: $1 escapes a \${NAME} reference, which this script does not resolve; $ngc_fix" ;;
	esac
}

# npm_ws is the ERE for one character JavaScript's String.prototype.trim
# removes, as bytes, for an awk run under LC_ALL=C: ASCII space, the line
# terminators, NBSP, the BOM and Unicode's space separators.
npm_ws='([ \t\n\v\f\r]|\302\240|\357\273\277|\341\232\200|\342\200[\200-\212\250\251\257]|\342\201\237|\343\200\200)'

# npm_builtin <npmrc> <key> prints the top-level value npm/ini 6.0.0 reads for
# key in npm's builtin npmrc, as internal/clientconf npmDecodeLine decodes
# it: the name and the value each through ini's unsafe(), so a quoted name
# is the name it quotes; a name ending [] is a list and not key; the first
# section header ends the top level; the last line setting key wins, a bare
# key setting it empty. Nothing when the file is missing or never sets key.
# A line whose quoted name or value needs a JSON escape decoded exits 3:
# this reader carries no JSON decoder, and a guess picks a file npm may not.
# A file that exists and cannot be read exits 4, since it may set the key.
npm_builtin() {
	[ -e "$1" ] || return 0
	{ [ -f "$1" ] && [ -r "$1" ]; } || return 4
	LC_ALL=C awk -v want="$2" -v ws="$npm_ws" '
	function trim(s) { sub("^" ws "+", "", s); sub(ws "+$", "", s); return s }
	# unsafe ports npm/ini unsafe(). bad: a JSON escape this port cannot
	# decode. odd: JSON.parse gives something other than a string.
	function unsafe(v,    n, q, inner, j, i, c, r, esc) {
		v = trim(v); n = length(v); q = substr(v, 1, 1)
		if ((q == "\"" || q == "\047") && substr(v, n, 1) == q) {
			inner = v
			if (q == "\047") inner = n > 1 ? substr(v, 2, n - 2) : ""
			j = inner
			sub(/^[ \t\n\r]+/, "", j); sub(/[ \t\n\r]+$/, "", j)
			if (j ~ /\\/) { bad = 1; return inner }
			if (j ~ /^"[^"]*"$/ && j !~ /[\001-\037]/) return substr(j, 2, length(j) - 2)
			if (j ~ /^(true|false|null)$/ || j ~ /^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?$/) { odd = 1; return inner }
			if (j ~ /^[[{]/) { bad = 1; return inner }
			return inner
		}
		r = ""; esc = 0
		for (i = 1; i <= n; i++) {
			c = substr(v, i, 1)
			if (esc) { if (c != "\\" && c != ";" && c != "#") r = r "\\"; r = r c; esc = 0 }
			else if (c == ";" || c == "#") break
			else if (c == "\\") esc = 1
			else r = r c
		}
		if (esc) r = r "\\"
		return trim(r)
	}
	{ sub(/\r+$/, "") }
	($0 ~ ("^" ws "*$")) || ($0 ~ ("^" ws "*[;#]")) { next }
	/^\[[^]]*\][ \t\n\f\r]*$/ { exit }
	($0 ~ ("^" ws "*\\[")) || /\r/ || /\342\200[\250\251]/ { next }
	{
		i = index($0, "=")
		raw = i ? substr($0, 1, i - 1) : $0
		if (raw == "") next
		bad = 0; odd = 0
		k = unsafe(raw)
		if (bad) { refused = 1; exit 3 }
		if (odd || k != want) next
		if (i == 0) { found = ""; next }
		found = unsafe(substr($0, i + 1))
		if (bad) { refused = 1; exit 3 }
	}
	END {
		if (refused) exit 3
		if (found != "") print found
	}' "$1"
}

# npm_env <name> <NAME> prints npm_config_<name> or NPM_CONFIG_<NAME>, and
# refuses the two set to different values: npm reads them as one option, the
# later in the environment winning, an order this script cannot see.
npm_env() {
	eval "ngc_l=\${npm_config_$1:-} ngc_u=\${NPM_CONFIG_$2:-}"
	if [ -n "$ngc_l" ] && [ -n "$ngc_u" ] && [ "$ngc_l" != "$ngc_u" ]; then
		die "npm: npm_config_$1 and NPM_CONFIG_$2 are both set and differ, and npm reads them as one option, so its global config file cannot be told. Nothing was written"
	fi
	printf '%s' "${ngc_l:-$ngc_u}"
}

# npm_builtin_die <status> dies with what npm_builtin's exit status says
# about npm's builtin npmrc.
npm_builtin_die() {
	case $1 in
	4) die "npm: npm's global config file cannot be found: npm's builtin config $ngc_root/npmrc exists and cannot be read; $ngc_fix" ;;
	*) die "npm: $ngc_root/npmrc quotes a name or value with a JSON escape, which this script does not decode; $ngc_fix" ;;
	esac
}

# npm_globalconfig prints the global npmrc npm 11.20.0 loads on this host, by
# the steps internal/clientconf NpmGlobalConfig ports from @npmcli/config:
# npm_config_globalconfig; else the globalconfig of the builtin npmrc at the
# root of npm's install directory; else {prefix}/etc/npmrc, the prefix being
# npm_config_prefix, the builtin npmrc's prefix, PREFIX, or the directory
# above the one holding node, with DESTDIR before it. Past the environment
# override, npm and node must both be found whichever step decides. It runs
# neither npm nor node, and guesses no path when either is missing.
npm_globalconfig() {
	ngc_fix="set npm_config_globalconfig to the file npm should read, then re-run. Nothing was written"
	ngc_v=$(npm_env globalconfig GLOBALCONFIG) || exit 1
	if [ -n "$ngc_v" ]; then
		NGC_V=$ngc_v npm_path npm_config_globalconfig || exit 1
		return
	fi
	ngc_npm=$(command -v npm 2>/dev/null) || die "npm: npm's global config file cannot be found: npm is not on PATH; $ngc_fix"
	ngc_cli=$(readlink -f "$ngc_npm") || die "npm: npm's global config file cannot be found: $ngc_npm on PATH does not resolve; $ngc_fix"
	case $ngc_cli in
	*/bin/npm-cli.js) ngc_root=${ngc_cli%/bin/npm-cli.js} ;;
	*) die "npm: npm's global config file cannot be found: $ngc_npm on PATH resolves to $ngc_cli, not npm's bin/npm-cli.js, so npm's install directory is unknown; $ngc_fix" ;;
	esac
	ngc_node=$(command -v node 2>/dev/null) || die "npm: npm's global config file cannot be found: node is not on PATH; $ngc_fix"
	ngc_exec=$(readlink -f "$ngc_node") || die "npm: npm's global config file cannot be found: $ngc_node on PATH does not resolve; $ngc_fix"
	ngc_v=$(npm_builtin "$ngc_root/npmrc" globalconfig) || npm_builtin_die $?
	if [ -n "$ngc_v" ]; then
		NGC_V=$ngc_v npm_path "globalconfig in $ngc_root/npmrc" || exit 1
		return
	fi
	ngc_p=$(npm_env prefix PREFIX) || exit 1
	if [ -z "$ngc_p" ]; then
		ngc_p=$(npm_builtin "$ngc_root/npmrc" prefix) || npm_builtin_die $?
	fi
	[ -n "$ngc_p" ] || ngc_p=${PREFIX:-}
	if [ -z "$ngc_p" ]; then
		ngc_p=${ngc_exec%/*}
		ngc_p=${ngc_p%/*}
		[ -z "${DESTDIR:-}" ] || ngc_p=$DESTDIR/$ngc_p
	fi
	ngc_p=$(NGC_V=$ngc_p npm_path "the prefix $ngc_p") || exit 1
	NGC_RAW=1 NGC_V=$ngc_p/etc/npmrc npm_value
}

# Only a missing npm counts, never one whose install cannot be followed:
# skipping that host would leave npm bypassing bodega behind exit 0. Keep in
# step with internal/clientconf NpmAbsent, which doctor decides by.
npm_absent() {
	[ -z "${npm_config_globalconfig:-}" ] && [ -z "${NPM_CONFIG_GLOBALCONFIG:-}" ] &&
		! command -v npm >/dev/null 2>&1
}

# redact <file> prints it with every secret replaced by <redacted>: the
# whole userinfo of an http or https URL, user and password, empty or not, up
# to the last @ before the path, since a token can sit in either half and a
# guess at which is a token prints the ones it misses; the password of a
# user:pass@ URL of any other scheme, keeping the user (an ssh:// or scp-style
# git@host: user is an account name and stays); everything after an
# Authorization: header name but the scheme, anywhere in the line; the text
# of an XML element opened and closed on one line whose name, case folded,
# ends in password, passwd, passphrase, token, secret, _auth or _key, or is
# apikey, as settings.xml's <password> does; and the
# value of a YAML `key: value` or an ini `key = value` whose key, case folded,
# ends in password, passwd, token, secret, _auth or _key, or is apikey. The
# diff lands in a terminal and often a CI log, and the host's file can hold a
# credential bodega never wrote.
# internal/clientconf Redact is the same rule, and a test runs both over one
# table of lines.
redact() {
	awk '
	function secret(k) {
		k = tolower(k); gsub(/^["\047]|["\047]$/, "", k)
		return k ~ /(password|passwd|token|secret|_auth|_key)$/ || k == "apikey"
	}
	{
		line = $0; out = ""
		while (match(line, /[Hh][Tt][Tt][Pp][Ss]?:\/\/[^\/?# \t]*@/)) {
			seg = substr(line, RSTART, RLENGTH)
			out = out substr(line, 1, RSTART - 1) substr(seg, 1, index(seg, "://") + 2) "<redacted>@"
			line = substr(line, RSTART + RLENGTH)
		}
		line = out line; out = ""
		while (match(line, /:\/\/[^\/:@ \t]+:[^\/@ \t]+@/)) {
			seg = substr(line, RSTART, RLENGTH)
			user = substr(seg, 4); user = substr(user, 1, index(user, ":") - 1)
			out = out substr(line, 1, RSTART - 1) "://" user ":<redacted>@"
			line = substr(line, RSTART + RLENGTH)
		}
		line = out line
		if (match(tolower(line), /authorization[ \t]*:[ \t]*/)) {
			head = substr(line, 1, RSTART + RLENGTH - 1); rest = substr(line, RSTART + RLENGTH)
			if (match(rest, /^[A-Za-z][A-Za-z0-9._~+-]*[ \t]+[^ \t]/)) {
				head = head substr(rest, 1, RLENGTH - 1); rest = substr(rest, RLENGTH)
			}
			if (rest ~ /^[^ \t]/) line = head "<redacted>"
		}
		out = ""
		while (match(line, /<[A-Za-z_][A-Za-z0-9_.:-]*>[^<]+<\/[A-Za-z_][A-Za-z0-9_.:-]*>/)) {
			seg = substr(line, RSTART, RLENGTH)
			gt = index(seg, ">")
			op = substr(seg, 2, gt - 2)
			body = substr(seg, gt + 1)
			cl = substr(body, index(body, "</") + 2)
			cl = substr(cl, 1, length(cl) - 1)
			name = tolower(op)
			if (name == tolower(cl) && (secret(name) || name ~ /passphrase$/)) seg = "<" op "><redacted></" cl ">"
			out = out substr(line, 1, RSTART - 1) seg
			line = substr(line, RSTART + RLENGTH)
		}
		line = out line
		head = ""
		if (match(line, /^[ \t]*(-[ \t]+)?[A-Za-z0-9_.-]+[ \t]*:([ \t]|$)/)) {
			head = substr(line, 1, RLENGTH); key = head
			sub(/^[ \t]*(-[ \t]+)?/, "", key); sub(/[ \t]*:[ \t]*$/, "", key)
		} else if ((eq = index(line, "=")) > 0) {
			head = substr(line, 1, eq); key = substr(line, 1, eq - 1)
			sub(/^[ \t]+/, "", key); sub(/[ \t]+$/, "", key)
		}
		if (head != "") {
			rest = substr(line, length(head) + 1)
			match(rest, /^[ \t]*/)
			if (RLENGTH < length(rest) && secret(key)) line = head substr(rest, 1, RLENGTH) "<redacted>"
		}
		print line
	}' "$1"
}

# ---- the plan --------------------------------------------------------------

get "$base/client/plan.txt?$query" "$work/plan.txt"

tab=$(printf '\t')
all=
header=
while IFS=$tab read -r identity profile match system action path url sha reason <&3; do
	case $system in
	'' | *[!a-z0-9_-]*) die "the plan holds a record for system '$system', which is not a system name; refusing to read the rest of it" ;;
	esac
	case " $all " in
	*" $system "*) ;;
	*) all="${all:+$all }$system" ;;
	esac
	if [ -z "$header" ]; then
		prof="profile $(dec "$profile")"
		[ "$profile" != - ] || prof="no profile"
		header="Plan for $(dec "$identity") ($prof, matched by $(dec "$match")) from $base"
	fi
done 3<"$work/plan.txt"
[ -n "$all" ] || die "$base returned an empty plan; check the server's log for the request"
printf '%s\n\n' "$header"

want=
if [ -n "$systems" ]; then
	for s in $(printf '%s' "$systems" | tr ',' ' '); do
		[ "$s" != oci ] || die "the oci system merges into Docker's daemon.json and containerd's config.toml and keeps only the container runtimes this host runs, which takes a JSON parser this script does not carry. Run: bodega doctor --configure oci --apply --url $base"
		case " $all " in
		*" $s "*) want="$want $s" ;;
		*) die "the plan lists no system named $s. It lists: $(printf '%s' "$all" | sed 's/ /, /g')" ;;
		esac
	done
fi
npm_skip=
if [ -z "$want" ] && npm_absent; then
	while IFS=$tab read -r identity profile match system action path url sha reason <&3; do
		if [ "$system" = npm ] && [ "$action" = install ] && [ "$(dec "$path")" = npm:globalconfig ]; then
			npm_skip=1
		fi
	done 3<"$work/plan.txt"
fi
# osquery writes an enroll secret and restarts a daemon, so a run that names
# no systems leaves it out rather than doing either unasked. oci is doctor's
# alone (see usage).
selected() {
	if [ -z "$want" ]; then
		[ "$1" != osquery ] && [ "$1" != oci ] && { [ "$1" != npm ] || [ -z "$npm_skip" ]; }
		return
	fi
	case "$want " in
	*" $1 "*) return 0 ;;
	esac
	return 1
}

# Refusals first, before any fetch. A system named on --systems that the plan
# will not install stops the run: the operator asked for it by name.
blocked=
while IFS=$tab read -r identity profile match system action path url sha reason <&3; do
	selected "$system" || continue
	case $action in
	install)
		[ "$reason" = - ] || printf '%-8s %-10s %s\n' note "$system" "$(dec "$reason")"
		;;
	refuse | skip)
		if [ -n "$want" ]; then
			blocked="$blocked
  $system ($action): $(dec "$reason")"
		else
			printf '%-8s %-10s %s\n' "$action" "$system" "$(dec "$reason")"
		fi
		;;
	*) die "the plan holds action '$action' for $system, which this script does not know. Fetch the script again from $base/client/setup.sh" ;;
	esac
done 3<"$work/plan.txt"
if [ -n "$blocked" ]; then
	die "the plan installs nothing for a system you named, so nothing was written:$blocked"
fi
if [ -z "$want" ]; then
	case " $all " in
	*" osquery "*) printf '%-8s %-10s %s\n' skip osquery "writes an enroll secret and restarts osqueryd, so it runs only when named: --systems osquery" ;;
	esac
	case " $all " in
	*" oci "*) printf '%-8s %-10s %s\n' skip oci "merges into daemon.json and config.toml for the runtimes this host runs: bodega doctor --configure oci --apply --url $base" ;;
	esac
	[ -z "$npm_skip" ] || printf '%-8s %-10s %s\n' skip npm "npm is not installed on this host; once it is, --systems npm configures it"
fi

# Every file is fetched and checked before any is compared or written, so a
# mismatch anywhere leaves the host as it was.
n=0
osq_n=
osq_target=
: >"$work/changes"
while IFS=$tab read -r identity profile match system action path url sha reason <&3; do
	selected "$system" || continue
	[ "$action" = install ] || continue
	n=$((n + 1))
	path=$(dec "$path")
	url=$(dec "$url")
	case $sha in
	*[!0-9a-f]* | '') die "the plan gives $system no SHA-256 for $path, so the file could not be checked; nothing was written" ;;
	esac
	# shellcheck disable=SC2088 # the plan's literal ~, expanded below
	case $path in
	npm:globalconfig) target=$(npm_globalconfig) || exit 1 ;;
	'~/'*)
		[ -n "${HOME:-}" ] || die "the plan puts $system in $path and HOME is unset"
		target=$HOME/${path#"~/"}
		;;
	/*) target=$path ;;
	*) die "the plan puts $system at $path, which is not an absolute path; refusing to write it" ;;
	esac
	# The plan's path is Composer's default for the OS; which directory
	# Composer reads depends on what exists on this host.
	if [ "$system" = composer ]; then
		target=$(composer_home)/config.json
	fi
	if [ "$system" = osquery ]; then
		case $os in
		linux)
			# shellcheck disable=SC2016 # ${Status} is dpkg-query's field, not sh's
			[ "$(dpkg-query -W -f='${Status}' osquery 2>/dev/null || true)" = "install ok installed" ] ||
				die "osquery is not installed on this host, and bodega does not install it. Install it from osquery's own apt repository as https://osquery.io/downloads describes, then re-run. Nothing was written"
			;;
		freebsd)
			pkg info -e osquery 2>/dev/null ||
				die "osquery is not installed on this host, and bodega does not install it. Install it with \`pkg install osquery\` (sysutils/osquery), then re-run. Nothing was written"
			;;
		esac
	fi
	get "$url" "$work/$n"
	got=$(sha256_of "$work/$n")
	if [ "$got" != "$sha" ]; then
		die "$system: $url does not match the plan, so nothing on this host was changed.
  plan says:  $sha
  file is:    $got
  The file changed between the plan and the fetch, or something between this host and $base rewrote it.
  Re-run to rule out the first. If it repeats, fetch $url from another host and compare before trusting this path"
	fi
	if [ "$system" = osquery ]; then
		target=$(osq_flagfile "$work/$n" "$target")
		osq_n=$n
		osq_target=$target
	fi
	printf '%s\t%s\t%s\n' "$n" "$system" "$target" >>"$work/changes"
done 3<"$work/plan.txt"

# ---- compare ---------------------------------------------------------------

changed=0
skipped=0
: >"$work/writes"
while IFS=$tab read -r n system target <&3; do
	if [ -e "$target" ] && [ ! -f "$target" ]; then
		die "$target exists and is not a regular file; move it aside, then re-run. Nothing was written"
	fi
	old=/dev/null
	[ ! -f "$target" ] || old=$target
	if [ "$system" = osquery ]; then
		osq_merge "$old" "$work/$n" "$work/$n.new"
	else
		keep "$system" "$old" "$work/$n" "$work/$n.new"
	fi
	if [ -f "$target" ] && cmp -s "$target" "$work/$n.new"; then
		printf 'unchanged  %-10s %s\n' "$system" "$target"
		continue
	fi
	# Merging into an existing config.json, which can hold the operator's
	# credentials, takes a JSON parser; replacing it whole would drop them.
	if [ "$system" = composer ] && [ -s "$target" ]; then
		skipped=$((skipped + 1))
		printf 'skipped    %-10s %s already exists, and merging bodega'"'"'s repository into it needs a JSON parser this script does not carry. Run: bodega doctor --configure composer --apply --url %s\n' "$system" "$target" "$base"
		continue
	fi
	shown=/dev/null
	if [ -f "$target" ]; then
		shown=$work/$n.old.shown
		redact "$target" >"$shown"
	fi
	redact "$work/$n.new" >"$work/$n.new.shown"
	printf '\n'
	if diff -u -L "$target" -L "$target (bodega)" "$shown" "$work/$n.new.shown"; then
		:
	else
		[ $? -eq 1 ] || die "diff could not compare $target with the planned file"
	fi
	changed=$((changed + 1))
	printf '%s\t%s\t%s\n' "$n" "$system" "$target" >>"$work/writes"
done 3<"$work/changes"

# ---- bodega's other apt sources file ---------------------------------------
#
# bodega's apt sources are bodega.sources, or the one-line bodega.list on an
# Ubuntu release before 24.04. A host that moves from one to the other, set up
# by an older script or upgraded across 24.04, still holds the file the plan
# no longer writes, and apt reads both: every target is configured twice. The
# same apply that writes one backs up and removes the other, as doctor does.

removed=0
: >"$work/removes"
while IFS=$tab read -r n system target <&3; do
	[ "$system" = apt ] || continue
	case $target in
	*/sources.list.d/bodega.sources) other=${target%.sources}.list ;;
	*/sources.list.d/bodega.list) other=${target%.list}.sources ;;
	*) continue ;;
	esac
	[ -f "$other" ] || continue
	redact "$other" >"$work/$n.other.shown"
	printf '\n'
	if diff -u -L "$other" -L "$other (removed: $target replaces it)" "$work/$n.other.shown" /dev/null; then
		:
	else
		[ $? -eq 1 ] || die "diff could not compare $other with its removal"
	fi
	removed=$((removed + 1))
	printf '%s\n' "$other" >>"$work/removes"
done 3<"$work/changes"

# ---- apt sources around bodega ---------------------------------------------
#
# bodega.sources is added beside the host's own sources, and apt fetches from
# every enabled one, so a distro source left on lets apt fetch around bodega.
# The script makes no per-host decision, so it names those sources and leaves
# disabling them to doctor, which records each edit and can undo it. The
# sources directory is the one the plan writes bodega.sources or bodega.list
# into.

apt_parts=$(awk -F "$tab" '$2 == "apt" && $3 ~ /\/sources\.list\.d\/bodega\.(sources|list)$/ {sub(/\/[^\/]*$/, "", $3); print $3; exit}' "$work/changes")
if [ -n "$apt_parts" ]; then
	around=
	for f in "${apt_parts%/*}/sources.list" "$apt_parts"/*.list "$apt_parts"/*.sources; do
		[ -f "$f" ] || continue
		awk -F "$tab" -v f="$f" '$3 == f {found = 1} END {exit !found}' "$work/changes" && continue
		fmt=list
		case $f in *.sources) fmt=deb822 ;; esac
		found=$(awk -v fmt="$fmt" -v base="$base" '
			function out(uris, n, u, i) {
				n = split(uris, u, " ")
				for (i = 1; i <= n; i++)
					if (u[i] != base && index(u[i], base "/") != 1 && !seen[u[i]]++) print u[i]
			}
			function flush() {
				if (uris != "" && en != "no") out(uris)
				uris = ""; en = ""; key = ""
			}
			fmt == "list" {
				sub(/^[ \t]+/, "")
				if ($0 !~ /^deb(-src)?[ \t]/) next
				sub(/^deb(-src)?[ \t]+/, "")
				if (substr($0, 1, 1) == "[" && !sub(/^\[[^]]*\][ \t]*/, "")) next
				split($0, w, /[ \t]+/)
				out(w[1])
				next
			}
			/^#/ { next }
			/^[ \t]*$/ { flush(); next }
			/^[ \t]/ { if (key == "uris") uris = uris " " $0; next }
			{
				i = index($0, ":")
				if (i == 0) next
				key = tolower(substr($0, 1, i - 1))
				v = substr($0, i + 1)
				gsub(/^[ \t]+|[ \t]+$/, "", v)
				if (key == "uris") uris = v
				else if (key == "enabled") en = tolower(v)
			}
			END { if (fmt == "deb822") flush() }
		' "$f")
		for u in $found; do
			printf '%-8s %-10s %s stays enabled and reads %s, so apt can fetch around bodega\n' note apt "$f" "$u"
			around=yes
		done
	done
	[ -z "$around" ] || printf '%-8s %-10s to disable them (and undo with --restore-apt-sources): sudo bodega doctor --configure apt --apply --url %s\n' note apt "$base"
fi

# ---- osquery ---------------------------------------------------------------
#
# The flags file went through the compare above like any other. What is left
# is the enroll secret and the daemon. The secret is compared with cmp and
# never printed: the dry run says it will be written, not what it is.

osq_steps=0
osq_secret_write=no
osq_secret_missing=no
osq_enable=no
osq_restart=no
if [ -n "$osq_n" ]; then
	osq_secret_path=$(awk -F "$tab" '$1 == "set" && $2 == "enroll_secret_path" {print $3; exit}' "$work/$osq_n")
	case $osq_secret_path in
	*[!A-Za-z0-9/._-]* | '' | [!/]*) die "the osquery plan names no absolute enroll_secret_path, so there is nowhere to write the enroll secret. Nothing was written" ;;
	esac
	if [ -n "$osq_secret" ]; then
		if [ -f "$osq_secret_path" ] && printf '%s' "$osq_secret" | cmp -s - "$osq_secret_path" 2>/dev/null; then
			printf 'unchanged  %-10s %s (enroll secret)\n' osquery "$osq_secret_path"
		else
			osq_secret_write=yes
		fi
	elif [ ! -e "$osq_secret_path" ]; then
		osq_secret_missing=yes
	fi
	case $os in
	linux) systemctl is-enabled --quiet osqueryd 2>/dev/null && systemctl is-active --quiet osqueryd 2>/dev/null || osq_restart=yes ;;
	freebsd)
		# rc.conf is written only when osqueryd is not enabled yet, so a host
		# that already runs it keeps its rc.conf as it was.
		[ "$(sysrc -n osqueryd_enable 2>/dev/null || true)" = YES ] || osq_enable=yes
		[ "$osq_enable" = no ] && service osqueryd status >/dev/null 2>&1 || osq_restart=yes
		;;
	esac
	if [ "$osq_secret_write" = yes ] || awk -F "$tab" -v t="$osq_target" '$3 == t {f = 1} END {exit !f}' "$work/writes"; then
		osq_restart=yes
	fi

	printf '\n'
	if [ "$osq_secret_write" = yes ]; then
		osq_steps=$((osq_steps + 1))
		printf 'secret     %-10s %s: the enroll secret in BODEGA_OSQUERY_SECRET will be written, mode 0600, owner root (not shown)\n' osquery "$osq_secret_path"
	fi
	if [ "$osq_secret_missing" = yes ]; then
		printf 'secret     %-10s %s: absent, and BODEGA_OSQUERY_SECRET is unset, so --apply will refuse\n' osquery "$osq_secret_path"
	fi
	if [ "$osq_restart" = yes ]; then
		osq_steps=$((osq_steps + 1))
		printf 'service    %-10s enable osqueryd and restart it\n' osquery
	fi
fi

if [ "$changed" -eq 0 ] && [ "$removed" -eq 0 ] && [ "$osq_steps" -eq 0 ] && [ "$osq_secret_missing" = no ]; then
	if [ "$skipped" -eq 0 ]; then
		printf '\nNothing to change: every file already matches the plan.\n'
	else
		printf '\nNothing written: every file but the %s skipped above already matches the plan.\n' "$skipped"
	fi
	exit 0
fi
if [ "$apply" != yes ]; then
	printf '\nDry run: nothing was written. Re-run with --apply to back up and write the %s file(s) above' "$changed"
	[ "$removed" -eq 0 ] || printf ', back up and remove the %s it replaces' "$removed"
	[ "$osq_steps" -eq 0 ] || printf ' and take the %s osquery step(s)' "$osq_steps"
	printf '.\n'
	exit 0
fi
if [ "$osq_secret_missing" = yes ]; then
	die "BODEGA_OSQUERY_SECRET is unset and $osq_secret_path holds no enroll secret, so osqueryd could not enroll. Mint one on the server with \`bodega osquery secret create <instance> <identity>\` and pass it in BODEGA_OSQUERY_SECRET. Nothing was written"
fi
if [ "$osq_steps" -gt 0 ] && [ "$(id -u)" != 0 ]; then
	die "the osquery steps write a root-only secret and restart a daemon, so they need root. Re-run as root. Nothing was written"
fi

# ---- apply -----------------------------------------------------------------

# Every target is checked writable before the first write, so a run that
# lacks root for /etc stops before it has changed ~ and left /etc behind.
while IFS=$tab read -r n system target <&3; do
	probe=$(dirname "$target")
	while [ ! -d "$probe" ]; do probe=$(dirname "$probe"); done
	if [ ! -w "$probe" ] || { [ -e "$target" ] && [ ! -w "$target" ]; }; then
		die "cannot write $target as $(id -un). Nothing was written. Re-run as the account that owns it, or as root for paths under /etc and /usr/local/etc"
	fi
done 3<"$work/writes"
while IFS= read -r other <&3; do
	[ -w "$(dirname "$other")" ] ||
		die "cannot remove $other as $(id -un). Nothing was written. Re-run as root"
done 3<"$work/removes"

# Reversed, because the plan lists a system's own file before the companion
# it depends on: the keyring a Signed-By: line names, the check make.conf
# includes. Writing the dependency first means a failure leaves the old
# configuration working rather than pointing at a file that is not there.
stamp=$(date -u +%Y%m%dT%H%M%SZ)
sed -n '1!G;h;$p' "$work/writes" >"$work/order"
written=
while IFS=$tab read -r n system target <&3; do
	mkdir -p "$(dirname "$target")" || die "could not create $(dirname "$target").${written:+ Already written, each beside its backup:$written}"
	if [ -e "$target" ]; then
		cp -p "$target" "$target.bodega-$stamp" || die "could not back up $target, so it was not written.${written:+ Already written, each beside its backup:$written}"
		printf 'backed up  %s -> %s\n' "$target" "$target.bodega-$stamp"
	fi
	cat "$work/$n.new" >"$target" || die "writing $target failed; restore it from $target.bodega-$stamp.${written:+ Already written:$written}"
	printf 'wrote      %s\n' "$target"
	written="$written $target"
done 3<"$work/order"

# Removed after its replacement is written, so apt never reads neither.
while IFS= read -r other <&3; do
	cp -p "$other" "$other.bodega-$stamp" || die "could not back up $other, so it was not removed.${written:+ Already written, each beside its backup:$written}"
	printf 'backed up  %s -> %s\n' "$other" "$other.bodega-$stamp"
	rm -f "$other" || die "removing $other failed; its backup is $other.bodega-$stamp.${written:+ Already written:$written}"
	printf 'removed    %s\n' "$other"
done 3<"$work/removes"

[ "$changed" -eq 0 ] && [ "$removed" -eq 0 ] ||
	printf '\nApplied %s file(s) and removed %s. Each replaced or removed file sits beside its backup, suffixed .bodega-%s.\n' "$changed" "$removed" "$stamp"

if [ "$osq_secret_write" = yes ]; then
	osq_dir=$(dirname "$osq_secret_path")
	mkdir -p "$osq_dir" || die "could not create $osq_dir for the enroll secret"
	# mktemp creates the file 0600, and chown runs before a byte is written,
	# so no window exists where the secret sits in a file anyone else can read.
	osq_tmp=$(mktemp "$osq_dir/.bodega-secret.XXXXXX") || die "could not create a file in $osq_dir for the enroll secret"
	if chmod 600 "$osq_tmp" && chown 0:0 "$osq_tmp" && printf '%s' "$osq_secret" >"$osq_tmp" && mv -f "$osq_tmp" "$osq_secret_path"; then
		printf 'wrote      %s (enroll secret, mode 0600, owner root)\n' "$osq_secret_path"
	else
		rm -f "$osq_tmp"
		die "writing the enroll secret to $osq_secret_path failed; the files above are written"
	fi
fi
if [ "$osq_restart" = yes ]; then
	case $os in
	linux)
		systemctl enable osqueryd || die "systemctl could not enable osqueryd"
		systemctl restart osqueryd || die "osqueryd did not start; \`journalctl -u osqueryd\` says why"
		;;
	freebsd)
		if [ "$osq_enable" = yes ]; then
			sysrc osqueryd_enable=YES >/dev/null || die "sysrc could not set osqueryd_enable=YES in /etc/rc.conf"
		fi
		service osqueryd restart || die "osqueryd did not start; /var/log/osquery says why"
		;;
	esac
	printf 'started    osqueryd\n'
fi
