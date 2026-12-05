#!/usr/bin/env bash
#
# Drives scripts/shellcheck.sh against archives served from a local directory,
# so the two outcomes that matter are exercised without the network: an
# archive whose digest differs from the recorded one installs nothing, and an
# installed copy is run without a second download.

set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail=0

check() {
	if [ "$2" = "$3" ]; then
		echo "ok   $1"
	else
		echo "FAIL $1: got '$2', want '$3'"
		fail=1
	fi
}

version=$(awk -F= '/^SHELLCHECK_VERSION=/ {print $2}' "$here/shellcheck.sh")
os=$(uname -s | tr '[:upper:]' '[:lower:]')
arch=$(uname -m)
[ "$arch" = arm64 ] && arch=aarch64
[ "$arch" = amd64 ] && arch=x86_64

# The forged archive has the release's name and layout, so only the digest
# check can tell it from the real one.
mkdir -p "$work/src/shellcheck-$version" "$work/serve/$version"
printf '#!/bin/sh\necho forged\n' >"$work/src/shellcheck-$version/shellcheck"
chmod 755 "$work/src/shellcheck-$version/shellcheck"
tar -cJf "$work/serve/$version/shellcheck-$version.$os.$arch.tar.xz" -C "$work/src" "shellcheck-$version"

rc=0
out=$(SHELLCHECK_TOOLS_DIR="$work/tools" SHELLCHECK_BASE_URL="file://$work/serve" "$here/shellcheck.sh" --version 2>&1) || rc=$?
check "a forged archive exits 1" "$rc" 1
case "$out" in
*"nothing was installed"*) echo "ok   a forged archive is named in the error" ;;
*)
	echo "FAIL a forged archive is named in the error: $out"
	fail=1
	;;
esac
check "a forged archive leaves no binary" "$(find "$work/tools" -type f 2>/dev/null | wc -l | tr -d ' ')" 0

rc=0
out=$(SHELLCHECK_TOOLS_DIR="$work/tools" SHELLCHECK_BASE_URL="file://$work/absent" "$here/shellcheck.sh" --version 2>&1) || rc=$?
check "a failed download exits 1" "$rc" 1

# The base URL names a directory that does not exist, so any download attempt
# fails the run and exit 0 proves the installed copy was used as found.
mkdir -p "$work/tools/shellcheck-$version"
printf '#!/bin/sh\necho "installed copy ran: $*"\n' >"$work/tools/shellcheck-$version/shellcheck"
chmod 755 "$work/tools/shellcheck-$version/shellcheck"
rc=0
out=$(SHELLCHECK_TOOLS_DIR="$work/tools" SHELLCHECK_BASE_URL="file://$work/absent" "$here/shellcheck.sh" -x a.sh 2>&1) || rc=$?
check "an installed copy exits 0" "$rc" 0
check "an installed copy receives the arguments" "$out" "installed copy ran: -x a.sh"

out=$("$here/shellcheck.sh" --version | awk '/^version:/ {print "v" $2}')
check "the gate's copy reports the pinned version" "$out" "$version"

exit "$fail"
