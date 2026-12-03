#!/usr/bin/env bash
#
# Runs shellcheck at the one version this file names, whatever the host has
# installed. shellcheck is written in Haskell, so `go run` cannot build it the
# way the Makefile builds shfmt; this fetches the upstream release archive
# once into .tools/, checks it against the SHA-256 recorded below, and runs
# that copy from then on.
#
# A new version means a new SHELLCHECK_VERSION and four new digests, taken
# from archives downloaded over TLS from the release page and compared with a
# second download. The digests are what make the binary the same on every
# workstation and in CI.
#
# Usage: shellcheck.sh [shellcheck arguments]

set -euo pipefail

SHELLCHECK_VERSION=v0.11.0

sha_for() {
	case "$1" in
	darwin.aarch64) echo 56affdd8de5527894dca6dc3d7e0a99a873b0f004d7aabc30ae407d3f48b0a79 ;;
	darwin.x86_64) echo 3c89db4edcab7cf1c27bff178882e0f6f27f7afdf54e859fa041fca10febe4c6 ;;
	linux.x86_64) echo 8c3be12b05d5c177a04c29e3c78ce89ac86f1595681cab149b65b97c4e227198 ;;
	linux.aarch64) echo 12b331c1d2db6b9eb13cfca64306b1b157a86eb69db83023e261eaa7e7c14588 ;;
	*) return 1 ;;
	esac
}

sha256_of() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | cut -d' ' -f1
	else
		shasum -a 256 "$1" | cut -d' ' -f1
	fi
}

root=$(cd "$(dirname "$0")/.." && pwd)
dir=${SHELLCHECK_TOOLS_DIR:-$root/.tools}/shellcheck-$SHELLCHECK_VERSION
bin=$dir/shellcheck

if [ ! -x "$bin" ]; then
	os=$(uname -s | tr '[:upper:]' '[:lower:]')
	arch=$(uname -m)
	[ "$arch" = arm64 ] && arch=aarch64
	[ "$arch" = amd64 ] && arch=x86_64
	platform=$os.$arch
	if ! want=$(sha_for "$platform"); then
		echo "shellcheck.sh: no pinned shellcheck $SHELLCHECK_VERSION build for $platform" >&2
		echo "  upstream publishes darwin and linux, each for x86_64 and aarch64; run the harness on one of those" >&2
		exit 1
	fi
	url=${SHELLCHECK_BASE_URL:-https://github.com/koalaman/shellcheck/releases/download}/$SHELLCHECK_VERSION/shellcheck-$SHELLCHECK_VERSION.$platform.tar.xz
	tmp=$(mktemp -d)
	trap 'rm -rf "$tmp"' EXIT
	if ! curl -fsSL --retry 3 -o "$tmp/shellcheck.tar.xz" "$url"; then
		echo "shellcheck.sh: could not download $url" >&2
		exit 1
	fi
	got=$(sha256_of "$tmp/shellcheck.tar.xz")
	if [ "$got" != "$want" ]; then
		echo "shellcheck.sh: $url has SHA-256 $got, want $want; nothing was installed" >&2
		exit 1
	fi
	tar -xJf "$tmp/shellcheck.tar.xz" -C "$tmp"
	mkdir -p "$dir"
	# Moved into place last, so an interrupted run leaves no binary that a
	# later run would take as verified.
	mv "$tmp/shellcheck-$SHELLCHECK_VERSION/shellcheck" "$bin.$$"
	chmod 755 "$bin.$$"
	mv "$bin.$$" "$bin"
	rm -rf "$tmp"
	trap - EXIT
fi

exec "$bin" "$@"
