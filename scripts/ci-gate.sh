#!/usr/bin/env bash
#
# The two decisions ci.yml's changes and gate jobs make, kept out of the YAML
# because logic in a run: block is logic nothing can test.
#
#   ci-gate.sh scope < paths           prints config, docs or code
#   NEEDS='{...}' ci-gate.sh verdict   exits 0 when the gate passes
#
# A change runs the jobs that check what it touched. Nothing reads the GitHub
# configuration below, so a change to it alone runs no job. Markdown is read by
# tests in cmd/bodega, internal/server and nine other packages, and by the
# harness, so a Markdown-only change runs those jobs and skips the ones that
# check Go code and builds. Anything else, ci.yml included, runs every job.

set -euo pipefail

# Must match the jobs whose if: in ci.yml admits the docs scope. verdict fails
# when one of these was skipped on a docs change, so a job dropped from the
# if: but not from here turns the gate red rather than passing untested docs.
DOC_JOBS="test test-server harness"

path_scope() {
	case "$1" in
	.github/ISSUE_TEMPLATE/* | .github/CODEOWNERS | .github/dependabot.yml) echo config ;;
	*.md) echo docs ;;
	*) echo code ;;
	esac
}

# The widest scope any path needs. An empty list means the diff could not be
# read, and that runs everything: a wrong skip passes a change nothing tested.
scope() {
	local path widest=""
	while IFS= read -r path; do
		[ -z "$path" ] && continue
		case "$(path_scope "$path")" in
		code)
			echo code
			return
			;;
		docs) widest=docs ;;
		config) [ -z "$widest" ] && widest=config ;;
		esac
	done
	echo "${widest:-code}"
}

verdict() {
	: "${NEEDS:?NEEDS must hold the needs context as JSON}"
	printf '%s\n' "$NEEDS" | jq -r 'to_entries[] | "\(.value.result)\t\(.key)"'
	printf '%s\n' "$NEEDS" | jq -e --arg docjobs "$DOC_JOBS" '
		.changes.outputs.scope as $scope
		| ($docjobs | split(" ")) as $doc
		| (del(.changes) | to_entries) as $jobs
		| (.changes.result == "success")
		and ($jobs | length > 0)
		and (if $scope == "code" then all($jobs[]; .value.result == "success")
		     elif $scope == "docs" then all($jobs[];
		         .value.result == "success"
		         or (.value.result == "skipped" and ((.key | IN($doc[])) | not)))
		     elif $scope == "config" then all($jobs[]; .value.result == "success" or .value.result == "skipped")
		     else false end)' >/dev/null
}

case "${1:-}" in
scope) scope ;;
verdict) verdict ;;
*)
	echo "usage: ci-gate.sh scope < paths | NEEDS=... ci-gate.sh verdict" >&2
	exit 2
	;;
esac
