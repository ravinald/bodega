# shellcheck shell=bash
# shellcheck source-path=SCRIPTDIR
#
# Overrides and the approval queue: how a version a policy refuses is released,
# by whom, and for how long. npm on the client guest asks for the version
# before and after each step, because the claim is about what a client can
# install and not about what the override table says.
#
# The suite runs on an empty audit store and a copied config, and puts both
# back. Policies, tokens, bindings, queue rows and overrides all live in that
# one database, so setting it aside restores every one of them, where undoing
# them one at a time leaves behind whichever the next edit here forgets.
#
# Every package is a real one: left-pad is old and has no advisory, minimist
# 1.2.0 has two, and flatmap-stream 0.1.1 is known malware that npm no longer
# carries and bodega refuses before it fetches anything.

# shellcheck source=../lib/assert.sh
. "${E2E_DIR:?run.sh sets E2E_DIR}/lib/assert.sh"
# shellcheck source=../lib/remote.sh
. "${E2E_DIR:?}/lib/remote.sh"
# shellcheck source=../lib/bodega.sh
. "${E2E_DIR:?}/lib/bodega.sh"

if [ "${E2E_DRY_RUN:-no}" != yes ] &&
	{ [ "${E2E_SERVER_UP:-no}" != yes ] || [ "${E2E_CLIENT_UP:-no}" != yes ]; }; then
	E2E_HOST=local
	e2e_block OVR-BLOCK "overrides and the approval queue" "a guest is unreachable"
	return 0
fi

OVR_SAVE=/var/tmp/bodega-e2e-override
OVR_DB=/var/log/bodega/audit.db
OVR_DIR="${E2E_CLIENT_ROOT:-/var/tmp/bodega-e2e-clients}/override"
OVR_API="http://127.0.0.1:8080/api/v1"
OVR_DOC="docs/usage.md#bodega-override"

# ovr_restore puts the config, the audit store and the npm cache back. It
# reads what is saved rather than what this run did, so it also repairs a
# server an earlier run was killed on.
ovr_restore() {
	e2e_on server "sudo test -d $OVR_SAVE || exit 0; \
		sudo systemctl stop bodega; \
		if sudo test -f $OVR_SAVE/audit.db; then \
			sudo rm -f $OVR_DB $OVR_DB-wal $OVR_DB-shm; \
			for f in audit.db audit.db-wal audit.db-shm; do sudo test ! -f $OVR_SAVE/\$f || sudo mv $OVR_SAVE/\$f /var/log/bodega/\$f; done; \
		fi; \
		for p in left-pad minimist flatmap-stream; do \
			sudo rm -rf /var/lib/bodega/npm/\$p; \
			sudo test ! -e $OVR_SAVE/npm/\$p || sudo mv $OVR_SAVE/npm/\$p /var/lib/bodega/npm/\$p; \
		done; \
		sudo test ! -f $OVR_SAVE/config.json || sudo cp -p $OVR_SAVE/config.json /etc/bodega/config.json; \
		sudo rm -rf $OVR_SAVE" || true
	e2e_restart server || true
}

# cleanup is run.sh's own exit trap, which this one wraps rather than replaces.
ovr_on_exit() {
	ovr_restore
	cleanup
}

# ovr_posture is what the restore is judged by.
ovr_posture() {
	e2e_on server "sudo sha256sum /etc/bodega/config.json; sudo bodega policy age list; sudo bodega policy osv list; \
		sudo bodega policy list; sudo bodega token list; sudo bodega identity list; sudo bodega override list" || true
}

# ovr_api <method> <path> <token or -> [json] sets OVR_CODE and OVR_BODY.
ovr_api() {
	local auth="" data=""
	[ "$3" = - ] || auth="-H 'Authorization: Bearer $3'"
	[ -z "${4:-}" ] || data="-H 'Content-Type: application/json' -d '$4'"
	e2e_on server "curl -s --max-time 60 -X $1 $auth $data -w '\n%{http_code}' '$OVR_API$2'" || true
	OVR_CODE="${E2E_OUT##*$'\n'}"
	OVR_BODY="${E2E_OUT%$'\n'*}"
}

ovr_field() { printf '%s' "$OVR_BODY" | jq -r ".$1 // empty" 2>/dev/null || true; }

# ovr_request <token> <name> <version> <check> <expires> sets OVR_ID.
ovr_request() {
	ovr_api POST /overrides "$1" "{\"type\":\"npm\",\"name\":\"$2\",\"version\":\"$3\",\"check\":\"$4\",\"reason\":\"e2e run\",\"expires\":\"$5\"}"
	OVR_ID="$(ovr_field id)"
	OVR_ID="${OVR_ID:-none}"
}

# ovr_install <name> <version>: npm on the client, with bodega's copy and
# npm's own removed first. bodega serves a cached artifact without asking any
# policy, so an install against a warm cache would pass whatever the override
# said. The last line names the version that landed.
ovr_install() {
	e2e_on server "sudo rm -rf /var/lib/bodega/npm/$1" || true
	e2e_on client "rm -rf $OVR_DIR/work && mkdir -p $OVR_DIR/work && cd $OVR_DIR/work && \
		npm install --no-audit --no-fund --cache '$OVR_DIR/work/.cache' --registry '$E2E_BASE_URL/npm' $1@$2 2>&1; \
		echo \"landed: \$(node -p \"require('./node_modules/$1/package.json').version\" 2>/dev/null || echo nothing)\"" || true
}

# ovr_allowed and ovr_refused <id> <title> <name> <version> [check]
ovr_allowed() {
	ovr_install "$3" "$4"
	E2E_HOST=client
	check_contains "$1" "$2" "landed: $4" "$E2E_OUT" "$OVR_DOC" "npm install $3@$4"
	E2E_HOST=server
}
ovr_refused() {
	ovr_install "$3" "$4"
	E2E_HOST=client
	check_matches "$1" "$2" "\\($5, incident [0-9a-f]{12}\\).*landed: nothing" \
		"$(printf '%s' "$E2E_OUT" | tr '\n' ' ')" "$OVR_DOC" "npm install $3@$4"
	E2E_HOST=server
}

# ovr_row <name> <version> <check> sets OVR_ROW (the id) and OVR_ROW_JSON.
ovr_row() {
	e2e_on server "sudo bodega queue list --all --json" || true
	OVR_ROW_JSON="$(printf '%s' "$E2E_OUT" | jq -c --arg n "$1" --arg v "$2" --arg c "$3" \
		'[.[] | select(.pkg_name == $n and .pkg_version == $v and .check == $c)][0] // {}' 2>/dev/null || true)"
	OVR_ROW="$(printf '%s' "$OVR_ROW_JSON" | jq -r '.id // 0' 2>/dev/null || true)"
	OVR_ROW="${OVR_ROW:-0}"
}
ovr_row_field() { printf '%s' "$OVR_ROW_JSON" | jq -r "$1 // empty" 2>/dev/null || true; }

# ovr_token <label> <identity or -> <scope> sets OVR_TOKEN.
ovr_token() {
	local id
	e2e_bodega server "token generate $1 expiry 1d 'e2e override run' --scope $3" || true
	OVR_TOKEN="$(printf '%s\n' "$E2E_OUT" | awk '!f && $1 == "Token:" {print $2; f = 1}')"
	OVR_TOKEN="${OVR_TOKEN:-none}"
	id="$(printf '%s\n' "$E2E_OUT" | awk '!f && $1 == "ID:" {print $2; f = 1}')"
	[ "$2" = - ] || e2e_bodega server "identity bind token ${id:-none} $2" || true
}

# ---- setup -----------------------------------------------------------------

E2E_HOST=client
e2e_on client "command -v npm >/dev/null 2>&1 || { sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq && \
	sudo DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y -qq npm >/dev/null; }; npm --version" || true
check_eq OVR-01 "the client has npm" 0 "$E2E_RC" "test/e2e/README.md" "npm --version" "$E2E_RC"

E2E_HOST=server
ovr_restore
ovr_posture
ovr_before="$E2E_OUT"

trap ovr_on_exit EXIT
trap 'exit 130' INT TERM
e2e_on server "sudo systemctl stop bodega && sudo mkdir -p -m 0700 $OVR_SAVE/npm && \
	sudo cp -p /etc/bodega/config.json $OVR_SAVE/config.json && \
	for f in audit.db audit.db-wal audit.db-shm; do sudo test ! -f /var/log/bodega/\$f || sudo mv /var/log/bodega/\$f $OVR_SAVE/\$f || exit 1; done; \
	for p in left-pad minimist flatmap-stream; do sudo test ! -e /var/lib/bodega/npm/\$p || sudo mv /var/lib/bodega/npm/\$p $OVR_SAVE/npm/\$p || exit 1; done" || true
ovr_saved="$E2E_RC"
e2e_config_set server 'del(.override_single_operator, .override_quorum, .override_max_ttl) | .proxy_cache_enabled = true | .osv_api_fallback = true' || true
e2e_bodega server "policy age set npm 7300d block" || true
e2e_restart server || true
check_eq OVR-02 "the server starts on an empty audit store with its own set aside" "0 0" "$ovr_saved $E2E_RC" \
	"test/e2e/suites/52-override.sh" "systemctl start bodega" "$E2E_RC"

# Four people and a host nobody named. The operator's shell mints every token,
# so none of the four was minted by another.
ovr_token e2e-ovr-ci e2e-ci write:npm && ovr_ci="$OVR_TOKEN"
ovr_token e2e-ovr-dana e2e-dana read,approve && ovr_dana="$OVR_TOKEN"
ovr_token e2e-ovr-erin e2e-erin read,approve && ovr_erin="$OVR_TOKEN"
ovr_token e2e-ovr-frank e2e-frank read,write:npm,approve && ovr_frank="$OVR_TOKEN"
ovr_token e2e-ovr-nobody - write:npm,approve && ovr_nobody="$OVR_TOKEN"
e2e_bodega server "identity list" || true
check_matches OVR-03 "four tokens are bound to four identities" 'e2e-ci.*e2e-dana.*e2e-erin.*e2e-frank' \
	"$(printf '%s\n' "$E2E_OUT" | grep -Eo 'e2e-(ci|dana|erin|frank)' | sort -u | tr '\n' ' ')" \
	"$OVR_DOC" "bodega identity bind token"

# ---- two people ------------------------------------------------------------

ovr_refused OVR-AGE-01 "npm is refused a version inside the age gate" left-pad 1.3.0 age
ovr_row left-pad 1.3.0 age
check_eq OVR-AGE-02 "the refusal opens a queue row" open "$(ovr_row_field .state)" \
	"docs/usage.md#bodega-queue" "bodega queue list"
check_eq OVR-AGE-03 "the row names the client that asked" "${E2E_CLIENT_ADDR:-}" "$(ovr_row_field '.requesters[0].client_ip')" \
	"docs/usage.md#bodega-queue" "bodega queue list --json"

ovr_request - left-pad 1.3.0 age 1h
check_eq OVR-WHO-01 "a request with no token is refused" 401 "$OVR_CODE" "docs/usage.md#override-endpoints" "POST /api/v1/overrides"
ovr_request "$ovr_nobody" left-pad 1.3.0 age 1h
check_eq OVR-WHO-02 "a token bound to nobody cannot request" 401 "$OVR_CODE" "docs/usage.md#override-endpoints" "POST /api/v1/overrides"
ovr_request "$ovr_dana" left-pad 1.3.0 age 1h
check_eq OVR-WHO-03 "a token without write cannot request" 403 "$OVR_CODE" "docs/usage.md#override-endpoints" "POST /api/v1/overrides"
ovr_request "$ovr_ci" left-pad 1.3.0 age 60d
check_eq OVR-WHO-04 "an expiry past override_max_ttl is refused" 400 "$OVR_CODE" "$OVR_DOC" "POST /api/v1/overrides expires 60d"

ovr_request "$ovr_ci" left-pad 1.3.0 age 1h
check_eq OVR-TWO-01 "a token holding write requests, and does not count toward the two" "201 false 2" \
	"$OVR_CODE $(printf '%s' "$OVR_BODY" | jq -r '"\(.requester_counts) \(.approvals_needed)"' 2>/dev/null || true)" \
	"$OVR_DOC" "POST /api/v1/overrides"
ovr_api POST "/overrides/$OVR_ID/approve" "$ovr_ci"
check_eq OVR-TWO-02 "a token without approve cannot vote" 403 "$OVR_CODE" "docs/usage.md#override-endpoints" "POST /api/v1/overrides/{id}/approve"
ovr_refused OVR-TWO-03 "a request alone releases nothing" left-pad 1.3.0 age

ovr_api POST "/overrides/$OVR_ID/approve" "$ovr_dana"
check_eq OVR-TWO-04 "the first approval leaves one to go" "200 pending 1" "$OVR_CODE $(ovr_field status) $(ovr_field approvals_needed)" \
	"$OVR_DOC" "POST /api/v1/overrides/{id}/approve"
ovr_api POST "/overrides/$OVR_ID/approve" "$ovr_dana"
check_eq OVR-TWO-05 "the same person cannot approve twice" 409 "$OVR_CODE" "docs/usage.md#override-endpoints" "POST /api/v1/overrides/{id}/approve"
ovr_refused OVR-TWO-06 "one approval releases nothing" left-pad 1.3.0 age

ovr_api POST "/overrides/$OVR_ID/approve" "$ovr_erin"
check_eq OVR-TWO-07 "the second person's approval makes it active" "200 active" "$OVR_CODE $(ovr_field status)" \
	"$OVR_DOC" "POST /api/v1/overrides/{id}/approve"
ovr_allowed OVR-TWO-08 "npm installs the released version" left-pad 1.3.0
e2e_bodega server "audit admissions npm left-pad 1.3.0 --json" || true
check_eq OVR-TWO-09 "the admission names the override it was released by" "overridden $OVR_ID" \
	"$(printf '%s' "$E2E_OUT" | jq -r '.[0].checks[] | select(.check == "age") | "\(.status) \(.override)"' 2>/dev/null || true)" \
	"$OVR_DOC" "bodega audit admissions npm left-pad 1.3.0 --json"
ovr_refused OVR-TWO-10 "another version of the same package stays refused" left-pad 1.2.0 age

ovr_api POST "/overrides/$OVR_ID/reject" "$ovr_dana"
check_eq OVR-REJ-04 "someone who approved it cannot vote again to reject it" 409 "$OVR_CODE" \
	"docs/usage.md#override-endpoints" "POST /api/v1/overrides/{id}/reject"
ovr_api POST "/overrides/$OVR_ID/reject" "$ovr_frank"
check_eq OVR-REJ-01 "one rejection ends an active override" "200 rejected" "$OVR_CODE $(ovr_field status)" \
	"$OVR_DOC" "POST /api/v1/overrides/{id}/reject"
ovr_refused OVR-REJ-02 "npm is refused the version again" left-pad 1.3.0 age
ovr_api POST "/overrides/$OVR_ID/approve" "$ovr_frank"
check_eq OVR-REJ-03 "a rejected override takes no more votes" 409 "$OVR_CODE" "docs/usage.md#override-endpoints" "POST /api/v1/overrides/{id}/approve"

# ---- one person posing as two ----------------------------------------------
#
# The operator who mints a token can hold it. A request from that operator
# approved by such a token is one person twice.

e2e_bodega server "override request npm left-pad 1.3.0 --check age --reason 'e2e self' --expires 1h --json" || true
OVR_BODY="$E2E_OUT"
OVR_ID="$(ovr_field id)"
OVR_ID="${OVR_ID:-none}"
e2e_bodega server "override approve $OVR_ID" || true
check_matches OVR-SELF-01 "the requester cannot approve their own request" '^[1-9].*cannot approve their own' \
	"$E2E_RC $(printf '%s' "$E2E_ERR$E2E_OUT" | tr '\n' ' ')" "$OVR_DOC" "bodega override approve {id}" "$E2E_RC"
ovr_api POST "/overrides/$OVR_ID/approve" "$ovr_dana"
check_eq OVR-SELF-02 "an approval from a token the requester minted does not count" "200 pending false" \
	"$OVR_CODE $(ovr_field status) $(printf '%s' "$OVR_BODY" | jq -r '.votes[-1].counted' 2>/dev/null || true)" \
	"$OVR_DOC" "POST /api/v1/overrides/{id}/approve"
ovr_refused OVR-SELF-03 "that approval releases nothing" left-pad 1.3.0 age
ovr_api POST "/overrides/$OVR_ID/reject" "$ovr_erin"

# ---- expiry ----------------------------------------------------------------

ovr_request "$ovr_frank" left-pad 1.3.0 age 45s
ovr_short="$OVR_ID"
check_eq OVR-EXP-01 "a requester who holds approve counts as one of the two" "201 1" "$OVR_CODE $(ovr_field approvals_needed)" \
	"$OVR_DOC" "POST /api/v1/overrides"
ovr_api POST "/overrides/$ovr_short/approve" "$ovr_dana"
ovr_allowed OVR-EXP-02 "npm installs the version before the expiry" left-pad 1.3.0
e2e_on server "for i in \$(seq 60); do sudo bodega override list --expired --json | jq -e '.[] | select(.id == \"$ovr_short\")' >/dev/null && exit 0; sleep 1; done; exit 1" || true
check_eq OVR-EXP-03 "the override is listed as expired with nobody acting" 0 "$E2E_RC" "$OVR_DOC" "bodega override list --expired" "$E2E_RC"
ovr_refused OVR-EXP-04 "npm is refused the version after the expiry" left-pad 1.3.0 age
ovr_api POST "/overrides/$ovr_short/approve" "$ovr_erin"
check_eq OVR-EXP-05 "an expired override takes no more votes" 409 "$OVR_CODE" "docs/usage.md#override-endpoints" "POST /api/v1/overrides/{id}/approve"

# ---- from the queue --------------------------------------------------------

ovr_row left-pad 1.3.0 age
ovr_api POST "/queue/$OVR_ROW/approve" "$ovr_ci" '{"reason":"e2e run"}'
check_eq OVR-Q-01 "a token without approve cannot approve a queue row" 403 "$OVR_CODE" "docs/usage.md#queue-endpoints" "POST /api/v1/queue/{id}/approve"
ovr_api POST "/queue/$OVR_ROW/approve" "$ovr_frank" '{"reason":"e2e run"}'
check_eq OVR-Q-02 "approving an age row requests an override" 200 "$OVR_CODE" "docs/usage.md#bodega-queue" "POST /api/v1/queue/{id}/approve"
ovr_refused OVR-Q-03 "one person's queue approval releases nothing" left-pad 1.3.0 age
ovr_row left-pad 1.3.0 age
check_eq OVR-Q-04 "the row reopens while the second approval is missing" open "$(ovr_row_field .state)" \
	"docs/usage.md#bodega-queue" "bodega queue list"
e2e_on server "sudo bodega override list --pending --json" || true
OVR_ID="$(printf '%s' "$E2E_OUT" | jq -r '[.[] | select(.pkg_name == "left-pad" and .requested_by == "e2e-frank")][0].id // "none"' 2>/dev/null || true)"
ovr_api POST "/overrides/$OVR_ID/approve" "$ovr_dana"
ovr_allowed OVR-Q-05 "npm installs it once a second person approves" left-pad 1.3.0
ovr_api POST "/overrides/$OVR_ID/reject" "$ovr_frank"

ovr_install left-pad 1.2.0
ovr_row left-pad 1.2.0 age
e2e_bodega server "queue dismiss $OVR_ROW --reason 'e2e run'" || true
ovr_row left-pad 1.2.0 age
check_eq OVR-Q-06 "a dismissal closes the row" dismissed "$(ovr_row_field .state)" "docs/usage.md#bodega-queue" "bodega queue dismiss {id}"
ovr_refused OVR-Q-07 "a dismissed version stays refused" left-pad 1.2.0 age

# ---- the allow-list --------------------------------------------------------

e2e_bodega server "policy age remove npm" || true
e2e_bodega server "policy add npm e2e-override-allowed 'e2e run'" || true
e2e_restart server || true
ovr_refused OVR-ALW-01 "npm is refused a package no rule names" left-pad 1.3.0 allow-list
ovr_request "$ovr_frank" left-pad 1.3.0 allowlist 1h
ovr_api POST "/overrides/$OVR_ID/approve" "$ovr_dana"
check_eq OVR-ALW-02 "an allow-list override takes two people" "200 active" "$OVR_CODE $(ovr_field status)" "$OVR_DOC" "POST /api/v1/overrides/{id}/approve"
ovr_allowed OVR-ALW-03 "npm installs the version the override names" left-pad 1.3.0
ovr_refused OVR-ALW-04 "another version of the package stays refused" left-pad 1.2.0 allow-list
ovr_api POST "/overrides/$OVR_ID/reject" "$ovr_frank"

ovr_row left-pad 1.2.0 allow-list
e2e_bodega server "queue approve $OVR_ROW --reason 'e2e run'" || true
check_contains OVR-ALW-05 "approving an allow-list row adds the rule" "added allow-list rule npm" "$E2E_OUT$E2E_ERR" \
	"docs/usage.md#bodega-queue" "bodega queue approve {id}" "$E2E_RC"
e2e_restart server || true
ovr_allowed OVR-ALW-06 "npm installs the package the new rule names" left-pad 1.2.0
e2e_bodega server "policy remove left-pad --type npm" || true
e2e_bodega server "policy remove e2e-override-allowed --type npm" || true

# ---- one operator ----------------------------------------------------------
#
# override_single_operator lets one person release an age refusal and nothing
# else, so each check that is not age is asked the same question with the key
# set.

e2e_on server "sudo jq '.override_single_operator = [\"osv\"]' /etc/bodega/config.json | sudo tee $OVR_SAVE/refused.json >/dev/null; \
	sudo env BODEGA_CONFIG_FILE=$OVR_SAVE/refused.json bodega policy age list 2>&1" || true
check_matches OVR-ONE-01 "the config refuses a check other than age" '^[1-9].*override_single_operator' \
	"$E2E_RC $(printf '%s' "$E2E_OUT" | tr '\n' ' ')" "$OVR_DOC" "override_single_operator: [\"osv\"]" "$E2E_RC"

e2e_bodega server "policy age set npm 7300d block" || true
e2e_config_set server '.override_single_operator = ["age"]' || true
e2e_restart server || true
ovr_refused OVR-ONE-02 "the key alone releases nothing" left-pad 1.3.0 age
ovr_request "$ovr_frank" left-pad 1.3.0 age 1h
check_eq OVR-ONE-03 "a direct request still needs a second person" "201 pending 1" "$OVR_CODE $(ovr_field status) $(ovr_field approvals_needed)" \
	"$OVR_DOC" "POST /api/v1/overrides"
ovr_row left-pad 1.3.0 age
e2e_bodega server "queue approve $OVR_ROW --reason 'e2e run' --expires 1h" || true
check_contains OVR-ONE-04 "one operator releases an age row" "alone under override_single_operator" "$E2E_OUT$E2E_ERR" \
	"$OVR_DOC" "bodega queue approve {id} --expires 1h" "$E2E_RC"
ovr_allowed OVR-ONE-05 "npm installs the version one operator released" left-pad 1.3.0
ovr_refused OVR-ONE-06 "another version stays refused" left-pad 1.2.0 age
e2e_on server "sudo bodega override list --active --json" || true
ovr_one="$(printf '%s' "$E2E_OUT" | jq -r '[.[] | select(.single_operator)] | if length == 1 then .[0].id else "none" end' 2>/dev/null || true)"
check_matches OVR-ONE-07 "the release is marked single_operator" '^[0-9a-f]{16}$' "$ovr_one" "$OVR_DOC" "bodega override list --active --json"
e2e_bodega server "override reject ${ovr_one:-none}" || true
ovr_refused OVR-ONE-08 "the operator ends the release early" left-pad 1.3.0 age

e2e_bodega server "policy age remove npm" || true
e2e_bodega server "policy osv set npm block" || true
e2e_restart server || true
ovr_refused OVR-ONE-09 "npm is refused a version with an advisory" minimist 1.2.0 osv
ovr_row minimist 1.2.0 osv
e2e_bodega server "queue approve $OVR_ROW --reason 'e2e run' --expires 1h" || true
check_matches OVR-ONE-10 "one operator's approval of an advisory is a request" 'requested override .*1 more identit' \
	"$(printf '%s' "$E2E_OUT$E2E_ERR" | tr '\n' ' ')" "$OVR_DOC" "bodega queue approve {id}" "$E2E_RC"
ovr_refused OVR-ONE-11 "one operator cannot release an advisory" minimist 1.2.0 osv

# ---- what nobody can release -----------------------------------------------
#
# The override is filed and approved by two people before bodega has seen the
# version, which is the one order that gets an override of malware on record.

ovr_mal_get() {
	e2e_on server "sudo rm -rf /var/lib/bodega/npm/flatmap-stream" || true
	E2E_HOST=client
	e2e_on client "curl -s --max-time 60 -w '\n%{http_code}' '$E2E_BASE_URL/npm/flatmap-stream/-/flatmap-stream-0.1.1.tgz' | tr -d '\000' | tr '\n' ' '" || true
	check_matches "$1" "$2" 'malware.*incident [0-9a-f]{12}.* 403$' "$E2E_OUT" \
		"$OVR_DOC" "GET /npm/flatmap-stream/-/flatmap-stream-0.1.1.tgz"
	E2E_HOST=server
}
ovr_request "$ovr_frank" flatmap-stream 0.1.1 osv 1h
ovr_api POST "/overrides/$OVR_ID/approve" "$ovr_dana"
check_eq OVR-MAL-01 "two people approve an override of malware bodega has not seen" "200 active" "$OVR_CODE $(ovr_field status)" \
	"$OVR_DOC" "POST /api/v1/overrides/{id}/approve"
ovr_mal_get OVR-MAL-02 "the malware is refused with the override active"
ovr_request "$ovr_frank" flatmap-stream 0.1.1 osv 1h
check_eq OVR-MAL-03 "no override of it can be requested once it has been refused" 400 "$OVR_CODE" "$OVR_DOC" "POST /api/v1/overrides"
ovr_row flatmap-stream 0.1.1 malware
e2e_bodega server "queue approve $OVR_ROW --reason 'e2e run'" || true
check_matches OVR-MAL-04 "the queue will not approve it" '^[1-9].*dismiss it instead' \
	"$E2E_RC $(printf '%s' "$E2E_ERR$E2E_OUT" | tr '\n' ' ')" "docs/usage.md#bodega-queue" "bodega queue approve {id}" "$E2E_RC"
ovr_mal_get OVR-MAL-05 "the malware is still refused"

# ---- the record ------------------------------------------------------------

ovr_log=""
for ovr_who in "e2e-ci requested" "e2e-erin approve" "e2e-frank reject"; do
	e2e_bodega server "audit events --type override --actor ${ovr_who% *} --limit 100" || true
	case "$E2E_OUT" in *"${ovr_who#* }"*) ovr_log="$ovr_log${ovr_who#* } " ;; esac
done
check_eq OVR-LOG-01 "the audit trail names who requested, approved and rejected" "requested approve reject " "$ovr_log" \
	"$OVR_DOC" "bodega audit events --type override --actor {name}"

# ---- restore ---------------------------------------------------------------

ovr_restore
ovr_up="$E2E_RC"
trap cleanup EXIT
trap - INT TERM
ovr_posture
check_eq OVR-90 "the server comes back with its config, policies and audit store" "0 $ovr_before" "$ovr_up $E2E_OUT" \
	"test/e2e/suites/52-override.sh" "systemctl restart bodega"
e2e_on client "rm -rf $OVR_DIR" || true

unset OVR_SAVE OVR_DB OVR_DIR OVR_API OVR_DOC OVR_CODE OVR_BODY OVR_ID OVR_ROW OVR_ROW_JSON OVR_TOKEN
unset ovr_log ovr_who ovr_before ovr_saved ovr_up ovr_ci ovr_dana ovr_erin ovr_frank ovr_nobody ovr_short ovr_one
unset -f ovr_restore ovr_posture ovr_api ovr_field ovr_request ovr_install ovr_allowed ovr_refused \
	ovr_row ovr_row_field ovr_token ovr_mal_get
