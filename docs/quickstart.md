# Quick start

Install one npm package through bodega, inspect the audit record, refuse that version, and restore access.
This trial uses temporary directories and a loopback listener.
It leaves your normal npm configuration alone.

For a persistent server, follow the [operations runbook](runbook.md) after the trial.
These instructions describe the source revision you are reading; use the documentation at your release tag when running a published binary.

## 1. Build from source

You need Git, GNU make, the Go version named in `go.mod`, Node.js with npm, and curl.
Run the commands on Linux, FreeBSD, or macOS.
Port 18080 must be free.
Use a host without an existing bodega service or system keys: a separate config file does not isolate the keys and [token](usage.md#token) [pepper](usage.md#pepper) discovered under `/etc/bodega`.

Start a temporary shell for the trial:

```bash
sh
```

Run the remaining commands in that shell.
Clear inherited bodega settings so they cannot redirect a command to another server or state directory:

```bash
unset BODEGA_SERVER BODEGA_TOKEN BODEGA_CONFIG_FILE BODEGA_MANIFEST_DIR
unset BODEGA_PUBLIC_URL BODEGA_LISTEN_ADDR BODEGA_LOG_LEVEL BODEGA_MEMORY_LIMIT
unset BOOTSTRAP_BUILD_ROOT REPO_BUCKET AWS_REGION
```

Build the binary:

```bash
git clone https://github.com/ravinald/bodega.git
cd bodega
make build
export BODEGA_BIN="$PWD/dist/bodega"
```

On FreeBSD, install `gmake` and `go127`, add `/usr/local/go127/bin` to `PATH`, and use `gmake build`.
[Platforms](usage.md#platforms) describes server and client support.
No system installation or root access is needed for this trial.

## 2. Create isolated state

```bash
export BODEGA_TRIAL="$(mktemp -d)"
export BODEGA_CONFIG_FILE="$BODEGA_TRIAL/config.json"
cat > "$BODEGA_CONFIG_FILE" <<JSON
{
  "storage_backend": "local",
  "storage_path": "$BODEGA_TRIAL/storage",
  "build_root": "$BODEGA_TRIAL/build",
  "log_dir": "$BODEGA_TRIAL/logs"
}
JSON
```

Every bodega command below uses this configuration.
The audit database defaults to `log_dir/audit.db`, and manifests live under `storage_path/manifests`.

## 3. Fetch a package

Import a pinned package, then fetch and store its bytes from the public npm registry:

```bash
"$BODEGA_BIN" pkg import - <<'JSON'
{
  "name": "is-number",
  "type": "npm",
  "versions": [{"version": "7.0.0"}]
}
JSON
"$BODEGA_BIN" build upload npm is-number
```

The import reports `Imported npm/is-number (1 version(s))`.
The upload records a checksum and reports one uploaded file.
A warning about the missing OSV database is expected in this empty trial: no vulnerability database has been downloaded.
It does not certify the package as safe.
[Fresh-install policy](#what-a-fresh-install-enforces) explains the defaults.

## 4. Start bodega and install through it

```bash
"$BODEGA_BIN" serve --addr 127.0.0.1:18080 --allow-plaintext > "$BODEGA_TRIAL/server.log" 2>&1 &
export BODEGA_TRIAL_PID=$!
curl --retry 10 --retry-connrefused --retry-delay 1 -fsS http://127.0.0.1:18080/api/v1/status
```

If startup fails, read `"$BODEGA_TRIAL/server.log"`.
Plain HTTP is limited to loopback here; a persistent service needs [TLS and client trust](usage.md#http-server).

```bash
npm install --prefix "$BODEGA_TRIAL/client" --cache "$BODEGA_TRIAL/npm-cache" --registry http://127.0.0.1:18080/npm/ --ignore-scripts --no-audit --no-fund is-number@7.0.0
"$BODEGA_BIN" audit events --type serve_fetch --pkg-type npm --name is-number --limit 5
```

npm reports one installed package.
The audit output shows successful requests from `127.0.0.1`.
Open `http://127.0.0.1:18080/` to browse the same catalog.
This trial has no [identity binding](usage.md#identity-binding), so the audit's identity column is empty.

## 5. Refuse the version, then undo it

```bash
"$BODEGA_BIN" pkg hide npm is-number 7.0.0
curl -sS -o "$BODEGA_TRIAL/refusal.txt" -w '%{http_code}\n' http://127.0.0.1:18080/npm/is-number/-/is-number-7.0.0.tgz
"$BODEGA_BIN" audit events --type denied --limit 5
```

The hide command reports that the version is hidden and asks the running server to reload.
The direct request returns `404`, with a refusal explanation in `refusal.txt` and a `denied` event whose status is `hidden`.
It avoids npm's local cache, which could satisfy another install without contacting bodega.
Reload is asynchronous; repeat the request if it races the reload.
If the CLI reports that reload failed, resolve that warning before checking the response.

`hide` is a toggle.
Run it once more to restore the version:

```bash
"$BODEGA_BIN" pkg hide npm is-number 7.0.0
curl -fsS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18080/npm/is-number/-/is-number-7.0.0.tgz
```

The response returns to `200`.
The package already installed in the trial client remains installed throughout.
For an actual incident, use the [quarantine workflow](quarantine/README.md) and inventory to identify hosts that need remediation.

## 6. Stop and clean up

```bash
kill "$BODEGA_TRIAL_PID"
wait "$BODEGA_TRIAL_PID"
printf 'Trial files: %s\n' "$BODEGA_TRIAL"
```

Keep that directory if you want to inspect the manifests, artifacts, logs, or audit database.
When finished:

```bash
rm -rf -- "$BODEGA_TRIAL"
```

Leave the temporary shell to return to your original environment:

```bash
exit
```

## What a fresh install enforces

Defaults help evaluation; choose the policy for your deployment before connecting a fleet.

| Control             | Fresh-install behavior                                                                      | Operator action                                                                                                                                                        |
| ------------------- | ------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Release age         | npm and PyPI versions younger than seven days warn and are admitted                         | Inspect [`bodega policy age list`](usage.md#bodega-policy-age-setlistremove); choose `warn` or `block` by ecosystem                                                    |
| OSV malware         | Blocks known malware when the local database can answer                                     | Run [`bodega policy osv sync`](usage.md#bodega-policy-osv-syncsetlistremoverescanmalware) and install the [scheduled sync](usage.md#scheduled-sync)                    |
| OSV advisories      | No advisory rule is configured                                                              | Add rules such as [`bodega policy osv set npm warn`](usage.md#bodega-policy-osv-syncsetlistremoverescanmalware), then review findings before enforcing                 |
| Upstream provenance | Supported provenance checks default to `warn`                                               | Review [provenance policy](usage.md#bodega-policy-provenance-setlist) and configure the required publisher identity and action                                         |
| Name similarity     | Near matches to popular package names warn by default, subject to the documented exemptions | Inspect [`bodega policy similarity list`](usage.md#bodega-policy-similarity-setlistload) and review [similarity policy](usage.md#bodega-policy-similarity-setlistload) |
| Source policy       | No source restriction until rules are added                                                 | Follow [rolling out enforcement](usage.md#rolling-out-enforcement)                                                                                                     |

A missing or stale OSV database cannot establish that a version is clean.
Read the warning and admission evidence.
Checksum pinning detects bytes that change after the first fetch; it does not establish that the first fetch was trustworthy.

The seeded age rules run once.
Older installations and installations where an operator removed them do not gain them again on upgrade.
Other ecosystems have distinct dating support: apt can use mirrored `Release` dates, with `warn` recommended so security updates are not delayed.
See [age policy](usage.md#bodega-policy-age-setlistremove) for support and cache behavior; changing an admission rule is not a substitute for quarantining an artifact already admitted.

## Move to a persistent service

1. Use the [operations runbook](runbook.md) for storage, service installation, authentication, recovery, and upgrades.
   Keep trial state separate from the deployment.
2. Configure the [native clients](clients.md) your hosts use, then verify a real install and its audit record.
   For apt, install the client's [CA bundle](usage.md#tls) before replacing its upstream sources, configure [repository signing](usage.md#signing-the-apt-repository), and verify the signing-key fingerprint independently.
3. Roll out [policy enforcement](usage.md#rolling-out-enforcement) with a baseline and observed requests.
   Run [`bodega doctor`](usage.md#bodega-doctor---write-credentials---token-token---url-url---configure-systems---apply---suite-codename---abi-abi---release-n---archive-archive---ca-file-pem---quiet-ubuntu-pro---quiet-os-callers---composer-lock-path---restore-ubuntu-pro---restore-os-callers---restore-apt-sources---ntp-server-host---write-apt-sources---write-pkg-repo---allow-plaintext) to find client routes that still bypass the repository.
4. Configure [Publishing](usage.md#publishing) for npm, PyPI, and Maven build output, or [OCI push](usage.md#oci-push) for images, Helm charts, and other artifacts.
   Set the publisher's [write scope and permitted source address](usage.md#who-can-publish).
   OCI pushes need [`oci_local_registry`](usage.md#oci-push); mirrored registries remain pull only.

### Configure a client with the setup script

`/client/` serves only a host bodega can identify, so give the client an [identity binding](usage.md#identity-binding) on the server first:

- **By address**, with [`bodega identity bind cidr`](usage.md#bodega-identity-bindunbindlist) as below.
  Behind a reverse proxy, it matches only once [`trusted_proxies`](usage.md#a-forwarded-address-needs-trusted_proxies-answered) is set.
- **By [token](usage.md#token)**: mint one with [`bodega token generate`](usage.md#bodega-token-generate-label-expiry-durationdatenever-comment---scope-scope), bind it with [`bodega identity bind token`](usage.md#bodega-identity-bindunbindlist), and present it as `BODEGA_TOKEN` to the setup script or with [`bodega doctor --write-credentials`](usage.md#bodega-doctor---write-credentials---token-token---url-url---configure-systems---apply---suite-codename---abi-abi---release-n---archive-archive---ca-file-pem---quiet-ubuntu-pro---quiet-os-callers---composer-lock-path---restore-ubuntu-pro---restore-os-callers---restore-apt-sources---ntp-server-host---write-apt-sources---write-pkg-repo---allow-plaintext).
  [Naming the host in the audit trail](usage.md#naming-the-host-in-the-audit-trail) has the full recipe.

For the address route, replace this example address and name with the client's actual source address and host identity:

```bash
bodega identity bind cidr 192.0.2.10/32 devbox-3
```

Then, on that client, fetch the script over trusted TLS, read it, and compare its digest with `client_setup_sha256` in `GET /api/v1/status`:

```bash
curl -fsS -o setup.sh https://bodega.example.com/client/setup.sh
sha256sum setup.sh                    # FreeBSD: sha256 setup.sh
sh setup.sh --url https://bodega.example.com
sudo sh setup.sh --url https://bodega.example.com --apply
```

The first run prints a diff.
`--apply` backs up replaced files beside their originals.
Use `--systems apt,pypi` to limit the changes.
[Setup script](usage.md#setup-script) documents trust, required client tools and supported configuration; `bodega doctor --configure` provides the same workflow when the client has the binary.
