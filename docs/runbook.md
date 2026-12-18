# Operations runbook

Run bodega as a persistent service only after a disposable client can install through it.
Bodega is pre-1.0: record the binary version or source commit alongside its configuration and backup.
Read the release notes before upgrading and validate the package types your hosts depend on against the [package support](../README.md#features).

## Before you put clients on it

1. Follow the [quick start](quickstart.md) with a single package and a disposable client.
2. Configure [TLS and client trust](usage.md#http-server).
   Use the hostname of your own package server.
3. Configure [authentication](usage.md#authentication) and [scopes](usage.md#scope).
   Separate client reads from administration and approvals.
4. Review [source policy, release age, and vulnerability handling](usage.md#supply-chain-management) for each package type you serve.
   Run [`bodega policy osv sync`](usage.md#bodega-policy-osv-syncsetlistremoverescanmalware) once and install the [daily sync](usage.md#scheduled-sync), or the vulnerability gate has no database and admits every version with a warning.
5. Run [`bodega doctor`](usage.md#bodega-doctor---write-credentials---token-token---url-url---configure-systems---apply---suite-codename---abi-abi---release-n---archive-archive---ca-file-pem---quiet-ubuntu-pro---quiet-os-callers---composer-lock-path---restore-ubuntu-pro---restore-os-callers---restore-apt-sources---ntp-server-host---write-apt-sources---write-pkg-repo---allow-plaintext) on the relevant hosts and inspect the findings.
   Review changes before applying client configuration.
6. Install the [systemd unit](usage.md#running-under-systemd) or [rc.d service](usage.md#running-under-rcd), then test service restart and a real client installation.

## Choose storage and install the service

Use local storage for the first deployment unless you already need an object store.
Set [`storage_path`](usage.md#configuration), [`log_dir`](usage.md#configuration) and any [`manifest_dir`](usage.md#configuration) override to absolute paths.
Size disk and memory using the [sizing guide](sizing.md); artifacts, proxy spool space, the audit database and OSV data all consume capacity.

For S3, follow [S3 setup](usage.md#s3-setup), run [`bodega init check`](usage.md#bodega-init-backend) with the service's credentials, and include local control state in the backup even though artifacts live remotely.
The [configuration reference](usage.md#configuration) covers other backends and per-type placement.

Install the [systemd service](usage.md#running-under-systemd) on Linux or [rc.d service](usage.md#running-under-rcd) on FreeBSD.
The Linux instructions include the service account, config, TLS files, apt signing credential, ownership, startup and logs.
Run administrative commands against that service's configuration, not an unprivileged user's default config.

## Introduce policy and clients

Follow [rolling out enforcement](usage.md#rolling-out-enforcement): import a baseline of existing packages, observe requests, inspect [`bodega policy report`](usage.md#bodega-policy-report---since-duration---json), then choose which gates should block.
Record exceptions and their expiry.
The [quick start's defaults](quickstart.md#what-a-fresh-install-enforces) describe a fresh database; an upgraded deployment retains its policy decisions.

Bind each client's identity before requesting `/client/setup.sh`.
Preview configuration changes, apply only the intended package managers, then verify a native install and its `serve_fetch` event.
Use the [client guide](clients.md) for package-manager-specific routes that can still bypass bodega, and [TLS](usage.md#tls) for serving from a private CA.
Network controls must enforce any requirement that clients reach no upstream directly.

For CI, configure [Publishing](usage.md#publishing) for npm, PyPI, and Maven output, or [OCI push](usage.md#oci-push) for images, Helm charts, and other artifacts.
Grant the runner's [token](usage.md#token) the required [write scope](usage.md#who-can-publish), and allow the runner's address with [`bodega acl admin add`](usage.md#bodega-acl-admindenyproxies-addremovelist-cidr): [`admin_permit_cidr`](usage.md#bodega-acl-admindenyproxies-addremovelist-cidr) in the config file is copied into the audit database on first start, and editing it afterward changes nothing.
Enable [`oci_local_registry`](usage.md#oci-push) before pushing OCI content, and size the spool for uploads.
The publishing reference covers immutable package versions, movable OCI tags, and the request limits.

Validate both publish and consume with the native client.
Published artifacts record their publisher instead of running the upstream admission checks; apply your build pipeline's checks before publishing.
Schedule [`bodega gc oci`](usage.md#bodega-gc-oci---apply---grace-duration---json) on the serving host and keep its grace period longer than the slowest push.

## Check repository health

Use [`bodega status`](usage.md#bodega-status-type) to inspect repository state and [`bodega build status`](usage.md#bodega-build-status-type) to inspect the build pipeline.
Use the [audit trail](usage.md#audit-trail) to investigate refusals and fetch activity.
The [web dashboard](usage.md#web-dashboard) and [shell](usage.md#tui) provide interactive views.

The [inventory guide](usage.md#inventory) explains how to compare installed packages with what Bodega served.
A working server alone does not prove clients are using it.

## Investigate a failed install

| Symptom                          | Check first                                                                                                                 |
| -------------------------------- | --------------------------------------------------------------------------------------------------------------------------- |
| TLS or trust error               | Client CA trust, server certificate, hostname, and the configured registry URL.                                             |
| Authentication or access refusal | [Token](usage.md#token) expiry and [scope](usage.md#scope), network identity, host profile, and the matching audit event.   |
| Version missing or refused       | Source policy, hidden or frozen versions, admission checks, and client-visible metadata.                                    |
| Upstream fetch failure           | Upstream reachability, registry credentials, proxy configuration, and whether the artifact already exists in storage.       |
| Checksum mismatch                | The recorded digest and upstream bytes. Preserve the evidence and investigate before replacing artifacts or changing trust. |
| Manifest or storage disagreement | [Manifest integrity and repair](usage.md#manifest-integrity), plus [storage placement](usage.md#configuration).             |

Consult the [command reference](usage.md#commands) for the relevant inspection command and its options.
Keep the failure time, package type, package name, version, and host identity together when investigating.

## Quarantine a compromised version

Follow the [quarantine workflow](quarantine/README.md) to tombstone the bad version and pin a known-good release.
The guide covers the [CLI](quarantine/cli.md), [TUI](quarantine/tui.md), and [API](quarantine/api.md), including rollback.

Quarantining affects what the repository serves.
It does not uninstall software already on a host.
Use inventory to identify affected hosts and perform remediation there.

## Back up and restore

Treat the repository and its control state as one recovery set.
Record the configured paths and backend placement first; defaults are not enough when a deployment overrides them.

| State                     | What recovery needs                                                                                                                                                                              |
| ------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Configuration and service | Config file, environment/credential references, unit and drop-ins, binary version and digest                                                                                                     |
| Catalog and artifacts     | Manifests, artifact bytes and accompanying metadata/attestations on every configured backend                                                                                                     |
| Audit database            | Event history under the SQLite sink, plus identities, [token](usage.md#token) hashes, ACLs, policies, pins, checksums and admissions; this database is required even with an external event sink |
| Keys and secrets          | The existing token [pepper](usage.md#pepper), repository signing keys, attestation keys, TLS key/chain and external credential sources                                                           |
| Other local state         | OSV data, configured keyrings and any paths outside the default trees                                                                                                                            |

Preserve the pepper with the token database: replacing it invalidates existing tokens.
Record signing-key fingerprints outside the server so a restore can be checked against a separate record.
Encrypt backup copies, restrict access and keep a copy off the serving host.

### Offline backup of the default Linux filesystem layout

This example covers `storage_backend: local`, `/etc/bodega`, `/var/lib/bodega`, `/var/log/bodega`, the SQLite audit sink and the systemd unit.
Extend it for custom paths, additional backends, external event sinks and credentials stored elsewhere.
Pause scheduled jobs and other CLI writers before stopping the service.
A server stop alone does not stop an independent `build` or policy-sync process.

```bash
backup="/var/backups/bodega/$(date -u +%Y%m%dT%H%M%SZ)"
sudo install -d -m 0700 "$backup"
sudo systemctl stop bodega
sudo tar --acls --xattrs -C / -cpf "$backup/state.tar" etc/bodega var/lib/bodega var/log/bodega
sudo install -m 0755 /usr/local/bin/bodega "$backup/bodega"
sudo sh -c 'systemctl cat bodega > "$1/bodega.service"' sh "$backup"
sudo sh -c 'cd "$1" && sha256sum state.tar bodega bodega.service > SHA256SUMS' sh "$backup"
sudo systemctl start bodega
```

Check each command succeeds before continuing.
The root-only backup directory contains unencrypted secrets; encrypt the recovery set before transferring it to backup storage.
Resume scheduled writers after startup and confirm a client install.
The captured unit includes drop-ins; note any external `EnvironmentFile`, credentials or certificates it references and back those up too.

An online backup needs a coordinated snapshot or SQLite's backup interface.
Copying only `audit.db` while writers run can omit committed WAL data.
An external event sink needs its own backup/retention procedure.
For S3 or GCS, preserve a matching object snapshot or version manifest with the local control-state backup; object versioning alone does not establish a consistent restore point.

### Restore and prove it

Use a fresh isolated Linux host, the same absolute paths, and the same `bodega` account UID/GID.
Keep production DNS and client routing unchanged while verifying.
Copy and decrypt the recovery set into a root-only directory, set `backup` to that directory, and check it:

```bash
sudo sh -c 'cd "$1" && sha256sum -c SHA256SUMS' sh "$backup"
sudo tar --acls --xattrs --numeric-owner -C / -xpf "$backup/state.tar"
sudo install -m 0755 "$backup/bodega" /usr/local/bin/bodega
sudo install -m 0644 "$backup/bodega.service" /etc/systemd/system/bodega.service
sudo systemctl daemon-reload
```

Restore any separately captured credential or backend state before starting.
Inspect paths, ownership and TLS configuration.
The example restores production addresses from the config; change [`listen_addr`](usage.md#configuration) and [`public_url`](usage.md#public_url) for the isolated host as needed, keeping clients away until validation finishes.
Do not start an upgrade binary during recovery: start with the binary saved beside the state.

With the service still stopped, check the restored default database using the `sqlite3` CLI:

```bash
sudo sqlite3 /var/log/bodega/audit.db 'PRAGMA integrity_check;'
sudo systemctl start bodega
sudo -u bodega env BODEGA_CONFIG_FILE=/etc/bodega/config.json /usr/local/bin/bodega pkg verify
sudo -u bodega env BODEGA_CONFIG_FILE=/etc/bodega/config.json /usr/local/bin/bodega build status
sudo -u bodega env BODEGA_CONFIG_FILE=/etc/bodega/config.json /usr/local/bin/bodega audit events --limit 10
```

The integrity result must be `ok`.
Manifest verification and build status check different things; neither proves that every stored artifact's bytes can be installed.
On a disposable client with the restored server's trusted hostname, install representative packages, confirm their audit records, test a known policy refusal, and check existing token access and signing-key fingerprints.
For publishing deployments, also publish and consume a scratch artifact and verify the collection procedure preserves referenced content.
Record the restored build, backup time, commands and results before switching clients over.

## Upgrade and roll back

1. Read the [release notes](https://github.com/ravinald/bodega/releases) for the explicit target version and verify its assets using the [security guide](../SECURITY.md#verifying-a-release).
   Until a release is published, pin and record the source commit used to build it.
2. Take the coordinated pre-upgrade backup above, including the current binary.
   Rehearse on an isolated copy with your package types, policies, identities and storage placement.
3. Pause independent writers, stop the service, install the verified binary, apply documented configuration migrations, then start it.
   Check the journal and repeat native installs and a refusal.
   Repeat native publishing and OCI collection checks for the formats you use.
4. Resume clients and jobs after those checks pass.
   Retain the matching old binary and state for the agreed rollback window.

The CLI, configuration and manifest formats can change before 1.0.
A successful start does not prove that an older binary can read state written by the candidate.
Roll back in a maintenance window by restoring the matched binary **and** its pre-upgrade state unless release notes explicitly establish backward compatibility.
Account for artifacts, [tokens](usage.md#token), policy changes and audit events created after the backup before discarding newer state; preserve that evidence separately.

## Understand the security boundary

Read the [threat model](threat-model.md) before depending on a control.
Bodega can govern requests that reach it; preventing clients from bypassing it requires the network and host controls described there.
Feature and test coverage vary by package type.
