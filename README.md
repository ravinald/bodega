# bodega

<img src="assets/emblem/emblem-256.png" alt="A pixel-art depot with a blue lowercase b above one open bay and a parcel on its threshold" width="120" align="right">

[![CI](https://github.com/ravinald/bodega/actions/workflows/ci.yml/badge.svg)](https://github.com/ravinald/bodega/actions/workflows/ci.yml) [![Go Reference](https://pkg.go.dev/badge/github.com/ravinald/bodega.svg)](https://pkg.go.dev/github.com/ravinald/bodega) [![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

bodega is a self-hosted package repository for the hosts you run.
It mirrors, builds, and serves fifteen package types to their native clients, so `apt-get`, `dnf`, `pip`, `npm`, `go`, `cargo`, `gem`, `composer`, `helm`, Maven, Gradle, Docker, containerd, podman, and FreeBSD's `pkg` all fetch from one server on your network instead of from the internet.
Stored artifacts remain available during an upstream outage, and policy controls which versions clients can fetch.
Hosts need network controls as well if they must not bypass the repository.

![The bodega web UI: the type tree with npm/@example-corp/widget-cli expanded and version 1.5.0 selected, and the detail pane showing its verified sha256 checksum and the .npmrc registry line a client uses](docs/images/web-entry-detail-light.png)

The web UI at `/` and the terminal UI ([`bodega shell`](docs/usage.md#bodega-shell)) browse the same catalog.
The TUI also creates, edits, freezes and builds; the web UI changes no package state.

Catalog entries are manifests: a name, a type, and the versions you allow.
bodega pins each version's checksum on first fetch, decides at request time whether a version may be served, and records fetches, refusals, admissions, CLI/TUI catalog changes, and REST create, delete, hide, and freeze operations in the [audit trail](docs/usage.md#audit-trail).
Artifacts live on local disk, in S3, or across several named backends.

## Features

For clients configured to use it, bodega has a few jobs:

- **Serves native protocols.** Clients point at bodega and change nothing else about how they install.
- **Takes your own packages.** `npm publish`, `twine upload` and `mvn deploy` publish to bodega.
  Push images, Helm charts, and other artifacts into the configured OCI namespace.
  A published package name is served from bodega alone, never merged with a public package of the same name.
- **Admits versions by policy.** A version can be held back by its publish age, an OSV advisory or malware record, failed upstream provenance, a source allow-list, a name close to a popular package, or an external feed such as a malware list.
  An operator can lift a block, but only with a second approver and only for a limited time.
- **Signs what it generates.** The apt and FreeBSD repositories bodega builds are signed with its own keys, and it can attest the artifacts it stores.
- **Knows who fetched what.** [Tokens](docs/usage.md#token), OIDC sign-in, and network bindings tie each request to a host or a person, and [scopes](docs/usage.md#scope) separate reading, writing, administration, approvals, and token management.
- **Checks the hosts too.** [`bodega doctor`](docs/usage.md#bodega-doctor---write-credentials---token-token---url-url---configure-systems---apply---suite-codename---abi-abi---release-n---archive-archive---ca-file-pem---quiet-ubuntu-pro---quiet-os-callers---composer-lock-path---restore-ubuntu-pro---restore-os-callers---restore-apt-sources---ntp-server-host---write-apt-sources---write-pkg-repo---allow-plaintext) and a served `setup.sh` configure clients, and osquery inventory compares what each host installed with what bodega served it.
- **Shows it in a browser.** The web UI lists packages and advisories, and, signed in by token or OIDC with a token holding `admin`, the hosts running each version.

| Type      | Client                     | Protocol                                    |
| --------- | -------------------------- | ------------------------------------------- |
| apt       | `apt-get`                  | Debian repository                           |
| rpm       | `dnf`                      | RPM repository, pulled through              |
| git       | `git clone`                | Smart HTTP, or Git bundles                  |
| pypi      | `pip install`              | PEP 503 simple index                        |
| binary    | `curl`                     | Direct download                             |
| gomod     | `go get`                   | GOPROXY                                     |
| helm      | `helm install`             | Chart repository, or charts over OCI        |
| npm       | `npm install`              | npm registry                                |
| cargo     | `cargo`                    | Sparse registry index                       |
| maven     | `mvn`, Gradle              | Maven repository                            |
| rubygems  | `gem`, Bundler             | RubyGems registry                           |
| composer  | `composer`                 | Composer v2 repository                      |
| oci       | Docker, containerd, podman | OCI distribution, pull and local push       |
| freebsd   | `pkg`                      | pkg repository, mirrored or generated       |
| distfiles | `make fetch`               | Ports distfiles, checked against `distinfo` |

## Install

Build from source with the Go version `go.mod` names:

```bash
git clone https://github.com/ravinald/bodega.git
cd bodega
make build          # ./dist/bodega
sudo make install   # /usr/local/bin, or /opt/homebrew/bin on Apple Silicon
```

The server runs on Linux and FreeBSD.
Tagged releases publish signed and attested archives for Linux, macOS, and FreeBSD on amd64 and arm64, with the systemd unit and the rc.d script included; [Security](SECURITY.md#verifying-a-release) shows how to verify one.
Until the first tagged release, build from source: `go install ...@latest` resolves to a stale `v0.1.0`.

## Quick start

Follow the [quick start](docs/quickstart.md) to build from source, fetch a real npm package, install it through a loopback server, inspect the audit trail, deliberately refuse the version, and undo the refusal.
It uses disposable state and needs no root access.

| Your next task                                    | Start here                                                         |
| ------------------------------------------------- | ------------------------------------------------------------------ |
| Evaluate bodega with one package                  | [Quick start](docs/quickstart.md)                                  |
| Run a persistent package service                  | [Operations runbook](docs/runbook.md) and [sizing](docs/sizing.md) |
| Connect a workstation or CI runner                | [Client guide](docs/clients.md)                                    |
| Introduce policy without breaking existing builds | [Rolling out enforcement](docs/usage.md#rolling-out-enforcement)   |
| Respond to a compromised dependency               | [Quarantine workflow](docs/quarantine/README.md)                   |
| Publish your team's build output                  | [Publishing](docs/usage.md#publishing)                             |

The served setup script requires a client [identity binding](docs/usage.md#identity-binding) before download.
The [complete setup sequence](docs/quickstart.md#configure-a-client-with-the-setup-script) includes that prerequisite, digest verification, preview, and apply.

## Release scope

The intended v0.2.0 release covers the full dependency-to-deployment workflow: fetch dependencies through bodega, build software, publish the output, and install or deploy that output through bodega.

Native publishing is part of that scope and is implemented in the current source: npm, PyPI, and Maven packages, plus OCI images, Helm charts, and other OCI artifacts with garbage collection.
The protocol table describes download support; fifteen download protocols do not imply fifteen native publishing protocols.

Follow [Publishing](docs/usage.md#publishing) for native package uploads and [OCI push](docs/usage.md#oci-push) for the local registry namespace, authentication, and limits.
[`bodega gc oci`](docs/usage.md#bodega-gc-oci---apply---grace-duration---json) reclaims unreferenced OCI content.
[`bodega build upload`](docs/usage.md#bodega-build-upload-type-nameversion) fetches or builds catalog entries and places their artifacts in storage; native publishing sends build output from a package client.
Validate publish, consume, refusal, and recovery workflows on the selected release candidate before deploying it.

The website renders this README and the public Markdown under `docs/`.
It follows development on `main`; for a published binary, read the same files at its release tag.
The [release notes](https://github.com/ravinald/bodega/releases) will identify the shipped scope and known limits.

## Commands

Every command takes `--help`, with examples.
[Usage](docs/usage.md#commands) covers each one in full.

| Command                                                                                                                                                                                                                                                                                                                                                                                    | Purpose                                                                                       |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------- |
| [`acl`](docs/usage.md#bodega-acl-admindenyproxies-addremovelist-cidr)                                                                                                                                                                                                                                                                                                                      | Manage the CIDR access lists in the audit database                                            |
| [`apt`](docs/usage.md#bodega-apt-key-generateshowexportretire)                                                                                                                                                                                                                                                                                                                             | APT repository operations, including signing key management                                   |
| [`attest`](docs/usage.md#bodega-attest-keyverifybackfill)                                                                                                                                                                                                                                                                                                                                  | Attestation operations (signing key, verify, backfill)                                        |
| [`audit`](docs/usage.md#bodega-audit-events-flags)                                                                                                                                                                                                                                                                                                                                         | Audit trail and dependency checking                                                           |
| [`build`](docs/usage.md#bodega-build-fetch-type-name-force)                                                                                                                                                                                                                                                                                                                                | Build pipeline: fetch, run, package, upload, sync, status                                     |
| [`discover`](docs/usage.md#bodega-discover-)                                                                                                                                                                                                                                                                                                                                               | Inspect upstream-fetch observations and promote them to allow-list rules                      |
| [`doctor`](docs/usage.md#bodega-doctor---write-credentials---token-token---url-url---configure-systems---apply---suite-codename---abi-abi---release-n---archive-archive---ca-file-pem---quiet-ubuntu-pro---quiet-os-callers---composer-lock-path---restore-ubuntu-pro---restore-os-callers---restore-apt-sources---ntp-server-host---write-apt-sources---write-pkg-repo---allow-plaintext) | Inspect the host and this install's policy posture for gaps in bodega's controls              |
| [`freebsd`](docs/usage.md#bodega-freebsd-key-generateshowexport)                                                                                                                                                                                                                                                                                                                           | Manage the signing key for a generated pkg repository                                         |
| [`gc`](docs/usage.md#bodega-gc-oci---apply---grace-duration---json)                                                                                                                                                                                                                                                                                                                        | Report or remove unreferenced OCI manifests, blobs, and expired uploads                       |
| [`identity`](docs/usage.md#bodega-identity-bindunbindlist)                                                                                                                                                                                                                                                                                                                                 | Bind [tokens](docs/usage.md#token) and networks to the host names the audit trail records     |
| [`init`](docs/usage.md#bodega-init-backend)                                                                                                                                                                                                                                                                                                                                                | Create an S3 backend's bucket, print its IAM policies, and check them                         |
| [`integration`](docs/usage.md#bodega-integration-typeslistshowaddsetenabledisableremovesecrettest)                                                                                                                                                                                                                                                                                         | External admission checks: list, configure and test them                                      |
| [`inventory`](docs/usage.md#bodega-inventory-sourcesbindunbindunboundreporthostsby-packageacceptbaseline)                                                                                                                                                                                                                                                                                  | Inspect inventory sources, map their hosts, and reconcile what hosts installed                |
| [`login`](docs/usage.md#bodega-login---server-url---provider-name---allow-plaintext)                                                                                                                                                                                                                                                                                                       | Sign in through the organization's identity provider and store a short-lived token            |
| [`osquery`](docs/usage.md#bodega-osquery-secret-createlistrevoke-bodega-osquery-extension)                                                                                                                                                                                                                                                                                                 | Manage osquery enroll secrets for an osquery inventory source                                 |
| [`override`](docs/usage.md#bodega-override-requestapproverejectlist)                                                                                                                                                                                                                                                                                                                       | Request and approve time-limited, two-person overrides of a blocked admission                 |
| [`pin`](docs/usage.md#bodega-pin-apt-file-)                                                                                                                                                                                                                                                                                                                                                | Pin a host to the versions bodega serves                                                      |
| [`pkg`](docs/usage.md#bodega-pkg-create-type-name)                                                                                                                                                                                                                                                                                                                                         | Package management: create, edit, import, export, convert, delete, freeze, hide, move, verify |
| [`policy`](docs/usage.md#bodega-policy-list---type-type)                                                                                                                                                                                                                                                                                                                                   | Manage the upstream source allow-list                                                         |
| [`profile`](docs/usage.md#bodega-profile-createlistshowbindunbindsetaddremovedeletepinpinsunpindiffcheck)                                                                                                                                                                                                                                                                                  | Declare what one class of host may fetch                                                      |
| [`queue`](docs/usage.md#bodega-queue-listapprovedismiss)                                                                                                                                                                                                                                                                                                                                   | Review what clients asked for and bodega refused, and admit or dismiss it                     |
| [`repair`](docs/usage.md#bodega-repair-check)                                                                                                                                                                                                                                                                                                                                              | Detect and fix inconsistencies in the manifest store                                          |
| [`reset`](docs/usage.md#bodega-reset)                                                                                                                                                                                                                                                                                                                                                      | Clear all manifests and local artifacts, keeping app config                                   |
| [`serve`](docs/usage.md#bodega-serve-flags)                                                                                                                                                                                                                                                                                                                                                | Start the HTTP(S) package server                                                              |
| [`shell`](docs/usage.md#bodega-shell)                                                                                                                                                                                                                                                                                                                                                      | Launch the interactive TUI                                                                    |
| [`show`](docs/usage.md#bodega-show-repo-type-package-version)                                                                                                                                                                                                                                                                                                                              | Display repository and package information                                                    |
| [`status`](docs/usage.md#bodega-status-type)                                                                                                                                                                                                                                                                                                                                               | Show the repository status dashboard                                                          |
| [`token`](docs/usage.md#bodega-token-generate-label-expiry-durationdatenever-comment---scope-scope)                                                                                                                                                                                                                                                                                        | Manage API tokens for the mutation API                                                        |

## Documentation

- [Quick start](docs/quickstart.md): one package from nothing to a client install.
- [Connecting clients](docs/clients.md): for each package manager and service, the configuration that puts bodega in its place, how to confirm it took, and what goes wrong.
- [Operations runbook](docs/runbook.md): service setup, policy rollout, troubleshooting, backup, restore, upgrade, and rollback.
- [Sizing](docs/sizing.md): storage, memory, concurrency and capacity planning.
- [Usage](docs/usage.md): the operational reference, covering every command, the config file, policy, the REST API, the audit trail, and running under systemd or rc.d.
- [Design](docs/design.md): the architecture, and why the proxy and cache sit where they do.
- [Threat model](docs/threat-model.md): what bodega protects against, what it doesn't, and what each [scope](docs/usage.md#scope) can reach.
- [SLSA](docs/slsa.md): where bodega stands on the Dependency and Build tracks, the gaps against Level 2, and what Level 3 would take.
- [Quarantining a compromised release](docs/quarantine/): tombstone a bad version, pin a known-good one, and return to normal tracking, through [the shell](docs/quarantine/cli.md), [the TUI](docs/quarantine/tui.md), or [HTTP](docs/quarantine/api.md).
- [Contributing](CONTRIBUTING.md): the build, the merge gate, and the end-to-end suite.
- [Security](SECURITY.md): reporting a vulnerability and verifying a release.

## Status

Pre-1.0: the CLI, the manifest schema, and the config format still change between versions.
All fifteen package types serve their native clients today.
The end-to-end suite in `test/e2e` drives twelve of them against a running server on Linux and FreeBSD hosts.
Composer, OCI and rpm are tested by real-application suites that are not in this repository yet.
Both sets run nightly on the maintainer's hosts, and the Package support page on the project website reports each type's latest results.
Neither runs in CI, so the automated gate on a pull request is unit tests and linters.

Clone-mode git carries no upstream digest, because bodega builds the bundle locally; [Threat model](docs/threat-model.md) explains the boundary.

## License

Apache 2.0.
See [LICENSE](LICENSE).
