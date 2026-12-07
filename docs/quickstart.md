# Quick start

This guide walks you through setting up bodega, adding your first packages, and serving them.

## Prerequisites

- Go at the version `go.mod` names (1.27 today), on Linux, FreeBSD, or macOS

## 1. Build and install

```bash
make build                    # builds to ./dist/bodega
sudo make install             # installs to /usr/local/bin/bodega
```

`make install` writes to `/usr/local/bin`, or to `/opt/homebrew/bin` on a Mac where Homebrew has created that directory (Apple Silicon). `PREFIX=` or `BINDIR=` overrides it: `make install PREFIX=$HOME/.local` installs to `~/.local/bin`.

The server runs on FreeBSD as well as Linux. The Makefile uses GNU make syntax, and FreeBSD's default `go` package trails the version `go.mod` requires, so install both by name:

```bash
sudo pkg install gmake go127
export PATH=/usr/local/go127/bin:$PATH
gmake build                   # builds to ./dist/bodega
```

Cross-compile for Linux and FreeBSD from macOS:

```bash
make cross                    # builds ./dist/bodega-{linux,freebsd}-{amd64,arm64}
```

[Platforms](usage.md#platforms) lists what each platform gets today.

## 2. Configure

bodega works out of the box with local filesystem storage. The first run creates a config file at `/etc/bodega/config.json` when run as root, and at `~/.config/bodega/config.json` otherwise, unless `$BODEGA_CONFIG_FILE` names another path.

For S3-backed storage, set the backend and bucket:

```json
{
  "storage_backend": "s3",
  "bucket": "my-bodega-bucket",
  "region": "us-west-2"
}
```

Credentials come from the AWS default chain: environment variables, `AWS_PROFILE`, SSO, or an instance role. Print the IAM policies bodega needs, create the bucket, and confirm the service's credentials hold the runtime policy:

```bash
bodega init --print-policy=setup     # attach to whoever runs init
bodega init --print-policy=runtime   # attach to the service
bodega init
bodega init check
```

[S3 setup](usage.md#s3-setup) covers the two policies, the lifecycle rules `init` writes, and named backends.

For local storage, no initialization is needed. Artifacts are stored at `/var/lib/bodega` by default (configurable via `storage_path`).

## 3. Add packages

### Git repository

```bash
bodega pkg create git widget
# Prompts for: Source URL, Ref (tag/branch/SHA)
```

### Apt package by name

```bash
bodega pkg create apt python3
```

Bodega queries apt-cache, resolves the concrete version (e.g. `3.12.3-0ubuntu2.1`), and optionally auto-discovers dependencies.

### Other types

```bash
bodega pkg create binary example-tool-v2       # prompts for URL, SHA256
bodega pkg create gomod example.com/example-corp/widget-sdk   # prompts for version
bodega pkg create helm ingress-nginx     # prompts for URL, version
bodega pkg create npm lodash             # prompts for version
```

All fields are prompted interactively. For automation, use `bodega pkg import` with a JSON manifest file. See [usage.md](usage.md#bodega-pkg-import-file-file) for details.

## 4. Fetch and upload

Fetch all sources, build, and upload to storage:

```bash
bodega build upload
```

Or run individual stages:

```bash
bodega build fetch                       # download sources only
bodega build fetch git                   # download git sources only
bodega build fetch git widget            # download only the widget entry
bodega build run                         # compile/prepare (cascades fetch if needed)
bodega build sync                        # push local artifacts to storage, no pipeline stages
```

## 5. Start the server

```bash
bodega serve --tls-cert /path/to/cert.pem --tls-key /path/to/key.pem
```

The server listens on `:8080` by default and refuses to start without a TLS pair unless you pass `--allow-plaintext`, which suits a loopback trial or a reverse proxy that terminates TLS. Every client example below is `https://`.

Clients configure their package managers:

**APT**: sign the repository, then point a client at the key:

```bash
bodega apt key generate          # on the server; systemctl reload bodega afterwards
```

Install the client's CA bundle first, and not as a formality. Both forms below are `https://`, and a minimal image (`ubuntu:24.04`, most container bases) ships no `ca-certificates`, so apt cannot complete the handshake with bodega. `apt-get update` still exits 0 having ignored the index, and the failure surfaces one command later as `E: Unable to locate package hello`, which points at the package rather than at the trust store. The bundle has to come from sources the image already has, so it is a step before bodega can be the only source, never after:

```bash
# on the client, still on the image's stock sources
sudo apt-get update && sudo apt-get install -y ca-certificates
```

```bash
# on the client
sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSL https://bodega-host:8080/apt/bodega-archive-keyring.gpg \
  -o /etc/apt/keyrings/bodega-archive-keyring.gpg
```

`/etc/apt/sources.list.d/bodega.sources`:

```text
Types: deb
URIs: https://bodega-host:8080/apt/
Suites: noble
Components: main
Signed-By: /etc/apt/keyrings/bodega-archive-keyring.gpg
```

That first keyring fetch is authenticated by TLS and nothing else. Compare `bodega apt key show` against `gpg --show-keys --with-fingerprint /etc/apt/keyrings/bodega-archive-keyring.gpg`, and publish the fingerprint somewhere that is not the server.

Without a signing key the repository is served unsigned and the client needs `deb [trusted=yes] https://bodega-host:8080/apt/ noble main` instead, which turns off signature verification for that source permanently. TLS is then the only thing authenticating the packages, which is why the URL is `https://` either way. See `docs/usage.md` for what the signature does and does not prove.

**pip**:

```bash
pip install --index-url https://bodega-host:8080/pypi/simple/ examplesdk
```

**Go modules**:

```bash
GOPROXY=https://bodega-host:8080/go go get example.com/example-corp/widget-sdk@v1.30.0
```

**Helm**:

```bash
helm repo add bodega https://bodega-host:8080/helm
helm install my-release bodega/ingress-nginx
```

**npm**:

```bash
npm install --registry https://bodega-host:8080/npm lodash
```

**Git bundles**:

```bash
curl https://bodega-host:8080/git/widget/widget-v4.5.7.bundle -o widget.bundle
git clone widget.bundle widget
```

The clone lands on the ref the manifest entry pins. For a tag that is a detached HEAD, the same place `git clone --branch v4.5.7` puts you; `git switch -c work` when you want a branch.

**FreeBSD pkg**: on the client, with the `bodega` binary installed, ask the server which repository answers for this host's ABI and write it, together with the overrides that disable `FreeBSD.conf` (the script below does the same without the binary):

```bash
sudo bodega doctor --write-pkg-repo --url https://bodega-host:8080
sudo pkg update
```

**FreeBSD distfiles**: point `make fetch` at bodega in `/etc/make.conf`. The include is the client check, and it stays last:

```make
MASTER_SITE_OVERRIDE?= https://bodega-host:8080/distfiles/@${BODEGA_DISTFILES_ENV}/${DIST_SUBDIR}/
MASTER_SITE_BACKUP?= https://bodega-host:8080/distfiles/@${BODEGA_DISTFILES_ENV}/${DIST_SUBDIR}/
.include "/usr/local/etc/bodega-distfiles.mk"
```

[Mirroring ports distfiles](usage.md#mirroring-ports-distfiles) covers the server side and the client check.

Every file above can be installed in one step by the script bodega serves, which needs `sh`, `curl` or `fetch(1)`, `sha256sum` or `sha256(1)`, `awk`, `diff` and `cmp` on the client and nothing else. Bind the client first, on the server, since `/client/` serves only a host it can name:

```bash
bodega identity bind cidr 192.0.2.10/32 devbox-3     # on the server
```

Then on the client: fetch the script, read it, compare its digest with `client_setup_sha256` in `GET /api/v1/status`, look at what it would change, and apply:

```bash
curl -fsS -o setup.sh https://bodega-host:8080/client/setup.sh
sha256sum setup.sh                                   # FreeBSD: sha256 setup.sh
sh setup.sh --url https://bodega-host:8080           # prints a diff, writes nothing
sudo sh setup.sh --url https://bodega-host:8080 --apply
```

`--apply` backs up each file it replaces beside the original. `--systems apt,pypi` narrows the run. [Setup script](usage.md#setup-script) covers what it checks and why, and `bodega doctor --configure` does the same on a host with the binary.

## 6. Browse the catalog

Open `https://bodega-host:8080/` in a browser. The web UI lists every package by type, and a version's page carries its checksum and the line a client uses to fetch it:

![The bodega web UI: the type tree with npm/@example-corp/widget-cli expanded and version 1.5.0 selected, and the detail pane showing its verified sha256 checksum and .npmrc registry line](images/web-entry-detail-light.png)

Signed out, the page shows packages, status and advisories. To see hosts and captures, sign in at the top right with a token minted `--scope read --scope admin`; `admin` alone does not read packages. Over `--allow-plaintext`, sign-in works only from `localhost`, because the session cookie is `Secure`. [Web Dashboard](usage.md#web-dashboard) covers each view.

The terminal UI shows the same tree and details, and is where packages are created, edited, frozen, hidden and built:

```bash
bodega shell
```

Three-pane interface:

- **Sources** (left): tree of every package, grouped by type, then name, then version; apt adds a release level between type and name
- **Details** (right): the selected entry's metadata, checksum, storage state, and the line a client uses to fetch it
- **Log** (bottom): what each action did, searchable with `/`

Press `Tab` to switch focus, `?` for help, `q` to quit.

## 7. Supply chain scenario: handling a bad dependency

When a dependency like `libssl3` has a security issue or checksum mismatch:

```bash
# Hide the bad version from clients (stays in manifest as a record)
bodega pkg hide apt libssl3 3.0.13-0ubuntu3.1

# Without a version, hide toggles every version of the package
bodega pkg hide apt libssl3

# Fetch again — bodega skips the hidden version
bodega build fetch apt
```

If you want to allow new versions to be auto-resolved in the future, leave the `*` policy entry unfrozen. If you want to block all future versions temporarily, freeze it.

See [Usage](usage.md) for the full supply chain section.

## 8. Check status

```bash
bodega build status            # compare every entry against the backend holding it
bodega pkg verify                  # verify manifest MD5 integrity
bodega audit events --limit 10        # view recent audit events
bodega pkg checksum list           # view cached checksums
```

## 9. Enable proxy/cache

Edit config to enable upstream proxy caching for gomod, helm, and npm:

```json
{
  "proxy_cache_enabled": true,
  "metadata_ttl": "1h"
}
```

With proxy enabled, when a client requests a package not in storage, bodega fetches it from upstream (proxy.golang.org, registry.npmjs.org, and so on), caches it, and serves it. Subsequent requests are served from cache. Checksums are verified automatically.

## 10. Mutation API access

The REST API's create and delete endpoints are restricted to localhost by default. If you need to create or delete entries from another host (e.g., CI), generate a token and then widen the allow-list, in that order:

```bash
bodega token generate ci-pipeline expiry 90d "CI deploy token" --scope write
# Displays the token once — save it. A hashed copy is stored in the audit DB.

bodega acl admin add 10.0.0.0/8
```

Widening past localhost is what turns the Bearer requirement on, so `bodega acl admin add` refuses to do it while no token exists: the next mutation would answer 401 with nothing naming the cause. Both live in the audit database, so neither needs a restart.

Tokens are hashed against `/etc/bodega/pepper`, which the first `bodega token generate` creates. It lands mode 0640 owned by root, in the group the installed [bodega.service](bodega.service) runs the server in: `Group=` where the unit names one, the `User=` account's primary group where it does not. So the pepper needs no entry in that unit's ownership pass and follows a `systemctl edit` that moves the account. Where the file cannot be handed over, `token generate` fails instead of printing a token the server would answer `401 invalid token` to, and a server that meets one refuses to start rather than falling back to a second pepper under its own home. `bodega doctor` reports the same mismatch with the chown to run, and a pepper that will not open for anyone (a symlink cycle, a bad disk) with what the open returned instead, because no ownership change reaches one. Two peppers on one host is survivable: the first path in the search order wins and `token generate` names the one it ignored, whether that one is readable or broken.

The `admin_permit_cidr` key in `config.json` seeds the list on first start and is ignored afterwards. Editing it on a running install changes nothing.

Manage tokens with `bodega token list` and `bodega token revoke`. In the TUI, press `T` to open the token manager. See [usage.md](usage.md#rest-api) for full details.

## 11. What a fresh install enforces

One control, on by default: a minimum publish age of `7d` on `npm` and `pypi`, action `warn`. A version published less than a week ago is admitted and flagged rather than refused, and `bodega serve` names the gate in its startup banner.

```bash
bodega policy age list          # npm 7d warn, pypi 7d warn
bodega policy age set npm 7d block   # refuse instead of report
bodega policy age remove npm         # drop the gate, permanently
```

That cooldown is the control the 2025-2026 npm and PyPI campaigns turned on: the malicious versions were withdrawn within days of publication, so a fetch that waits a week gets the withdrawal instead of the payload. Checksum pinning does not cover it. Pinning guarantees that today's fetch matches the first one, so a compromised first fetch is served faithfully and forever with `checksum_verified` beside it.

What it does not cover:

- **Only `npm` and `pypi`.** `gomod` and `cargo` can be dated too and get no seed; `apt`, `binary`, `git`, `helm`, `freebsd`, and `distfiles` have no upstream publish timestamp at all, and `bodega policy age set` refuses them.
- **`warn`, not `block`.** A version inside the window is admitted and recorded as `policy_warn`. Hardening it is `bodega policy age set <ecosystem> 7d block`.
- **Nothing else is on, bar malware.** The upstream allow-list is empty, which accepts every candidate, and the OSV gate checks no advisory until you add a row. Add them with `bodega policy add <type> <pattern>` and `bodega policy osv set npm warn`. An OSV row has nothing to match against until `bodega policy osv sync` has downloaded the database, and every version admitted before then passes with a warning; install the [daily sync](usage.md#scheduled-sync) at the same time. The one OSV check that runs unconfigured blocks versions OSV records as known malware; see [Malware records](usage.md#malware-records).
- **Upgrades gain nothing.** An install created before this default keeps enforcing exactly what it enforced. bodega records the seed as a one-time decision, so it also never returns after `bodega policy age remove`.

`bodega doctor` reports an install with no allow-list rule and no age gate, and one whose gates are all set to `ignore`, at exit 2. See [threat-model.md](threat-model.md) for what the chokepoint does and does not defend.

To turn the gates on without breaking builds that already work, or approving each package by hand, follow [Rolling out enforcement](usage.md#rolling-out-enforcement): import a baseline of what hosts already run, run the gates in report mode for a week, read `bodega policy report`, then enforce.

## Next steps

- Run `bodega serve` as a service: [bodega.service](bodega.service) under systemd on Linux, [bodega.rc](bodega.rc) under rc.d on FreeBSD
- Put nginx in front for TLS termination and caching at scale
- Use the REST API for CI/CD integration (`POST /api/v1/packages/{type}`)
- Query the audit trail to track package usage (`bodega audit events --type serve_fetch`)
- Read [Design](design.md) for architecture details
