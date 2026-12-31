# Threat model

This document defines what bodega protects against, what it does not, and the distribution channels that bodega intentionally treats as out of [scope](usage.md#scope).
It is the reference point for operator decisions about how to lock down a host that is supposed to fetch software exclusively through bodega.

## What bodega protects against

Bodega is built around a single chokepoint: every fetch from upstream traverses the server's proxy/cache layer, where it is matched against the operator's allow-list, verified against a stored checksum, and recorded in the audit DB.
That gives operators leverage against the following classes of supply-chain risk:

### Typosquatting and namespace confusion

Allow-list rules are exact-match by registry type (package name for pypi/npm/cargo, prefix for gomod/git, hostname for apt).
A request for `reqeusts` does not match an allow rule for `requests`, and the fetch is rejected before any bytes leave the network.
That holds while the operator types the rule correctly.
It fails when the operator allow-lists the typo, and a broad rule (a gomod or git prefix, an npm `@scope/*`, a type with no rules at all) admits names nobody reviewed.

The `name_similarity` check covers that gap for npm, pypi and cargo: every admission compares the name with the ecosystem's top 1000 by downloads, and a name one or two Damerau-Levenshtein edits from a popular name it is not equal to warns, or refuses under [`bodega policy similarity set <eco> block`](usage.md#bodega-policy-similarity).
pypi is compared after PEP 503 normalization, npm with the scope and the bare name compared separately.
An npm pair whose shorter bare name has five characters or fewer is near at one edit only, since two edits reach most names that short; a one-edit squat of a short name is still caught.

A name an exact allow-list rule names, one an operator exempted by name with a recorded reason, or one in use when the check first ran (in the manifest store, or admitted, which is the only record a pass-through proxy fill leaves), is exempt, and [`bodega policy add`](usage.md#bodega-policy-add) asks before writing an exact rule near a popular name.
The check knows only the names on its list: a squat of an unpopular package is not caught, nor is a squat of a gomod, git, helm or binary name, and short legitimate names collide often enough that `block` wants a few weeks of `warn` rows read first.
See [`bodega policy similarity`](usage.md#bodega-policy-similarity).

### Silent version drift

Manifest entries pin a concrete version, an npm dist-tag being the exception named below.
The first fetch records that version's SHA-256 in the audit database, keyed by the object key the server serves it under, and a later fetch producing different bytes is refused rather than stored.
Both halves of the pipeline write that one record: `build fetch` pins what it downloads, and the proxy pins what it caches on behalf of a client.
`build upload` reaches upstream through that same fetch when a stage is missing, so the one-command install pins as it cascades rather than uploading artifacts nothing is pinned against.

Tuesday's build produces the same bytes as last Tuesday's build, and [`bodega pkg checksum list`](usage.md#bodega-pkg-checksum-list) is the record of which versions are pinned.

One artifact is not covered, and the gap is in the nature of the artifact rather than in the check.
**Clone-mode git** ships a bundle this instance generates locally at package time, so there are no upstream bytes for a digest to attest to, and `git bundle create` is not reproducible byte-for-byte: a pin would fail the next repackage rather than catch anything.
A git entry fetched as a release tarball is covered normally.

A **pypi** entry pins per closure artifact rather than per manifest entry.
One approved version installs everything it depends on, and those transitive bytes answer to no entry, so the fetch resolves the whole closure, downloads it into a wheelhouse of its own, and records a digest per file keyed by `pypi/wheels/<filename>` — the key the server serves that wheel under.
Every file of the closure shows as its own row in `bodega pkg checksum list`, and a later fetch producing different bytes for a version already on record is refused.

The build then reaches no index at all: pip runs with `--no-index` and a `--find-links` naming that wheelhouse, under `--require-hashes` against the digests the fetch recorded.
Redirecting it needs bytes that already hash to what was approved.

An **npm dist-tag** (`latest`, or an entry left without a version) pins per resolved version rather than per manifest entry.
The tag is meant to move, so a digest written onto the entry would refuse the next legitimate release; the digest goes on the resolved version's own object key instead.
Every concrete version the tag has ever resolved to is on record and shows as its own row in `bodega pkg checksum list`, and a later resolution to one of them is refused if the bytes changed.

The tag advancing to a new release is not a mismatch; an existing version being republished under it is.

An **apt** entry pins at whichever stage first holds the `.deb`.
A direct URL or an `apt-get download` produces the artifact during fetch, so the digest and the pool key the server will publish it under are both recorded there, and a later fetch returning different bytes under the same filename is refused rather than stored.
An entry carrying a `build_cmd` has no `.deb` until the build runs: its digest is recorded at package time off what this instance compiled, because no upstream download happened for an earlier stage to attest to.

Nothing else is exempt: binary, apt, gomod, helm, npm and cargo all pin.

### A mirrored FreeBSD pkg repository, which pins nothing of bodega's

A `freebsd` entry copies a repository byte for byte, and the attestation it carries is FreeBSD's rather than this instance's: `packagesite.pkg` holds `packagesite.yaml.sig` and `packagesite.yaml.pub` as tar members, so the client verifies the catalogue against the fingerprint of whoever signed it upstream — `/usr/share/keys/pkg/trusted/pkg.freebsd.org.2013102301` for ports, `/usr/share/keys/pkgbase-15/trusted/` for a `base_release_<n>` repository — and every package against the digest that catalogue publishes.
bodega records a digest for the catalogue archive it fetched and none for the packages under it.

That is a stronger claim than bodega could make about the same bytes and a narrower one than pinning: it says the repository is FreeBSD's, and it says nothing about which point in time this mirror is holding.

### A generated FreeBSD pkg repository, whose attestation is this instance's

A `freebsd` entry marked `generated` holds packages the operator built, so there is no upstream catalogue to copy and bodega produces one.
It carries bodega's signature or none, and the claim shrinks accordingly: the catalogue came from this mirror and has not been altered since, and nothing at all is said about who built the packages or from what.
Generating the catalogue is the act that discards FreeBSD's attestation, and no configuration puts it back.
The per-package digest in a generated catalogue is bodega's own, taken over the object as it was stored.

### FreeBSD distfiles, which carry neither attestation

The digest that protects a distfile is pinned in the client's own ports tree: a port's `distinfo` records a SHA-256 and a size for each distfile, and `make checksum` refuses bytes that disagree, wherever they came from.
The `distfiles` type admits a fetch against that same `distinfo`, read from a ports tree on the server, so bodega and the client check one digest from two copies of the tree; the poisoned-first-fetch entry below covers the admission.
A distfile proxied through a [`binary_upstreams`](usage.md#configuration) namespace instead is pinned on first fetch like any other binary, which says only that later fetches match the first.

What the check is worth is what the tree is worth: `ports.txz` served as a `binary` entry is pinned to the digest the release `MANIFEST` publishes, and a tree cloned through a [`git_upstreams`](usage.md#configuration) mirror is as trustworthy as the forge it mirrors.

That makes three trust stories for one operating system, and a reader should not assume one covers another.
A mirrored pkg repository carries FreeBSD's signature and bodega adds nothing to it.
A generated repository carries bodega's and nothing of FreeBSD's.
Distfiles carry no signature from either: they rest on the `distinfo` digest in the client's ports tree, and are as sound as the route that tree arrived by.

### A malicious release inside its own withdrawal window

A fresh install is seeded with a minimum publish age of `7d` on `npm` and `pypi`, action `warn`, and [`bodega serve`](usage.md#bodega-serve) names it at startup.
The npm and PyPI campaigns of 2025-2026 were caught and the versions pulled within days of publication, so an import that waits a week gets the withdrawal rather than the payload.
Checksum pinning is the wrong tool for this one: it guarantees today's fetch matches the first one, so a compromised _first_ fetch is served faithfully and forever with `checksum_verified` beside it.
The cooldown is what makes the first fetch late enough to be safe.

### A package already reported as malware

OSV carries OpenSSF's malicious-packages records under `MAL-` ids, and bodega blocks a version any of them names, along with any record whose `database_specific` marks the package malicious, on every OSV-covered ecosystem with no configuration: at import, on a proxy cache miss for `npm`, `pypi`, `gomod` and `cargo`, and on [`bodega policy osv rescan`](usage.md#bodega-policy-osv), which hides a version a newly published record names.
The limit is in what the feed is: only malware someone has already identified and reported is caught.

A package published an hour ago that nobody has examined is not on the list, and bodega does not look inside a package to decide for itself; the cooldown above is what covers that window.
When the OSV source is unreachable or stale, a version with no earlier malware verdict is admitted with a warning rather than refused, so an outage does not stop every install.
See [Malware
records](usage.md#malware-records).

### A poisoned first fetch of a ports distfile

The `distfiles` type does not pin what it first fetched.
Every distfile's SHA-256 and size are already in the ports tree's `distinfo`, which bodega did not write, and a fetch is admitted only when both match; a name no `distinfo` lists is refused rather than pinned.
That is why its default upstream can be plain `http`: an attacker on the path can make a fetch fail the check and cannot make one pass it.
The trust anchor moves to the ports tree the server reads, so a tampered tree on the server is served faithfully.

Keep it at the revision the clients build from, from the same source they take it from.

### A PyPI file whose bytes its own index does not vouch for

The simple index lists each file with a `#sha256=` fragment, and a proxied fill holds the fetched bytes to it before the first-fetch pin, the cache write or the response: a mismatch answers `502` naming the file, both digests and the index URL, and nothing is cached or pinned.
An entry that names no sha256 fills unchecked, and the server log says so.
The index and the file come from the same upstream, so this catches a files host or path that disagrees with the index, not an index rewritten to match.

### A restricted distfile served on a guess about the client

A client's local files can change a port's redistribution terms and the `distinfo` used to verify its downloads.
For example, aspell dictionaries include `${LOCALBASE}/etc/aspell.ver`; base `make` lets that file select another port's `DISTINFO_FILE` and set `NO_CDROM`.
Bodega must establish the client's environment before serving restricted distfiles.

#### Declared inputs

Bodega reads each port against [`distfiles_environment_variables`](usage.md#configuration) and [`distfiles_environment_files`](usage.md#configuration).
It refuses a port that reads an undeclared path or variable.
If the scan then cannot locate its `distinfo`, it refuses every distfile.
The server's filesystem never substitutes for the client's: a path missing on the server may exist on the client.

These cases also refuse the port:

- A `?=` default on an undeclared variable, because the client's `make.conf` may preempt it.
- A relative include absent from the tree, because base `make` may find it in the client's `/usr/share/mk`.
- A directive such as `.READONLY`, `.PATH`, or `.CURDIR=` that changes how `make` reads the remaining files.
- A path that leaves the ports tree during resolution, even if it later returns.

Path resolution follows the kernel: resolve a symlink before applying `..`.
That applies both when `:tA` resolves the path and when `:H` leaves `..` for `open(2)`.
A `.MAKEFLAGS:` line expands before it is split, as base `make` does, so the scan also reads assignments introduced by expansion.

#### Parse-time commands

A command run during parsing can write any file.
Bodega refuses a port that runs one before including a client-host path, including `!=` assignments under computed names such as `_${N}!=`, `:sh`, and `:!cmd!`.
Framework includes run commands chosen by the port, so a client-file snapshot read after a framework include is refused too.

A command could also rewrite a file inside the tree before `make` includes it.
The client check therefore requires both the ports tree and `/usr/share/mk` to sit on read-only mounts that `make` cannot lift and that no writable path reaches.
Commands then fail to change those files, and `make` reads the bytes the server scanned.

#### Client binding

Bodega generates `/distfiles/@environment.mk` from the declaration.
The client includes it at the end of `/etc/make.conf`.
The fragment names the declaration's digest only when all these conditions hold:

- Every declared file and variable matches a declared value.
- No restriction or ownership variable is set outside the tree.
- The command line carries no undeclared variable.
- Include lookup matches the scan, and every makefile read is in the ports tree, under `/usr/share/mk`, or declared.
- Both protected directories remain read-only to `make`.

The check measures these conditions again after reading the port, when the fetch expands the digest.
A client that drifts names `unsupported` and receives no distfile from either the HTTP server or the builder.

#### Serving boundary

The HTTP route serves only `/distfiles/@<digest>/<name>` for the admitted digest.
Every other request gets `451` before storage or upstream is touched.
The builder places each environment's `DISTDIR` under `@<digest>`.

The server holds its first digest for its lifetime; the builder holds its first for the command's lifetime.
A changed or unreadable snapshot refuses rather than being adopted.
See [The client environment](usage.md#the-client-environment) and [The client check](usage.md#the-client-check).

### Compromised upstream releases

When an upstream package is replaced with a malicious version (the canonical example being the npm or PyPI account takeovers of recent years), bodega's `pkg hide` and `pkg freeze` operations let an operator quarantine the bad version and pin a known-good replacement in seconds.
The walkthroughs under `docs/quarantine/` cover one such compromise end to end.

### A compromised maintainer account publishing outside CI, for npm, PyPI and GitHub releases

A maintainer [token](usage.md#token) stolen and used from a laptop publishes a version whose checksum bodega would pin as readily as any other.
The upstream provenance check reads what the publisher signed about who built it: the Sigstore bundle npm serves beside a version built in CI, the PEP 740 attestation PyPI serves for each file uploaded through Trusted Publishing, and the GitHub artifact attestation of a binary or git release asset.

#### Artifact identity

The bundle is verified against Sigstore's trusted root, and its subject must be the tarball's published sha512 (npm), the file's name and the sha256 the PyPI index lists for it, or the asset's sha256 (GitHub).
A PyPI attestation's certificate must also bind the repository and workflow of the Trusted Publisher PyPI recorded when it accepted the upload, or it is `invalid`, and so is a GitHub or GitLab publisher's bundle holding no attestation of a predicate type bodega reads.

Every file of a PyPI version is verified, and a version whose files disagree (some attested and some not, or attested by different identities) is a `mismatch`: an sdist uploaded by hand beside wheels the project's CI built is the laptop publish inside one release.

#### Publisher continuity

The first admitted version to verify pins its source repository and builder; a later version verified from anything else is a `mismatch`.
So is an npm version with no provenance at all, published after the pinned version by the packument's `time` map: that is the laptop publish, which carries no CI provenance to compare.

An npm version published before the pinned one predates the project's adoption of provenance and stays `unavailable`, and one the packument gives no publish time for, or whose pinned version it gives none for, is `unknown`.

#### Unavailable evidence

`unknown` means the evidence could not be read: a lookup that got no answer (a rate limit, an outage), an answer that does not parse, or a packument that no longer lists the version.

For PyPI it is also a provenance object the index names that cannot be had (a 404 included) or that holds no attestation bundle at all, a provenance URL on a host other than the configured index, which is never requested, and a Trusted Publisher kind other than GitHub and GitLab, which bodega does not verify.
So a PyPI outage warns under `warn`, refuses under `block`, and never refuses a version for good.

It is also `unknown` when bodega has no Sigstore trusted root to check a bundle against: TUF unreachable, or a [`sigstore_trusted_root`](usage.md#configuration) file that cannot be read or parsed.
`bodega serve` refuses to start when `sigstore_trusted_root` names a file that is missing or does not parse, so a bad file yields `unknown` only on a CLI admission, or after the file breaks under a running server.
Only a bundle checked against a root and failing is `invalid`.
Nothing was verified, so it claims neither that provenance is absent nor that it failed, and unlike `invalid` an override may admit it.

#### Policy decisions

Under [`bodega policy provenance set <type> block`](usage.md#bodega-policy-provenance), `mismatch`, `invalid`, `unknown` and `unavailable` are all refused, so the laptop publish gets no further than the admission row that names it.
Under the default `warn`, a `mismatch` or an `invalid` bundle is a warning, a lookup failure (`unknown`) admits with a warning, and only a registry's answer that the version publishes nothing (`unavailable`) passes silently: the outcome is recorded in every admission row and attestation, but nothing is refused.

A maintainer publishing by hand leaves the same trace as the laptop publish, and the registry cannot tell the two apart, so the `mismatch` names who published the version and the pinned one (npm's `_npmUser`) and leaves the call to the operator.
It is common: on 2026-10-12, reading the packuments of 29 popular npm packages, 11 had a release version (no prerelease tag) without provenance published after their first version that had it, mostly backport lines and some mainline releases.
Under `block` this outcome refuses those maintainer publishes; keep npm at `warn` unless you vet each package's release process.
See [The upstream provenance check](usage.md#bodega-policy-provenance).

### Transitive dependency poisoning

When a top-level package (e.g. a git repo with `dep_policy: "direct"` or `"transitive"`) is fetched, bodega records every dependency it discovers and creates manifest entries for them.
Subsequent builds resolve dependencies against those pinned entries rather than re-querying public registries.

### An out-of-band edit to a manifest

The manifest is the record of what was approved, and it is a JSON file an operator can open in an editor.
Every manifest write emits an MD5 sidecar in the same operation, and [`bodega pkg verify`](usage.md#bodega-pkg-verify) compares each manifest against its own and exits non-zero on a mismatch.
A manifest carrying no sidecar is reported `UNVERIFIABLE` rather than passed: nothing was compared, and a run that counted that as a pass would answer yes to every edited manifest in the store.

The limit is worth stating plainly: MD5 and a sidecar in the same directory detect an edit, not an attacker, because whoever can rewrite the manifest can rewrite the sidecar beside it.
It catches a hand-edit, a partial restore and a half-finished write; it is not a signature.
On an S3 backend the earlier version is what survives an attacker: [`bodega init`](usage.md#bodega-init) turns on bucket versioning, and the runtime policy that `bodega init --print-policy=runtime` prints grants `s3:DeleteObject` without `s3:DeleteObjectVersion`, so a compromised service can overwrite a manifest and its sidecar but cannot remove the versions before them.
The local backend has no equivalent.

### A manifest field that becomes a path

A manifest is written by an operator, through `pkg create`, `pkg edit`, `pkg import` or the mutation API behind its token, or by hand in the store.
No anonymous route writes one.
It is trusted to name what to fetch and where to serve it from, and not trusted to choose where on disk or in storage a write lands.

A binary entry's `filename` override is joined into the build root and the object key, so it must be a clean relative path: every manifest write refuses one with a `..` or `.` segment, an empty segment, a leading `/`, a `\` or a NUL, and the fetch, the upload, the download alias and the key a delete or move derives refuse it again for a manifest written before the check.

The fetch also refuses a version that is not one directory, a package name that is not a clean relative path, and a destination that resolves through a symlink to outside the configured build root, a link at `binaries/` included.
Unchecked, a `filename` of `../../../../escaped` writes outside the build root and reports success, and planting one takes manifest-write access: an operator's token, or write access to the store itself.
See [usage.md](usage.md#binary-specific-fields) for what an upgrade does with a manifest that already carries one.

### A secret an operator writes into a manifest

The rule, in every field:

- **`url` is the one field bodega holds a credential in.** bodega has no other place to configure one per upstream, so a `url` may carry userinfo or a query-string token, and the builder and the proxy routes fetch with it as written.
  The store keeps it as written.
  Every response a caller with no token can reach carries it through `manifest.PublicURL`, which removes the userinfo, username included, and the whole query and fragment.
  The query goes whole because no parameter name says whether its value is a secret.

  Where URL readers disagree about where the authority ends (a scheme-relative `//user@host`, a browser reading `https:\\user@host`, curl reading past a `\`, git handing ssh everything before the host of `ssh://a#b@host/` or `a?b@host:repo`, and decoding `%40` first), it cuts at the widest reading.

- **`metadata` is public by contract.** bodega never fetches with a metadata value.
  Every value is published, except that a value written as a URL (a scheme followed by `/` or `\`, `http:` or `https:`, or `//host`) goes through the same cut as `url`, whatever its key, except the five apt keys below, which are refused rather than cut.
  The test is on the whole value: a URL inside longer text (`see
https://user:secret@host/`), a schemeless `user:secret@host/x` and a secret that is not part of a URL are published as written.
  - **`metadata.attestation_uri` takes no credential.** Its endpoint answers an `http(s)` uri with a 302 whose `Location` the client follows, so the uri cannot be cut without breaking the fetch.
    Admission refuses one carrying userinfo, a query or a fragment, and the endpoint answers one already stored with a 502 rather than a redirect.
    An `s3://` uri is read by bodega with its own backend credentials and never reaches the client.
  - **An apt entry's `Architecture`, `_pool_path`, `_md5`, `_sha1` and `_sha256` take no credential.** The apt index publishes them as what they are: `Architecture` names the index paths and the `Architectures` line in `Release` and the signed `InRelease`, `_pool_path` is the `Filename` apt fetches, and the digests are what apt checks the bytes against.
    Cutting a credential out of one would rename an index or publish a checksum nothing matches, so admission refuses a URL with userinfo, a query or a fragment in any of them, and an entry already stored with one reaches no index.
    Each rebuild logs it by key, never by value.
  - **Every other field is public by contract**: names, versions, descriptions, dependencies (an npm `git+https://token@host/` spec included), checksums, suites, storage names, metadata keys, `build_cmd` and `build_env`.
    The read routes return each as written, and the npm packument, the cargo index, `index.yaml`, the apt stanza and `/api/v1/status` carry the names, versions, descriptions and dependencies among them.
    A token in a `build_cmd` is published to every caller.

  The rule is enforced where each response is built, not where the manifest is loaded, so a manifest stored before the rule existed is covered without being rewritten.
  A handler writing `err.Error()` into a public response is a new instance of this class, because a manifest check quotes fields verbatim for the operator; a test for one asserts the secret is absent from the body, and a test of a redirect asserts it on the `Location` header separately, since that is a different code path carrying the same string.

### A secret an operator writes into configuration

[`gomod_upstream`](usage.md#configuration), [`npm_upstream`](usage.md#configuration), [`pypi_upstream`](usage.md#configuration), [`cargo_upstream`](usage.md#configuration), [`cargo_dl_upstream`](usage.md#configuration) and each [`apt_upstreams`](usage.md#configuration) `url` accept userinfo, so a private index can be configured as `https://user:secret@pypi.internal`, and bodega fetches with it as written.
`git_upstreams` and `binary_upstreams` refuse userinfo, a query and a fragment when the config loads.
The manifest `url` rule applies unchanged: a response a caller with no token can reach names a configured upstream only through `manifest.PublicURL`.
One route quotes one today: a pypi wheel no manifest names answers 404 naming the simple index bodega would have read, cut, and logs the refusal with the index through `url.Redacted`, which masks the password and keeps the username.

Every other configured upstream reaches the operator log (the fetch failure lines carry it as written), the discovery row and the audit record, and no response body.
`/api/v1/audit` and `/api/v1/config` answer inside [`admin_permit_cidr`](usage.md#bodega-acl) only, so the stored URL is behind the same boundary as a stored manifest `url`.

What a caller sees depends on which of four boundaries the response sits behind, and a bearer token decides only the last of them:

- **Anonymous: every caller.** The four `/api/v1/packages` read routes and the web UI that reads them; the attestation route; the apt `Packages` stanza, which copies every metadata key, and `Release` and `InRelease`, which name every architecture; `/api/v1/status`, which blanks `freebsd.refused[].error` (it quotes the url), `spool.dir`, `version`, `freebsd.key_error` and `backend_entries[].error` outside `admin_permit_cidr` (see [usage.md](usage.md)), and which carries the inventory health counts to every caller: how many hosts are mapped, stale, never reported or unbound, and the oldest report's age, naming no host; and the package routes (`/apt/`, `/freebsd/`, `/binaries/` and the rest), which answer a failure with a fixed body and put the reason, url included, in the log.
  npm, cargo and helm indexes are built from bodega's own base URL and carry no manifest `url` or metadata.

  One anonymous body quotes a config value rather than a manifest one: the pypi 404 for a distribution no manifest names prints the distribution and the simple index under `pypi_upstream`, cut through `manifest.PublicURL`, so a private index's userinfo, query and fragment never reach the body; the refusal log names the index with the password masked.

- **Admin range: an address and a token.** Inside `admin_permit_cidr` the `/api/v1/status` fields above are returned in full with no `Authorization` header.
  `/api/v1/audit` is gated by the address too and returns the before and after manifest JSON a mutation recorded, as written; `/api/v1/config`, `/api/v1/policies`, the three `/api/v1/inventory` reads, `/api/v1/advisories/installed`, `/api/v1/profiles/{name}/pins` and `GET /api/v1/queue` share the gate and emit no version `url`.

  Every one of those admin reads also needs a token or web session holding its [scope](usage.md#scope), from every address including loopback on a loopback-only server, and answers `403` without one, because each can name a host and a caller on the bodega host has not authenticated either.
  `admin_permit_cidr` and the token together are the boundary for the stored credential on reads.
  The token list (`GET /api/v1/tokens`) is not among them: it needs a token holding `superadmin` as well as an address in the range, in either posture, and answers `401` to a request that presents none.

- **Mutations: the existing CIDR and token rules.** Create and the hide and freeze toggles return the whole manifest as stored.
  A mutation needs an address in `admin_permit_cidr`, and a bearer token holding `write` for the package's type only once that range reaches past loopback; a loopback-only server takes mutations from localhost with no token, except on the token routes.
  Minting, listing and revoking a token (`/api/v1/tokens`) need a token holding `superadmin` on every server, loopback-only included.
  Every override route, queue approve and dismiss, and `POST /api/v1/tokens` also need a token bound to an identity on every server.
- **Operator host and backend.** [`bodega show pkg`](usage.md#bodega-show-pkg), `pkg export`, `pkg edit`, the TUI, the builder's output, repair and validation diagnostics and the server log print or serialize the manifest as written.
  They read the store or the log directly, so filesystem and backend permissions are the boundary.
  A binary entry with no `filename` is stored under its url's last segment, so for a url with no path, or a query-string token, the object key carries the credential and anyone who can list that bucket or directory reads it.

  The read routes publish every binary entry with a download alias of its own, `~/<tag>/<display>`, since a stored name is served from whichever entry of its version comes first and so does not stay with one entry.
  The display part comes from the published url and the tag is an HMAC of the version, the recorded backend and the stored name keyed by the server's token [pepper](usage.md#pepper), and `/binaries/` maps it back to that entry's key on that entry's backend without publishing the key.
  The key is there so that the published name cannot be used to confirm a guessed credential offline.

  An alias spans three path segments and a stored name is one, so the route never reads either as the other: an alias whose entry is gone or has moved backend, or whose pepper has been rotated away, is a 404, never a request for an object stored under that spelling or for another entry holding the same key on another backend.
  A server with no pepper publishes no binary download link: every entry gets the all-zero withheld alias, which is a 404, because a stored name would follow the order of the manifest rather than the entry.

  The TUI links by the same alias, so it reads the pepper file as well as the manifest store; where it cannot, it links a stored name only when the route serves that name from the entry's own backend, and otherwise shows no link.

A manifest read from the API and pushed back through an import arrives without the userinfo, query and fragment of its `url`.

### A replacement read while it is being written

On a `local` backend a replacement is written to a staging file inside a directory of its own, and both are reduced to their mode bits before the first byte lands: every ACL entry the storage root handed down is taken away, so the body is readable by the server's own user and nobody else until the rename publishes it under the object's own access state.

On ZFS a `chmod` alone does that only at some settings of the dataset's `aclmode`, which bodega's config does not set and no error reports: `discard`, the default, drops the inherited entries, `restricted` refuses the `chmod`, and `passthrough` keeps them, which would let `www` read a replacement mid-write from a root carrying `user:www:rx:fd:allow`, including one whose object denies `www`.

Bodega therefore sets the trivial NFSv4 ACL itself and reads it back, whatever the property says, and a staging inode that still carries a named or inheritable entry fails the write and leaves the previous object as it was.
`zfs get aclmode,aclinherit <dataset>` shows what a dataset has.
The property still decides what a published object carries: under `aclinherit=passthrough` a fresh object keeps what its directory hands down, as a file created there by hand would.

On FreeBSD a filesystem that keeps no ACL at all, a UFS mounted without `acls` or `nfsv4acls`, gives that read-back nothing to confirm, so every replacement there fails before its body is written and leaves the previous object in place; a fresh object still lands.
Keep a FreeBSD storage root on ZFS or on a UFS mounted with either option.

### A lockfile sent to the npm registry by `npm audit`

`npm audit`, and the audit step of `npm install`, post every name and version in the lockfile, internal packages included.
bodega answers that request (`POST /npm/-/npm/v1/security/advisories/bulk`) from its own OSV data and never forwards it to `npm_upstream`, so nothing about a client's dependency tree reaches the npm registry.
A name can leave bodega on this route only through [`osv_api_fallback`](usage.md#configuration): when it is on and the local npm database is missing or older than [`osv_db_max_age`](usage.md#configuration), each name and version is queried at api.osv.dev, as admission would query it.
A name published to this server is never looked up, so it is never among them, with the fallback on or off.
Leave `osv_api_fallback` off and keep the database synced, and the route reaches no network at all.

The route is a `POST` that takes the read access `GET /npm/{package}` takes, with no publish token and no `admin_permit_cidr` check: it changes nothing, and what it reveals (which advisories cover which public versions) is OSV's public data.
Every other `POST` under `/npm/` still answers `405`.
The body is capped at 4 MiB before and after gzip, and each request writes an `npm_audit` audit row holding counts and advisory ids, never the names asked about.

### Opaque CI fetches

A `bodega serve` instance is the single place to look when answering "what did our build pull from the internet?" The audit DB records every fetch event with client IP, package name, version, and outcome.

## What bodega does not protect against

The chokepoint only protects what flows through it.
Bodega makes no claim of defence against:

### Host-level compromise

A root-owned process on a CI host can edit `/etc/hosts`, replace `/usr/bin/pip`, or simply ignore bodega entirely.
Bodega's controls assume the host itself is trustworthy.

### Bodega-server compromise

A compromised bodega instance can serve any artifact it likes.
Operate the server like any other piece of internal infrastructure: principle of least privilege on the bucket IAM role (the [runtime policy](usage.md#s3-setup) [`bodega init --print-policy=runtime`](usage.md#bodega-init) prints is the minimum), short-lived credentials, audit-log forwarding off-box.

### A stolen attestation signing key

Whoever holds `attest-signing.key` can sign an attestation saying bodega admitted any artifact under any policy, and every verifier that pins that key ID accepts it.
That gets an artifact bodega never saw past a CI gate or an audit that trusts bodega's attestations.
It does not sign an apt `InRelease` or a pkg catalogue, which use separate keys, and it changes nothing bodega serves.

The key is loaded into the serving process, so a compromised bodega server is a stolen attestation key, and so is a [`bodega build run`](usage.md#bodega-build-run) that executes upstream build steps on the same host; keeping the key from any process that runs dependency code needs a separate signer, which bodega does not have.
[`bodega attest key retire`](usage.md#bodega-attest) erases the private half from the file and nowhere else, so a copy taken earlier keeps signing.
Retiring is not revocation: verifiers stop trusting a stolen key only when they drop its key ID.

### A compromised maintainer account publishing outside CI, everywhere else

gomod, cargo, apt, freebsd and distfiles record `unavailable` on every version, with the reason in the admission row: they publish no per-package statement of who built them.
A binary or git entry not fetched from a GitHub release, a git entry cloned rather than fetched as a release archive, and a release asset with no recorded digest are `unavailable` too.
So is a GitHub release asset whose attestation lookup finds none, even when earlier releases of the same package verified and pinned.

The check reads no publish time for a release (an entry that records its sha256 never calls the release API, and a git archive's digest comes from `SHA256SUMS`), so it cannot tell a release after the pin from one before the repository adopted attestations, and an asset uploaded from a laptop with a stolen GitHub token passes under `warn`.
A PyPI version with no attestation on any of its files is `unavailable` whatever the pin holds: PyPI's page carries no publish time the check compares, so unlike npm a version uploaded with a stolen API token after the pin passes under `warn`.

The PyPI publisher's `environment` is not compared either, because the signing certificate does not carry it, so an attestation from the right workflow in another deployment environment verifies.
An npm package that never published provenance holds no pin and passes under `warn` the same way.
Within npm, PyPI and GitHub releases the check still stops short of four things.
It trusts the first verified version: a package whose first admitted version was already built by an attacker's CI pins the attacker.
It cannot tell a compromised CI workflow or source repository from an honest one, because the signature is that workflow's.

It does not verify npm's own publish attestation, which is signed by the registry's key rather than by a CI identity.
And it does not run on versions the proxy caches with no admission decision behind them (`PinUnadmitted`), such as a dependency a client pulls through an npm proxy route bodega never admitted.

### Helm charts, past the keyring

A classic chart's `.prov` is verified against the keyring [`helm_keyrings`](usage.md#configuration) names for the chart's URL, so a chart re-signed by a key the operator did not configure records `invalid`, and so does one whose bytes differ from the digest the `.prov` signed: refused under `block`, a warning under `warn`, and never admitted by an override.
A build's fetch and a proxy fill each refuse a chart whose bytes differ from that signed digest under any action, so an upstream cannot serve the check one archive and the fetch another.
A [`helm_upstreams`](usage.md#helm_upstreams) fill is also held to the digest the repository's `index.yaml` lists, which proves only that the bytes are the ones that index names: whoever controls the index controls both.

What that leaves open: a repository that drops its `.prov` records `unavailable`, which only `block` refuses, so under `warn` an attacker who can replace a chart can delete its signature too and pass.
The keyring is only as good as how the operator obtained it, and a key fetched from the host that serves the charts proves nothing that host could not forge.
A `.prov` read with no keyring configured records `unknown`.
A chart served over OCI is not checked at all and records `unavailable`.
A helm version takes no trust-on-first-use pin, so a publisher's key rotation is the operator's to notice and confirm.

### Anything inside an opaque distribution bundle

When a package format bundles its own dependencies in a way bodega cannot inspect (see below), the contents of that bundle are outside bodega's allow-list.
Bodega may see the request for the outer artifact and may even cache it, but it has no visibility into the libraries linked or interpreted inside.

### Anything the shipped defaults do not reach

The seeded cooldown covers `npm` and `pypi` and reports rather than refuses.
It says nothing about `gomod`, `cargo` or the other types that can be dated and get no seed; it cannot cover `binary`, `git`, `helm`, `freebsd` or `distfiles` at all, because those have no upstream publish timestamp to date a version against.
Every other control is off on a new install: the upstream allow-list is empty, which accepts every candidate, and the OSV gate checks no advisory until an operator adds a row.
An install created before the seed shipped gains nothing on upgrade, by design: a new default must not change what a running fleet enforces.

The OSV malware action is the one exception.
It blocks on an upgraded install as on a new one, because serving a package already reported as malware is not a posture anyone chose, and an install with nothing synced warns on every import until [`bodega policy osv sync`](usage.md#bodega-policy-osv) runs.

### An advisory published after admission, until the next re-vet

Admission checks a version once.
An advisory or malware record published later changes nothing until a re-vet reads it: the schedule [`revet_interval`](usage.md#configuration) sets in [`bodega serve`](usage.md#bodega-serve), [`bodega policy revet`](usage.md#bodega-policy-revet) run by hand, or a signed call to the re-vet webhook.
Until then the version is served as admitted and its newest attestation says `admitted`.
On the schedule alone, the window is OSV's own publication lag, plus the wait for the next `bodega policy osv sync`, plus up to one `revet_interval`, plus the walk to that version at [`revet_rate`](usage.md#configuration).
`revet_interval` is off by default, so on a new install the window has no bound.

Under `revet_on_block: report` the re-vet does not close it either: the version is reported and stays served until an operator hides it, and a frozen version is never hidden under either setting.
Neither is a version served only from the proxy cache: it is re-vetted, reported and revoked on the same schedule, but has no catalog entry to hide, so it stays served until an operator imports and hides it or refuses the package.

A cached object whose key names no version, a distfile or an unversioned binary, is re-vetted per object key on the allow-list alone, so a narrowed list reports and revokes it, and no advisory reaches it.
The webhook narrows the window to the feed's own latency, and only for the packages the feed names.
See [`bodega policy revet`](usage.md#bodega-policy-revet).

### A ports build reaching the internet through `MASTER_SITE_OVERRIDE`

Serving distfiles over HTTP preempts a port's own sites; it does not replace them.
`do-fetch.sh` falls through to the port's `MASTER_SITES` on any answer other than the bytes, including bodega's refusals, and no `bsd.port.mk` setting stops it.
Only a `DISTDIR` bodega wrote isolates a build, because `do-fetch.sh` skips a file already present before it consults any site.
See [Mirroring ports distfiles](usage.md#mirroring-ports-distfiles).

### A ports client that does not run the check, or lies to it

bodega has no view of a client host; the client check is the client measuring itself, and bodega believes the digest a request carries.
A client that hard-codes a digest into `MASTER_SITE_OVERRIDE` or `DISTDIR` instead of `${BODEGA_DISTFILES_ENV}`, or edits the check, asserts the declared environment by hand, and is served as if it held it.
What it can obtain that way is only what bodega admitted for the declared environment, which the operator decided may be redistributed under the declared terms.
The check trusts the client's own `/bin/sh`, `/sbin/sha256`, `/usr/bin/timeout`, `/usr/bin/env`, `/usr/bin/grep`, `/usr/bin/find`, `/usr/bin/id`, `/sbin/sysctl`, `/sbin/mount`, `/bin/realpath`, `/usr/bin/awk` and base system makefiles under `/usr/share/mk`.

### What the check measures, and when

It measures the declared files as `make` starts and again where the fetch expands the digest.
Two measurements cannot see bytes `make` read in between that someone wrote and put back, so neither is what binds them.
A path declared absent is bound by `.MAKE.MAKEFILES`, the list `make` keeps of every makefile it read: a declared-absent path on it names `unsupported`, and nothing a writer undoes takes a name off it.

A path declared with a snapshot is bound by who can write it: it and every directory above it must be owned by root or the user running `make`, writable by neither group nor others, and not a symlink, so only the parties the check already trusts can change it unmeasured.
A command in the port runs as that user, which is why the scan refuses a snapshot read after any command, the framework's included.

The check marks every variable it sets `.READONLY`, which base `make` holds against every assignment form a port has, and captures `PORTSDIR` before the port can move it; the scan refuses `.NOREADONLY` and any write to a variable `make` sets itself, such as `.MAKE.MAKEFILES`.
It compares a declared variable where `make.conf`, the environment or the command line sets it and where the fetch expands its sites; bodega reads one as possibly unset above the framework, so what a port sees there is covered.

It forbids `LICENSE_PERMS_<license>` in the environment by name, on the command line with every other undeclared variable, and in `make.conf` and what it includes by any mention of `LICENSE`, which also refuses a `make.conf` that mentions `LICENSES_ACCEPTED`.
Variables the declaration does not name, set in `make.conf` or the environment, are not checked: a port whose include, master, `distinfo` or `.MAKEFLAGS` line reads one through `?=` or `+=` is refused on the server instead, and one that reads one with no default already was.

The variables the framework passes on its own command line (`OSVERSION` and the rest of `_EXPORTED_VARS`) are allowed there unchecked, and a port reading one undeclared is refused.
It trusts `/usr/share/mk` to be the base system's, because the framework and every relative include the tree does not hold reach it.

### What holds the tree still, and what it costs

The stock framework runs commands before nearly every port's first include, and a port chooses them through the variables they are built from, so refusing every include after a command refuses most of the tree (34,282 ports went unplaced when that was tried).
The check holds the tree instead: `/sbin/mount -p` must show the ports tree, as `make.conf` left `PORTSDIR`, and `/usr/share/mk` each served by a read-only mount that no path the fetch user can write reaches, with no writable mount beneath it, and `make` must be unable to lift one: not root, unless jailed without `allow.mount`, and `vfs.usermount` off.

A read-only mount says nothing about its source, so the check reads the whole mount table.
The rules below hold for every mount that serves a file at or beneath the tree or `/usr/share/mk`: the one covering the path and every mount beneath it made after that one.
A read-only view of `/home/u/misc` at `/usr/ports/misc` serves those files as surely as a view of `/home/u/ports` at `/usr/ports`.

The check refuses (`aliased:<source>`) when a writable mount anywhere takes its source at, under or above the tree, when a serving `nullfs` takes its source from another directory (a read-only view of `/home/u/ports` leaves `/home/u/ports` writable, and a `nullfs` over itself serves whatever it covers), and when any serving mount is a `unionfs`.
The store under each serving mount must be `ufs`, `zfs`, `cd9660` or `tmpfs` (`fstype:<type>` otherwise: the mount table cannot say who writes an `nfs` export), and neither an `md` device, whose backing file it does not show, nor a device the fetch user can write (`device:<source>`).
Anything else names `unsupported` (`remountable:root`, `writable:<mount>`).

A root `make` outside a jail is refused however the tree is mounted, because a command it runs could remount it.
Measuring files would not do: a file written, read and removed between two measurements looks unchanged to both.
The cost falls on the client: serve both from a `nullfs` over itself or a read-only `ufs` or `zfs` mount, keep `DISTDIR`, `WRKDIRPREFIX` and `PACKAGES` outside the tree, and run `make fetch` as an unprivileged user or in a jail.

A jail that receives the tree as a `nullfs` of a host directory is refused, because the source the jail sees is not its mount point; give it a read-only `zfs` dataset instead.

### What the stable-view check cannot see

It reads the mount table and the fetch user's uid.
A privilege held outside that uid, such as a `sudo` or `doas` grant or a `zfs allow` delegation of `readonly` or `mount`, can lift the view, and a hard link made to a tree file before the view was mounted still reaches it; keep the tree's files owned by root and grant the fetch user nothing that mounts.
A `mount -p` source is the name the directory had when the mount was made, so a directory renamed afterwards is compared under its old name.

Another device node for the same disk (a GPT label beside the partition) is not compared with the one mounted; the base system leaves disk nodes writable by root alone.

### A client tree that differs from the server's before `make` starts

bodega reads the server's copy of the tree and believes the client's holds the same bytes.
The check holds the client's tree still while `make` runs; it measures no file in it, so it cannot tell a tree at another revision, or one edited before it was mounted, from the one bodega read.
Keeping the client's tree equal to the server's is the operator's, as it was before any environment was declared.

### A client that holds a file only a snapshot could describe

A snapshot is read only where nothing can have changed it first: before the port's first framework include and before any command.
The stock ports that read client-host files (`textproc/aspell/Makefile.inc`, `lang/perl5.*`) read them after a framework include, so a declaration that describes a client holding one refuses every distfile.
Such a client can be served only by declaring the file absent, and then names `unsupported` itself until the file is gone.

### A declaration that does not describe the fleet

The declaration covers the fleet only if the operator makes it: a value or an alternative left out is one bodega never reads, and a client holding it names `unsupported` and is refused rather than served.
The scan does not evaluate conditions, so where it errs it refuses a file a client could have had, not the reverse.

### Build-time code execution by trusted packages

A `setup.py` that `os.system`s out, an `npm install` lifecycle script, a `cargo build` script — all of these run with the build user's privileges and can do anything that user can.
Bodega controls _which_ packages run; it does not sandbox what they do once they run.

### What a token's scopes limit, and what they do not

Every [token](usage.md#token) carries one or more of six [scopes](usage.md#scope): `read`, `write`, `admin`, `approve`, `superadmin` and `inventory`.
Only `read` and `write` take package types; the other four reach the same routes whatever the type.
`inventory` combines with no other scope.

A token presented on a route its scopes do not reach is refused with `403` on reads and mutations alike, so a `read` token written to a client host by [`bodega doctor --write-credentials`](usage.md#bodega-doctor) cannot `POST` or `DELETE` from that host even inside [`admin_permit_cidr`](usage.md#bodega-acl).
`admin` covers the policy, audit, config, inventory and profile routes: `/api/v1/policies`, `/api/v1/audit`, `/api/v1/config`, the three `/api/v1/inventory` reads, `/api/v1/advisories/installed` (how many hosts run a version each advisory flags) and `/api/v1/profiles/{name}/pins`, and only a caller holding it gets the `_origin` key, the hosts a capture came from, on the package reads.
The token routes (`/api/v1/tokens`) need `superadmin`.

Override votes (`/api/v1/overrides/{id}/approve` and `/reject`) and queue approve and dismiss (`/api/v1/queue/{id}/approve` and `/dismiss`) need `approve`, so a CI token refused a package cannot approve its own queue row into an allow-list rule.
The override and queue lists (`GET /api/v1/overrides`, `GET /api/v1/queue`) take either `admin` or `approve`.
`admin` implies neither `approve` nor `superadmin`.
What scopes do not limit:

- _A request that presents no token._ The read path stays open, without `_origin`.
  A loopback-only server takes mutations with no token from localhost, and `admin_permit_cidr` stays the boundary for those.
  The admin reads (audit, config, policies, the inventory reads, `advisories/installed`, `profiles/{name}/pins` and the queue list) answer `403` to a request with no token in either posture, from loopback too.
  A token holding `approve` and not `admin` reads the queue list with every requester's identity and client address blank, and so does the row an approval or dismissal answers with.

  The token routes are the exception in either posture: listing, minting and revoking a token (`/api/v1/tokens`) answer `401` to a request with no token, one that matches no token or an expired one, because whoever reaches them can mint a second override voter.
  Every override route, the override list included, queue approve and dismiss, and minting a token also refuse a request that presents no token bound to an identity, on every server.
  Off the token routes, a credential that matches no token on a read is no credential, as it was before.

- _Routes tied to no type._ `write:npm` reaches only npm's write routes, but a narrowed `read` reaches every untyped read, such as the `/api/v1/packages` listing, `/api/v1/status` and `/client/`, which name packages of every type.
- _Tokens minted before scopes._ Migrations 036 and 037 gave them `read,write,admin,approve,superadmin` so nothing in use broke, and they stay that broad until replaced.
  Migration 037 also widened every token holding `admin` to `admin,approve,superadmin`.
  `bodega doctor` names each one under `token-scope`.
- _The mapping an exchange applies._ An exchanged token is as narrow as the rule that matched.
  A rule matching `repository_owner` grants every repository in the organization, and one naming `repository` without `ref` grants every branch, including one any contributor can push.
- _The identity provider after the exchange._ bodega verifies the ID token once, at the exchange.
  A person removed from a group, or a workflow whose access is pulled, keeps the bodega token until [`oidc_token_ttl`](usage.md#configuration) runs out or an operator runs [`bodega token revoke`](usage.md#bodega-token-revoke).
- _A captured ID token._ It is a bearer credential until its own `exp`, and whoever holds it can exchange it.
  Its audience binds it to this server (the `aud` must name the provider's `audience` or `client_id`), not to the job that requested it.
- _The issuer itself._ An issuer, or anyone holding its signing key, mints whatever claims it likes.
  Discovery and key fetches require `https`, so the path to the issuer cannot substitute keys, but the issuer's own compromise is outside this model.

### Web sessions

The web UI signs in two ways: a pasted bodega token at `POST /api/v1/auth/session`, or an OIDC authorization code flow starting at `/api/v1/auth/login/{provider}`.
Both end in the same cookie session.

- _The cookie._ `__Host-bodega_session`, `HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`, no `Domain`.
  The `__Host-` prefix makes a browser refuse the cookie unless those hold, so a sibling host cannot set or shadow it.
  The server stores a peppered HMAC of the session id, never the id itself.
- _Its lifetime._ [`web_session_ttl`](usage.md#configuration), 8 hours by default, or sooner when the token behind the session expires.
  Every request joins the session to its token's row, so `bodega token revoke` ends the session on the next request.
- _What it reaches._ Exactly what its token would: the same scope check, the same `admin_permit_cidr` on mutations and admin reads.
  An `Authorization` header wins over the cookie when both arrive.
- _Cross-site requests._ A cookie-authorized `POST`, `DELETE` or `PATCH` must carry an `X-Bodega-CSRF` header matching the value issued with the session, and an `Origin` naming this server ([`public_url`](usage.md#public_url) or an entry of [`web_origins`](usage.md#configuration), or with `public_url` unset the scheme and host the request arrived on), or, with no `Origin`, `Sec-Fetch-Site: same-origin`.
  Anything else is a `403` and a `denied` row naming the refused origin.
  A listed `web_origins` entry is trusted as this server's page for sign-in and every cookie mutation, so only `https` origins, or `http` on a loopback host, may be listed: a plain-HTTP origin is one anyone on the network path can serve.
  Sign-in itself refuses a foreign `Origin`, so another site's page cannot sign a browser into a token its author holds, refuses plain HTTP from a non-loopback address, and refuses an address for a while after 10 failed sign-ins in 10 minutes.
- _The OIDC flow._ The login route stores a fresh state, nonce and PKCE `S256` verifier against a flow cookie that lasts 10 minutes.
  The callback requires the state to match, redeems the code with the verifier, and requires the nonce in the ID token.
  The redirect URI comes from `public_url` alone, never the `Host` header.
  Success mints a token with the scopes the matching provider rule grants, expiring with the session; signing out revokes it.
  Signing out of a pasted-token session leaves that token valid, because a script may hold it too.

What a session does not limit:

- _The provider after sign-in._ A request checks the session and its token, never [`oidc_providers`](usage.md#configuration).
  Removing a provider, or removing the person from the group a rule matched, leaves a live session until `web_session_ttl` runs out or an operator revokes its token, labeled `oidc-web:{provider}:{subject}` in [`bodega token list`](usage.md#bodega-token-list).
- _A browser someone else controls._ The cookie is a bearer credential for its lifetime.
  `HttpOnly` keeps it from page scripts, not from anyone holding the browser profile.

### A profile's apt codename being an authorization boundary

It is a scoping one.
A profile that scopes apt is served a filtered `Packages` under a codename of its own, and the host reads that codename because its `sources.list` names it — a file the host can edit.
Nothing stops a host from writing the unfiltered mirrored codename into that file and reading the archive whole, and nothing about the filtered codename's name is a secret: it is `<base>-<profile>`, it appears in the startup banner and in `GET /api/v1/status`, and it is served to whoever asks for it.

What the filtered index buys is that a _correctly configured_ host is never offered a package outside its class, which is what turns a refusal into `kept back` instead of an aborted transaction.
What refuses the artifacts behind it is the request predicate at `/apt/pool/`, which runs on identity rather than on what the client's sources say.
Read the two together: the index decides what a host is told exists, the predicate decides what it may fetch.

A suite bodega generates from its own catalog is the narrower case: its filtered view is served under the suite's own name and picked on identity, so editing the file does not reach around it, and what a host reaches by editing is the mirrored codename, which is the archive's document and is filtered for nobody.
The gap closes when the token that identifies a host also gates the codename, which is not shipped.

### The chain of trust behind a filtered apt codename

bodega re-signs it with bodega's own key, and what bodega verified before signing is the archive's TLS certificate and the SHA256 that the archive's own `Release` publishes for the `Packages` beside it.
It does not verify the archive's `InRelease` signature, because it holds no distro keyring to check one against.
So a filtered codename's trust ends at the archive's certificate, where an unfiltered _mirrored_ codename forwards the archive's signature untouched and the client checks it against the distro keyring already on the host.

That is a real difference and it is the price of filtering: one URL serves one `Release`, and an index bodega narrowed cannot carry a signature over the index it narrowed.
An operator who wants the upstream signature end to end points the host at the mirrored codename and accepts that it is unfiltered.
Which is why a filtered codename that would filter nothing is refused rather than served: an apt rule with a base needs closed membership _and_ `block` expansion, because `warn` and `ignore` permit every package the profile does not list and the filter then copies the upstream index through verbatim.

That document is the trust downgrade above paid for no filtering, and it is the one case where a control the operator believes they set makes the host strictly less safe than having written no profile at all.

### An apt entry naming a binary package

Membership for apt closes on the source, so an entry spelled `nginx-common` or `libexpat1` matches no paragraph in the index it governs and the host is told the package does not exist.

The failure is availability rather than disclosure, since nothing outside the class is offered, but it is silent, arrives as `kept back` on a package the operator listed themselves, and is the case most likely to get a control turned off.
`--from-origin` writes source names and [`bodega profile check`](usage.md#bodega-profile) reports the divergence; neither is a runtime gate, so an entry hand-written under a binary name is caught at `check` time or not at all.

### What a cache miss tells the upstream

`proxy_cache_enabled: true` makes bodega a cache, and a miss is a request from bodega's egress address to the entry's `url` with the missing path appended.
Whoever runs that host learns what this instance asked for and when.
For `freebsd` the `url` is a repository root with the ABI already in it, so a miss on `https://pkg.FreeBSD.org/FreeBSD:15:aarch64/base_release_1` discloses this instance's ABI, the repository name and the package path.
What reaches upstream depends on the entry's mode:

- A `proxy` entry fetches every miss, with or without [`proxy_cache_enabled`](usage.md#configuration): the catalogue on every `pkg update` once [`metadata_ttl`](usage.md#configuration) lapses, and each package on first install.
- A hosted `freebsd` entry, mirrored or generated, never fetches the repository-root names pkg asks for by default.
  `meta.conf`, `data.pkg` and `packagesite.pkg` come from the store, or from the build for a generated entry, or answer 404, and so do the names pkg falls back to when they are missing (`meta.txz`, and `data` or `packagesite` under a `packing_format` extension).
  A `pkg update` that asks only for those names sends nothing upstream, finished mirror or not.
  A package the store does not hold is still fetched on a miss when `proxy_cache_enabled` is `true`, which sends the ABI, the repository and that package's path.
- The names are pkg's defaults, not fixed.
  pkg asks for its catalogue archives by the `data` and `manifests` keys of the `meta.conf` it read, as `<name>.pkg` then `<name>.<packing_format>`.
  A generated entry writes the defaults, so its clients ask for nothing else.
  A mirrored entry serves upstream's `meta.conf` as stored, so a mirror of a repository whose `meta.conf` renames either archive sends its clients to names bodega does not guard.
  With `proxy_cache_enabled: true` each of those is a cache miss: it discloses the ABI and repository on every `pkg update`, and if upstream serves the name, the client reads upstream's catalogue rather than the mirror's.

  No `pkg.FreeBSD.org` repository renames either archive; a private one might.

- With `proxy_cache_enabled: false`, a hosted entry sends nothing upstream at request time.
  The mirror run that fills it ([`bodega build fetch`](usage.md#bodega-build-fetch)) still fetches the catalogue and every object it names, on the operator's schedule rather than a client's.

An operator who wants a mirror no client request can make phone home sets `proxy_cache_enabled: false` and accepts that a package the mirror lacks is a 404.

### What a notification tells its webhook

A [`notify`](usage.md#bodega-queue) block sends each queue row that opens or reopens, and each override requested or applied, to `webhook_url`.
Every delivery carries the requesting `identity` and `client` address with the package, version, check and detail, so the receiver learns which tokens and hosts asked for what and when, and that data leaves the server.
The HMAC signature lets the receiver prove bodega sent a delivery; it hides nothing, so over plain http anyone on the path reads the same.
Point the block only at a receiver trusted with the fleet's install history, over https; [`bodega doctor`](usage.md#bodega-doctor) warns under `notify-webhook` when the URL is not https.

### A quantum adversary

TLS key exchange is post-quantum.
bodega's listener and its outbound connections negotiate the hybrid `X25519MLKEM768` group with any TLS 1.3 peer that offers it, so traffic recorded now cannot be decrypted once a quantum computer can break `X25519`.
A proxy terminating TLS in front of bodega has to offer the group itself; the `tls-key-exchange` row of `bodega doctor` reports what a URL negotiates (see [TLS](usage.md#tls)).

These parts are not post-quantum, and are known gaps:

- **The TLS certificate.** Server authentication still rests on a classical signature, because no WebPKI certificate authority issues ML-DSA certificates.
  A quantum adversary able to forge it could impersonate bodega to a client in real time, though not decrypt traffic recorded earlier.
- **The apt and attestation signing keys.** `InRelease`, the pkg catalogue and attestations are signed with Ed25519 or RSA keys, which a quantum computer could forge; the clients that verify them (apt, pkg, the verifiers that pin an attestation key ID) accept no post-quantum signature algorithm today.
- **State backups encrypted with `age`.** An `age` X25519 recipient is a classical key exchange, so a backup copied today could be decrypted by a quantum computer later.

## Host inventory reconciliation

Everything above protects the path through bodega.
A host that reaches a public registry directly never touches that path, and [`bodega doctor`](usage.md#bodega-doctor) only reads the configuration that should prevent it.
[Inventory
reconciliation](usage.md#reconciliation) looks at the result instead: each host's installed packages, as a collector reports them, compared against bodega's own record of what it served that host, served to someone else, cataloged, and refused.
A component bodega never served or cataloged is `unknown`, the likely mark of a bypass; one bodega refused is `refused` however it arrived.

What it proves is narrower than the name suggests:

- **A host reports on itself.** osquery, a CycloneDX generator or a shipper runs on the host it describes, under that host's trust.
  bodega never connects to a host to look, so every report is the host's own word.
- **Root on the host can omit or forge components.** Whoever holds root can remove a package from the report, rewrite its version, stop the collector, or post a fabricated report with the host's credential.
  The control catches drift and process bypass (a developer who pointed pip at PyPI, an image built from the wrong mirror), not an attacker who already owns the host.
  A collector that goes quiet is reported as [stale](usage.md#staleness), so silence is a finding, but a forged report that arrives on time is not.
- **It is detective and after the fact.** A report arrives after the install, and classification happens when it arrives.
  Nothing here stops a package from being fetched, installed or run, and a package installed and removed between two reports is never seen.
- **apt and pip components match on name and version only.** Neither dpkg nor pip records where a package came from, so a host that installed the same name and version from a public mirror looks like one bodega served.
  The digest check catches different bytes only where both sides record a sha256, which an apt or pip inventory usually does not carry.

A second source on the same host helps at the edges.
Where two collectors cover one ecosystem and one omits a component the other reports, bodega records a [source disagreement](usage.md#source-disagreement).
Both collectors still run under the host's root, so a disagreement is evidence of a broken or misconfigured collector, and evidence of tampering only once one of the two reads the host from outside its trust boundary (a scanner over a disk snapshot, say), which bodega does not yet distinguish.

### Not SLSA Dependency L3

This control is not a path to SLSA Dependency L3 and does not compensate for its absence.
The [Dependency track
draft](https://slsa.dev/spec/draft/dependency-track#dep-enforce-curated-feed) requires at L3 that build and developer environments "MUST NOT be able to resolve dependencies outside the platform", and that "Network policy or equivalent access controls MUST prevent it, not just detect it after the fact." Reconciliation is detection after the fact by construction.
It supports the path instead: [SLSA](slsa.md#beyond-level-2-bypass-detection) says how, and where bodega stands on the Dependency track overall.

The L3 path is **egress control: hosts may reach only bodega.** That is infrastructure, not bodega code: default-deny outbound on a network firewall, a cloud security group, or a host firewall managed from off the host, with bodega the one permitted package destination.
Public registries sit behind CDNs whose addresses change, so allow-listing the registries you mean to block does not work; denying everything and allowing bodega does.
A blocked flow also leaves evidence the host cannot erase, which no self-report can.

Reconciliation sits beside egress control rather than instead of it: it reports what got through a gap in the egress policy, or what arrived before the policy existed.

#### Registry names in DNS

A resolver policy that refuses the public registries' names to server subnets is a cheap layer beside the firewall.
These are the hosts bodega's built-in upstreams fetch from: the defaults of [`gomod_upstream`](usage.md#configuration), [`gomod_sumdb_url`](usage.md#configuration), [`npm_upstream`](usage.md#configuration), [`pypi_upstream`](usage.md#configuration), [`cargo_upstream`](usage.md#configuration), [`cargo_dl_upstream`](usage.md#configuration) and [`distfiles_upstream`](usage.md#configuration), plus `files.pythonhosted.org`, where PyPI's index sends every file download.
`crates.io` publishes its index and its tarballs on separate subdomains, so it takes a wildcard.
As an RPZ zone, where `CNAME .` answers NXDOMAIN:

```zone
proxy.golang.org         CNAME .
sum.golang.org           CNAME .
registry.npmjs.org       CNAME .
pypi.org                 CNAME .
files.pythonhosted.org   CNAME .
crates.io                CNAME .
*.crates.io              CNAME .
distcache.FreeBSD.org    CNAME .
```

The same names as a plain list, for a resolver without RPZ (Route 53 Resolver DNS Firewall domain lists, Windows DNS query resolution policies, dnsmasq's `address=/<name>/`, which covers subdomains without the `*.`):

```text
proxy.golang.org
sum.golang.org
registry.npmjs.org
pypi.org
files.pythonhosted.org
crates.io
*.crates.io
distcache.FreeBSD.org
```

Apply it to the client subnets and exempt bodega's own address, which still has to resolve every one of them.
bodega proxies the checksum database under `/go/sumdb/sum.golang.org/` and answers the go command's `supported` probe, so a client with `GOPROXY` on bodega sends its `sum.golang.org` lookups there, and blocking the name costs it nothing.
A client whose `GOPROXY` still lists `direct`, or a bodega with [`proxy_cache_enabled`](usage.md#configuration) off, queries `sum.golang.org` itself, and the block shows up as a failed `go get`.

Upstreams an operator adds are not on the list: [`apt_upstreams`](usage.md#configuration), `helm` repositories, FreeBSD `pkg` repositories, and any of the defaults above pointed at a mirror.
Add their hosts by hand.
Neither are the GitHub hosts git and binary entries fetch from (`github.com`, `objects.githubusercontent.com`, `api.github.com`).
`github.com` cannot be blocked by name, because developers and CI on the same subnets push code and read issues on the same host that serves release assets and clones.

DNS filtering enforces nothing: a client that dials an IP literal or resolves over DoH never asks the resolver.
A resolver query for one of these names from a server subnet is still a bypass attempt and is worth a SIEM alert.
The egress firewall blocks a bypass, and reconciliation proves one happened.

## What an attestation proves

Every artifact bodega admits gets a signed statement (see [design.md](design.md#attestations) for its format and [usage.md](usage.md#attestations) for fetching and verifying one).
A statement that verifies against a key ID you pinned says one thing: **this bodega's policy admitted these bytes at this time.** Spelled out:

- **These bytes.** The subject is a purl and a SHA-256.
  [`bodega attest
verify`](usage.md#bodega-attest) checks that digest against the artifact you hold, so the statement is about that file and no other.
- **This bodega.** `ingestionPlatform.id` names the instance, and the key ID names the key it signed with.
  Nothing else in the statement authenticates where it came from.
- **This policy.** `policyEvaluations` carries the admission row as recorded: the decision, every check's action and status, and the digest of the policy in force: the allow-list, age, OSV, OSV malware, upstream provenance, name-similarity and integration policy rows, and the popular-name list loaded for each ecosystem.
  A check that did not run says `not_evaluated`, and an object pinned with no decision behind it carries nothing else.
  `verify` fails a statement whose decision is not `admitted` or whose checks include a `block`; it passes `not_evaluated`, so a consumer that needs every check to have run has to read the evaluations itself.
- **At this time.** `decidedAt` and `ingestedAt` are the bodega host's clock.
  No timestamp authority or transparency log witnesses them.
- **Required by this parent.** `resolvedFrom` and `requiredBy` are bodega's record of the relationship, read from its own catalog's `required_by` and, for pypi, from the closure's wheel metadata.
  No upstream attests it.
  An absent `resolvedFrom` does not prove the artifact was a top-level dependency: bodega may never have seen the parent, or found no single pinned digest for it when the child was signed.
  A consumer requiring SLSA Dependency L2's `resolvedFrom` for every transitive dependency has to refuse statements lacking it.

A statement is not withdrawn when a later re-vet refuses the version.
The re-vet signs a newer envelope whose decision is `policy_blocked`, and the attestation route serves the newest, so a consumer that verifies the newest envelope sees the revocation, and `verify` fails it.
A consumer that verified an envelope earlier and kept it is not told: the old statement still verifies, because it is still true of the moment it describes.

It does not prove that the artifact is safe, or that the policy was a good one.
`upstreamAttestations` and `publisherSignature` say what the admission's upstream provenance check concluded about the publisher's own signed provenance, in the SLSA draft's vocabulary: `verification.result` or `result` is `verified`, `failed`, or `not-attempted` (`unverified` in `publisherSignature`), or `availability` is `unavailable` when the publisher published nothing, with the source repository, builder, signing method and key when the result is `verified`.
A `verified` there means only that the publisher's bundle verified cryptographically.
A `mismatch` against the pinned publisher is reported in the `upstream_provenance` entry of `policyEvaluations`, not in `publisherSignature`.

They are bodega's report of that check, not the publisher's bundle, so a consumer who wants to verify the publisher independently fetches the bundle from the registry itself.
For a Go module, the `checksum_database` entry of `policyEvaluations` reports the admission's lookup in the Go checksum database.
A `verified` outcome proves that these bytes are the ones the public log recorded for this module version, to every client that asks, and that bodega held the bytes it fetched to those hashes before pinning them.

It does not prove who published them, or that they are safe: the log records whatever a version's first fetch produced, so a malicious release its own author published verifies like any other.
It also proves nothing about a statement signed after the **bodega host is compromised**.
The key that signs is loaded by the serving process and read by [`bodega attest backfill`](usage.md#bodega-attest) and [`bodega build fetch`](usage.md#bodega-build-fetch) on the same host, so anyone who controls that host can sign a statement admitting anything, at any time, under any policy digest, and it verifies like every honest one.

Statements signed before the compromise stay meaningful only if the compromise could not reach them: on S3, keep `attestations/` under Object Lock (see [design.md](design.md#storage-layout)), so that an attacker who can sign new envelopes cannot also rewrite the old ones.
Without it, a versioned bucket keeps the overwritten version as noncurrent, because [`bodega init`](usage.md#bodega-init) sets no noncurrent expiry on `attestations/` and the runtime policy cannot delete versions; an auditor has to go looking for it.
Rotating the key does not repair this.
A verifier has to drop the stolen key ID, and from then on it rejects every statement that key signed, honest ones included.

## Two-person overrides

An override admits one version past one failed check once identities other than the requester approve it, until it expires (see [usage.md](usage.md#bodega-override)).
The one exception is opt-in and covered below: a single operator releasing an `age` refusal.
It replaces a y/N prompt that let one operator at a terminal admit past the allow-list with a row indistinguishable from any other create.
What it adds is that one identity cannot do it alone, that every request names a reason and an expiry, and that the request, every vote and the admission it changed are recorded: the `overrides` and `override_votes` tables, an `override` event per action, and an admission row whose check says `overridden` with the override's id.

[Scopes](usage.md#scope) keep the acts apart on the API.
Requesting needs `write`, approving or rejecting needs `approve`, and minting [tokens](usage.md#token) needs `superadmin`.
`admin` implies none of the other two, so the operator who sets policy does not approve exceptions to it.
A CI job's exchanged `write` token can ask for an override and gets `403` naming `approve` when it tries to vote on one.
The quorum counts identities holding `approve`: a requester counts only when its own token held `approve` at request time, so a write-only CI request needs two approvers under the default quorum of 2.

**Whoever mints tokens can mint a voter.** Each token records the identity that minted it (`created_by`), and each [identity binding](usage.md#identity-binding) the identity that made it.
An approval through a token or binding the requester made is recorded and does not count.
That catches one person voting twice.
It does not catch two people agreeing: a `superadmin` can still mint an `approve` token for a colluding second person, whose vote counts.
Give `superadmin` to one or two named people who do not hold `approve`; [`bodega doctor`](usage.md#bodega-doctor) names every token holding both.

**The quorum counts identities, not people.** It compares identity strings and nothing behind them.
On the API an identity is whatever name [`bodega identity bind`](usage.md#bodega-identity) gave a token.
There is no MFA claim to check, no signature over a vote, and no link between an identity and a person.
One person with two accounts in an identity-provider group that a rule grants `approve` counts twice, and preventing that is the provider's job, not bodega's.

A token from `POST /api/v1/auth/exchange` or [`bodega login`](usage.md#bodega-login) needs no binding: it votes as `<issuer>#<subject>`, the issuer URL and the ID token's `sub` claim.
Two exchanges by one subject are one voter.
That identity proves what the provider's `sub` claim proves and what the mapping rule granted, and no more.
A GitHub Actions subject names a repository and a ref, not a person, so two rules that grant `approve` to different workflows in one repository make two voters, and whoever can push to both refs casts both votes.

Grant `approve` through a mapping rule only to subjects a single person cannot act as twice: a device-flow provider whose `sub` is the person, or one protected ref.
A token that is also bound with `bodega identity bind token` votes under the binding instead.

**The local CLI is attributable by convention only.** [`bodega override`](usage.md#bodega-override) run on the host acts with every scope, and its identity is the OS user, or `SUDO_USER` under sudo, which the caller sets: anyone who can run it against the audit database can vote under any name.
Treat a CLI vote as a record of who claimed to cast it.

**Root on the bodega host is outside the model.** Root can write the audit database directly, edit [`oidc_providers`](usage.md#configuration), and bind any token to any name.
The two-person rule is a control against one identity acting alone through the API, and against an exception nobody wrote down.
It is not a control against the host's administrators or an attacker holding root.
Keep `superadmin` and host access with fewer people than the quorum, bind each person their own token, and read [`bodega audit events --type override`](usage.md#bodega-audit-events) the way you read token creation.

**One operator can release an age refusal.** With [`override_single_operator`](usage.md#bodega-override) listing `age`, approving an `age` row in the [queue](usage.md#bodega-queue) records an override the approver alone releases, applied at once.
It is for an install one person runs, where no second approver exists and the alternatives, loosening the age policy or a baseline import, leave a weaker record.
The release still names a reason, an actor and an expiry no later than [`override_max_ttl`](usage.md#configuration), and every record of it says one operator made it: `single_operator` on the override and on the admission row's `overridden` entry, and in the `override` event.
`age` is the only check the key accepts, and the config load refuses any other.

An age refusal says only that a version is new; every other check's refusal says something about the package itself, so `osv`, `upstream_provenance`, `checksum_database`, `name_similarity` and integration checks keep the two-person rule with the key set, as does [`bodega override request`](usage.md#bodega-override) naming `age`.
A quorum of 1 for every check, an override that applies itself after a delay, and requiring a notification target before the key loads were each rejected: the first drops the second person where the refusal is about the package, the second admits with nobody acting, and the third would let a webhook added later stop an existing config from loading.
[`bodega doctor`](usage.md#bodega-doctor) warns while the key is set.

**Three verdicts are never overridden:** an OSV malware record, an integration verdict that flags a version as malware, and upstream provenance that fails to verify.
All three say the bytes are hostile, and a vote does not change what the bytes are.
Every other check, the allow-list included, can be overridden for one version at a time, so an approved override of `osv` admits a version with a known advisory exactly as written.

An attestation of an overridden admission says `overridden` in that check's evaluation, with the override's id in its detail, and [`bodega attest verify`](usage.md#bodega-attest) passes it, because it is not a `block`.
A consumer that refuses overridden admissions has to read the evaluations itself.
Expiry is enforced by whatever admits or re-vets next: an expired override changes nothing already admitted until a re-vet runs, so without [`revet_interval`](usage.md#configuration) an overridden version stays served after its override expires.

## Baseline marks and report mode

A version imported with [`bodega pkg import --baseline`](usage.md#bodega-pkg-import) is admitted past any failing gate except an OSV malware record, an integration verdict that flags a version as malware, and upstream provenance that fails to verify.
An ecosystem switched to report mode with [`bodega policy enforce`](usage.md#bodega-policy-enforce) admits whatever its age, OSV, upstream provenance and name-similarity gates would have refused; every integration stays at its own action (see [usage.md](usage.md#rolling-out-enforcement)).
Both are deliberate holes, sized to what hosts already run and to the time it takes to read a report.

**The mark is set by the local CLI only.** It lives on the version entry in the manifest, where a build's fetch, a proxy fill and a re-vet read it, so every other write path drops a mark the store did not already hold: a bulk import or `POST /api/v1/packages` from a host [token](usage.md#token), `pkg edit`, and `pkg import` without the flag.
`--baseline` with `--server` is refused, so a host cannot exempt its own catalog.

Whoever can run `bodega pkg import` on the bodega host can baseline anything, which is the same person who can already write the manifest store and the policy tables directly.
The TUI's entry editor writes the manifest without running admission and does not drop the mark either.

**A proxy fill reads the mark from the store, never from the request.** In listed mode a package holding a marked version has its index served despite the allow-list, because a host pinned to that version reads the index first.
The index still names the package's unmarked versions, and each of those is refused at the artifact, so the hole is the marked versions and nothing else.

Report mode leaves the OSV malware action blocking, the allow-list as its admission mode says, and every integration at its own action, so a `malware-list` instance under `block` still refuses.
Every switch is a `policy` audit event naming who made it, so a report mode nobody switched back is visible in the audit trail, and [`bodega policy report`](usage.md#bodega-policy-report) lists every ecosystem's flagged checks with what each does once enforced.

## External check integrations

An integration sends something off the bodega host on every admission it runs, or on a timer, and lets a third party's answer refuse a version (see [usage.md](usage.md#integrations)).
Each type's descriptor states what leaves the host in one sentence, which [`bodega integration types`](usage.md#bodega-integration), `add`, `enable` and the TUI form print before an instance is turned on.
That sentence is the contract; this section is what it exposes.

**`malware-list`.** The list for each covered ecosystem (npm, pypi) is downloaded whole from the configured URL on the first lookup and again every `refresh_interval`.
The list's host learns this server's address, that it runs bodega's default Go HTTP client, and when it refreshes.
It never learns a package name, so it cannot build an inventory of what the organization uses.

What it can do is decide verdicts: a list publisher, or anyone who can rewrite the response, can add an entry and refuse any version under `block`, or drop one and let a known-malicious version through.
bodega refuses a list that is empty, not a JSON array or past 256 MiB, but it cannot tell a truthful list from a doctored one.
Use an `https` URL; an `http` one, which the validator accepts for a mirror on a trusted network, hands both powers to anyone on the path.

**The on-disk list decides verdicts too.** `malware-list` keeps each list it downloads in `<log_dir>/integrations/<instance>/`, and every bodega process, [`bodega serve`](usage.md#bodega-serve) and each one-shot command, answers from that file while it is younger than `refresh_interval`, and from it during an outage for three intervals.
Anyone who can write [`log_dir`](usage.md#configuration) can drop an entry and admit a known-malicious version, or add one and refuse any version under `block`: the same boundary as `audit.db` beside it.
The metadata file records the list's SHA-256, which catches a truncated or half-written copy, not a deliberate edit, since whoever rewrites the list can rewrite its metadata.

The directory is `0700` and the files `0600`; keep `log_dir` owned by the bodega user.

**Only a `MALWARE` row is unwaivable.** The list sorts rows by category in `reason`.
A `MALWARE` hit is recorded as malware and no override or queue approval admits it.
A `PROTESTWARE` or `TELEMETRY` hit is a `risk` hit: it refuses under `block` like any other, and an override may admit it.
The `categories` field narrows which categories count; dropping `MALWARE` from it stops the list from refusing malware at all.

**A per-package API**, which `socket` is, sends the purl of every version admitted that is not already in the instance's answer cache, with the account's API token, so the vendor holds a dated record of what this organization pulls and when, tied to the account.
That is a list of the dependencies an attacker would target, held by a third party.
`socket` sends the purl (ecosystem, name and version) to `api.socket.dev` and nothing else about the request: no client address, no manifest, no artifact.
Its descriptor says so, and an operator who cannot accept that should not enable it.

The vendor also decides verdicts the way a list publisher does: a doctored answer can refuse a version under `block`, or pass one it should have flagged.

**Outages refuse under `block`.** A network failure, a timeout, a 5xx, a rate limit or a list that cannot be read is recorded as an error under the instance's action, so no outage admits silently.
The price is availability: under `block`, an unreachable vendor refuses every version of every covered ecosystem not already in the instance's answer cache.
`malware-list` softens this by answering from its last list for three refresh intervals after a failed refresh.
Under `warn` an outage admits with a warning on every version.

**Answers are cached per purl for `cache_ttl`.** A version a vendor starts flagging after it answered is admitted again from the cache until the entry expires.
An admitted version is asked again on [re-vet](usage.md#bodega-policy-revet) only by an instance whose `revet` field is on, the default for a `free` type and not for a metered one.
Such an instance sends one query per covered admitted version on each sweep it has no cached answer for, so for a per-query API every [`revet_interval`](usage.md#configuration) sends that vendor a dated inventory of the catalog.

A re-vet asks about one version per request, so batching (E18) lowers admission's cost per purl and not a sweep's; it does not change what is sent.
A lookup error on re-vet records `not_evaluated` rather than taking the action, so an outage or a rate limit never refuses or hides a version already admitted.

**Secrets.** A vendor credential is never in the config file; a literal one there stops the load.
It is read from `$CREDENTIALS_DIRECTORY`, then the environment, then a `0600` file.
The environment is the weakest of the three: it is inherited by every child the server starts and readable by the same uid through `/proc`.
No log line, error, `--json` output or TUI field prints a secret's value.

**What the record shows.** Each admission row names every enabled instance as `integration:<instance>` with its action and the vendor's reason, and the policy digest covers the `integration_policy` rows.
It does not cover the [`integrations`](usage.md#configuration) config block: enabling, disabling or repointing an instance does not change the digest, so read which instances a row names, not the digest alone, to know which external checks a decision ran.

## Out-of-scope distribution formats

Three properties make a distribution format incompatible with bodega's controls.
Any one of them is enough; the formats below have all three.

1. **Auto-refresh.** The runtime fetches and applies updates on its own schedule, independent of any operator action.
   Version pinning is impossible without per-package opt-out gymnastics.
2. **Opaque bundling.** The on-disk artifact is a closed container that includes its own copies of libraries, language runtimes, or other dependencies.
   Bodega's per-type proxies (apt, pypi, gomod, …) never see those nested dependencies.
3. **Third-party trust root.** The cryptographic signatures that the runtime verifies are anchored in keys held by an external vendor.
   Even a perfect mirror cannot change _what_ the vendor signs, only _whether_ you cache it.

The following formats are intentionally not supported by bodega.
The intent is not a value judgement; these are products that exist for good reasons in contexts where bodega's threat model does not apply.

### Snap

Snaps (`.snap` files served by `snapd`) hit all three failure modes.
Installed snaps refresh automatically on a daemon-managed schedule unless explicitly held per-snap.
Each snap is a squashfs image with its own bundled libraries, runtimes, and interpreters.
Assertions are signed by Canonical; even Canonical's commercial Snap Store Proxy mirrors but does not gatekeep what publishers ship.

### Flatpak

Same reasoning as snap.
Flatpak runtimes are bundled, remotes (flathub etc.) are configured per-host rather than through bodega's allow-list, and updates happen on a user- or system-triggered cadence that bodega does not see.

### AppImage (with auto-update enabled)

A bare AppImage downloaded once and never updated is fine, because bodega's `binary` type handles that case cleanly.
An AppImage with `AppImageUpdate` enabled self-modifies from a URL embedded in the image, which both bypasses bodega and produces a different artifact than the one originally vetted.

### Homebrew casks (and `brew` without `HOMEBREW_NO_AUTO_UPDATE`)

`brew install` runs `brew update` first by default, fetching tap metadata from upstream before resolving the requested package.
Casks additionally download closed-source binaries from vendor URLs that change without notice.
Setting `HOMEBREW_NO_AUTO_UPDATE=1` partially mitigates the metadata fetch, but the cask download URLs are still vendor-controlled.

### Container base images with floating tags

`FROM ubuntu:latest` resolves to a different image digest over time.
Bodega does not currently operate a container registry, but the same principle applies if you stand one up: only digest-pinned references (`FROM ubuntu@sha256:...`) give the version-pinning guarantee that bodega's manifest entries provide for non-container types.

## Operator guidance

For a host that is supposed to fetch software exclusively through a bodega instance, the recommended posture is:

- **Remove snapd entirely.** `sudo systemctl disable --now snapd snapd.socket && sudo apt purge snapd`.
  Replace the `snap` binary with a stub that exits 1 if you cannot remove the package outright.
- **Do not install flatpak.** `sudo apt purge flatpak` if it is present from an upstream image.
- **If Homebrew is required, set `HOMEBREW_NO_AUTO_UPDATE=1`** in the system profile (`/etc/environment` or `/etc/profile.d/`).
  Audit casks separately — they are not covered by this flag.
- **Configure each package manager to talk to bodega exclusively.** [`bodega doctor`](usage.md#bodega-doctor) enumerates the files it checks and the bodega endpoint each should point at.
  Re-run `bodega doctor` after rewriting to confirm exit 0.
  On FreeBSD the `pkg-repos` check reads `/etc/pkg/`, `/usr/local/etc/pkg/repos/` and `/var/db/pkg/repos_state/` for an enabled upstream repository, and `make-conf` reads `/etc/make.conf`, the files it includes and the stock system makefiles make reads around it for distfiles sites that are not bodega's and for the client check included last.

  Neither reports OK for a file it cannot evaluate the way pkg or make would, nor when `pkg.conf` or the environment moves what pkg or make reads away from those files.

- **Set `GOPROXY` to `http://<bodega>/go`**, with no `direct` entry after it.
  A cache miss then fails loudly; a `direct` entry silently falls through to public VCS, defeating the chokepoint.
- **Run `bodega doctor` in CI** as a gate step.
  Exit 0 is clean, exit 2 is a finding, and exit 3 is a run that could not finish: a check whose config or audit store would not open reports `SKIPPED` and measured nothing, so answering 2 would let "fix these three and we are clean" stand on a posture nobody read.
  3 outranks 2 when a run produces both.
  The output is tab-aligned and tabwriter-stable, so a pipeline can both gate on the exit code and surface the per-check detail in the build log.

  The checks themselves write nothing, but every bodega command bootstraps a config file on first run, so a runner holding neither `/etc/bodega/config.json` nor `~/.config/bodega/config.json` gains the second one (the first, as root) before the first check executes.
  That file and the log directory it names are all a doctor run creates.
  The posture checks open the audit database read-only, so a run against an install one release behind neither brings a database into existence nor migrates the one it finds: an upgrade is something you schedule, not something a report does to you.

  A host with no install reads `N/A` rather than gaining one, and an account that cannot read `/etc/bodega/config.json` or `/var/lib/bodega` reads `SKIPPED` with the privilege it needs, rather than `N/A` beside the checks that genuinely passed.

- **Run [`bodega audit bypass`](usage.md#bodega-audit-bypass) on a schedule** to detect a client routed around bodega.
  It compares each host's installed packages, from the same capture [`bodega pkg convert`](usage.md#bodega-pkg-convert) reads, with the `serve_fetch` rows bodega wrote under that host's identity, and lists every version bodega never served to anyone (`never_served`) or served only to other hosts (`served_elsewhere`).
  `bodega audit bypass --all --inventory-dir <dir>` covers a fleet, one line per host; pass `--exclude-image` with the base image's inventory so the packages a host was built with are not findings.
  Exit 2 is a bypass, exit 1 a run that could not answer.

  It is detection after the fact, with the limits of [inventory
  reconciliation](#host-inventory-reconciliation): the capture is the host's own word, a match is on name and version, and a serve to a request no [identity binding](usage.md#identity-binding) resolved, or under a binding that has since changed, is counted as unattributable rather than reported.
  Bind every host before relying on it; an unbound host leaves only `never_served` as evidence.

- **Declare the environment your ports clients build in** before serving distfiles from a stock tree; the empty declaration refuses all of them.
  Start from it, read the unplaced ports bodega logs, confirm each named value on a client with base `make -V`, and declare every value and every alternative your clients hold, including every variable a client passes on the command line.
  Install the client check from `/distfiles/@environment.mk` as the last line of every client's `/etc/make.conf`, and key `MASTER_SITE_OVERRIDE` and `DISTDIR` on `${BODEGA_DISTFILES_ENV}`, never on a digest written by hand.

  Mount the ports tree and `/usr/share/mk` read-only on every client and run the fetch as an unprivileged user or in a jail, or the check names `unsupported`.
  Revisit the declaration when a client's `make.conf` changes, an architecture is added, or a package installs a file a port includes, such as aspell's `etc/aspell.ver`, and fetch the check again on every client when it changes.

- **Harden the seeded cooldown and add an allow-list.** [`bodega policy age
set npm 7d block`](usage.md#bodega-policy-age) turns the shipped `warn` into a refusal once you have watched it for a release cycle; [`bodega policy add <type> <pattern>`](usage.md#bodega-policy-add) constrains what may be fetched at all.
  Run them on the server, not on the clients: they are the install's own posture, and they take effect without a restart.

On the bodega host itself, `doctor` adds seven checks that read the audit database rather than the machine.
They report `N/A` on a client host with no install, and `SKIPPED` where this account cannot read what they read:

- `policy-coverage`: no allow-list rule and no publish-age or OSV gate, so every upstream fetch is admitted.
  It counts both gates because `admit.checkVersions` runs both, so an install carrying either one already refuses fetches and reporting it as wide open is a claim its own `policy_violation` records disprove.
- `policy-ignored`: a gate set to `ignore` on every ecosystem it covers.
  That is where an install lands when somebody silences an alert during an incident and nobody puts it back.
- `policy-ecosystem`: a stored row whose gate cannot evaluate it, written before `policy set` learned to refuse one.
  It lists as active policy and is read by nothing.
- `policy-mode`: the ecosystems in open admission mode because they have no allow-list rules, not because anyone ran `policy mode set`.
  It reports OK and names them: open is how a type without rules has always behaved, so it is a decision to record rather than a defect.
- `override-single-operator`: a warning while [`override_single_operator`](usage.md#bodega-override) lists a check, naming the key and the check, and saying to remove the key once a second person holds `approve`.
- `notify-webhook`: a warning while the [`notify`](usage.md#bodega-queue) block posts to a URL that is not https, since every delivery carries the requesting identity and client address.
- `token-scope`: one warning for each unexpired [token](usage.md#token) that holds `read`, `write` and `admin` on every package type, as every token minted before [scopes](usage.md#scope) does, or that holds `superadmin` with `approve`, so its holder can mint a token for a second identity and vote alongside it.
  It also warns when fewer than [`override_quorum`](usage.md#configuration) identities can reach `approve` over the API, so no override can ever be approved there.

## See also

- `docs/design.md` — overall architecture; the proxy and cache chokepoint at the center of the security story.
- `docs/usage.md` — operational reference for `pkg hide`, `pkg freeze`, and the allow-list policy commands referenced above.
- `docs/quarantine/` — worked example of using bodega's controls during an active upstream compromise, across the CLI, the TUI and the API.
- `README.md` — the supported package types whose fetches flow through bodega's chokepoint.
