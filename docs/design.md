# Design

## What is it

Bodega is a self-hosted package repository that sits between your infrastructure and the public internet.
It fetches, builds, and serves fifteen package types through native package manager protocols: apt, rpm, git, pypi, binary, gomod, helm, npm, cargo, maven, rubygems, composer, oci, freebsd, and distfiles.
Your instances talk to bodega instead of the internet, and bodega decides where the bits come from.

It replaces the grab bag of internal mirrors, S3 scripts, and "just curl it" patterns that tend to accumulate when you operate package infrastructure at scale.
One tool, one config file, and one storage backend by default: a local directory or an S3 bucket, with more added by name when placement needs them.

## Why it exists

Three problems kept showing up:

1. **Build reproducibility.** Upstream packages disappear, change, or get compromised.
   Pinning versions and verifying checksums preserves the dependency bytes a build consumes.
   Reproducing the built artifact also requires the same toolchain and build environment; bodega does not make arbitrary build commands reproducible.

2. **Air-gapped and restricted networks.** When instances can't reach the internet (or shouldn't), they need a local source for packages.
   Bodega serves everything over standard protocols that apt, dnf, pip, go, helm, npm, cargo, Maven and Gradle, gem and Bundler, Composer, the container runtimes, FreeBSD's pkg, and the ports tree's `make fetch` already understand.

3. **Dependency visibility.** Knowing what your infrastructure actually depends on requires more than grepping requirements files.
   Bodega tracks every package, its source, its checksum, and whether that checksum was verified against the upstream publisher.

## Architecture

```text
                          +------------------+
                          |   bodega serve   |
                          |   (HTTP server)  |
                          +--------+---------+
                                   |
                    +--------------+--------------+
                    |              |               |
               native clients   REST API     TUI & dashboard
              (apt, dnf, pip,  (/api/v1/)  (bodega shell)
               go, helm, npm,
               cargo, mvn, gem,
               composer, docker,
               pkg, make fetch)
                    |              |               |
                    +--------------+--------------+
                                   |
                          +--------+---------+
                          | storage backends |
                          |  local dir or S3 |
                          +------------------+
```

The server is a single Go binary, and Linux and FreeBSD are peer platforms for it.
Tagged releases ship FreeBSD archives for amd64 and arm64, and each archive carries the rc.d script, `docs/bodega.rc`.
No database server, no message queue, no container runtime.
State lives in two places: manifest JSON files (what should exist) and a storage backend (what does exist), which is a local directory at `/var/lib/bodega` by default or an S3 bucket when [`storage_backend`](usage.md#configuration) is `"s3"`.
A SQLite file handles the audit trail, and [`audit_sink`](usage.md#configuration) can send the event half of it to postgres, syslog or a JSONL file instead.

### Storage layout

Every backend, local or S3, carries the same key layout:

```text
<backend root>/
  manifests/
    apt/python3/manifest.json
    apt/libssl3/manifest.json
    git/widget/manifest.json
    pypi/django/manifest.json
    ...
  index.json                 # fast startup without loading every manifest
  graph.json                 # dependency graph with typed edges
  metrics.json               # dashboard metrics (updated on SaveIndex)
  packages/apt/pool/         # Debian .deb pool: locally built .debs and, on a
                             #   mirroring instance, cached upstream ones. One flat
                             #   pool shared across suites is correct Debian layout.
  packages/apt/dists/        # only for codenames in apt_upstreams — the cached
                             #   proxy of the upstream index. A generated suite's
                             #   dists/ is built from the manifests into an
                             #   in-memory snapshot and never stored.
  pypi/wheels/               # Python wheels
  repos/                     # Git bundles (.bundle) and release archives (.tar.gz)
  binaries/                  # Direct downloads, versioned subdirectories
  gomod/                     # Go module archives, module path verbatim:
                             #   gomod/example.com/example-corp/sdk/@v/v1.30.0.{zip,info,mod}
  charts/                    # Helm chart .tgz files
  npm/                       # npm tarballs and packument metadata
  cargo/crates/              # Rust .crate tarballs
  cargo/index/               # cached sparse-index entries
  freebsd/                   # mirrored FreeBSD pkg repositories, keyed by the
                             #   path the repository serves them at:
                             #   freebsd/FreeBSD:14:amd64/latest/All/Hashed/<pkg>
  distfiles/                 # ports distfiles, laid out the way ${DISTDIR} is:
                             #   distfiles/<DIST_SUBDIR>/<distfile>, with no
                             #   version segment. The ports tree itself has no
                             #   type: ports.txz is a binary entry at
                             #   binaries/freebsd-ports/15.1-RELEASE/ports.txz
  attestations/              # signed envelopes, one directory per artifact key:
                             #   attestations/<artifact key>/<decided_at>.dsse.json
```

Every key is derived in one place: `manifest.ArtifactKeys` and its per-type helpers in `internal/manifest/keys.go`.
The uploader, every server handler, [`bodega build status`](usage.md#bodega-build-status), [`bodega pkg move`](usage.md#bodega-pkg-move) and the delete path all resolve through it.
Three independent derivations existed before, and they disagreed.

A name containing a slash encodes to `--` for every type except gomod, which keeps its slashes.
A Go client requests `GET /<module>/@v/<version>.zip` with the module path verbatim and nothing on the wire can re-encode it, so the uploader is the side that has to write the wire form.
Any install that uploaded a Go module before that landed has bytes at the old encoded key; [`bodega repair keys`](usage.md#bodega-repair-keys) moves them.

Each package gets its own manifest file at `manifests/{type}/{safeName}/manifest.json`.
This replaces the old monolithic per-type JSON files and enables parallel operations without lock contention.

`attestations/` holds the DSSE envelopes bodega signs for what it admits (see [Attestations](#attestations)).
An envelope is keyed by its artifact's own key and the time of the admission it cites, so a re-admission adds a file beside the earlier ones and never replaces one.
It lives on the backend its artifact lives on: the hosted path writes it into the build tree and [`bodega build upload`](usage.md#bodega-build-upload) sends it wherever its artifact went, the proxy writes it into the backend the fill cached into, and `bodega pkg move` carries it.

On S3, put the bucket holding this prefix under S3 Object Lock in compliance mode, with a retention at least as long as you keep the artifacts: an envelope nothing can delete or overwrite is a record a later compromise of the bodega host cannot rewrite.
[`bodega init`](usage.md#bodega-init) does not configure it.
What `init` does give a versioned bucket is weaker: it writes no noncurrent-expiry rule for this prefix, and the runtime policy withholds `s3:DeleteObjectVersion`, so an envelope a compromised host overwrites or deletes leaves its earlier version behind as noncurrent, recoverable but no longer served.

Under Object Lock, `bodega pkg move --delete-source` removes nothing from the source in practice: on a versioned bucket the delete adds a delete marker and the locked version of the envelope stays where it was.

On S3, `bodega init` configures the bucket with versioning enabled, because a rewritten manifest's previous version is the only copy an attacker who can write the manifest cannot also rewrite.
It sets SSE-S3 (AES-256) encryption, with no KMS option (a bucket policy that requires KMS refuses every write bodega makes), and blocks public access.

### Storage placement

That layout describes one backend.
`storage_backend`/[`storage_path`](usage.md#configuration)/[`bucket`](usage.md#configuration)/[`region`](usage.md#configuration) define it, and its reserved name is `default`.
[`storage_backends`](usage.md#configuration) adds more by name; each backend carries the same key layout, optionally under a `prefix`.

Four levels decide where a write goes, most specific first: `storage_policy` on the package manifest, then [`storage_by_group`](usage.md#configuration) for a group the manifest's `storage_groups` names, then [`storage_by_type`](usage.md#configuration) for its type, then the default backend.
`pypi` gets two of them: its wheels upload as one directory to one prefix and the PEP 503 index is a listing over that tree, so a rule honored for some packages of the type and not others would split it with nothing to reunite it.

The package level exists for the narrow case the type level cannot express: one package whose artifacts must live in a specific bucket, where the type is shared with packages that must not.
The group level exists for the case between the two, which had no level at all: forty `apt` packages that belong together were either a type rule catching all of `apt` or forty manifest edits that drift apart the first time one is missed.

The mapping lives in the config so that moving the set is one edit; the membership lives in the manifest so that a package declares what it belongs to.
A package in two groups resolves by group name in sort order, and two groups naming two backends is refused at the edit that creates it rather than decided by a coin toss the operator cannot read off the manifest.
[`bodega pkg storage <type> <name>`](usage.md#bodega-pkg-storage) prints the answer and the level that produced it; [`bodega pkg group`](usage.md#bodega-pkg-group) lists what a group holds and which of it the group actually places.

One version can be directed past all four at write time, with `--storage` on `bodega build upload` and [`bodega build sync`](usage.md#bodega-build-sync).
It is a flag rather than another level, and the two differ on the next upload of the same package: the flag records a name on the version entry and stops deciding, where a level would outrank that record at every future upload — `--replace-placement` permanently on for one version.
Per-version state has no place in config, which is the other half of the reason.
`pypi` cannot take it.

A rule change moves nothing, so the disagreement it opens between the rule and the record is invisible on every type whose upload does not refuse — all but one, since only `pypi` uploads a directory a rule can split.
[`bodega pkg drift`](usage.md#bodega-pkg-drift) reports that disagreement across the catalog and names the `bodega pkg move` that discharges each row.
It reads both sides and resolves neither: it asks the hierarchy for a name and reads the name the entry holds, and never asks a backend where anything lives.

Placement and resolution are separate questions and share no code path.
The config decides where the **next** write goes.
Where an artifact **already written** lives is the name recorded in `storage` on its version entry, and reads consult only that.
So a rule change moves nothing and breaks nothing: everything already uploaded stays where it is and stays readable.

An absent `storage` is `default`, not "recompute from config" — that is the answer for every artifact uploaded before named backends existed.
A name nothing answers to fails the read rather than searching the other backends: serving bytes from one store under a digest recorded against another is the signature the checksum machinery exists to catch.

Objects with no version entry — generated indexes, proxy-cache entries, an envelope an `s3://` `attestation_uri` names — follow the type rule at both ends, which is safe because every one of them is regenerable.
Bodega's own attestation envelopes are not in that set: each one travels with its artifact (see [Storage layout](#storage-layout)).
Manifests stay on `default`: they are what records placement.

Moving an artifact between backends is `bodega pkg move`, which copies, verifies at the destination, writes the manifest, and only then considers the source.
Deleting first would be unrecoverable: both backends answer a missing object with "not found" rather than an error, so an artifact lost mid-move is indistinguishable from one that was never uploaded.

### Publication

Placement decides which backend answers.
This decides what answering means, and it is stated on `ObjectStore` itself (`internal/storage/storage.go`) rather than in one driver, because an operator who restricts an artifact cannot see which backend the placement rules sent it to.
A write publishes: a key names the object it named before the call or the object the call stores, never something in between, for every reader at every instant.
Four promises follow, and each backend keeps them or records that it does not.

**Replacement is all or nothing.** No reader sees a partial body, a truncated one or an empty one, and none has to lock to avoid it.
Locking could not be the answer regardless: the writer is routinely a `bodega build upload` in another process against the same tree.

**An open handle is a snapshot.** A reader that opened a key reads the object it opened, to the end, however many replacements land underneath.
That is what lets the cache bind a recorded upstream to the bytes it serves: the identity comes off the same open as the body, and both describe one object for the life of the handle.

**An interrupted write publishes nothing.** The key holds what it held.
Debris is not an object and never comes back from a listing.

**Publication replaces bytes, never who may read them.** Where a backend carries access state, a replacement restates all of it, and where it cannot, the write fails and leaves the previous object exactly as it was.

The order is owner, extended attributes, mode, ACL.
The ACL goes last because `chmod` rewrites an NFSv4 ACL: ZFS at its default `aclmode=discard` drops every entry the mode cannot express on any `chmod`, the same mode included, and `restricted` refuses the `chmod` instead.
`cp -p` orders them the same way for the same reason.
On FreeBSD the ACL is read as whichever type `fpathconf(_PC_ACL_NFS4)` and `fpathconf(_PC_ACL_EXTENDED)` say the filesystem keeps, never inferred from a refusal: ZFS answers a POSIX.1e request with the `EINVAL` a filesystem without ACLs gives, and reading that as "no ACL" published every replaced ZFS object without its deny entries.

A filesystem that names a type and then refuses to hand it over fails the write, and so does an ACL whose type the destination does not keep: NFSv4 and POSIX.1e do not translate into each other without deciding something the object's owner never decided.

The staging file and the directory it is written in are reduced to their mode bits before the body is written, in whichever ACL type the filesystem keeps, and read back to confirm it.
A `chmod` does not do that everywhere: ZFS at `aclmode=passthrough` keeps every entry the storage root handed down, so a named grant on the root reached the replacement body for the length of the write.
An NFSv4 ACL is set to its trivial form rather than deleted, because `__acl_delete_fd(ACL_TYPE_NFS4)` on ZFS returns success and leaves the entries in place.

A staging inode that still carries a named or inheritable entry fails the write, and so does one on a FreeBSD filesystem that reports neither ACL type: with nothing to read back, a filesystem that keeps no ACL cannot be told from one whose `fpathconf` answer is wrong, and passing the second is the silent no-op this check replaced.
A fresh object is not staged this way: it is the file its directory would have created, and carries after the rename what it carried before.

| Backend  | Atomic              | Snapshot        | Crash-safe | Access preserved                     | Bytes on disk on return           |
| -------- | ------------------- | --------------- | ---------- | ------------------------------------ | --------------------------------- |
| `local`  | yes, rename         | yes, new inode  | yes        | yes: mode, owner, group, ACL, xattrs | **no**                            |
| `s3`     | yes, per object     | yes, per GET    | yes        | vacuous: carries none                | the service's, not this package's |
| `memory` | yes, under the lock | yes, copied out | n/a        | vacuous: carries none                | n/a                               |

Vacuous is not the same as kept, which is why the table says which it is.
An artifact whose restriction has to survive refills belongs on a local backend, and placement can arrange that per package.

`local` is the one that declines a clause.
`publish` renames without an `fsync` of the file or the directory, so a host that loses power moments after a write returns can come up holding either object.
The ordering promises survive that; the bytes may not.
Every artifact the store holds is refetchable or rebuildable, and the alternative is an `fsync` on every proxy cache fill.

#### The staging file

A replacement is written into a staging file and renamed over the key.
For the length of that write the staging file is the one inode in the tree whose access state belongs to nobody: it holds a whole artifact under the writer's mode and the writer's ownership rather than the object's, because the object's access state is read from the open handle after the body lands and not before.
So it needs a confidentiality rule of its own, separate from the object's — nothing but the server may read it at any point between its creation and the rename.

Reordering the metadata syscalls does not deliver that.
Restate the object's mode first and the staging file is readable at that mode while it is still owned by the server, so the server's group gets an artifact the object never gave them.
Hand it to the object's owner first and it is readable at the writer's mode by an owner the object's own mode may deny, which is what an artifact taken away from everybody looks like.

A mode of `0000` throughout would close both and is not available: both kernels check an extended-attribute call against the file's current mode, so a staging file at `0000` refuses its own owner the ACL it exists to carry.
Inheritance is a third route in and is not a race at all: a `default:` POSIX ACL on Linux or a `file_inherit` ACE on macOS is on the staging file from the moment it is created, and `chmod` removes neither.

So a replacement is staged inside a directory the server has to itself, stripped of whatever it inherited and holding nothing else.
A path nothing may traverse cannot be opened, whatever the inode at the end of it says at any instant, and the rename out of it is the first moment the bytes are addressable.
By then they carry the object's access state.

A fresh object gets none of this, deliberately.
It _is_ the staging file, so it takes the directory's inheritance and the process umask exactly as a direct create would, and it discloses nothing before the rename that it will not disclose after.

## Package types

| Type      | Source                                                                           | Artifact                                     | Client protocol                                                                                       |
| --------- | -------------------------------------------------------------------------------- | -------------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| apt       | Package name, git repo, or apt-get source                                        | .deb in Debian repo layout                   | deb822 `.sources` with `Signed-By:`; see below                                                        |
| git       | GitHub release tarball or bare clone                                             | .tar.gz or .bundle                           | `curl https://bodega/git/<name>/<file>`                                                               |
| pypi      | Wheel build from requirements.txt                                                | .whl files                                   | `pip install --index-url https://bodega/pypi/simple/`                                                 |
| binary    | Direct URL download                                                              | Original file                                | `curl https://bodega/binaries/<name>/<ver>/<file>`                                                    |
| gomod     | GOPROXY upstream or local build                                                  | .zip, .mod, .info                            | `GOPROXY=https://bodega/go go get <module>`                                                           |
| helm      | Chart repo or direct URL                                                         | .tgz                                         | `helm repo add bodega https://bodega/helm`                                                            |
| npm       | Registry upstream or local                                                       | .tgz                                         | `npm install --registry https://bodega/npm/`                                                          |
| cargo     | Sparse index and crate download upstream                                         | .crate                                       | `registry = "sparse+https://bodega/cargo/"` in `~/.cargo/config.toml`                                 |
| freebsd   | pkg repository mirror or generated catalogue                                     | .pkg and the repository catalogue            | `url: "https://bodega/freebsd/${ABI}/latest"` in a pkg repo file                                      |
| distfiles | Ports `distinfo`, fetched from [`distfiles_upstream`](usage.md#configuration)    | Original distfile                            | `MASTER_SITE_OVERRIDE` at `https://bodega/distfiles/@<env>/`                                          |
| maven     | [`maven_upstreams`](usage.md#configuration), an ordered list, or hosted          | .jar, .pom and the repository layout         | `<mirror>` at `https://bodega/maven/` in `~/.m2/settings.xml`; a Gradle init script                   |
| rubygems  | [`rubygems_upstream`](usage.md#configuration), or hosted                         | .gem and the registry indexes                | `:sources:` in `~/.gemrc`; Bundler's mirror for rubygems.org                                          |
| composer  | [`composer_upstream`](usage.md#configuration) (Packagist)                        | Composer v2 metadata and dist archives       | a `composer` repository at `https://bodega/composer` in Composer's `config.json`                      |
| oci       | Each registry in [`oci_upstreams`](usage.md#configuration), pulled through       | Manifests and blobs                          | Docker `registry-mirrors`, containerd `hosts.toml`, podman `registries.conf`, at `https://bodega/v2/` |
| rpm       | Each dnf repository in [`rpm_upstreams`](usage.md#configuration), pulled through | .rpm and `repodata/`, `repomd.xml` re-signed | `baseurl=https://bodega/rpm/<name>/$releasever/$basearch/` in a `.repo` file                          |

`internal/server/apt.go` generates `Release` and the `Packages` bodies it digests as one snapshot, and signs it there with a key `internal/aptsign` loads at startup and re-reads on every `SIGHUP`, held behind an `atomic.Pointer` because the reload writes it while request handlers read it.
`InRelease` is the clearsigned `Release`; `Release.gpg` is the armored detached signature; `/apt/bodega-archive-keyring.{asc,gpg}` serve the public key from memory.
With no key installed all four 404 and the unsigned `Release` still serves, which is the ordinary fallback apt has always taken.
Signed and unsigned coexist at the same URLs indefinitely.

An unsigned source needs `deb [trusted=yes] https://bodega/apt/ noble main`, which turns off verification for that source permanently.
TLS authenticates the packages in that case, which is why every client line above is `https://`.

The signature seals the last hop only: it proves the bytes are the ones this bodega asserted.
It carries no claim about upstream, because bodega records no upstream verification result and a source-built `.deb` never had an upstream signature.
`docs/usage.md` states the full [scope](usage.md#scope).

### Generated suites and mirrored codenames

A configured codename has one source:

- A **generated suite** in [`apt_suites`](usage.md#configuration) publishes bodega's manifest entries.
  Bodega builds and signs its `Release` and `Packages` documents.
- A **mirrored codename** in [`apt_upstreams`](usage.md#configuration) gets its indexes and pool artifacts from an upstream archive.
  An unfiltered mirror forwards the archive's signatures unchanged, so the client verifies them with the distro keyring.

`config.Load` refuses a codename in both lists.
One URL serves one `Packages` per component and architecture; its `Release` signature must cover those exact bytes.

Mirroring provides a cache, an audit row per request, discovery of fetched dependencies, and a host allow-list controlling which archives bodega may contact.
Bodega also reads upstream indexes to resolve pool paths, verify artifact sizes and checksums, and produce filtered views.

Package controls change the view the client reads:

- A closed [host profile](#host-profiles) can derive a filtered codename from a mirrored base.
  Bodega signs that view with its own apt key.
- A server-wide [hide of a mirrored version](usage.md#mirrored-apt-versions) rewrites the affected base and its mirrored pockets under bodega's signature.
  The client must trust bodega's key for those suites.
- Generated suites publish the local catalog and can also have views filtered for a host's profile.

The upstream `catalog` mode used by git and binary is a separate control; apt does not offer it.
An apt client resolves dependencies from an index, so filtering that index lets it plan around refused packages instead of failing partway through a transaction.
The pool predicate remains the backstop for direct artifact requests.

#### Keeping local and upstream suites separate

Letting `apt_upstreams` silently replace a generated suite would leave locally built packages in storage and status output but absent from the served index.
Combining both indexes under one signature would require an explicit rule for duplicate package names, regenerated hashes and `by-hash/` bodies, and refresh coordination with upstream.
A local-wins rule would let a manifest writer shadow a distribution package such as `libc6`.

Bodega keeps the suites separate.
An operator who needs both in one apt transaction lists both suites in the client's sources.

#### Resolving pool artifacts

A pool request carries no codename.
Bodega uses the upstream `Packages` records to choose the archive and verify the bytes; disagreeing records are refused.
Only a path absent from those records falls back to probing the configured roots.
The [pool resolution reference](usage.md#resolving-a-pool-path) covers archive isolation, refresh failures, and cache repair.

A pool path owned by a local manifest entry stays with that entry.
Fetching another archive's artifact there could serve bytes that disagree with the checksum already published in its `Packages` stanza.

## Manifest structure (config_version 1)

Each package is a `PackageManifest` JSON file:

```json
{
  "config_version": 1,
  "name": "python3",
  "type": "apt",
  "description": "Python interpreter and libraries",
  "dep_policy": "direct",
  "versions": [
    {
      "version": "*",
      "version_constraint": "any",
      "hidden": false,
      "frozen": false
    },
    {
      "version": "3.12.3-0ubuntu2.1",
      "url": "http://archive.ubuntu.com/ubuntu/pool/main/p/python3.12/...",
      "source_name": "python3.12",
      "checksum": {
        "algorithm": "sha256",
        "value": "abc123..."
      },
      "checksum_verified": true,
      "artifact_size": 5242880,
      "metadata": {
        "Architecture": "amd64",
        "Maintainer": "Ubuntu Core developers",
        "Section": "python",
        "Priority": "optional"
      }
    }
  ]
}
```

The manifest envelope contains:

- **config_version**: schema version (always 1)
- **name**: canonical package name
- **type**: package ecosystem
- **description**: human-readable summary
- **dep_policy**: auto-discovery policy ("none", "direct", "transitive")
- **versions**: array of VersionEntry objects

Each VersionEntry represents a concrete or policy version:

- Policy entries use `version: "*"` with `version_constraint: "any"`
- Concrete versions have a specific version identifier and full metadata
- `hidden: true` excludes the version from client view but keeps it in the record
- `frozen: true` prevents building, editing, or deletion
- `storage` names the backend holding this version's bytes; absent means `default`
- `metadata` holds ecosystem-specific key-value pairs (apt: Architecture, Maintainer, etc.)

## Version policies and constraints

A version policy entry is created with a wildcard version (`*`) and a constraint:

| Constraint   | Behavior                                | Example          |
| ------------ | --------------------------------------- | ---------------- |
| `exact`      | Only this exact version                 | `python3@3.12.3` |
| `compatible` | Same major version, any minor/patch (^) | `django@5.x`     |
| `patch`      | Same major.minor, any patch (~)         | `numpy@1.26.x`   |
| `any`        | All versions (*)                        | `libssl3@*`      |

A policy entry with `version_constraint: "any"` displayed as `python3@*` allows bodega to auto-resolve new versions from apt-cache or upstream registries.
Concrete versions are stored alongside the policy entry.

### Dep policy

The `dep_policy` on a PackageManifest controls automatic dependency creation:

- **"none"** (default, and what an unset value means): scan and report, import nothing
- **"direct"**: immediate dependencies only
- **"transitive"**: full recursive closure on apt; on git, the same as `"direct"`

Every git fetch scans the source for dependency files (requirements.txt, go.mod, package.json).
Under `"none"` it prints how many dependencies it found and which `dep_policy` would import them, and creates no entries.
Under `"direct"` or `"transitive"` it creates a manifest entry for each immediate dependency, with `required_by` naming the git entry.
git has no recursive discovery: neither value follows a dependency's own dependencies.
Any other value fails that entry's fetch before it clones, naming the entry and the accepted values.

The match is exact and case-sensitive: `"Direct"` is not `"direct"`.
Admission (`pkg import`, `pkg edit` and `POST /api/v1/packages/{type}`) refuses any other value on an apt or git manifest, and `pkg create` asks again.
An apt or git entry already in the store with any other value fails its fetch with an ERROR naming the entry and the value, and discovers nothing.
Other types do not read the field and accept whatever it holds.

## Serve modes

Every gomod, helm, npm and cargo entry has a `mode` field:

- **hosted** (default): The artifact is built or fetched locally, uploaded to the storage backend, and served from there.
  You control exactly what's there.
  Nothing reaches upstream at serve time.
- **proxy**: On cache miss, bodega fetches from the upstream registry, caches in the storage backend, and serves the response.
  Subsequent requests hit the cache.
  Mutable metadata (version lists, indexes) refreshes after a configurable TTL.

pypi entries carry the same two values.
A `proxy` distribution resolves a wheel by reading `<pypi_upstream>/simple/{dist}/`, because pypi serves artifacts under a content-hash path no filename produces, and bodega republishes that index with its links pointed back at `/pypi/wheels/` rather than relaying pypi's absolute ones.
Relayed, they route the client around the proxy entirely.
See [Republishing a proxied index](usage.md#republishing-a-proxied-index).

git and binary reach upstream through [`git_upstreams`](usage.md#configuration) and [`binary_upstreams`](usage.md#configuration), which carry a per-namespace `mode` of the same two values.

apt reaches upstream through [`apt_upstreams`](usage.md#configuration) and has no upstream `catalog` mode.
The host-level allow-list ([`bodega policy add apt <host>`](usage.md#bodega-policy-add)) limits which archives it may contact, before either a fetch or a pool probe.
Package selection uses [filtered indexes](#generated-suites-and-mirrored-codenames), including host profiles and hidden mirrored versions.
An index must reflect those decisions before apt resolves dependencies; a catalog-only pool gate would turn a missing dependency into a mid-install failure.

### Startup conditions and log levels

**A non-fatal startup condition that changes what bodega serves logs at `Error`. `Warn` is for conditions that do not.**

The rule exists because [`log_level`](usage.md#configuration) defaults to `0` and `internal/logging/level.go` maps `0` to `slog.LevelError`.
Anything below that is invisible on a default install, so a `Warn` describing a degraded server is a line written for nobody: three states put bodega into `active (running)` with `/healthz` answering 200 while it served nothing an operator wanted, and all three were `Warn`.
The level is not a severity opinion, it is the decision about whether the operator finds out.

`Error` here does not mean the process failed.
It means the running server is not doing what the config asked, which is the one thing a `journalctl -u bodega` with no arguments has to show.
What is on the wrong side of the line stays on the wrong side for years, because nothing fails and no test catches it — a test that raises the verbosity passes against every one of these defects, so the tests assert on output captured at `log_level: 0`.

Currently logged at `Error` under this rule, from `serve`, `newServer` and `Start` before the listener binds.
Runtime `Error` lines on the request path are not startup conditions and are not listed:

| Condition                                                                                                 | What changes                                                                                                 | Site                                              |
| --------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------ | ------------------------------------------------- |
| Storage backend fails to construct                                                                        | Every package route answers 503; the API and `/healthz` still serve                                          | `startupStorage`, `cmd/bodega/cmd_serve.go`       |
| [`deny_list`](usage.md#bodega-acl) has an unparseable entry                                               | The whole deny list is dropped, so every address it named is served                                          | `newServer`, `internal/server/server.go`          |
| [`trusted_proxies`](usage.md#a-forwarded-address-needs-trusted_proxies-answered) has an unparseable entry | The whole list is dropped, so `X-Forwarded-For` is ignored and every request is attributed to the proxy      | `newServer`, `internal/server/server.go`          |
| No packages loaded                                                                                        | Every repository index publishes as empty                                                                    | `cmd/bodega/cmd_serve.go`                         |
| Plaintext authorized on `:443`                                                                            | Every request and response is in the clear on the port clients read as TLS                                   | `guardPlaintext`, `internal/server/server.go`     |
| A retired `tls_autocert: true` or `tls_domain`, or `--tls-autocert`/`--tls-domain`, with no cert pair     | The option that promised TLS promises nothing; the server binds in the clear or refuses                      | `reportRetiredTLSKeys`, `cmd/bodega/cmd_serve.go` |
| [Pepper](usage.md#pepper) file unreadable                                                                 | [Token](usage.md#token) auth does not work                                                                   | `newServer`, `internal/server/server.go`          |
| [`audit_events`](usage.md#configuration) omits `denied`                                                   | No refusal the server makes is recorded, and the journal is the only copy                                    | `newServer`, `internal/server/server.go`          |
| [`audit_sink`](usage.md#configuration) is write-only                                                      | `GET /api/v1/audit` answers 501 and the discovery reads refuse, rather than returning an empty page          | `newServer`, `internal/server/server.go`          |
| `git` or `git-http-backend` absent                                                                        | The smart-HTTP route is never registered, so `git clone` 404s; the bundle route is unaffected                | `resolveGitTool`, `internal/server/githttp.go`    |
| apt signing key present but unusable                                                                      | The apt repository is signed with the previously loaded key, or not at all                                   | `loadAptSigner`, `internal/server/apt.go`         |
| apt signing key loaded but its public half will not render                                                | The key is never installed, so `Signed-By:` has nothing to point at and clients fall back to `[trusted=yes]` | `loadAptSigner`, `internal/server/apt.go`         |
| apt signing key loaded but its keyring will not render                                                    | The key is never installed, so the repository is served unsigned                                             | `loadAptSigner`, `internal/server/apt.go`         |

Two audit conditions moved past this rule and are now **fatal for `serve`**: an audit store that will not open, and an [`audit_db`](usage.md#configuration) the process cannot write.
Both used to log at `Error` and continue, which left a server that answers `/healthz` while dropping the record of every request it refuses.
Held on `Server.auditErr` and returned from `Start` before the listener binds, the same treatment `adminErr` already had.
An unset `audit_db` is not one of them: that is an install that asked for no audit trail.

Left below `Error` on purpose, because what gets served is what was asked for: an authorized plaintext listener off `:443` (the documented reverse-proxy deployment), a retired `tls_autocert: true` on a host whose [`tls_cert`](usage.md#tls)/[`tls_key`](usage.md#tls) are serving, and the ACL disagreement line, where the database is the documented owner and is doing what the operator told it — the config file's copy is inert by design, not degraded.

Those three are `Warn`.
`no apt signing key installed` is `Info`, one step lower again: an absent key is a configuration and not a fault, unsigned is a documented mode with a `[trusted=yes]` sources line the banner prints, and every install that never runs [`bodega apt key generate`](usage.md#bodega-apt-key) would otherwise open with a line about a key it does not want.
The neighboring case where a key _was_ loaded and is now gone from every search path stays `Warn`: serving does not change until the restart that drops it.

## Filling the catalog

A manifest entry is what makes a package servable, so how entries get written is how a bodega install becomes useful.
There are four ways, and they answer different questions.

| Path                                                               | Answers                                              | Use it when                                              |
| ------------------------------------------------------------------ | ---------------------------------------------------- | -------------------------------------------------------- |
| [`bodega pkg create`](usage.md#bodega-pkg-create)                  | "add this one package"                               | You know what you want. Interactive, one entry at a time |
| [`bodega pkg convert`](usage.md#bodega-pkg-convert) + `pkg import` | "what does this host already have"                   | Standing up a server for hosts that already exist        |
| [`bodega discover promote`](usage.md#bodega-discover)              | "what did clients reach for that we could not serve" | A catalog is in place and something fell through it      |
| `POST /api/v1/packages...`                                         | the same, from other tooling                         | Provisioning, CI, anything not a person at a terminal    |

`pkg convert` reads a package manager's own inventory on the host: `dpkg-query`, `pip list`, `npm ls`, `go list -m all`, `cargo install --list`, `helm list`.
That answer is complete on the first run and needs no observation window, which is what distinguishes it from discovery.
A host that has been stable for six months fetches nothing, so a proxy watching it learns nothing; the host's package database still knows everything it has.

It also settles an ordering problem.
Catalog mode returns 404 against an empty store, so a fleet pointed at a fresh bodega breaks until the catalog exists.
Importing fills the catalog before any client is repointed.

`git` and `binary` have no importer, because nothing on a host records a clone or a downloaded binary.
Those two are what discovery still covers: run with [`discover_mode`](usage.md#configuration) set to `"observe"`, let catalog mode record the misses as `no_manifest` and `no_namespace` rows, and promote them.

Every path runs the same admission checks (`internal/admit`): structural validation, the upstream allow-list, then the age, OSV and upstream provenance version checks, the last of which verifies npm Sigstore bundles, GitHub release attestations, and a classic Helm chart's `.prov` against the keyring [`helm_keyrings`](usage.md#configuration) names.
A manifest's fate does not depend on which surface it arrived through.

## Apt entry-creation modes

Three ways to write an apt manifest entry, and all three answer where the `.deb` comes from.
None of them decides how the repository is served.
That is the generated-suite versus mirrored-codename split under [Generated suites and mirrored codenames](#generated-suites-and-mirrored-codenames), and an operator asking whether bodega can proxy a whole distribution wants that section rather than this one.
The answer is yes.

[`bodega pkg create apt <name>`](usage.md#bodega-pkg-create) takes no flags for this beyond `--storage`.
It asks for the mode first, then the fields that mode needs.

### 1. Package name mode

Answer `package-name` and give a package name (for example `python3`).
Bodega queries `apt-cache`, resolves the concrete version with full metadata, and asks whether to include dependencies (`none`, `direct` or `transitive`).

### 2. Direct URL mode

Answer `direct-url`, then give the `.deb` URL and the entry name.
Bodega downloads that file as it is.

### 3. Source build mode

Answer `source-build`, then choose what to build from:

- **`git`:** a git source URL, the entry name, the build command (for example `make deb`) and a glob matching the `.deb` files the build leaves behind (for example `build/*.deb`).
- **`apt-source`:** a Debian source package name.
  Bodega runs `apt-get source` and `dpkg-buildpackage` locally.

Building from Debian source packages gives you control of the supply chain without trusting a prebuilt `.deb`.

For automation, skip the prompts: write the entry as JSON and load it with [`bodega pkg import`](usage.md#bodega-pkg-import), or `POST` it to `/api/v1/packages/{type}`.

## Pipeline

The build pipeline is four `bodega build` verbs, and each one runs the stages before it if they have not run yet:

```text
fetch  -->  run  -->  package  -->  upload
```

- **`build fetch`:** downloads sources.
  Release-mode git entries download a tarball; clone-mode entries do a bare git clone.
- **`build run`:** compiles or transforms.
  apt runs the entry's build command or `dpkg-buildpackage`, and pypi runs `pip wheel`.
  gomod, helm, npm and cargo have no build step: what fetch downloads is the artifact.
- **`build package`:** turns built output into the distributable form, such as a git bundle, the apt pool layout, or the helm `index.yaml`.
- **`build upload`:** runs whatever stages are missing, then writes the artifacts to their storage backend.

[`bodega build sync`](usage.md#bodega-build-sync) is the one verb outside the chain.
It pushes whatever local artifacts already exist to the storage backend without running any stage.
[`bodega build status`](usage.md#bodega-build-status) compares the manifests against the backends holding their artifacts.

### Dependency discovery

When bodega fetches a git entry, it scans the extracted source for dependency files and auto-creates manifest entries:

| File found                | Action                                                                                        |
| ------------------------- | --------------------------------------------------------------------------------------------- |
| `requirements.txt`        | Populate pypi base_requirements, create PypiPackage entries                                   |
| `go.mod`                  | Create GomodEntry for each require (mode: proxy)                                              |
| `package.json`            | Create NpmEntry for each dependency (mode: proxy)                                             |
| `pom.xml`, `build.gradle` | Log as found: maven is served; dependencies are not read                                      |
| `Gemfile`                 | Log as found; gems are served through `/rubygems/`, but no entry is created from the file     |
| `composer.json`           | Log as found; packages are served through `/composer/`, but no entry is created from the file |
| `Cargo.toml`, etc.        | Log as found, unsupported ecosystem                                                           |

Discovered gomod and npm entries default to proxy mode.
Discovered pypi entries carry no mode, so they are hosted.
The operator can change any entry to hosted if they want to build and pin it locally.
Duplicate entries are skipped.

## Security model

The mechanisms described below — checksum verification, deny lists, mutation gating, response hardening, TLS, manifest integrity — operate inside the boundary defined by bodega's threat model.
That model, including the distribution formats (snap, flatpak, AppImage auto-updaters, Homebrew casks) that are intentionally out of scope, lives in [Threat model](threat-model.md).
Operators standing up locked-down build hosts should read that document first and run [`bodega doctor`](usage.md#bodega-doctor) to verify the host configuration aligns with it.

### Checksum verification

Every downloaded artifact gets a SHA-256 computed at fetch time.
The checksum is stored in the manifest.

On subsequent fetches, the stored checksum is compared against the freshly downloaded artifact.
A mismatch halts the fetch and logs a warning.
Nothing is saved when a checksum fails.

The `checksum_verified` field tracks whether the checksum was confirmed against a source-published digest (e.g., a SHA256SUMS file in a GitHub release).
`true` means the checksum matches what the publisher says it should be.
`false` means bodega computed it but couldn't find an upstream reference to compare against.

For proxy mode, the server verifies checksums on immutable resources (versioned archives) and records mismatches in the audit trail.

Each cached row is keyed by its object key and also carries the package type, name and version, so [`bodega pkg checksum list --type`](usage.md#bodega-pkg-checksum-list) and [`bodega pkg checksum clear <type> <name>`](usage.md#bodega-pkg-checksum-clear) have something to filter on.
That identity is derived by `manifest.ParseKey`, the inverse of the key constructors in the same file — not by the request-path parser in `internal/server/middleware.go`, which reads a different string.

Seven of the eight trees key their storage under a string the request-path parser does not recognize: apt, gomod, helm, git and cargo reached the table with no type and no name at all, and npm and pypi with a name assembled out of the wrong path segments.
Only binary came out right, and `checksum clear` matched nothing for the rest.
`TestParseKeyRoundTripsEveryType` builds a key for every member of `manifest.AllTypes` with its constructor and reads it back, so a new ecosystem cannot ship a constructor without the arm that inverts it.

helm and cargo are the two trees whose key flattens name and version into one filename, and `-` is legal inside both a chart name and a prerelease version.
`ParseKey` splits at the first `-` that opens a digit run ending at `.` or at the end of the name, so `cert-manager-1.14.0-rc.1.tgz` reads as `cert-manager` at `1.14.0-rc.1` and the crate `md-5-0.10.6.crate` keeps its numeric tail.

A `v` or `V` may sit in front of the run, because helm charts are routinely published at `v1.2.3` and `builder.ParseSemVer` accepts the prefix and keeps it; prefixed, the run has to be dotted, so a chart named `my-v1` stays whole.
Neither name can hold a `/`, so neither is encoded going in and neither is decoded coming out: `SafeName` collapses a slash to `--` for npm, git and binary alone, and `ParseKey` restores it for those three alone.
Running the decode over a chart or a crate read the literal name `foo--bar` as `foo/bar`.

The cost of that is the recorded identity and nothing more: every read path applies `SafeName` again, so `GetPackage(helm, "foo/bar")` resolves to `helm/foo--bar/manifest.json` and the entry is found.
Measured with the decode restored, the request serves 200, the upstream sees `/charts/foo--bar-1.2.3.tgz` and the object key is the one the request named; only the discovery row and the `serve_fetch` event say `foo/bar`, and that is the name `discover promote --as manifest` would write into a manifest.

The two FreeBSD trees meet that rule from opposite sides.
A pkg filename is `<name>-<version>.pkg`, with `~<hash>` before the extension under `latest/`, which is the same flattening helm and cargo use, and `ParseKey` never splits it.
A `freebsd` key's identity is the repository and the ABI, read off the two segments after `freebsd/`, and the repopath under them is kept whole: the manifest entry is the repository, so the package inside the filename is not something the checksum table or `checksum clear` could address.
`TestParseKeyRoundTripsEveryType` holds a `latest/` key carrying `~` and `$` and a `base_latest/` key with a one-segment repopath to that.

The ports side splits in two.
`ports.txz` is an ordinary versioned `binary` entry and reads back as `freebsd-ports` at `15.1-RELEASE`.

Distfiles are their own type, keyed under `distfiles/` by the name the port's `distinfo` carries, `DIST_SUBDIR` included, so the tree is laid out the way `${DISTDIR}` is and the path a client composes from `MASTER_SITE_OVERRIDE` is the key with the prefix removed.
`ParseKey`'s `distfiles` arm keeps that name whole, slashes and all, and records no version: a distfile's version is part of its filename, and splitting it off would name a package no `distinfo` line or manifest entry is called.
`zsh-5.9.2.tar.xz` reads back as the `distfiles` entry `zsh-5.9.2.tar.xz`, not as `zsh` at `5.9.2`.
A name `DistfilesValidName` refuses records the type and no identity.

Two cases have no answer from the key alone, both of them a name that reads as a version.
An unversioned chart whose name ends in a digit segment reads that segment as a version, and charts are the only type that can omit a version, so nothing else is exposed to that one.
A name whose own tail is a dotted digit run splits there rather than at the version: `foo-2.0-1.0.tgz` reads as `foo` at `2.0-1.0` where the uploader may have meant `foo-2.0` at `1.0`, and nothing in the key says which.

The chart request path reads the same rule, ambiguities included.
`handleHelmChart` builds the requested key with `HelmChartKey` and takes the name and version back out of it with `ParseKey`, so the proxy-mode lookup, the `no_manifest` discovery row and the per-version storage backend name the chart a client would type for every case the rule answers, and the two it cannot answer resolve there the same way they resolve in the checksum table.
The key itself is the request's own filename either way, so where a chart is stored does not depend on the split.

The two other derivations over the same request now read it as well.
`pkgVersionFromKey` is gone: `recordDiscovery` takes the row's version off the key with `ParseKey` unconditionally, so a proxy-mode fetch and the `no_manifest` miss beside it carry one version between them.
The name is the other way round, preferring the caller and falling back to the key: `ParseKey` restores a slash for npm, git and binary, so it cannot tell an encoded `/` from a literal `--` and reported the npm package `foo--bar` as `foo/bar` against a `serve_fetch` event and an object key that both said `foo--bar`.

The caller read the name off the request path and knows which it is.
A chart request still has one source either way, `handleHelmChart` deriving the name it passes from `ParseKey` too.
`parsePackagePath`'s helm arm runs the two lines `handleHelmChart` runs, so the `serve_fetch` audit event names what the request path resolved.

The same split survived one arm over.
`parsePackagePath`'s npm arm cut its tarball at the last `-` as well, so a prerelease reached [`bodega audit events`](usage.md#bodega-audit-events) as version `rc.1` while the object key and the discovery row both carried `1.0.0-rc.1`.
It now calls `npmVersionFromTarball`, the derivation `handleNpm` already stores under, which anchors on the package name.
That is the whole set on the request and key paths: nothing serving a request or reading an object key splits at the last `-` any more.

One rule remains outside them.
`internal/hostpkg/helm.go`'s `splitChart` recovers a chart identity from the single field `helm list` reports it in, scanning backwards for the last `-` that opens a digit, and it disagrees with `ParseKey` on a `v`-prefixed version: `mychart-v1.2.3` imports whole as a name with no version.
It reads a host's own inventory rather than a request, so it is filed against the item that owns host import (#260) rather than fixed here.

### Where the CIDR lists live

[`admin_permit_cidr`](usage.md#bodega-acl), [`deny_list`](usage.md#bodega-acl) and [`trusted_proxies`](usage.md#a-forwarded-address-needs-trusted_proxies-answered) live in the audit database, in `acl_lists` and `acl_entries` (migration `008`).
They are the only runtime values that have moved out of `config.json` so far.
The rest of the runtime set ([`proxy_cache_enabled`](usage.md#configuration), [`metadata_ttl`](usage.md#configuration), the upstream URLs, [`audit_events`](usage.md#configuration)) is a candidate and unscheduled.
The bootstrap set stays in the file by definition: [`storage_backend`](usage.md#configuration), [`bucket`](usage.md#configuration), [`region`](usage.md#configuration) and the filesystem paths are what locate the database the other values would live in.

The move buys two things.
A change lands on a running server, within 30 seconds on its own or at once on `systemctl reload bodega`, so widening the admin list no longer means a restart.
And the write path is [`bodega acl`](usage.md#bodega-acl), which touches one row, rather than `Config.Save()`, which rewrites the whole file including keys the caller never named.

**The config file is copied once, not read as a fallback.** On the first start against a database that does not own a list, bodega copies the file's value in and logs `acl source list=<name> source=database detail="copied from config file on this start"`.
From then on the database answers alone and the file's entry is inert; a start where the two disagree logs a `WARN` naming both.
The alternative — reading the file as a fallback forever — would make [`bodega acl admin remove`](usage.md#bodega-acl) unable to remove anything the file still names.

`acl_lists` carries one marker row per list because "no rows in `acl_entries`" is two different answers for `trusted_proxies`.
A list with a marker is answered from the table even when empty; a list without one is still answered from the file.
See **IP resolution** below for why collapsing those matters.

A list bodega cannot read from the database, or one holding a CIDR it cannot parse there, keeps its config file value rather than emptying.
An empty admin list permits nobody and an empty deny list refuses nobody, so both directions of failure are worse than the last good answer.
The config file itself has no such fallback: an `admin_permit_cidr` that parses to nothing stops the start, because there is no earlier answer to keep.

### Deny list

`deny_list` holds CIDR entries.
Bare IPs are treated as /32 (IPv4) or /128 (IPv6).
Requests from denied addresses get a 403, on all routes.

```bash
bodega acl deny add 10.99.0.0/16
bodega acl deny list
```

### IP resolution

The `RealIPMiddleware` extracts the client IP from `X-Real-IP` or `X-Forwarded-For` headers, but only when the direct peer is in a trusted network.
Untrusted peers can't spoof their IP via headers.

`trusted_proxies` names that set, and it is tri-state.
The three answers survive the move to the database, which is what the `acl_lists` marker row is for:

| Value                  | In the database         | Meaning                                  |
| ---------------------- | ----------------------- | ---------------------------------------- |
| absent / `null`        | no marker row           | Built-in default: loopback plus RFC 1918 |
| `[]`                   | marker row, no entries  | Trust no forwarded header from any peer  |
| `["10.9.0.0/16", ...]` | marker row plus entries | Trust exactly these                      |

An operator who wrote `[]` disabled header trust on purpose.
Handing the RFC 1918 default back because a table came up empty would restore it to a deployment that asked to have none, so [`bodega acl proxies add`](usage.md#bodega-acl) on a list that was never set says out loud that the built-in default has just ended.

The default is wide on purpose, because the common deployment puts a proxy on the same host.
It is the wrong default anywhere the private network has other tenants: a Linode with private networking, a Docker bridge, a pod network.
Every peer in RFC 1918 is then believed, `admin_permit_cidr` defaults to loopback, and `X-Real-IP: 127.0.0.1` from any of them reaches the mutation API with no [token](usage.md#token).
Name your proxy on those networks, or write `[]` and let bodega answer to the peer address alone.

### Admin access control

`admin_permit_cidr` gates the whole admin surface, which is two sets of endpoints:

- **The mutation API**: POST, DELETE and PATCH on `/api/v1/...`, gated by `MutationAuthMiddleware`.
- **The eleven admin reads**: `GET /api/v1/audit`, `/api/v1/config`, `/api/v1/policies`, `/api/v1/tokens`, `/api/v1/inventory`, `/api/v1/inventory/{identity}`, `/api/v1/inventory/by-package/{type}/{name}`, `/api/v1/advisories/installed`, `/api/v1/profiles/{name}/pins`, `/api/v1/overrides` and `/api/v1/queue`, gated by `requireAdmin` inside each handler.
  They sit outside the mutation middleware, which passes GET through so apt, pip, go and npm can fetch packages with no credential.
  `requireAdmin` checks the address first, then that a token or session the middleware held to the route's [scope](usage.md#scope) came with the request, from every address, loopback included: every one of these reads can name a host, and a host is shown only to a caller who authenticated.
  A tokenless read gets `403`.

  The localhost-only posture's tokenless mutations are untouched; that is the mutation gate's decision.
  A mutation that answers with the stored manifest (hide and freeze) withholds `_origin` from a caller without `admin`, as the package reads do.
  The token list is the one admin read the middleware does gate: see [Token scopes and OIDC exchange](#token-scopes-and-oidc-exchange).

Two callers, one predicate: `server.AdminPermits`.
They read the same list and used to answer separately, which is how they came to disagree about what an empty list means.

The mutation half carries a second layer:

1. **IP allow-list** ([`admin_permit_cidr`](usage.md#bodega-acl)): Only requests from permitted CIDRs reach the admin surface.
   Defaults to `["127.0.0.0/8", "::1/128"]`, so out of the box only localhost can create or delete entries, or read the audit trail.
   Change it with [`bodega acl admin add|remove`](usage.md#bodega-acl).

2. **Bearer [token](usage.md#token)**: When [`admin_permit_cidr`](usage.md#bodega-acl) extends beyond localhost, a valid `Authorization: Bearer <token>` header is required on mutation requests.
   Generate [tokens](usage.md#token) with [`bodega token generate`](usage.md#bodega-token-generate); they live in the audit database, not the config file.
   The admin reads need both layers from every address, loopback included: the address in [`admin_permit_cidr`](usage.md#bodega-acl) and a [token](usage.md#token) or session holding `admin`.
   `approve` suffices for the override and queue lists, and the [token](usage.md#token) list needs `superadmin`.

Both layers read the client IP that `trusted_proxies` resolved, so a permissive trusted set widens the first layer no matter how narrow `admin_permit_cidr` looks.

#### An empty admin list permits nobody

An empty `admin_permit_cidr` refuses every mutation **and** all ten admin reads, from localhost included.
It is a list an operator can empty, never a statement that there is nothing to control: reading it as "no restriction" left `/api/v1/audit` and `/api/v1/tokens` open to every source address that could reach the listener, while every mutation from the same address was refused.

Three ways the list can end up empty, and what each gets:

| Route                                                         | Result                                                                                                           |
| ------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| Key absent from `config.json` on a fresh install              | `config.Load` substitutes `["127.0.0.0/8", "::1/128"]`. The empty state is unreachable through the file.         |
| Key present but parsing to nothing (a typo, or blank entries) | `Start` refuses, naming the entry and pointing at [`bodega acl admin list`](usage.md#bodega-acl).                |
| `bodega acl admin remove <last> --force`                      | Accepted, and it locks the operator out of both halves. That is what `--force` is for; the refusal text says so. |

The localhost default stays the first line and the startup refusal is the second, because they cover different cases.
The default answers an absent key; it never sees a key the operator wrote.
The startup refusal answers a key that is present and unusable, which is the one case where falling back to a default would substitute bodega's access control list for the operator's.

Both are re-read per request rather than captured when the handler chain is built, because widening the list is exactly what turns layer 2 on.
A set frozen at startup would leave a widened server admitting unauthenticated mutations until something restarted it.

`bodega acl admin` refuses two changes that fail silently otherwise, each with a `--force` escape:

- **An add that takes the list past localhost while no token exists.** It turns on the Bearer requirement, and the next mutation (including one from localhost that worked a moment earlier) answers 401 with nothing naming the cause.
- **A remove that empties the list.** An empty `admin_permit_cidr` permits nobody, mutations and admin reads alike, so nothing could put an entry back over HTTP.

Every add and remove is recorded in the audit database as a `create` or `delete` event with `pkg_type=acl`, the list in `pkg_name`, the CIDR in `pkg_version` and the OS user in `actor`.
Who changed the rule sits beside the record of who the rule turned away.

Package-serving read endpoints remain unauthenticated.
That is a policy, not a limitation: this document used to justify it by saying package-manager clients cannot send auth headers, and that was wrong for all eight of them.
What they can send is described under **Read-path identity** below, and bodega now reads it to attribute a request.
What may be fetched is a separate question, and **Host profiles** below is the model that answers it: the read path consults it on every package route for the non-apt types.
The ten admin reads above are the exception, and a refusal on one is itself recorded in the audit database.

### Token scopes and OIDC exchange

A token's scopes are checked by the same middleware that checks its existence.
`routeScope` names what a request needs from its method and path alone, checking in this order: superadmin for the token routes, approve for an override or queue vote, admin or approve for a read of the override or queue list, admin by path prefix, then read for `GET`, `HEAD` and git's upload-pack, then write, and the package type comes from the path the way the audit row's subject does.

One classifier serves reads and mutations, so a route cannot be gated as admin on one path through the code and as write on another.
Bulk import is the one handler that checks again, per entry, because its body names the types and the path names none.
The method fallback makes any route missing from `adminPrefixes` a write or a read, so `TestEveryAPIRouteHasAChosenScope` reads the routes `server.go` registers and fails on any `/api/v1/` route nobody assigned a scope.

Scopes constrain only a token that is presented.
The read path stays open and `admin_permit_cidr` stays the boundary for a request with no token; scopes were added to stop a credential minted for one job from being a credential for every job, not to put a token in front of the reads.

The token routes are the exception.
`MutationAuthMiddleware` sends every request under `superadminPrefixes` through `requireSuperadmin`, read or mutation, in the loopback-only posture and the widened one: after the `admin_permit_cidr` check, it answers `401` to no credential, one matching no token, or an expired one, and `403` to a token without `superadmin`, each with its denial row.
Whoever reaches these routes can mint a second override voter or revoke the operator's own token, so a tokenless caller inside the range, or on localhost, must not.
A route added under the prefix inherits the check with nothing in its handler.

Nothing in the tree calls these routes: `bodega token` reads the audit database directly.

The scope column replaced the `full`/`inventory` pair by a table rebuild, because SQLite cannot drop the old `CHECK` in place.
`full` became `read,write,admin` so every token in use kept working, and the down migration deletes anything narrower rather than widening it to `full`, so a downgrade cannot hand a token more than it was issued.

`POST /api/v1/auth/exchange` is the only way to mint a token over HTTP without already holding an admin one, so it is the one route outside the admin gate that writes `api_tokens`.
It reads the unverified `iss` only to pick which provider verifies the token, then lets `go-oidc` check the signature against that issuer's keys, the expiry and the issuer, and checks `aud` against `audience` and `client_id` itself.
The key set refetches on an unknown `kid`, which is the whole of key rotation.
Rules are first match rather than union so an operator reading the list top down knows which one decided.

An exchanged token records the ID token's `sub` and `iss`, and the middleware puts them in the request context.
`audit.DB.Record` and `RecordAdmission` stamp them on every row written under that context, actor and identity both, rather than each handler remembering to: the rows a request produces are written from a dozen places, and a field each of them had to fill would be missing from the one added next.

The gate caches token hashes for 30 seconds, and an exchanged token is presented by the next request of the job that minted it.
`audit.DB` counts its own writes to `api_tokens`, and the cache reloads when the count moves, so a token minted in this process is accepted at once.
A token `bodega token generate` minted in another process still waits out the TTL, as it always has.
Expired exchanged tokens are deleted on each exchange, because each CI job leaves one and every row costs a hash comparison on every authenticated request.

### Read-path identity

Every package route is open, and until migration `013` the only client attribute the serve path read was the resolved IP, which reached the deny list and the audit rows and stopped there.
An operator asking "which host pulled this" got an address and a DHCP lease to correlate it against.

A binding maps something the serve path can observe to a name.
Two kinds, in `identity_bindings`:

| Kind    | Key                | Answers                                 | Costs                                                                  |
| ------- | ------------------ | --------------------------------------- | ---------------------------------------------------------------------- |
| `token` | an `api_tokens` id | "this credential belongs to build-07"   | the host needs the credential before it can be attributed              |
| `cidr`  | a masked CIDR      | "everything on this subnet is a devbox" | no bootstrap problem; behind a proxy, needs `trusted_proxies` answered |

Neither replaces the other.
A token binding is the precise statement and has a bootstrap problem on a host that did not exist an hour ago; a CIDR binding has none and cannot tell two hosts on one subnet apart.

**What each client sends.** Eight routes, three header formats, and `credentialFrom` in `internal/server/identity.go` parses all three without asking which route the request landed on:

| Client | Where the credential lives        | On the wire              |
| ------ | --------------------------------- | ------------------------ |
| apt    | `/etc/apt/auth.conf.d/`           | `Authorization: Basic`   |
| pip    | `~/.netrc`, or the index URL      | `Authorization: Basic`   |
| npm    | `_authToken` in `.npmrc`          | `Authorization: Bearer`  |
| go     | `~/.netrc` for the `GOPROXY` host | `Authorization: Basic`   |
| cargo  | `~/.cargo/credentials.toml`       | `Authorization: <token>` |
| helm   | `--username` / `--password`       | `Authorization: Basic`   |
| git    | `~/.netrc`, read by libcurl       | `Authorization: Basic`   |
| binary | `~/.netrc`, read by curl or wget  | `Authorization: Basic`   |

On `Basic`, the password wins and the username is the fallback: apt, go and git all carry a login plus the secret, while a pip index URL of the form `https://<token>@host/pypi/simple/` has only the user half to put it in.
Cargo is the one client that sends its token with no scheme at all, which is why a single unrecognized word is read as a credential and `Digest`, `Negotiate` and a scheme with an empty value are not.

**Resolution order is token, then longest-prefix CIDR, then unidentified.** The token wins because it is the more specific statement: an operator who issued a credential to one host said more about that host than the subnet it happens to sit in.
A credential that matches no token, or matches an expired one, or matches a token nothing is bound to, falls through to the CIDR rather than refusing.
This path adds attribution and never admission, so a request served yesterday is served today; all that changes is what the row says.

**One token or one CIDR resolves to at most one identity, and the second write is what says so.** `NormalizeBindCIDR` masks the host bits and folds the IPv4-mapped spelling back to IPv4 before anything is stored, so the key is the address set rather than one way of writing it: `10.0.0.5/8`, `10.0.0.0/8` and `::ffff:10.0.0.0/104` are one row.
That is what makes the primary key `(kind, bind_key)` sufficient.

Two bindings of the same prefix length covering one address are refused when the second is written, naming the first, and after normalization every one of those refusals is the key collision, because two masked prefixes of equal length are either identical or disjoint.
The separate overlap check in `findBindingConflict` guards a row that reached the table around `AddIdentityBinding` and carries an unmasked key; it is unreachable through the CLI.
Resolving any of this at read time would make the answer depend on row order, which nothing about the table guarantees.

**A CIDR binding names a connection, not a header.** The address `resolve` matches on is the one `RealIPMiddleware` settled, so a client behind a proxy resolves to the client rather than to the proxy, and two clients behind one proxy resolve to two identities.
That same middleware is where the hazard enters: `trusted_proxies` defaults to loopback plus RFC 1918, and bodega returns `X-Real-IP` verbatim from any peer in that set (see **IP resolution**), so a peer in that range could claim an address inside a bound network and collect that identity.

So the gate is per request and on the address's provenance, which is what `RealIPMiddleware` now carries in the context beside the address itself.
An address read off the connection always names a host: it is whatever completed a handshake, and nothing a client writes changes it.
An address read out of `X-Real-IP` or `X-Forwarded-For` names a host only once `trusted_proxies` has an answer, which is the operator naming the peers whose headers they believe.
Token bindings are untouched by either branch, because a credential is a claim the caller had to hold.

Gating on config state instead was the rejected approach, and it shipped first: `resolve` asked whether `trusted_proxies` had been answered at all, and `guardCIDRBindings` refused to start an instance carrying a CIDR binding without one.
It is the wrong question, because the hazard is the header rather than the address, and it made the CIDR half inert on every install that never put a proxy in front of bodega — which is the read-only host the binding kind exists for.

The operator saw [`bodega identity list`](usage.md#bodega-identity) carrying the binding, [`bodega profile show`](usage.md#bodega-profile) naming the bound host, and every audit row for that host naming nobody, so the profile selected nothing and each of the eight gates passed.
`acl proxies remove` is still not a way out of the built-in default, because it refuses a CIDR the list does not hold rather than claiming the list as a side effect.

**The identity sits beside the address, never in place of it.** `events.identity` and `upstream_discovery.last_identity` are new columns next to `client_ip` and `last_client`.
The deny list matched on the address, one identity holds several addresses, and a row that dropped the address would lose which of them asked.

`IdentityMiddleware` sits inside `DenyListMiddleware` and outside everything downstream of it that writes an audit row.
Inside the deny list, so a refused address costs no token hash: a deny-listed peer is the one client that can flood this server on purpose.
Outside the audit and mutation gates, so the fetch row, the mutation denial and the discovery observation all name the host.
The deny-list denial is the one row that does not, and that is the price of the order: `DenyListMiddleware` writes its own row before identity has been resolved, so `events.identity` on a `deny_list` denial is empty and the address is the whole record.

That is the address the deny list matched on, which is the question such a row exists to answer.
The binding table is read per request through a 30-second cache, on the same schedule and through the same `SIGHUP` refresh as the CIDR lists, so [`bodega identity bind`](usage.md#bodega-identity) and `bodega acl` issued in the same minute land together.

`bodega doctor --write-credentials --token <tok> --url <base>` writes the credential into each client's own file, because a feature that costs eight hand edits does not get adopted.
Five files serve the eight clients: pip, go, git and curl/wget all read `~/.netrc`, and writing four copies of one secret would be four things to rotate.
apt is the one that cannot share it: its `machine` line takes a scheme prefix, and without one apt matches the host and then refuses to send the credential over plain HTTP, which leaves the entry inert on every plaintext deployment.
`doctor` writes `machine <scheme>://<host>` there, taking the scheme from `--url`.

A second run removes bodega's own entry before placing the fresh one, so nothing an operator wrote in those files is touched.
A marker comment fences the entry where the format takes a comment anywhere, but the fence is never what finds it again: the clients own these files and rewrite them, and `cargo login`, `helm repo add` and `npm config set` re-serialize and discard comments, so by the second run the marker is gone and an append would leave two bodega entries with the older token first.

Each of those three targets carries a locator for the entry bodega owns: the `[registries.bodega]` table, the repository named `bodega`, the `//<host>/npm/:_authToken=` line.
So what a second run guarantees is one entry holding the new token in a file the client still parses, not that the marker survived.
`~/.netrc` gets no fence, because a comment is not safe everywhere an append can put one there.

Python's `netrc` module refuses a `#` line preceded by a blank one and refuses the whole file for it, so a fence landing after the blank line that separates stanzas costs pip every credential in the file rather than only bodega's, and costs it silently: `requests` catches `NetrcParseError` and sends nothing, while libcurl parses the same file happily, so git and curl keep working.
Go's parser is no safer a home for one, since `cmd/go`'s `parseNetrc` scans `strings.Fields` in pairs and ignores `#` rather than stripping it, which leaves a fence inert only while no keyword lands on an even index.

The `machine <host>` stanza is the whole anchor there, which is what it already had to be: no client rewrites that file, but the operator who configured bodega by hand before this command existed wrote a stanza in it, and two credentials for one host in that file are read two ways, libcurl taking the first match and Python's `netrc` module the last.
apt is the only target that needs no locator, because that file is bodega's alone and replaced whole.

helm's path is resolved the way helm resolves it (`$HELM_REPOSITORY_CONFIG`, then XDG, then `~/Library/Preferences/helm` on macOS and `~/.config/helm` elsewhere); it is the only target here whose location is platform-dependent, and a hardcoded Linux path would land the credential in a file helm never opens while the table reported it written.

helm's `repositories.yaml` is the one target where appending is not always legal, and it refuses with the `helm repo add` line to run instead rather than writing a repository entry into whatever key followed, or under the `repositories: []` that `helm repo remove` leaves behind, where an appended sequence is a second value for one key and costs the operator every later `helm repo add`.

On a host with no helm config the whole document is written, keys and all: helm unmarshals that file into a struct, so a bare list is not a partial file it tolerates but one it rejects outright, taking every later `helm repo add` with it.

**The credential this writes is checked on mutations too, and `doctor` says so before it writes.** `MutationAuthMiddleware` checks every presented token against the scopes the route needs, so the token in a client host's `~/.netrc` reaches only what it was minted for.
`doctor` runs on the client host and cannot read those scopes, so it names the one to mint (`--scope read`) rather than checking.

Before scopes existed this credential authorized `POST` and `DELETE` from any host inside `admin_permit_cidr`, and the only remedies were keeping that list at loopback or treating every credentialed host as admin-capable; tokens minted then migrated to `read,write,admin` and `doctor` names each one still that broad.
See [Authentication](usage.md#authentication).

**The credential never reaches the request log.** `formatHeaders` writes every header at `log_level: 3`, so a token would have landed in the journal in both spellings: plaintext behind `Bearer`, and inside the base64 blob behind `Basic`.
`Authorization`, `Proxy-Authorization`, `Cookie` and `Set-Cookie` now log their name and a fixed `[redacted]` in place of the value, matched on the folded header name because the same function is handed response headers a handler may have set through the map directly.

A prefix or a hash would still be reversible against a token whose alphabet and length are published, so nothing derived from the value is written either.
`recordDenial` already takes that position for audit rows, which copy no header into one; the logger contradicted it.
Read-path identity is what made it pressing rather than theoretical: before it the only `Authorization` headers arriving were operator mutations, and now every package GET can carry one, on eight client hosts per `doctor` run, and a token holding `write` or `admin` is a write credential.

**The same rule governs bodies, keyed rather than routed.** `RequestLogger` captures request and response bodies at `log_level: 4`, and `handleCreateToken` returns the plaintext token in its body because issuance is the one moment it can be read, so trace level wrote a write credential into the journal.
Bodies are now walked as JSON and the values of `token`, `access_token`, `refresh_token`, `secret`, `password`, `private_key`, `signing_key` and `session` are replaced at any depth.

Routing the rule instead — refusing body capture on the token endpoint — was rejected: it closes today's leak and leaves the next route returning a signing key to be remembered, which is the remembering that failed here.
A JSON body that does not parse is scrubbed textually against the same key set rather than withheld.

Withholding it was the first approach and it was wrong: `maxBodyCapture` truncates at 64KB and a handler can answer with a JSON content type over a body that is not JSON, so withholding leaves an operator debugging a malformed request with nothing to read, which is what trace level exists to prevent.
The key survives a truncation ahead of the value it names, so the scrub still reaches the credential.

### Host profiles

Nothing bodega serves varies by consumer.
Migration `014` adds the model that changes that and stops short of applying it.
The upstream allow-list, the age and OSV gates, hidden and frozen versions and every version constraint hold one answer for the whole fleet, so the control is "what may anyone here fetch".
In a fleet of any size that set is the union of every host's needs, which is the widest set anybody needs rather than the set any host needs: a wheel cataloged for one CI runner is offered to every database server, and the operator who tightens it breaks the runner.

A profile names the set one class of host may fetch, and the version rule each package carries for that class.
Four tables in `014`: `profiles`, `profile_bindings`, `profile_types` and `profile_entries`.

**A profile is a view over one catalog, never a second catalog.** Storage, object keys, the checksum table and the manifests do not learn about profiles.
The rejected alternative was a catalog per profile, and it fails the way per-backend storage would have: `checksums` is keyed by object key (`011_checksum_package_identity.up.sql`), so one artifact reached through two profiles acquires two identities, and they drift on the first refresh that touches only one of them.
One artifact, one checksum, one object; the profile decides who is answered with it.

**A binding attaches a profile to an identity, which is what `013` already resolves a request to.** That reuse is what keeps one resolution path: the serve path answers "which host is this" once, from a token or a CIDR, and the profile answers "what may that host fetch".

A second table keyed by token or CIDR would be a parallel resolver free to disagree with the first about which host a request came from, and the disagreement would surface as a fetch nobody could explain.
`identity` is the primary key, so one host resolves to at most one profile; binding an identity that is already bound moves it and says where it came from.

**Three levels, not two.**

| Level           | Where it lives    | What it decides                                                                                                                                     |
| --------------- | ----------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| the profile     | `profiles`        | which hosts it governs, through `profile_bindings`                                                                                                  |
| the type marker | `profile_types`   | membership (`closed`, `open`), the version default (`pinned`, `floating`) and the expansion action (`warn`, `block`, `ignore`) for one package type |
| the entry       | `profile_entries` | one package, and optionally a constraint that overrides its type's version default                                                                  |

Collapsing the third level into the first makes an open set with one pinned package look impossible, and that is the ordinary case: everything tracks except postgres, held at 14 because 15 breaks the config.
The same relation runs the other way, one package tracking inside a type that otherwise pins, and an entry carrying `constraint_kind: any` expresses it.

`constraint_kind` holds the four values already on `manifest.VersionEntry`: `exact`, `compatible`, `patch`, `any`.
A fifth spelling of the same idea is a defect waiting for the day the two disagree about what `^` matches.
Empty is the third level declining to override, which defers to the type's default.
An entry with an empty `constraint_kind` still carries a `version`, and a `pinned` default reads it as the version that package is held at; a `floating` default ignores it.

That is the state [`bodega profile unpin`](usage.md#bodega-profile) leaves behind, which is why it clears the constraint and keeps the version: erasing both under a pinned default would turn a released hold into a total refusal.

**The marker table exists because "no entries for this type" is two different answers**, the same reason `acl_lists` carries one (`008_acl_lists.up.sql`).
A type with a marker is decided by the profile even when no entry names a package: closed with nothing listed permits nothing of that type.
A type with no marker is one the profile states no rule for, and the fleet-wide controls decide it alone.
Without the marker those two collapse, and a profile covering apt would silently deny every helm chart or silently permit every one, with nothing in the table recording which the operator meant.

**Expansion decides a package outside a closed set, and defaults to `warn`** (`015_profile_expansion.up.sql`).
Membership says which packages a profile covers; expansion says what happens to a fetch outside that set, and the honest default is not a refusal.
A new transitive dependency is ordinary upstream maintenance, and blocking one leaves the host unpatched, so `warn` serves the fetch and records the reach as a `denied` discovery row — the detection half, which works before anyone trusts the enforcement half.
`block` refuses; `ignore` serves and records nothing.

The values are the `warn`/`block`/`ignore` triple `age_policy` (`004`) and `osv_policy` (`005`) already carry, because a fourth spelling of one idea is a defect waiting for the day two of them disagree.
Expansion has no meaning on an open type, which lists nothing to be outside of, and it does not soften a version constraint: an entry's constraint is a version an operator named on purpose.

**One predicate, in `internal/entitle`.** `(*entitle.Profile).Permits(type, name, version)` is the only place the answer is computed, and `Covers(type, name)` is its first two levels, which is what an index generator asks when it has no version in hand.
The request path and the index generators are the same two-caller structure that grew two copies of one sequence and drifted before `internal/admit` existed, so the answer lives in one package before the first drift rather than after.

Its `Decision` carries `Governed` beside `Permitted`, which separates "permitted because the profile says so" from "permitted because the profile states no rule for this type": the same boolean, different facts, and a caller enforcing profiles needs the second to fall through to the fleet-wide controls.
`Refusal` names which rule said no — `membership` or `constraint` — because the operator's repair is opposite in each case, and `Reportable()` is the narrower question of whether a package outside a closed set should be recorded.

A package expansion permitted skips the version rule: no entry names a version for a package the profile does not carry, so holding it to the type default would turn `warn` into `block` through the back door.
A nil profile is the host nothing binds and permits everything ungoverned, because that is the state every host is in before the first profile is written and a refusal there would make [`bodega profile create`](usage.md#bodega-profile) a fleet-wide outage.

`exact` and `any` are string comparisons on purpose.
An apt version carries an epoch and a Debian revision and a git entry carries a ref, so parsing either as semver to decide equality would refuse versions that are equal.
`compatible` and `patch` have no such shortcut and go through `builder.FilterVersions`, which is bodega's one implementation of what `^` and `~` mean; a version neither side can place as semver is refused, naming what it could not compare.

**Building a profile from a host goes through a file.** `bodega profile create <name> --from-origin <host> --out <file>` collects the packages carrying that origin — the field [`bodega pkg convert --origin`](usage.md#bodega-pkg-convert) records — and writes them as a document, creating nothing.
`--from-file` creates the profile from the document.

The round trip is the control: a host's inventory holds its accidents alongside its requirements, and locking membership to it enshrines whatever was installed by hand at 03:00.
`bodega pkg convert` is two commands with an editor between them for the same reason, and stdin and stdout are refused on both halves here, because a baseline piped straight from the command that produced it was never read by anyone.
`--out` refuses an existing file for the same reason one step later: after the first run that path holds the operator's edits, and overwriting them silently discards the review while reporting a successful write.

`--overwrite` is the way to say it was meant.

Baseline entries default to name-only with `constraint_kind: any`, so the document says what the host may fetch and not which build of it.
`--pin <name>` names the exceptions.
A baseline that pins every version by default is re-authored monthly until somebody stops, which is how a control becomes ignored; a pin is a claim an operator makes about one package, and [`bodega profile pin`](usage.md#bodega-profile) requires `--reason` for the same reason.

A `--pin` that does not name one package is refused rather than resolved, on either axis: a package the host reports at two versions, because the version meant is the one thing a pin has to get right, and a bare name cataloged under two types, because the baseline is walked in `manifest.AllTypes` order and letting that order decide would hold one package and leave the other floating with the pin counted.
`--pin <type>/<name>` is the qualified spelling.

One package named twice is refused on the same grounds: the pin count is what an operator checks against the flags they typed, so counting the second spelling hides a slip that could equally have been two versions meant for one entry.

**A pin is a tracked decision, not an unlabeled version string.** `bodega profile pin` requires `--reason` and takes `--review-after <YYYY-MM-DD>`, both stored on the entry, and `pinned_at` (`016_profile_pinned_at.up.sql`) records when the held version was last decided.
That column is separate from `created_at` because the two answer different questions: `created_at` is when the package joined the profile, and it does not move when the version does, so a pin moved yesterday under an entry written two years ago would read as two years stale to the report that measures a review date.

An unparsable review date is refused at every write, which is all three: `pin`, `add`, and the entries of a `--from-file` document.
The file path was the one F15 missed, and a pin stored with a date nothing parses is a pin that is never overdue, so the gate reading it passes forever.

`pinned_by` (`018_profile_pinned_by.up.sql`) is the same argument on the other axis.
`actor` is assigned on every write, so a second operator correcting a typo in a reason took the byline while `pinned_at` kept the original decision date, and the row then paired one person's name with another person's decision.
Both columns move together and only when the pin does.
`actor` stays the last writer, which is what every profile command other than the pin report means by it; preserving it across a merge would make that column read "first writer" everywhere, wrong for the commands that are not about a pin.

[`bodega profile pins`](usage.md#bodega-profile) is the report only bodega can print, and it is a stronger argument for profiles than the enforcement is, because it needs no enforcement to be useful.
Nothing else in a normal stack holds both halves: `apt-mark hold` knows the hold and not the advisories, a scanner knows the advisories and not why you are on that version.
The pin comes from `profile_entries` and the advisories from the `vetting.osv.*` stamp [`bodega policy osv rescan`](usage.md#bodega-policy-osv) keeps current, with the per-advisory scores `005`'s gate records.

A pinned version no run has ever answered for reports `unchecked` rather than `clean`: an empty advisory list means nobody looked as often as it means there is nothing to find, and a pin is the one place that distinction decides whether somebody acts.
`--stale` narrows to the overdue pins and exits non-zero, the same CI contract `profile check` has, and `GET /api/v1/profiles/{name}/pins` returns the same records for a tool that consumes them.
That endpoint is admin-gated with the audit trail and the token list, because a pin report is the list of versions a class of host is deliberately not patching.

**A pin accepts the known vulnerabilities in that version for the life of the pin, and bodega tracks no remediation.** No suppression workflow, no ticket integration, no severity SLA: the reason and the review date are the whole of the suppression concept, and the boundary is deliberate.
bodega reports what it knows about what it serves; the tool that owns remediation reads the endpoint.

**A pin is not local, and the closure is reported rather than applied.** Holding postgresql-14 at 14.9 holds everything 14.9 was built against, because a dependency edge names the version the parent needs and pinning the parent does not move it; apt meets that during an upgrade as a widening set held back or a proposal to remove the package.
`internal/pins` walks `graph.json` downward from the pinned package — the packages it depends on, not the ones that depend on it — and `bodega profile pin` prints that closure before it writes, naming any member the profile's own rules contradict.

The walk reads the graph whole rather than probing by reference, because a node is not spelled one way (`apt/nginx` against `pypi/django@5.2.12`) and an exact-match walk sees one spelling's edges alone.
It is not version-blind for that reason: a parent recording a version is matched on the version, and only a parent recording none applies to whatever release you pinned.
A catalog holds two releases of one package routinely, and merging their children would report a pin on 4.2.11 as holding 5.2.12's dependencies, which `--strict-closure` would then write as real pins at versions nothing chose.

Each member carries its own version to the next hop for the same reason.

**Which release a dependency holds still comes from the relation it was declared with.** `apt-cache depends` enumerates package names and drops every version relation, so the apt discoverer reads `Depends` and `Pre-Depends` out of the control stanza instead: `libpq5 (= 14.9)` writes the child as `apt/libpq5@14.9` and holds a release, while `libssl3 (>= 3.0.0)` is a floor that may move upward whatever the parent is pinned at and stays unversioned.

Without it every apt closure member resolved to nothing, the feasibility check could never find a conflict on an apt graph, and `--strict-closure` had nothing to pin to on the type the item was aimed at.
`graph.json` accumulates across imports rather than being replaced by each one, which it was not doing: every import path builds a fresh `manifest.Store`, and one that never read the file starts from an empty graph that `SaveGraph` then writes over the top.

The edge is written whether or not the package is new, because a dependency already in the catalog is still a dependency, and any earlier edge from that parent to the same package is removed first: the graph dedupes on the exact pair, so a rebuild after the declared version moved would leave both recorded and the walk would answer with whichever was listed first.

**`--strict-closure` never overwrites an entry somebody else gave a reason.** It names each one it left alone and points at `profile pin` for the deliberate move.
The refusal matters because the entry it would overwrite is usually the one the conflict line names, which makes it the entry the command is being run to resolve: overwriting takes the version backward across whatever fix the reason records and replaces the reason with a generated string, leaving the word `Updated` as the only trace.

An entry the command wrote itself opens with `implied by the` and is refreshed on the next run, which is how the two are told apart without a second column.

The same check runs at apt index generation beside `auditAptEntries`, where it reports and extends nothing.
Extending by default is the rejected alternative and it fails in slow motion: each package pinned drags its own dependencies in, so a host stops receiving security updates for a growing set with nobody having decided that it should.
`--strict-closure` is the deliberate form, available on the command where the operator has just read the report, and a closure member the graph records no version for is left floating rather than pinned to a release nobody chose.

**Closed with nothing listed and `--expansion block` is refused without `--force`.** It permits nothing of that type, it is reachable from two directions — setting the marker before listing anything, and removing the last entry under it — and it is almost never meant.
Both commands refuse and name what the flag does, following the empty `admin_permit_cidr` precedent above.
`bodega profile show` reports the state on a profile that reached it with `--force`, because a profile permitting nothing reads exactly like one nobody consults.

**Two commands make a profile falsifiable.** [`bodega profile diff <profile> --origin <host>`](usage.md#bodega-profile) names what the host has that the profile does not and the reverse; without it a baseline written six months ago and a host that has moved on look identical from the outside.

[`bodega profile check`](usage.md#bodega-profile) is the CI gate and exits non-zero on a violation, the same contract [`bodega policy check`](usage.md#bodega-policy-check) has: it asks the predicate whether each entry permits any version the catalog actually carries, so a pin the catalog dropped and a range constraint nothing satisfies are caught as the one defect they are — a control that refuses everything it names.

A hidden version counts as absent there, because every handler that builds an answer excludes it; `frozen` does not, because it blocks build, edit and delete and the version still serves.
A manifest the store cannot read stops the gate rather than joining the violations, because the two repairs are opposite: a missing package tells an operator to delete the entry, which is the wrong fix for a catalog that is merely unreadable.

**Two enforcement points on the read path, and the order matters.** The request predicate is the control: it runs on every package route for pypi, npm, gomod, cargo, helm, git and binary, answers 403, and writes a denial row whose status is `profile_membership` or `profile_constraint`.
A client that already holds a tarball URL fetches it without reading any index, so an implementation that only filtered indexes would enforce nothing.

The index filter is what makes the refusal legible to the client's own resolver instead of arriving as an opaque 403 mid-install: the pypi simple root and its per-distribution pages, the npm packument's `versions` map, the gomod `@v/list`, the cargo sparse index and the helm `index.yaml`.
git and binary publish no index, so the predicate is the whole story there.

The helm index route is the one package route that is not gated: a 403 there fails `helm repo add` itself, and helm prints neither the profile nor a chart name, so the index answers 200 with the refused charts absent and the refusal arrives at the chart pull.

**apt inverts the order, and the inversion is deliberate.** For every other type the request predicate is the control and the filter makes a refusal legible.
For apt the filtered index is the control and the predicate is the backstop, because refusing an apt fetch at the pool is worse than having no control at all.

An apt client decides what to request by reading a `Packages` index, so a `Depends:` chain reaching a denied package takes a 403 after apt has already resolved and begun a transaction: apt aborts the whole run, and every security update in the same invocation goes with it, quietly, in a cron log.
The same package absent from the index produces `The following packages have been kept back: <name>` and the rest of the upgrade proceeds.
Same policy, same verdict, opposite outcome.

**So a profile that scopes apt is served a codename of its own.** [`bodega profile set <profile> apt --membership closed --base <codename>`](usage.md#bodega-profile) names the mirrored codename it derives from (`apt_base`, `017_profile_apt_base.up.sql`), and bodega serves `<base>-<profile>`: a filtered view of that base's `Packages`, with a matching `Release` signed by bodega's own key, generated once per index rebuild like any other generated suite.
Filtering `Packages` forces a matching `Release`, and `Release` is signed — the rejected alternative was signing per profile on render, which puts a key operation on the hottest cached path and makes `InRelease` uncacheable across hosts.

The per-codename `dists/` tree already exists and is already signed once per codename, so the existing machinery carries it.
A base gets no filtered codename unless the apt rule both closes membership and sets expansion to `block`, and the two refusals guard one end state from opposite directions.
An open set admits every package the archive publishes.
A closed set at `warn` or `ignore` permits everything it does not list, which `entitle.Covers` answers `Permitted` for and `filterAptPackages` therefore copies through paragraph by paragraph.

Either way the filtered view is the same document under a second name, signed by bodega instead of the archive: it replaces a signature the host already verifies against the distro keyring with one covering identical bytes, and turns the pool's profile gate on, dropping `/apt/pool/` from `public` to `private` for no filtering in return.
`warn` stays the fleet default for every other type, where the predicate is the control and an unlisted package is served and reported; apt is the only type whose unfiltered outcome costs a signature, so it is the only one where the posture is stated rather than inherited.

`checkProfileAptBase` and `validateDoc` refuse the combination at the write on both roads `set` and `--from-file` offer, so an operator meets it as an error naming the repair rather than as a codename that never appears; `createFromDoc` runs `checkProfileAptBase` over every rule it assembled, which is what puts the config half of the check — a base no archive mirrors, a derived codename [`apt_suites`](usage.md#configuration) already serves — on the document road as well as the flag road, before the first row is written.

Each refusal names both directions out, because the operator who opens a profile over a live base asked for the opposite of the repair that keeps it.
Two profiles deriving one codename is the collision `set` cannot refuse, because it validates one profile against the config and the other profile is in neither: `security-web` over `noble` and `web` over `noble-security` both give `noble-security-web`.
The rebuild serves neither and names both, since serving one of them hands the other's hosts an index filtered for a set they are not in, and their next install takes the mid-transaction 403 this whole design avoids.

**A suite bodega generates from its own catalog is filtered in place.** It derives from no upstream base, so there is no second codename to serve it under: the host's own view of the suite it asked for is generated and signed beside the unfiltered one at each rebuild, and `aptIndex` picks between them on the identity the request resolved to.
Every profile stating an apt rule gets a view, whether or not it names a base, and the same question — `entitle.Governs`, not `AptScope` — decides whether `/apt/pool/` refuses that host.

Without it a bound host read the whole catalog off a suite its profile entitled none of, and installed from it.
The paragraphs are rendered once per suite and architecture and each view filters them, because a fleet with a dozen profiles would otherwise walk the whole catalog a dozen times per rebuild, and a rebuild runs on the hourly tick and again on every profile write.

Every view names the architectures the unfiltered index names, including one whose filtered body came out empty: a `Release` naming fewer is read as a suite that does not support the host, which words a profile's decision as an archive fact.
What a profile with no base does not get is a filtered _mirrored_ codename, since that document is the archive's own and narrowing it is what deriving a base is for — a host there reads the mirror whole and meets the pool predicate at the fetch, which is the mid-transaction 403 the arrangement above avoids.
`--base` buys back the legible half.

**Membership for apt closes over the source package, not the binary.** Ubuntu renames, splits and transitions binary packages within one stable source as ordinary maintenance, and a set closed on binary names fires on every one of those until somebody sets the type to `ignore` — a control switched off by the noise it makes rather than by a decision.
`internal/deb822` reads `Source:` off each paragraph, falling back to `Package:` where Debian omits it and stripping the `expat (2.4.7-1)` form where the source was built at a version the binary does not share.

The name closes over the source and the version stays the paragraph's own `Version:`, because the two sides have to compare one version and the pool has only a `.deb` filename: `aptPoolGate` reads the source out of the path — Debian lays the pool out as `pool/<component>/<prefix>/<source>/<binary>_<version>_<arch>.deb` — and has no index in which to resolve a source version.
A filter judging the source version instead offers a binNMU's binary and leaves the backstop to refuse it after apt has resolved a transaction, which is the mid-run 403 this whole design exists to avoid.

What it costs is the binNMU itself: source `nginx` at `1.24.0-2ubuntu7.1` ships `nginx-common` at `+b1`, so an exact pin written from either version keeps part of that source's binaries and drops the rest, and apt reports the dependent group as kept back rather than installing half of it.
`bodega profile check` prints that at the write, naming the binary and the version it drops; it is not counted as a violation, because the entry resolves and the only repair available today is to widen the constraint to `any`, which deletes the acceptance record the pin is.

A pin naming the source version proper needs a capture recording `${source:Version}`, which no catalog holds.
The pool's own layout is the one place the path is not the source: `builder.PackageApt` writes bodega-built artifacts under `ve.SourceName`, which every importer fills with the binary name, so a generated-suite artifact whose two names differ is refused under a profile listing sources.
That fails closed and stays off the documented road, since `doctor --write-apt-sources` installs the filtered stanza alone.

**Which means the write side has to produce source names, and dpkg reports binaries.** `bodega pkg convert apt` catalogs each binary under its own name with the source parked on the version entry, so a baseline copying the catalog's names lists `nginx-common` where the filter looks up `nginx`, and the operator's own installed set comes back reported as kept back — one `lib*`, `*-common`, `*-core` and `*-dev` at a time, which is the silent partial service that decided against not signing.

`--from-origin` writes `SourcePackage` for apt entries, collapsing several binaries of one source onto one entry and naming every collapse in its own output; a capture predating the five-field `dpkg-query` format recorded no source and falls back to the binary name, which is right whenever the two coincide.
`bodega profile check` reports the remaining case, an apt entry naming a cataloged binary whose source differs, and resolves an entry naming a source the catalog holds only as binaries.

Teaching the filter to match either spelling was the rejected repair: it reinstates the binary-name closure this whole paragraph exists to avoid.

**Kept paragraphs are copied, not re-serialized.** `deb822.ParseSingle` answers with a map, so emitting from it would be a second grammar to get wrong — and it gets it wrong silently, producing an index that still parses with a `Description` that lost its continuation prefix.
`deb822.ParseStreamRaw` hands the filter each paragraph's own bytes beside the parsed fields, and the filter writes through what it keeps.
`Filename:` needs no rewrite either: it is relative to the archive root and bodega serves the pool at the same offset, which is also what keeps one pool object answering every profile.

A paragraph bodega cannot parse is dropped rather than copied, because this document is re-signed under bodega's key and vouching for bytes bodega could not read is worse than a missing package.

**Parsing the upstream index is what this costs, and F6's "an index bodega does not parse is an index bodega cannot get wrong" is what it spends.** That property still holds for a mirrored codename, which is proxied byte for byte.

What replaces it for a filtered one is narrower and stated rather than implied: bodega reads the base's `Release`, takes each component it declares that bodega mirrors and, under each, the architectures it both declares and publishes a `<component>/binary-*/Packages` digest for (`.gz` first, then `.xz`, then plain, since Debian's `-updates` and `-security` publish `.xz` alone), checks each fetched index against the digest that `Release` names, and re-signs the filtered result.

The digest check is not a signature — bodega holds no distro keyring — and it catches the failure a mirror produces on its own, a `Packages` body from one sync beside a `Release` from the next.
Every mirrored component is carried rather than `main` alone, because on stock Ubuntu a server's stack lives in `universe` and a profile that dropped it would stop the host it was learned from reinstalling its own packages.

The fetched documents are cached behind `metadata_ttl`, the same clock the mirrored `dists/` tree is served under, because every profile write signals a reload and an operator writing a baseline writes one entry per package.
A filter that keeps nothing fails the same way when the profile lists apt packages at all, because a signed empty `Packages` tells the host its whole installed set stopped existing: closed with nothing listed permits nothing on purpose and serves its empty index, while closed with entries none of which match a paragraph is a misspelled source or an unsatisfiable pin reaching the identical served result.

A paragraph that does not parse fails the whole regeneration rather than shortening the index: `ParseStreamRaw` stops where it could not read, so emitting what it had would sign a document missing every stanza after the break, and the kept and dropped counts in the log would read exactly like a correct filter of a shorter archive.
The codename is withdrawn instead, which fails `apt update` on the source line the operator installed and names the instance that stopped answering.

**A 404 on one architecture is the one failure that does not withdraw the codename**, because Ubuntu guarantees one.
`archive.ubuntu.com` publishes a single `Release` per suite naming all seven architectures and a SHA256 for each, then serves `amd64` and `i386` alone: the other five live on `ports.ubuntu.com`, and nothing in the `Release` records the split.
So what the `Release` declares and digests is an upper bound rather than an inventory, and failing the whole codename on the first 404 would mean the archive `defaultConfigContent` prints filters `amd64` correctly and serves it to nobody.

The architecture is dropped instead, and `Architectures:` in the filtered `Release` is built from what survived, so an `arm64` host reading that archive is told the suite holds nothing for it, which is true of that archive; reaching it takes an [`apt_upstreams`](usage.md#configuration) entry pointing at `ports.ubuntu.com`.
Everything else stays all or nothing per codename — a digest mismatch, a decompression failure, a parse break, any non-404 status, and no architecture surviving at all.

**The boundary lives in the client's `sources.list`, and that is a scoping control rather than an authorization one.** `bodega doctor --write-apt-sources` asks the server which codename this host reads and installs the keyring and the stanza; the stanza carries `Signed-By:` naming that keyring, because the unsigned fallback needs `[trusted=yes]` and would discard the reason the filtered index is signed.
A host that edits the file reaches the unfiltered mirrored codename, so the filtered index scopes what a correctly configured host is told exists and authorizes nothing on its own.

That is why the request predicate still runs at `/apt/pool/` for a profile that governs apt: it is the backstop for a client that composed a URL without reading an index.
`docs/threat-model.md` states the limit in full.
It closes only when F11's token gates the codename as well.

**No filtered index is stored.** A document filtered for one host class and cached under the shared key would be served to every other class with no error anywhere: the second host gets a document that is valid, parseable and wrong about what it may install.
Nothing filtered reaches the cache, so that cannot happen.

Every filter runs over the buffered response on the way out, where the pypi href rewrite and the npm tarball rewrite already run, so the cached object stays the document the upstream served and a cache hit filters identically to a miss: one cached object answers every host class correctly, and an operator's profile edit lands within the binding cache TTL rather than at the next upstream refresh.
The rejected alternative was a `profiles/<profile>/` prefix on each filtered index's key.

It closes the same hazard and charges a private copy of every index per profile plus an upstream fetch to fill each one: measured on one cargo sparse index, three byte-identical objects and three upstream fetches for two profiles and one unidentified request.
Under the default posture (closed membership, `warn` expansion) that multiplies index storage and upstream index traffic by the number of profiles in the fleet, for no change in what any client receives.
`TestTwoProfilesGetTwoDocumentsFromOneCachedIndex` asserts the cached bytes against the upstream document rather than against a response body, because a body comparison passes whenever the two profiles happen to agree.

The helm `index.yaml` is generated into storage by `bodega build` rather than cached from an upstream, and is filtered on the way out like the other four.
A generated document is never cached either: the npm packument and the cargo sparse index for a package an entry names are built per request and filtered through the same functions, and the buffered-response path answers only where no entry does.

**A shared cache is kept out of every response a profile decides.** Storage is one layer; HTTP is the other, and the same document that must not be cached under a shared key must not be stored by an nginx in front either.
An artifact route sends `private, max-age=31536000, immutable` where the filename names bytes that never change under it, and a bare `private` where it does not — the client keeps its year, the proxy loses the grant to answer a second host from the first host's copy.

Every index route sends `no-cache, no-store, must-revalidate`, which is what the apt index handlers already carry: a filtered index is valid, parseable and wrong about what any other host may install, so it is not merely unshared but unstored.
The apt pool sends `public` while no profile on the instance governs apt, and `private` from the moment one does — a server fact, never the requesting host's own profile, because an unidentified request reaches that route ungated by design and would otherwise fill a shared cache with a `public` copy of the object the next profiled request is refused.

Every host is served the same `.deb` either way — the filtered index decides what a host is told exists, not which bytes it receives — but a shared cache holding a public copy would answer a refused host out of a permitted host's fetch, and the request would never reach the predicate.

`Vary` was the rejected alternative and cannot carry this.

A token-identified host varies on `Authorization`, and a host bound by `bodega identity bind cidr` sends no request header at all, so `Vary` would fix one identification mode and leave the other exactly as it was.
`public` was also not incidental to the hazard: RFC 9111 section 3.5 stops a shared cache storing a response to a request carrying `Authorization` unless the response carries `public`, so the token path had opted back into the unsafe behavior and the CIDR path was never covered by that clause.

git's smart-HTTP route strips the `Cache-Control` git-http-backend emits rather than forwarding it, because that is `public, max-age=31536000` on a loose object from a namespace a profile gates.

None of these directives depends on whether a profile is bound: gated on that, a cache filled by an unidentified request would still answer a profiled one.
`TestProfileEnforcedRoutesKeepASharedCacheOut` asserts on the header rather than on a second client's body, which passes against any server with no cache in front of it.

The binding table is resolved once and swapped whole behind an atomic pointer on the same TTL as the ACL and identity sets, and `SIGHUP` re-reads it, because the handler chain is built at `Start` and an operator writing [`bodega profile add`](usage.md#bodega-profile) against a running server has nothing to rebuild it.

`bodega pin` is the host-side half of the same idea and is a different thing: it emits apt preferences for a host to apply, where a profile decides what bodega will answer.

### Response hardening

All HTTP responses include security headers: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Content-Security-Policy`, and `Referrer-Policy`.
`Strict-Transport-Security` follows the scheme clients use rather than the one this listener answers on: [`public_url`](usage.md#public_url) when set, otherwise the request, which honors `X-Forwarded-Proto` only from a peer inside `trusted_proxies`.
Gating it on the local TLS state instead meant the recommended deployment, a loopback listener behind a terminating proxy, sent HSTS to nobody.

Upstream proxy fetches validate that target URLs use HTTPS and don't resolve to private or loopback addresses, preventing SSRF through manifest-controlled URLs.

### TLS

One option: a cert/key pair in [`tls_cert`](usage.md#tls) and [`tls_key`](usage.md#tls).
The minimum is TLS 1.3 by default; [`tls_min_version`](usage.md#configuration) set to `1.2` lowers it.

bodega has no ACME client and does not plan one.
`tls_autocert` and `tls_domain` were accepted by the config and the flag set and then refused at startup, which is worse than absent: an operator configured TLS, got a start failure, and had no way to reach the feature the message implied existed.
The refusal was right and the offer was not, so the offer is gone.
The deployment that prompted the question runs behind a firewall whose 443 is allowlisted, and `autocert` validates over TLS-ALPN-01 on 443 or HTTP-01 on a port 80 open to the whole internet, so neither challenge was reachable there anyway.

Use `certbot`, or terminate TLS at a proxy in front and set `public_url`.

Both halves of the retirement report rather than vanish, and neither is silent.
`Save` preserves keys it did not parse, so a config file that still carries `tls_autocert: true` or a `tls_domain` goes on looking like a setting in force until startup says otherwise.
Both keys are read back, not one: B29 scoped itself to the command-line half and an install carrying `tls_domain` alone started silently for a release after.

A key held at its zero value is not reported, because an absent key and `"tls_autocert": false` describe the same install and the shipped template would otherwise warn on a fresh one.
`bodega doctor` reports the same set under `retired-config-keys`, for the operator who has not started a server yet.
`--tls-autocert` and `--tls-domain` stay registered hidden and deprecated for the same reason in reverse: unregistered they gave an upgraded unit file `unknown flag: --tls-autocert` and exit 1, and under `Restart=always` that is a crash loop whose only output names the flag and nothing to set instead.

Hidden keeps them off `--help`, so nothing is offered; `MarkDeprecated` prints one line at parse time, and `reportRetiredTLSKeys` prints the same next step the config key gets.
Nothing reads the values — only whether they were given.

### Manifest integrity

Every manifest JSON file has a companion `.md5` file.
On load, the MD5 is verified.
On save, it's recomputed.
This catches accidental corruption and makes S3 sync conflicts visible.

### Attestations

bodega signs one statement for every artifact it admits: an [in-toto Statement v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md) whose predicate is the SLSA [Dependency track](https://slsa.dev/spec/draft/dependency-track) draft's `https://slsa.dev/dependency/v1`, with fields and vocabulary from its [dependency provenance](https://slsa.dev/spec/draft/dependency-provenance) page, in a [DSSE](https://github.com/secure-systems-lab/dsse/blob/master/protocol.md) envelope, signed with the attestation key (see `docs/usage.md`, "Attestation signing key").
`internal/attest` builds the statement, the pre-authentication encoding and the envelope with the standard library and signs through `attestsign.Signer`; the predicate type is one constant there, because the draft may still rename it.

The subject is the artifact's [purl](https://github.com/package-url/purl-spec) with its SHA-256, plus a `bodega.objectKey` annotation naming the storage key.
npm, pypi (with a `file_name` qualifier naming the wheel), gomod and cargo use their registered purl types; the rest are `pkg:generic/<bodega type>/<name>`, because a `deb` purl needs a distribution vendor an apt entry does not record.
The predicate carries `ingestionPlatform.id` ([`attestation_platform_id`](usage.md#configuration), defaulting to the public URL), `ingestedAt`, `policyEvaluations` (the admission row's decision, `policyDigest`, actor, identity and every check as recorded, with any of `allowlist`, `age`, `osv`, `upstream_provenance` and `name_similarity` the row lacks listed as `not_evaluated`), `resolvedFrom` and `requiredBy` (described below), `upstreamAttestations`, `publisherSignature` and `integrity`.

`upstreamAttestations` and `publisherSignature` carry the row's `upstream_provenance` outcome in the draft's vocabulary.
`upstreamAttestations` holds one entry for an npm or pypi pin, and for a `binary` or `git` pin only when bodega looked up a GitHub release for it, and is absent for every other pin, Helm included.
The upstream provenance check records that lookup as `github_release` on the admission row: true once it takes a `binary` URL as a GitHub release asset, or a `git` URL as a GitHub repository at a release ref, whatever the lookup then finds.
The emitter reads that field and never the check's free-text detail, so a `binary` from another host (a zip from `releases.example.com`, say), a bare clone, and a row admitted before the field existed carry no entry.

The entry's `predicateType` is the predicate type of the statement that verified, as the admission row recorded it in `predicate_type`; a row with none, which is every row written before bodega recorded it and every row whose check did not verify, names `https://slsa.dev/provenance/v1` for npm and GitHub and `https://docs.pypi.org/attestations/publish/v1` for pypi.
It then carries either `verification.result` (`verified`, `failed` or `not-attempted`) or `availability: unavailable` when the publisher published nothing to verify, and `ref`, `sha256:{hex}` of the Sigstore bundle, when the row recorded one.
A bundle that did not verify is never recorded, so a `failed` entry has no `ref`.

`publisherSignature` carries the same verdict as a `result` (`verified`, `failed`, or `unverified`, the only value the draft gives that field for a verdict nobody reached) or `availability: unavailable`.
When its `result` is `verified` it also carries the `sourceRepositoryUri`, `workflowRef`, `builderId` and `bundleDigest` the signature named, and the `method` and `keyId` the draft requires: `gpg` and the signer's OpenPGP fingerprint for a Helm `.prov` signature, `sigstore` and the source repository URI for everything else.
None of those fields appears for any other result.

`integrity` is always `{"method": "hash", "result": "verified", "expected": {"sha256": "{hex}"}}`, where `expected` is the subject digest: the emitter refuses a pin with no SHA-256 before it builds a statement, and that SHA-256 is what the fetch checked the bytes against.

The predicate follows the draft at [`4d3f9d44`](https://github.com/slsa-framework/slsa/blob/4d3f9d44a803aaa52eef08fdafd04a7409c263e7/spec/dependency-provenance.md) of slsa-framework/slsa, read on 2026-11-02 (`DraftRevision` in `internal/attest/attest.go`); a later change to the draft is recorded on [#277](https://github.com/ravinald/bodega/issues/277).
Four parts of that draft are not emitted: `ingestor`, `upstream` and `ingestion`, the L3 isolation fields, and the array form of `policyEvaluations`, because a revocation statement carries a `policy_blocked` decision that the draft's allow/deny rule forbids.

| Row outcome                                     | `upstreamAttestations` entry                | `publisherSignature`                                               |
| ----------------------------------------------- | ------------------------------------------- | ------------------------------------------------------------------ |
| `verified`                                      | `verification.result: verified`, with `ref` | `result: verified`, with the identity fields, `method` and `keyId` |
| `invalid`                                       | `verification.result: failed`               | `result: failed`                                                   |
| `unavailable`                                   | `availability: unavailable`                 | `availability: unavailable`                                        |
| `unknown`                                       | `verification.result: not-attempted`        | `result: unverified`                                               |
| `mismatch`, a bundle that verified              | `verification.result: verified`, with `ref` | `result: verified`, with the identity fields, `method` and `keyId` |
| `mismatch`, no bundle after a pinned one        | `availability: unavailable`                 | `availability: unavailable`                                        |
| `not_evaluated`, no entry, or any other outcome | `verification.result: not-attempted`        | `result: unverified`                                               |

The admission row keeps its five outcomes, because `invalid` and `unknown` take different override rules and `mismatch` records the trust-on-first-use pin comparison, none of which the draft's vocabulary expresses; the mapping is in `internal/attest` alone.
A `mismatch` therefore shows in the `upstream_provenance` entry of `policyEvaluations`, its status and detail, and not in either provenance object.
An envelope signed before the draft renamed the object carries a single `upstreamProvenance` in place of `upstreamAttestations`, with no `method`, `keyId` or `integrity.expected`; it still verifies, [`bodega attest verify`](usage.md#bodega-attest) prints it as `upstream-provenance`, and the field is decoded only, so nothing bodega signs carries it again.
An envelope signed before the `result` and `availability` vocabulary carries a single `status` in each provenance object (`verified`, `unavailable`, `invalid`, `unknown` or `mismatch`, from the draft as it read on 2026-10-05); it still verifies, and `bodega attest verify` prints that status marked as the earlier vocabulary.

A gomod row's `checksum_database` entry reaches the statement the same way, as an entry of `policyEvaluations` with the row's status and a detail naming the outcome, the tree size and both `h1:` hashes; nothing maps it into `integrity` or either provenance object.
A `verified` outcome proves that these bytes are the ones the public checksum database recorded for this module version, which is the record every go command checks, so every client is served the same ones, and that bodega held the bytes it fetched to those hashes before pinning them.
It does not prove who published them, or that they are safe.

The signature is the log operator's, not the publisher's, which is why `upstream_provenance` stays `unavailable` for gomod.

`resolvedFrom` is the draft's `ResolvedFromRef` object, `{"subject": {"sha256": "<hex>"}}`: the digest of the direct dependency that brought the artifact in, matching that parent's own `subject[*].digest`.
`requiredBy` is a bodega field outside the draft that keeps every direct-dependency reference bodega knows for the pin, so a reference with no digest is recorded rather than dropped.
It lists the version's `required_by` in the order the manifest records them, then, for a pypi closure member, each closure wheel whose `Requires-Dist` names it on a line with no environment marker, as `pypi/<dist>@<version>`, sorted by reference; an entry repeating an earlier one's reference and digest is dropped.

Each entry carries `ref` and exactly one of `digest` (`{"sha256": "<hex>"}`) or `unavailable`, a sentence saying why no digest was found.
The signer resolves each `required_by` reference against the audit checksum table when it signs: `<type>/<name>@<version>` matches the SHA-256 rows for that type, name and version; `<type>/<name>`, the form apt discovery records, matches every version of that type and name; and a reference with no `/` reads as `git/<name>`, the way the pypi fetch reads a bare `required_by` as a git repository.

The last `@` separates the version, except the leading `@` of an npm scoped name (`npm/@scope/pkg`), so `git/@v1` names an empty package rather than one called `@v1`.
One distinct SHA-256 gives `digest`.
No row, more than one distinct value, an empty type, name or version, a failed read of the table, or an emitter with no table gives `unavailable`, and the statement is signed either way.
`resolvedFrom` is the digest of the first `requiredBy` entry that carries one, and is left out when none does.

A statement signed before this carried `resolvedFrom` as an array of name-only descriptors; it still parses and verifies, and its names are read but never written back.

**An envelope is signed when a digest is pinned**, at the two `PinAdmission` call sites: the builder's `pinAdmission`, which every hosted fetch's pin passes through, and the proxy's `pinFill`.
Before signing, the emitter re-reads the admission table rather than trusting its caller.
It refuses, at ERROR, when the version has no row, when its newest decision is not `admitted`, or when that decision names a different object.
A pin no decision preceded (`PinUnadmitted`) is signed with the `not_evaluated` checks its row records, never as a pass.

Under a `syslog` or `jsonl` sink, or a read-only store, there is no table to re-read, so nothing is signed and the server says why once, at WARN, when it starts.
With no key loaded nothing is signed and nothing is logged beyond the no-key WARN.
The envelope is named after the decision's `decided_at`, so a repeat pin under one decision lands on the file already written and a re-admission writes a new one.

Envelopes are stored under `attestations/<artifact key>/` on the artifact's own backend.
That prefix is the record an auditor reads after the fact, so on S3 keep it under Object Lock as [Storage layout](#storage-layout) describes: without it, whoever compromises the bodega host can rewrite or delete the envelopes already written as well as sign new ones.

`GET /api/v1/packages/{type}/{name}/{version}/attestation` serves the newest of the version's envelopes, falls back to an `attestation_uri` written by somebody else, and takes `?source=upstream` to skip straight to that.
`bodega attest verify` checks an envelope against a pinned key ID and the artifact's bytes, and [`bodega attest backfill`](usage.md#bodega-attest) signs objects pinned before any of this existed.
What a statement does and does not prove is in [threat-model.md](threat-model.md#what-an-attestation-proves).

## Audit trail

The trail has two halves that look alike and are not, and only one of them is pluggable.

The **event stream** is append-only: written on the hot path, read for reporting, never read to make a decision.
It is `EventSink` (`Record`, `RecordDiscovery`, `RecordAdmission`, `PinAdmission`), selected by [`audit_sink`](usage.md#configuration) from a closed set of four — `sqlite` (the default), `postgres`, `syslog`, `jsonl`.
**Operational state** — ACL lists, API [tokens](usage.md#token), cached checksums, the age, OSV and upstream policies — stays in the embedded SQLite database at [`audit_db`](usage.md#configuration) under every sink.

The request path reads it to decide whether an address is permitted, whether a Bearer token is live and whether an upstream is allowed; those reads need a transactional read-modify-write and a queryable store, so a sink that can only append cannot hold them, and a remote one would put a network round trip inside every request bodega serves.

`*audit.DB` is that embedded store and also the front door to the sink.
Reads either delegate to a sink implementing `EventReader` or refuse with an `UnqueryableSinkError` naming the configured sink.
They never fall back to the local tables: answering from a store the events are no longer going to is the lie this split exists to avoid.
`internal/audit/conformance_test.go` holds all four sinks to one contract, B9'"'"'s eight-writers case included, the way `internal/storage/conformance_test.go` does for the object stores.

**One sink, not a list.** Teeing a write-only sink alongside `sqlite` would keep [`bodega discover promote`](usage.md#bodega-discover) working while events reached the SIEM, and would also keep the write rate the operator switched away from, plus a second write per event on the hot path.
`postgres` is the answer for "queryable at fleet rates"; choosing `syslog` or `jsonl` is choosing to give up the queries, and bodega refuses those reads by name rather than half-answering.

**Postgres reuses none of the SQLite migrations.** `internal/audit/migrations_postgres/` holds `events`, `upstream_discovery` and `admissions`, the three append-only tables a sink implements; the SQLite migrations for operational state describe tables that never move.
The `decision` CHECK is copied verbatim so a sink swap cannot widen what the discovery table accepts, and the write-only sinks enforce the same set in code, having no constraint to lean on.
The two migration sets are versioned independently, each with its own downgrade guardrail.

An operator switching an existing install to `postgres` keeps the SQLite file — it still holds the ACLs and tokens — and its historical events stay there, invisible to a query answered by postgres.
Nothing copies them across; see `docs/usage.md`.

**Admission decisions are rows, not side effects.** `admit.Admit` decides on a manifest before any bytes exist and the SHA-256 is pinned later, at a fetch.
Before the `admissions` table only a warn or a block left anything, as an event whose `details` were free text, so a version that passed every check left no record an attestation could cite.

Now every decision writes one row per version, a pass included: `pkg_type`, `pkg_name`, `pkg_version`, `object_key` (NULL until pinned), `decision` (`admitted`, `policy_blocked`, `invalid`), `checks` (a JSON array of `{check, action, status, detail}` covering `allowlist`, `age`, `osv`, `upstream_provenance` and `name_similarity`, plus `override` for `pkg create`'s y/N prompt; the `upstream_provenance` entry also carries a `provenance` object with the outcome and the identity verified), `policy_digest`, `actor`, `identity` and `decided_at`.

The table goes to the configured sink like the events do, because it is append-only and read only for reporting; the write-only sinks emit the same fields as `kind: "admission"` records.
[`audit_events`](usage.md#configuration) does not filter it: that key selects event types, and a decision dropped by it is a version nothing can cite.

The decision sites are `admit.AdmitAs` (`pkg import`, `pkg edit`, `POST /api/v1/packages`, bulk import), `admit.Create` (`pkg create`, which skips structural validation because it completes apt stubs after storing them, and records an override as its own check beside the allow-list's `block` rather than as a pass), and `admit.Fetch`, which the builder's `EnforcePolicy` and the proxy's `versionPolicyGate` call after their own allow-list gate has ruled.
Each records a check that did not run as `not_evaluated`, never as a pass.
The builder and the proxy now run the age and OSV checks import runs.

Before this the proxy ran the allow-list alone, so a proxied artifact was admitted under a weaker policy than an imported one.
The proxy gate runs before the upstream fetch, so a refused version's bytes never leave upstream, and only for an immutable request: an index refresh is not an admission.
A block answers through `admitRefusal`, the renderer the mutation API uses, with the incident the `policy_violation` cache event carries; the malware gate that runs ahead of it writes its own admission row on a refusal.

It dates versions only for npm, pypi, gomod and cargo, whose keys name the version an advisory is filed against; a FreeBSD key's version slot is the ABI.

**The policy digest hashes content, not a label.** `policy.Digest` serializes the allow-list rules (type, kind, pattern), the `age_policy` rows (ecosystem, minimum age, action) the `osv_policy` rows (ecosystem, action), the `osv_malware_policy` rows (ecosystem, action), the `upstream_provenance_policy` and `name_similarity_policy` rows (ecosystem, action), and the SHA-256 of the popular-name list in force for each ecosystem (loaded or embedded), each sorted, and returns `sha256:<hex>`.
The malware rows belong in it because the OSV check refuses on them under a default of `block`, so leaving them out would let an operator turn malware refusal off with no change to the digest.

Ids, comments, authors and timestamps are left out, so removing and re-adding a rule is the same policy and any edit that can change a verdict is a different one.
It is read once per decision before any check runs, so every row of one decision cites the same policy.
The allow-list checker caches rules for 30 seconds and the digest reads the table, so a rule edited inside that window can be in the digest a few seconds before the checker enforces it.

**A pin attaches to the newest admitted decision for its version.** `DB.PinAdmission` runs in one transaction (`FOR UPDATE` on postgres): a NULL `object_key` is set, a matching one is left alone, and a different one (a second wheel of one pypi release) gets a copy of the decision carrying the new key, so one key never overwrites another.
With no admitted row it writes one whose checks are all `not_evaluated` and whose digest is empty, and the caller logs a WARN naming the package and key.

Fabricating a pass would hide exactly the case this records: bytes stored with nothing evaluated.
`Admission.Evaluated` is how a consumer tells the two apart.
A pin attaches on a verified re-fetch as well as on the first pin, so the decision a re-fetch was admitted under names the object it fetched.
Under a write-only sink there is no row to update and no way to know whether one exists, so the pin is emitted as `kind: "admission_pin"` and reported as unverified.

The pypi build is the visible gap: it admits a distribution by name before pip resolves a version, and every wheel in the closure, transitive dependencies included, pins against a version no decision named.
Those rows say `not_evaluated` until the pypi fetch admits per resolved version.

Under `sqlite`, a SQLite database (WAL mode) records:

- **fetch events**: Which client IP downloaded which package, when, and how long it took
- **build events**: Pipeline stage completions
- **mutation events**: Entry creates and deletes
- **cache events**: Proxy cache misses and upstream fetch results, including checksum verification outcomes
- **denial events**: Every request the server refused, one `denied` row per refusal with the gate that refused it in `status` — a deny-listed IP, any of the five mutation-auth gates, an admin-only read, a `DELETE` on a frozen entry, or a version outside its constraint.
  No credential is recorded; an invalid Bearer is identified by a 12-character prefix of its peppered hash
- **lifecycle events**: `serve_start` and `serve_stop`, so a reader can tell "nobody was turned away" from "the server was not running"

Queryable via `bodega audit` with filters for event type, package type, client IP, and time range.

**Refusal rows are written on a detached context.** `net/http` cancels the request context when the client closes the connection, and `ExecContext` refuses an insert on a cancelled one — so a caller that fires and hangs up got its 403 and left no row, which made the rows least reliable exactly where they matter most.
`recordDenial` and the `policy_violation` write derive from `context.WithoutCancel` with a 10s bound, as `recordLifecycle` already did.

So does the allow-list verdict itself: on a cold rule cache it is a database read, and run on the request context a hang-up made it fail, answered 500 and returned above the deny branch — losing the 403 and the row together, for the fire-and-forget callers the row is there to name.

**`audit_events` and [`timezone`](usage.md#configuration) reach both handles**, the CLI's and the one [`bodega serve`](usage.md#bodega-serve) opens for itself.
They did not always: only the CLI applied them, so the key limited nothing the server wrote and the display timezone never reached `GET /api/v1/audit`.

**Concurrency.** `database/sql` pools connections, so several writers through one handle are several SQLite connections contending for the write lock.
The DSN carries `busy_timeout=30000`, which makes the loser wait rather than take `SQLITE_BUSY` and lose its row.
Serializing a shared handle with `SetMaxOpenConns(1)` would also work and is not used: it takes the concurrent reads WAL exists to allow, so a dashboard query would queue behind every write.
On an M1 Ultra with an internal NVMe SSD, eight concurrent writers sustain ~2,600 inserts/sec through one handle.

On AWS the same test sustains 250 to 310 on a gp3 volume, from `t3a.small` to `c7i.2xlarge`, and 1,340 to 1,380 on an `m7gd.large`'s local NVMe: every commit waits on `fsync`, which macOS returns from before the drive flushes its cache and EBS answers over the network.
[Choosing a sink](usage.md#choosing-a-sink) has the measurements.

**Two handles, because one can only have half of that.** Waiting for the lock keeps no row from being lost only while the wait outlasts the load, and that made the guarantee a property of the machine.
Measured on Linux under `-race` on two cores, with the timeout as the only variable and 400 events across eight writers: 400 stored at 5s, 399 at 200ms, ~390 at 50ms, ~338 at 10ms.
CI crossed that line occasionally and the conformance suite reported it as the regression the guarantee exists to prevent.

So `audit.DB` opens the file twice.
The read pool stays unbounded, which is the half the paragraph above is right about.
The write handle is capped at one connection, so bodega's own writes queue in Go's pool instead of racing for SQLite's lock, and the write path cannot produce `SQLITE_BUSY` against itself at any timeout.
Every `ExecContext` and `BeginTx` in `internal/audit` goes through an accessor — `DB.writer`, or `sqliteSink.writer` for the four the sink owns — and so does schema setup: `PRAGMA journal_mode=WAL`, the migrations, the policy-seed claim and the checksum backfill.

A migration racing the read pool is the one ordering that has to be impossible.

The split holds only while exactly one of the two pools writes, and the way that stops being true is a write added to a read path copying whichever handle its neighbour named.
So the read pool is opened `query_only` on every open, not just the read-only ones: a write that reaches it is a database error at the first call rather than a second unbounded set of connections back on the write lock, costing no error and no row and showing up later as the flake this section exists to remove.
`TestReadPoolRefusesWrites` asserts the refusal against a control write through `DB.writer`.

`busy_timeout` is 30s, because it governs a writer this process cannot serialize away: the `bodega` CLI beside a running server, `sqlite3` opened on the audit file, a backup holding a read transaction while the WAL checkpoints.
It was 5s, and a busy array of spinning disks held the lock longer than that, so [`bodega profile add`](usage.md#bodega-profile) lost its write.
A server write still ends at its own deadline (10s for a detached audit write), because the driver stops waiting when the context does.

The write handle also opens every transaction with `BEGIN IMMEDIATE`.
SQLite skips the busy wait when a transaction that has already read asks for the write lock, and refuses it at once, whatever the timeout.

**One index covers client, type and time.** `idx_events_client_type_time` answers [`bodega audit events`](usage.md#bodega-audit-events) with `--client` and `--type`.
With only single-column indexes, SQLite read every row of the named client, which on a million-row trail was 550 MB for one answer.
`idx_events_client` and `idx_events_type` stay beside it: a reader paging by `after_id` needs their entries in id order, and replacing them made a page take about 40 ms instead of 0.15 ms on 300,000 rows.
`ANALYZE` was the alternative, and it leaves the choice of index to statistics that age as the trail grows.

The conformance case that asserts this now sets its own budget, 1ms rather than 5s.
At 5s it asserted two things: that the sink keeps every event, and that the machine finished inside the wait.
The second is not a property of bodega and is the one that failed.

**Discovery counts requests, not cache misses.** The row is written on the hit path as well as the miss path, so `request_count` ranks by demand and `last_client` names the last host to ask.
Three of the five branches that serve the cached object count: the fresh hit, the stale copy served because no upstream is configured, and the stale copy served because upstream resolution failed.

The other two sit below the allow-list gate, which already recorded that request, so writing there too would count one client fetch twice: a stale copy served after a failed fetch, and the cached copy served when the proxy spool is at [`spool_max_total_bytes`](usage.md#configuration) and refuses to fetch (that one writes a `denied` row instead, and [Large artifacts and the spool directory](usage.md#large-artifacts-and-the-spool-directory) covers the refusal).

Recording misses alone made both columns describe the cache: three requests for one artifact produced one row with count 1.
`decision` still means "what the allow-list says about this candidate" rather than "what happened to this request" — a hit contacts no upstream, and recording the current verdict is what keeps it on the same row as the miss that filled the cache.
The cost on the serving path is one policy verdict (a read-through cache, 30s TTL) plus a send on the recorder's buffered channel: ~10 µs per served request on an M1 Ultra, against ~113 µs for the request itself.

On AWS gp3 the request itself costs 6.7 to 8.9 ms, almost all of it the `serve_fetch` commit, and `observe` adds 0.4 to 0.8 ms; on an `m7gd.large`'s local NVMe the request costs 1.55 ms and `observe` adds about 10 µs.

**The allow-list verdict runs before the URL it will log.** `proxyOrResolve` takes the decision, then resolves, then writes the discovery row with whatever the resolver produced.
The two halves were one call until a pypi wheel needed a resolver that is itself a fetch of `<pypi_upstream>/simple/{dist}/`: a verdict waiting on the URL had already put the denied distribution's name on the wire, which is a refusal that leaks the thing it refused.

Every other type composes its URL offline, which is why the old ordering held for as long as it did.
`upstreamPolicyGate` is the refusal half — verdict, 403, `policy_violation` row — and `recordUpstreamAttempt` is the row the permitted path writes afterward.
A resolution that fails still writes one, so a wheel the index does not list is visible in discovery instead of 404ing without a trace.

**The drain writes in batches.** The worker accumulates up to 128 observations or 50 ms, whichever comes first, and hands the batch to the sink as one write.
Serially it was one write latency per row, which capped the drain at about 2,700 rows/s on `sqlite` and about 900/s on `postgres` (where each upsert costs a network round trip) however wide the pool underneath was.
The queryable sinks merge the rows sharing an upsert key before writing: postgres refuses an `ON CONFLICT DO UPDATE` that would touch one row twice in one statement, and a live request stream repeats keys constantly.

The merged row carries how many observations it stands for and the upsert adds that to the stored count, so the counts come out where they would have serially.
The write-only sinks still emit one record per observation, having no key to collapse on.
Whatever the worker is holding when the server stops is written before it returns.

**Discovery losses are logged where they happen.** A full queue makes `DiscoveryRecorder.Record` wait for room for up to 10 seconds, the audit write budget, as the audit queue does; a row still unqueued after that is counted as `dropped` and logged at Error by the call that lost it.
A batch the sink rejects counts every observation the sink did not take as `failed` and logs at Error, naming the batch size and how much of it landed.
Backpressure and a broken database are different problems, so the two log lines name them apart, and a sink that takes part of a batch is charged only for the part it refused.
A profile learned from a build is only as complete as its rows, which is why a burst waits rather than dropping: one client's build outran the writer and lost hundreds of rows a night ([#535](https://github.com/ravinald/bodega/issues/535)).

A `policy_violation` event that fails to write does not change the refusal: the request is still denied, and the lost event is logged at Error with its fields so it can be reconstructed.

## Inventory sources

bodega knows what it served and refused; it does not know what a host installed.
[Inventory reconciliation](usage.md#reconciliation) closes that gap by taking each host's installed set from a collector and comparing it against the audit record.
What that comparison does and does not prove is in the [threat model](threat-model.md#host-inventory-reconciliation).
This section covers how reports get in.

**Every collector is a source behind one interface.** `inventory.Source` (`internal/inventory/source.go`) declares a type name, a mode, its capabilities (`inventory` for installed components, `attempts` for evidence a host reached a registry directly) and a normalizer from the collector's own format into one common model of components, reports and attempts.
Reconciliation (`internal/inventory/reconcile`) reads only that model.
A fleet's collectors are not bodega's choice, and the comparison against what bodega served is the one part nothing else can do, so it is written once and a new source type is a normalizer plus its routes or its poll, with nothing to change in reconciliation.

The two optional interfaces a source may add, `Intervaler` and `CoverageDeclarer`, feed staleness and disagreement without the reconciler knowing which tool is behind them.

**Push or pull, and bodega never connects to a host.** A push source registers routes under `/api/v1/inventory/sources/<instance>/`, and something on or beside the host sends reports there.
A pull source polls a vendor's management API on a timer.
Pulling from hosts themselves was rejected: bodega would hold a credential into every host, which turns the package proxy into a fleet-wide lateral-movement point, and it fails behind NAT.
A pull source holds a credential into a management plane at most.

Push gives up liveness in exchange, so silence is made a finding: an instance with no report from a host within twice its interval marks that host [stale](usage.md#staleness) rather than clean.

**One bodega serves a mixed fleet.** Hosts may report through different collectors, and one host may carry several.
Each name in [`inventory_sources`](usage.md#configuration) is an instance, so two instances of one type (two vendor tenants, or osquery in both modes) are separate sources.
Each source names hosts its own way (a node key, a vendor host id, a [token](usage.md#token)'s bound identity), so `inventory_hosts` maps `(source instance, external id)` to a bodega identity, and a report reaches an identity through that table alone.
A report from an unmapped id is stored unbound, not dropped.

A host's current set is the union of the latest report from each instance mapped to it; nothing ranks one source above another.

**Two sources that disagree are a finding.** When a report arrives, each component it holds is compared with the latest report of every other enabled instance on the same host, in both directions.
A component one reports and the other omits is a `source-disagreement` finding naming both instances, unless the omitting source's `CoverageDeclarer` says it cannot see that ecosystem there, since a source that does not scan pip trees has nothing to say about pip.
Two collectors under the same root agreeing proves little; disagreeing says one of them is broken, misconfigured or lied to.

**osquery is the first source**, and its remote API decided how it deploys.
osquery's [remote API](https://osquery.readthedocs.io/en/stable/deployment/remote/) has three endpoints (enroll, config, logger), and a host takes its config from exactly one server; logging, by contrast, takes a list of plugins.
So the `osquery` source has two modes, set per instance:

- **`server`**: bodega is the host's osquery server and implements enroll, config and log.
  Nothing of bodega's runs on the host; osquery's own scheduler, buffering and retry do the work.
  This is the mode for a host no fleet manager owns.
- **`shipper`**: something else owns the host's osquery config (a fleet manager, a SIEM pipeline), and bodega must not compete for it.
  The owner adds bodega's snapshot queries to its config, and a small script posts the filesystem results log to bodega with an `inventory`-scoped token.

Both modes land in the same ingest path.
A bespoke `bodega-agent` was the first design and lost to osquery, which already reads `deb_packages`, `python_packages` and `npm_packages`, runs on Linux and FreeBSD, and is open source.
Fleet was rejected as an osquery server because it is open core with a paid tier, and in `server` mode bodega fills its role.
The built-in `cyclonedx` source covers hosts with neither, and proves the frame without any vendor tool.

## Configuration

One JSON file, named by `$BODEGA_CONFIG_FILE` when that is set and otherwise the first of `/etc/bodega/config.json` and `~/.config/bodega/config.json` that **exists** — falling back, when neither does, to the system path as root and the user path as anyone else.
Existence decides, never writability: `Load`, `Save` and `EnsureConfigFile` share the one answer, so an edit lands in the file the process reads rather than in a second copy beside it.
Priority: CLI flags > environment variables > config file > defaults.

Key fields:

| Field                                                                            | Default                    | Purpose                                                                                                                                                                                                                                           |
| -------------------------------------------------------------------------------- | -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`storage_backend`](usage.md#configuration)                                      | local                      | Driver for the default backend: `local`, `s3` or `gcs`                                                                                                                                                                                            |
| [`storage_path`](usage.md#configuration)                                         | /var/lib/bodega            | Root directory of the local backend                                                                                                                                                                                                               |
| [`bucket`](usage.md#configuration)                                               | (none)                     | S3 bucket name. Required when `storage_backend` is `s3`, ignored otherwise                                                                                                                                                                        |
| [`storage_backends`](usage.md#configuration)                                     | {}                         | Additional backends, by name                                                                                                                                                                                                                      |
| [`storage_by_type`](usage.md#configuration)                                      | {}                         | Which named backend each type's next write targets                                                                                                                                                                                                |
| [`storage_by_group`](usage.md#configuration)                                     | {}                         | Which named backend each storage group's next write targets                                                                                                                                                                                       |
| `storage_policy`                                                                 | (per package)              | Manifest field overriding `storage_by_type` for one package                                                                                                                                                                                       |
| `storage_groups`                                                                 | (per package)              | Manifest field naming the groups a package belongs to, resolved through `storage_by_group`                                                                                                                                                        |
| [`region`](usage.md#configuration)                                               | us-west-2                  | AWS region of the default backend. A named backend with no `region` takes the AWS SDK's resolution instead                                                                                                                                        |
| [`build_root`](usage.md#configuration)                                           | /opt/bodega                | Where artifacts are built locally                                                                                                                                                                                                                 |
| [`manifest_dir`](usage.md#configuration)                                         | {storage_path}/manifests   | Where manifests live on a filesystem backend. Always absolute: a relative value under a unit with no `WorkingDirectory=` resolves against `/`. [`bodega serve`](usage.md#bodega-serve) creates it when absent and refuses to start when it cannot |
| [`proxy_cache_enabled`](usage.md#configuration)                                  | false                      | Global proxy/cache toggle                                                                                                                                                                                                                         |
| [`metadata_ttl`](usage.md#configuration)                                         | 1h                         | How long mutable proxy resources are cached                                                                                                                                                                                                       |
| [`deny_list`](usage.md#bodega-acl)                                               | []                         | CIDR entries to block. **Bootstrap only**: copied into the audit DB on first start, then owned by [`bodega acl deny`](usage.md#bodega-acl)                                                                                                        |
| [`admin_permit_cidr`](usage.md#bodega-acl)                                       | [127.0.0.0/8, ::1/128]     | CIDRs allowed to reach the admin surface: mutations and the eight admin reads. Empty permits nobody; a value that parses to nothing stops the start. **Bootstrap only**: owned by [`bodega acl admin`](usage.md#bodega-acl) after the first start |
| [`trusted_proxies`](usage.md#a-forwarded-address-needs-trusted_proxies-answered) | null (loopback + RFC 1918) | Peers whose forwarded headers are believed; `[]` trusts none. **Bootstrap only**: owned by [`bodega acl proxies`](usage.md#bodega-acl) after the first start                                                                                      |
| [`tls_min_version`](usage.md#configuration)                                      | 1.3                        | Floor for bodega's own listener; `1.2` or `1.3`                                                                                                                                                                                                   |
| [`upstream_tls_post_quantum`](usage.md#configuration)                            | true                       | Outbound TLS offers the post-quantum `X25519MLKEM768` key exchange; `false` offers X25519 then P-256, for a middlebox that drops the larger ClientHello. Never affects the listener                                                               |
| [`tls_cert`](usage.md#tls) / [`tls_key`](usage.md#tls)                           | (none)                     | Manual TLS. Setting one without the other is fatal at load, not a request for plaintext                                                                                                                                                           |
| [`allow_plaintext`](usage.md#serving-without-tls)                                | false                      | Authorizes an unencrypted listener. With no cert pair `bodega serve` refuses to bind without it, and refuses on `:443` naming the port                                                                                                            |
| [`audit_db`](usage.md#configuration)                                             | {log_dir}/audit.db         | Embedded store: the event stream under `audit_sink: sqlite`, and the ACLs, [tokens](usage.md#token), checksums and policies under every sink                                                                                                      |
| [`audit_sink`](usage.md#configuration)                                           | sqlite                     | Where the event stream goes: `sqlite`, `postgres`, `syslog` or `jsonl`. An unknown value is refused at load                                                                                                                                       |
| [`audit_sink_dsn`](usage.md#configuration)                                       | (none)                     | Destination for the sink: a libpq string, a syslog `scheme://address`, or an absolute JSONL path. Refused with `sqlite` rather than ignored                                                                                                       |
| [`git_upstreams`](usage.md#configuration)                                        | {}                         | Namespaces under `/git/` mapped onto an upstream forge, each in `open` or `catalog` mode                                                                                                                                                          |
| [`helm_upstreams`](usage.md#helm_upstreams)                                      | {}                         | Classic chart repositories served under `/helm/{name}/`, each in `open` or `catalog` mode; `charts` and `index.yaml` are refused as names                                                |
| [`binary_upstreams`](usage.md#configuration)                                     | {}                         | Namespaces under `/binaries/` mapped onto an upstream download host, each in `open` or `catalog` mode. While empty, `/binaries/` serves from storage as before                                                                                    |

The TUI config editor (`C` key in [`bodega shell`](usage.md#bodega-shell)) writes to the same file, and reports the path `Save` returned rather than a second guess at it.

**A save edits the file; it does not replace it.** `Load` keeps the bytes it read, so `Save` rewrites only the keys whose value now differs from what `Load` resolved.
Everything else survives as the operator wrote it: every `_comment_` block carrying the guidance bodega ships, and any key written by a release newer than the binary doing the save.

Marshalling the resolved `Config` over the file instead was destructive twice over.
It deleted the comments, one of which is the only place an operator is told that `"mode": "open"` on a public forge lets any client make bodega fetch arbitrary upstream repositories.
And it recorded every flag and built-in default as though the operator had typed it, so `bodega --manifest-dir /tmp/x shell` plus one save pinned `/tmp/x`, [`log_dir`](usage.md#configuration), `audit_db`, `metadata_ttl` and [`apt_codename`](usage.md#configuration) permanently, past the reach of any later change to those defaults.
A `Config` built in code rather than by `Load` carries no such file and is still written whole.

### The empty repository

A repository with no packages is legal.
`bodega serve` starts, `/healthz` answers 200, and `dists/<suite>/Release` carries `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 0 main/binary-amd64/Packages`, the SHA-256 of the empty string.
That is the correct answer on a fresh install with nothing imported yet, and it lets `apt update` succeed before the first package lands.

A broken install produces the same bytes: a `manifest_dir` nothing can read lists zero packages, which is indistinguishable from a repository that holds none.
`bodega serve` separates the two before it opens a socket.
An absent root is created; one that cannot be created, opened, or is a file rather than a directory refuses the start, naming the path and the config file it came from.

Creating the absent case is what keeps first boot working, and it is also the hole in the separation: a `manifest_dir` that is merely wrong (a typo under a writable parent) is created empty and publishes the identical `e3b0c442…` digest.
On a host that already holds packages under the intended root that is the empty-repository failure with a different first cause: the unit reaches `active (running)`, `/healthz` answers 200, and apt clients are told the packages were withdrawn.
Nothing at startup can tell that root from a fresh install's, because on disk they are the same empty directory.

What separates them is the `no packages loaded` Error, which names the root it read at [`log_level`](usage.md#configuration) 0: an operator who knows the packages exist reads the path in that line and sees it is not the one they meant.

### Git upstreams

`git_upstreams` maps a namespace under `/git/` onto an upstream forge, because one flat key cannot express two forges at once and a corporate GitLab and github.com are the same protocol under different trust:

```json
"git_upstreams": {
  "internal": { "url": "https://git.corp.example/", "mode": "open" },
  "github":   { "url": "https://github.com/",       "mode": "catalog" }
}
```

The key becomes a URL segment and a directory name, so it matches `^[a-zA-Z][a-zA-Z0-9_-]*$` and may not take a name bodega already serves or stores under (`api`, `apt`, `repos`, `pool` and the rest).
The reserved check folds the key to lower case first: on a case-insensitive filesystem `Repos/` and the `repos/` bundle root are one directory, and on Linux they are two an operator still reads as shadowing.

The URL must be `https`, name a host, and end in `/`.
It may not carry userinfo, a query string, a fragment, or a path that is not already in cleaned form.

Userinfo because the no-credential property below is otherwise unenforced and the token would land in every `upstream_url` column, log line and error message that carries the composed URL; a query or fragment because the request path is appended and would land after the `?` or the `#`, which surfaces as a 502 with nothing pointing at the config; a `..` because it escapes the intended root, which is the check the request half already gets.
A malformed entry stops the load and the error names the namespace; nothing is silently corrected to a default.

Mode decides what happens when a client asks for something no manifest entry names:

- `catalog`, the default when mode is absent or empty, resolves only paths an existing manifest entry covers.
  Everything else gets a 404 and a `no_manifest` discovery row to promote later.
  This is the posture for a public forge.
- `open` composes the upstream URL for any path under the namespace and fetches it.
  On a public forge that means any client which can reach bodega can make bodega fetch arbitrary upstream repositories.
  Pick it for a forge whose publishing is already controlled, and read that sentence before you do.

A request under `/git/` naming a namespace no entry covers gets a 404 and a `no_namespace` discovery row, which is how an operator finds the key they have not added yet.

Repointing a namespace's URL — a forge migration, a host swap, a typo correction — re-clones every repository already mirrored under it.
Each mirror records the URL its first clone used, and bodega compares that against the configured upstream on the way in: a mismatch is treated as a first clone, with the old directory removed and both URLs named in a `WARN`.
Serving the old forge's history from a namespace an operator has repointed is the alternative, and it is silent.

A configured namespace is served by the git smart-HTTP proxy: `git clone https://bodega-host/git/<namespace>/<org>/<repo>.git` mirrors the upstream on the first request and answers from that mirror after.
See [Git smart-HTTP](usage.md#git-smart-http) in the usage reference for the routes, the refresh interval, the operational requirements and what is out of [scope](usage.md#scope).
The bundle route `/git/{name}/{file}` is unaffected and still serves uploaded bundles from storage.

Only public, unauthenticated upstreams are supported.
No credential is read from the config file or the environment, so a private forge answers bodega as an anonymous client: the operator sees a 404, not an auth error.
Credential handling is a follow-on.

### Binary upstreams

`binary_upstreams` is the same structure applied to `/binaries/`, and shares the validator, the modes and the defaults with `git_upstreams`.
Binaries are the type most likely to come from many vendors at once — a releases host, a forge serving release assets, a vendor CDN — which is why a single flat key cannot name what an install pulls from:

```json
"binary_upstreams": {
  "example-vendor": { "url": "https://downloads.example.com/", "mode": "open" },
  "github":    { "url": "https://github.com/",             "mode": "catalog" }
}
```

`/binaries/<namespace>/<rest>` composes `<url><rest>` and caches the result under `binaries/<namespace>/<rest>`.
`open` fetches on a miss and enforces the allow-list; `catalog` looks `<namespace>/<rest>` up in the manifest store first and 404s a miss with a `no_manifest` row, without contacting the upstream.
[`bodega discover promote binary <namespace>/<rest> --as manifest`](usage.md#bodega-discover) is what turns that row into the entry catalog mode is waiting for.

The empty map is the migration path and the default: while `binary_upstreams` has no entries, `/binaries/{path...}` reads storage exactly as it always has.
Once any entry exists, the first path segment is resolved in this order:

1. **A [`binary_upstreams`](usage.md#configuration) key.** The namespace serves the request, even when a hosted entry carries the same name.
   [`bodega serve`](usage.md#bodega-serve) logs one `WARN` at startup and on every reload naming each hosted entry a key shadows; rename one or the other to bring the entry back.
2. **The package of a hosted binary manifest.** A path whose package (`<name>` in `<name>/<version>/<file>`, alias included) is exactly the name of a hosted entry reads storage as it would with the map empty, entitlement gate included.
3. **Anything else** 404s with a `no_namespace` row, without touching storage.

A plain fall-through to storage was rejected: the storage read misses too, so the 404 arrives either way and the discovery log ends up holding nothing that names the key the operator meant to type.
Gating the fall-through on a manifest keeps that row, because a mistyped namespace matches no entry.
Refusing to import or upload a hosted binary once namespaces exist was rejected as well: it leaves every existing hosted entry unreachable the day the first namespace is added, and no namespace can point back at the storage tree.

The package API's `client_config` follows the same split.
A hosted entry's URL is its storage-key alias, `/binaries/<name>/<version>/~/<tag>/<display>`; an entry whose name begins with `<namespace>/` for a configured key gets `/binaries/<name>`, the path the namespace serves it under.

Authenticated upstreams are out of scope here as they are for git.
A namespace pointing at a private release endpoint fails as a 404 with no credential prompt, which is indistinguishable from a typo in the path; check the upstream by hand before hunting the path.

## TUI

[`bodega shell`](usage.md#bodega-shell) launches a full-screen terminal interface with three panes.
**Sources**, top left, is a tree of every entry grouped by type, then package, then version, with a release level between type and package for apt; `/` filters it.
**Details**, top right, shows the selected entry: name, ref, checksum, whether it is stored and on which backend, its dependencies and dependents, a copyable client line for its type, and the raw JSON.
**Log**, along the bottom, streams what every action does and names the session log file in its title.
Tab moves focus between the three.

Actions open as full-screen popups: `c` creates an entry through a form with inline dropdowns, `E` edits the raw JSON of a package or one version, `b` runs build stages over the marked entries, `C` edits the configuration file, `T` manages API [tokens](usage.md#token), `L` queries the audit log, `Q` opens the refusal queue, `i` the host inventory, `G` the integrations, and `?` lists every key.
Forms accept bracketed paste.

## Web UI and dashboard

[`bodega serve`](usage.md#bodega-serve) serves a single-page web UI at `/`, the same listener and port as the package routes.
A visitor who has not signed in sees packages, status, metrics and advisories.
Signing in, with a pasted [token](usage.md#token) or through an OIDC provider, starts a cookie session that reaches what its token would: an `admin` token adds the Hosts view, the hosts each version was captured on and runs on, and the refusal queue.
The page changes no package state; creating, editing, hiding, freezing and queue decisions stay in the CLI, the TUI and the REST API.

![The web dashboard signed in with an admin token: the type tree on the left; package, version, frozen and hidden counts above a packages-by-type bar chart; then the Vulnerabilities and Captures tables](images/web-dashboard-light.png)

- **Dashboard:** package, version, storage, frozen, hidden, dependency and orphan counts, and packages by type.
- **Browser:** the type tree with a filter, apt grouped by release, per-type metrics, and a detail view per entry with permalinks of the form `#type/name/version`.
- **Advisories and captures:** the fleet's worst OSV advisories, each flagged version's advisory table, and a page per host whose import put versions in the catalog.
- **Hosts:** for an `admin` session, every mapped host's latest inventory report, the hosts running each version, and how many run a version each advisory flags.
- **Copy buttons:** the client line for each entry's type and its package JSON.
- **Theme:** light, dark, or following the system.
- **Version:** the running server's version, linked to its release notes when it is a release tag.

## REST API

The server exposes a mutation API at `/api/v1/`:

- `GET /api/v1/packages` - List all entries
- `GET /api/v1/packages/{type}` - List by type
- `GET /api/v1/packages/{type}/{name}` - Single entry
- `POST /api/v1/packages/{type}` - Create entry
- `DELETE /api/v1/packages/{type}/{name}` - Delete entry
- `GET /api/v1/status` - Health, entry counts, and the apt client state (signing, served suites, public URL, rendered sources)
- `GET /api/v1/config` - Non-sensitive configuration

Frozen entries cannot be deleted through the API.

## Deployment

Bodega is a single static binary, and the server runs on Linux or FreeBSD.
Linux has a systemd unit, [`bodega.service`](bodega.service), and FreeBSD an rc.d script, [`bodega.rc`](bodega.rc), which supervises the server with `daemon(8)`.
Both ship in every release archive.
A typical deployment on S3:

1. An infrastructure-as-code tool creates a host with an IAM role.
   [`bodega init --print-policy`](usage.md#bodega-init) prints the two policies that role and the setup principal need, runtime and setup, rather than broad S3 read/write.
2. [`bodega init`](usage.md#bodega-init) creates the bucket with encryption, versioning, lifecycle rules and public access blocked, and [`bodega init check`](usage.md#bodega-init), run under the service's credentials, asks the bucket whether they hold the runtime policy.
3. The bootstrap script installs the binary, writes `/etc/bodega/config.json`, and enables the service running [`bodega serve --addr :8080`](usage.md#bodega-serve).
4. Other hosts configure their package managers to point at bodega.
   [`bodega doctor --configure <systems> --apply`](usage.md#bodega-doctor) configures every system the server plans for on a host that has the binary (`--write-apt-sources` and `--write-pkg-repo` are aliases for apt and FreeBSD pkg), and the script `/client/setup.sh` serves does the same with `--apply` on a host without it.

A deployment on the local backend skips the first two steps.

The binary runs on the build host.
The server runs on the same host or a dedicated package server.
There is no separate worker process.

SIGHUP-based reload is supported via a PID file: send `SIGHUP` to the running process to reload the manifests, the apt signing key and the CIDR access lists without losing in-flight requests.
It does not re-read `config.json`; nothing else in that file is reloadable, and a change to one still takes a restart.
