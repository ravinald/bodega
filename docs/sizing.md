# Sizing a bodega host

Almost all of the memory a bodega server uses goes to one structure: the apt pool index, which holds one entry for every paragraph of every Packages file bodega mirrors.
How much RAM a host needs follows from how many paragraphs that is, so a server mirroring one Ubuntu release needs a fraction of what a server mirroring four distributions and a handful of vendor repos needs.
This page says when that memory is spent, how much per paragraph, and how to set the limit bodega holds itself to.

A server that serves no mirrored apt codenames (no [`apt_upstreams`](usage.md#configuration)) builds no pool index and runs comfortably in 512 MB.

## When memory is used

The pool index, one per apt archive, is built when bodega starts, once its first read of the mirrored upstreams for the `dists/` rewrite has finished, and rebuilt once [`metadata_ttl`](usage.md#configuration) (default `1h`) has passed.
The startup build waits for that read because both parse the same `Packages` files, so the cold peak below is one of them at a time.
A server that hides a mirrored version peaks higher during that read than during the build; see [Hiding a mirrored version](#hiding-a-mirrored-version).
Everything else bodega keeps in memory (manifests, the policy, the served `dists/` documents) is small beside it.

### Cold build

The first build fetches the Release and every Packages file of each mirrored codename, for each architecture in [`apt_architectures`](usage.md#configuration) (default `amd64` and `arm64`).
Each Packages file is decompressed and parsed as it streams, so no whole file is held in memory; what the build keeps is a few fields per paragraph: the source package, the version, the size, the SHA256 and the codename.
The startup build reads one archive after another, and a pool request that arrives during its own archive's cold build waits for it.
Two archives build at once only when a request reaches an archive before the startup build does; the cold peak is then the two archives' together, which is one base (about 100 MB) more than the formula below gives for all their paragraphs.

### Hourly rebuild

A rebuild reads each codename's Release again.
A Packages file whose SHA256 in that Release is the one the last build parsed is not fetched or parsed again: the rebuild keeps the paragraphs it already holds, shared with the index it replaces.
A Packages file that changed is fetched and parsed as on the cold build.

The index being replaced keeps answering pool requests while the rebuild runs, and the rebuild swaps in when it completes.
So the old index and the parts of the new one that changed are live at once, and a rebuild after an archive republished every Packages file (a point release, or a mirror catching up after an outage) is the largest peak the server reaches.

### Idle

Between builds the server holds the index and what the Go runtime has not yet returned to the operating system.
Resident memory a few minutes after a build swings with the collector's timing: two of the measured servers with near-equal indexes sat at 1.55 GB and 1.09 GB.
Size from the peaks, not from idle RSS.

## Measured figures

These figures were measured on December 1, 2026, on bodega commit `f1d08384`, on a 16-core, 32 GB Linux host, with one cold bodega per case and the default [`apt_architectures`](usage.md#configuration).
Peaks are the process's `VmHWM`.
The rebuild column is the hourly rebuild as it usually runs: no Packages file had changed since the cold build, so the rebuild kept every paragraph it held.
Build times include fetching every Packages file from its upstream, and vary by 10% or more from run to run with the mirrors.

| Case                                                               | Suites | Packages files | Paragraphs | Cold build | Cold peak | Rebuild peak | Cold peak under a limit     |
| ------------------------------------------------------------------ | ------ | -------------- | ---------- | ---------- | --------- | ------------ | --------------------------- |
| One Ubuntu release (noble, 3 pockets)                              | 3      | 24             | 122,384    | 37 s       | 292 MB    | 214 MB       | 274 MB at 234 MiB, 44 s     |
| Three Ubuntu releases (jammy, noble, resolute, 4 pockets each)     | 12     | 128            | 508,611    | 146 s      | 923 MB    | 641 MB       | 733 MB at 681 MiB, 156 s    |
| The above plus Debian bookworm and trixie                          | 18     | 272            | 860,782    | 227 s      | 1,427 MB  | 833 MB       | 1,110 MB at 1047 MiB, 212 s |
| The above plus focal, bullseye, Linux Mint and Raspberry Pi OS     | 31     | 418            | 1,194,253  | 308 s      | 1,970 MB  | 1,198 MB     | 1,379 MB at 1327 MiB, 273 s |
| The above plus Tailscale, Docker, ondrej/php, PowerDNS, NodeSource | 47     | 483            | 1,216,216  | 313 s      | 1,960 MB  | 1,160 MB     | 1,385 MB at 1333 MiB, 318 s |

A rebuild after every Packages file changed was last measured on November 25, 2026, on commit `bc559a30`, which re-read every file on every rebuild: 488 MB, 1,626 MB, 2,526 MB, 3,291 MB and 3,417 MB for the five cases.
A rebuild holds the index it replaces until the new one is complete, so those figures remain the upper bound, and the worked sizes below use them.

Two patterns in those rows change how a host is sized:

- **Vendor repos are cheap.** The last row adds 16 suites over the one before it, and only 21,963 paragraphs.
  An Ubuntu or Debian suite carries about 40,000 paragraphs at two architectures; a vendor repo carries hundreds to a few thousand.
- **A limit near the live set trades CPU for memory.** The last row's cold peak fell 29% under a 1333 MiB limit, with a build time inside the run-to-run variation.
  A limit well below the live set does not save memory: the collector runs nearly back to back and the server spends its CPU there.

## Sizing formula

The peak is a base, plus a cost per indexed paragraph, plus headroom for the collector and for what the Go limit does not count:

```text
cold peak     ~ 100 MB + 1.6 KB x paragraphs
rebuild peak  ~ 120 MB + 0.9 KB x paragraphs     (no Packages file changed)
rebuild peak <= 170 MB + 2.7 KB x paragraphs     (every Packages file changed)
host RAM     >= rebuild peak / 0.85              (the default memory_limit of 85%)
```

The first two lines fit every row of the table within 10%, and the third fits the November 25 rebuilds within 10%.
The 15% the default limit leaves is the headroom: thread stacks and other memory outside the Go heap, and the room that keeps a peak from meeting the kernel's out-of-memory killer before the collector has caught up.

To count paragraphs for a planned server, take about 40,000 per Ubuntu or Debian suite (each pocket, such as `noble-updates`, is a suite) at the default two architectures, and a few thousand per vendor repo.
A running server reports the exact count in the `WARN` it logs when the live heap after a build passes 90% of the limit.

## Worked sizes

The following sizes use the rebuild bound, so they hold through a rebuild after every Packages file changed:

| Server                                                    | Paragraphs | Rebuild bound | Host RAM |
| --------------------------------------------------------- | ---------- | ------------- | -------- |
| One Ubuntu release, release, updates and security pockets | 122,269    | 488 MB        | 1 GB     |
| Three Ubuntu releases, four pockets each                  | 507,806    | 1,626 MB      | 2 GB     |
| Four distributions, 47 suites, with vendor repos          | 1,215,114  | 3,417 MB      | 4 GB     |

The 4 GB figure leaves about 230 MB between the measured rebuild peak and an 85% limit (3,651 MB), which is why the limit exists: a rebuild that reaches it slows down rather than restarting the server.
Give that server 6 GB when the host also runs other services.
Adding an architecture to [`apt_architectures`](usage.md#configuration) adds its paragraphs to every suite that publishes it, so recount before sizing.

## Hiding a mirrored version

A server that hides a version of a mirrored apt package rewrites and re-signs that codename's group at startup, and that first rewrite raises the cold peak above the figures above.
The startup build waits for the rewrite, so the peak is the rewrite's own.

These figures were measured on December 12, 2026, on bodega commit `e256db2`, on a 16-core, 32 GB Linux host, with the default [`apt_architectures`](usage.md#configuration) and one hidden version (`hello 2.10-3build1` in noble).
The no-hide column also counts runs on `2943de1` and `a977f49`, which differ from it only in when the pool index is built.
Each figure averages two or more cold runs, and the peak is the process's `VmHWM` once the rewrite has published and one `.deb` has been served.
The last column is the same server on `a977f49`, which started the build alongside the rewrite.
The paragraph counts are lower than in the table above, because these runs took every suite from `archive.ubuntu.com` and `security.ubuntu.com`, which serve no arm64 Packages files, so only amd64 was indexed.

| Case                                  | Paragraphs | No hide | Hide     | Hide, build alongside the rewrite |
| ------------------------------------- | ---------- | ------- | -------- | --------------------------------- |
| One Ubuntu release (noble, 3 pockets) | 104,008    | 291 MB  | 1,296 MB | 1,340 MB                          |
| Three Ubuntu releases, 4 pockets each | 366,142    | 974 MB  | 4,074 MB | 4,363 MB                          |

The rewrite multiplies the cold peak by about four on that commit.
[#482](https://github.com/ravinald/bodega/pull/482) cut it to 790 MB for the one-release case and 1,891 MB for the three-release case, against 286 MB and 956 MB with none.
Since [#469](https://github.com/ravinald/bodega/issues/469) the rewrite is written to files under [`spool_dir`](usage.md#spool_dir) as it is filtered and served from them, so a hide no longer holds its group in memory.

These figures were measured on December 30, 2026, on a 4-core, 8 GB Linux host shared with other work, with the same upstreams, architectures and hidden version as above, two cold runs per figure, alternating `5b999cb` (before) with the change (after).
The peak is `VmHWM` once the pool index is ready and one `.deb` has been served; steady state is resident memory and live heap 150 seconds later.

| Case                                  | Commit         | Cold peak | Steady RSS | Live heap | Spool files |
| ------------------------------------- | -------------- | --------- | ---------- | --------- | ----------- |
| One Ubuntu release (noble, 3 pockets) | before, hide   | 777 MB    | 695 MB     | 360 MB    | 0           |
| One Ubuntu release (noble, 3 pockets) | after, hide    | 346 MB    | 286 MB     | 118 MB    | 242 MB      |
| One Ubuntu release (noble, 3 pockets) | after, no hide | 320 MB    | 314 MB     | 104 MB    | 0           |
| Three Ubuntu releases, 4 pockets each | before, hide   | 1,916 MB  | 1,108 MB   | 720 MB    | 0           |
| Three Ubuntu releases, 4 pockets each | after, hide    | 1,354 MB  | 734 MB     | 477 MB    | 243 MB      |
| Three Ubuntu releases, 4 pockets each | after, no hide | 1,112 MB  | 1,034 MB   | 408 MB    | 0           |

The live heap with a hide is now at most 17% above the no-hide figure, against 76% to 246% above it before, and the rewritten group moved to the spool volume: 242 MB for noble's three pockets, the only group the hide reaches in either case.
The cold peak still sits above no hide, by 26 MB for one release and 242 MB for three.
Steady RSS swings with the collector's timing, as [Idle](#idle) says, so read it alongside the live heap.

The spool column is the settled size, and it is also the peak on the first rebuild after a start: groups the hide does not reach are counted without being written.
A rebuild that refilters the hidden group, after a hide change or a new upstream `Packages`, holds the old and new files together for a few minutes, up to twice the settled size (about 490 MB in both cases here).
Size a server that hides a mirrored version from the no-hide figures and the formula above plus that difference, and size its `spool_dir` volume for twice the rewrite as well as for proxy fetches.

## Memory limit

bodega sets a Go memory limit for itself at startup, from the [`memory_limit`](usage.md#configuration) key:

- **Unset** is `85%`.
- **A percentage** from `1%` to `100%` is of the `memory.max` of bodega's own cgroup v2 group when that holds a number, as it does under a systemd `MemoryMax=` or a container memory limit, and of `MemTotal` in `/proc/meminfo` otherwise.
  Where neither is readable, a percentage sets no limit.
- **A size** in IEC units, such as `"1536MiB"` or `"3GiB"`, is used as written.
- **`"off"`** sets no limit.

Any other value, including `0`, an SI unit such as `"4GB"`, and `"101%"`, stops the config from loading with an error naming `memory_limit`.

### Setting it

Set the key in `config.json`:

```json
{
  "memory_limit": "3GiB"
}
```

`$BODEGA_MEMORY_LIMIT` overrides the key for one process, which suits a systemd drop-in:

```ini
# /etc/systemd/system/bodega.service.d/memory.conf
[Service]
Environment=BODEGA_MEMORY_LIMIT=80%
```

### Overriding it with GOMEMLIMIT

`GOMEMLIMIT` in the environment is read by the Go runtime before bodega starts, and bodega leaves that limit in force.
If `memory_limit` or `$BODEGA_MEMORY_LIMIT` is set as well, bodega logs one `WARN` naming it as ignored.
Remove the `GOMEMLIMIT` drop-in to hand the limit back to `memory_limit`.

### Checking it

The startup banner names the limit in force:

```text
bodega listening on https://[::]:443
  memory limit 3404390400 bytes (source cgroup, 85% of 4005165056 bytes)
```

The source is `config` for a size, `env` for `GOMEMLIMIT`, `cgroup` or `physical` for a percentage of `memory.max` or `MemTotal`, and `none` for no limit.
The same line is logged at `INFO`, and `GET /api/v1/status` carries it as `memory` (`limit_bytes`, `source`, `basis_bytes`) for a caller inside [`admin_permit_cidr`](usage.md#bodega-acl).

After each pool index build bodega collects once and compares the live heap with the limit.
Past 90% it logs a `WARN` naming `memory_limit`, the limit, the live heap and the paragraph count: the limit sits below what the index needs, and the fix is a larger `memory_limit` or a larger host, not a smaller [`metadata_ttl`](usage.md#configuration).

## The OSV sync

[`bodega policy osv sync`](usage.md#bodega-policy-osv), which [`bodega-osv-sync.service`](bodega-osv-sync.service) runs daily before [`bodega policy osv rescan`](usage.md#bodega-policy-osv), is a process of its own.
[`memory_limit`](usage.md#configuration) does not cover it, and its peak lands on the host beside whatever the server holds.

The sync distills one export at a time and writes each index a package at a time, so its peak is the largest export's distilled index and the collector's headroom over it.
The aggregate `Ubuntu` export, which every Ubuntu release in the apt set is read out of, is the largest by far.

These figures were measured on December 10, 2026, against that day's exports, on a 4-core, 8 GB Linux host, with the apt set resolving to one Ubuntu release (noble).
Peaks are the process's maximum resident set size.

| Run                                        | Peak    | Time  |
| ------------------------------------------ | ------- | ----- |
| `sync` with no arguments, every ecosystem  | 669 MiB | 127 s |
| `sync apt`, one Ubuntu release             | 648 MiB | 93 s  |
| `sync npm`                                 | 362 MiB | 9 s   |
| `sync pypi`                                | 108 MiB | 14 s  |
| `rescan` over six pypi versions and no apt | 96 MiB  | 0.4 s |

The default `memory_limit` of 85% leaves about 300 MB of a 2 GB host outside the server's limit, which a sync that fetches apt does not fit in.
On a host that small, lower `memory_limit` by the sync's peak.

## Not yet measured

- A rebuild with this release's streaming parse and Packages reuse.
  The rebuild figures in this page are from the earlier commit and bound it from above.
- A rebuild under a memory limit.
  The capped runs measured the cold build only.
- Servers whose [`apt_architectures`](usage.md#configuration) names more than two architectures.
- An OSV sync whose apt set names more than one release, or a Debian release.
- The rewrite for a hidden mirrored version under a memory limit, with more than one hidden version, or with Debian or vendor repos mirrored.
