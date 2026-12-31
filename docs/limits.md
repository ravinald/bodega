# Operating limits

This page lists what bodega does not do, or does only under a condition, so you can decide whether it fits before you put a fleet behind it.
Each limit names the workaround, and links to the page that covers it in full.

The Package support page on the project website lists what each package type supports and how its latest real-client tests went.

## Workflows by package type

All fifteen types serve their native clients through the proxy.
Two ways of getting a new package into bodega cover fewer of them:

| Workflow                          | Types                                                                                        | What to do for the rest                                                                      |
| --------------------------------- | -------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| Fetch a name nobody has cataloged | Every type; pypi only with its mode set; git, binary and helm only under an `open` namespace | Catalog it first; see [Python and Helm](#python-and-helm)                                    |
| Upload with the native client     | npm, pypi, maven, and oci, which takes Helm charts as well                                   | Add a manifest entry and run the [build pipeline](usage.md#pipeline), where the type has one |

[Publishing](usage.md#publishing) has the routes and the clients.
OCI push is off until [`oci_local_registry`](usage.md#oci-push) is set.
The Package support page's Hosted column says `no` for oci because it scores packages bodega builds itself, not images pushed to it.

## Python and Helm

By default bodega never fetches an uncataloged pypi distribution or Helm chart, whatever [`proxy_cache_enabled`](usage.md#configuration) says.
`pip install` needs its whole dependency closure in the catalog, and each new chart version needs its own entry.
[Proxy/Cache](usage.md#proxycache) explains why.

For pypi, turn `proxy_cache_enabled` on and set its admission mode: [`bodega policy mode set pypi open`](usage.md#bodega-policy-mode) proxies every uncataloged distribution through the per-version gates, and `listed` proxies each one an allow-list rule names.

For Helm, name the chart repository in [`helm_upstreams`](usage.md#helm_upstreams) with `mode` set to `open`: bodega serves every chart that repository's index lists.
A repository in `catalog` mode, the default, and `/helm/charts/` still need an entry for each chart.

To build the catalog from what clients request, use [`bodega discover generate-manifests`](usage.md#bodega-discover) and [`bodega pkg import`](usage.md#bodega-pkg-import).
Expect to repeat the round for each level of dependencies: `pip install requests` took three.

## One operator

An [override](usage.md#bodega-override) of a blocked version needs two people, with one exception.
[`override_quorum`](usage.md#bodega-override) cannot go below 2, and an approval does not count when the requester minted the approver's [token](usage.md#token).
If one person mints every token, no two-person override can be approved.

The exception is [`override_single_operator`](usage.md#bodega-override).
With `age` listed, the one operator approves an `age` row in [`bodega queue`](usage.md#bodega-queue) and the version is released at once, with a reason, an expiry and a `single_operator` mark on every record of it.
It covers `age` and nothing else.
The `osv`, `upstream_provenance`, `name_similarity` and integration refusals cannot be released alone, so with one operator set `age` to `block` and keep those checks on `warn` unless a second person can approve.
[`bodega doctor`](usage.md#bodega-doctor) warns while the key is set; remove it once a second person holds `approve`.
[Rolling out enforcement](usage.md#rolling-out-enforcement) covers the order.

## Alerting

A [`notify`](usage.md#bodega-queue) block sends a signed webhook when a queue row opens or reopens and when an override is requested or applied.
Without it, bodega sends nothing, and the operator finds out by looking.

The webhook does not cover everything:

- A check in `warn` mode refuses nothing and opens no queue row, so it sends no event; read it in [`bodega policy report`](usage.md#bodega-policy-report).
- Deliveries wait in memory, so a restart loses those not yet sent, and an event the receiver refuses with a 4xx, or still failing after five attempts, is dropped. Each drop writes a `notify` audit event, and the queue still holds the row.
- There is no email; bridge the webhook to mail on the receiving side.

Poll [`bodega queue list`](usage.md#bodega-queue) and [`bodega policy report`](usage.md#bodega-policy-report) from your monitoring for what the webhook does not send.
Sending the audit trail to `syslog` or `jsonl` lets a log pipeline alert on it, but the policy report then has no table to read and exits with an error; see [Choosing a sink](usage.md#choosing-a-sink).

## Slow disks

bodega keeps its policy, profiles, [tokens](usage.md#token) and, by default, its audit trail in one SQLite database, and every commit waits for the disk.
On spinning disks, or on storage shared with other busy machines, two things follow.

**Writes can fail.** A command waits up to 30 seconds for another process to release the database, then exits 1 with `database is locked`.
The write that met the lock was not made, so run the command again.
A script that adds many entries needs to check each exit code.
The server waits up to 10 seconds to record an audit event, and logs one it lost at error level.

**Audit queries can take minutes.** [`bodega audit events`](usage.md#bodega-audit-events) with `--client` alone reads every event that client has.
On a database of about 1 million events (678 MB), reading one client's events meant reading 550 MB.
That took 5 seconds from an idle disk array and more than 5 minutes from the same array under load, measured in December 2026.
Add `--type`: an index covers the two together, so the query reads only the events that match both.

Put the database on an SSD or local NVMe.
[Choosing a sink](usage.md#choosing-a-sink) has the measured rates, and when to move the audit trail to `postgres`.
Policy, profiles and tokens stay in SQLite with every sink.

## Memory for hidden apt versions

Hiding one version of a mirrored apt package makes bodega rewrite that release's index at startup, which takes two to three times the memory of a normal start.
That was about 0.8 GB for one Ubuntu release and 1.9 GB for three, as reported on [#469](https://github.com/ravinald/bodega/issues/469).

Size the host for it before you need it, because a [quarantine](quarantine/README.md) hides a version.
[Hiding a mirrored version](sizing.md#hiding-a-mirrored-version) has the details, and the same issue tracks reducing it further.

## Client setup beside vendor archives

When several archives mirror the host's codename, for example `noble` for both Docker and Ubuntu, the client setup script picks the archive named after `ID` in the host's `/etc/os-release`, and otherwise the default archive.
It cannot choose when neither of those mirrors the codename, for example when Ubuntu's `noble` is in an [`apt_archives`](usage.md#apt_archives) entry called `mirror`.
[The plan](usage.md#client-plan) then refuses apt and lists the spellings that would work; pass the distribution's with `--codename`, here `mirror/noble`.
See [One codename in two archives](usage.md#one-codename-in-two-archives).

## Known inaccuracies

Two reports can mislead:

- **Affected hosts:** the Captures number beside an advisory on the web dashboard counts hosts recorded when a version was cataloged, not hosts that have it installed.
  Use [`bodega inventory by-package`](usage.md#bodega-inventory) during an incident ([#473](https://github.com/ravinald/bodega/issues/473)).
- **Similar names:** the [name similarity check](usage.md#bodega-policy-similarity) flags some short, legitimate npm names, such as `bun` and `moo`.
  Keep it in `warn`, or add an exact allow-list rule for each name you trust.
  Run [`bodega policy mode set npm open`](usage.md#bodega-policy-mode) before the first rule, because a type with a rule and no mode set admits only what its rules match ([#468](https://github.com/ravinald/bodega/issues/468)).

## High availability

bodega runs as one server and has no failover or replication.
Several servers can share a `postgres` audit trail, but each keeps its own policy, profiles and [tokens](usage.md#token).
Plan for a maintenance window when you upgrade, and keep a tested backup; the [runbook](runbook.md) covers both.

## Support

bodega is pre-1.0, so commands, the manifest schema and the config format still change between versions.
Only the latest release gets fixes, except for critical vulnerabilities.
[Supported versions](../SECURITY.md#supported-versions) has the policy.
