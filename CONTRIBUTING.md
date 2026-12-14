# Contributing

Bodega is a package repository that other machines trust to hand them software.
Every change is a security change, so the gate is not a formality and the review reads the diff against what it lets through.
[Threat model](docs/threat-model.md) says what bodega verifies and where that stops; a change that moves either line updates it in the same pull request.

## Building

The build needs Go at the version `go.mod` names and nothing else:

```bash
make build      # ./dist/bodega for this host
make cross      # linux/amd64, linux/arm64, freebsd/amd64 and freebsd/arm64
```

`make install` puts the binary on `PATH`; `make uninstall` takes it off again.

Release archives come from GoReleaser at tag time, not from the Makefile: `.goreleaser.yaml` builds `tar.gz` archives for `linux`, `darwin` and `freebsd` on `amd64` and `arm64`, with the same ldflags `make build` stamps, and the `.deb` and `.rpm` packages for Linux.
`goreleaser release --snapshot --clean --skip=sign` reproduces them in `dist/` without a tag; the signing stage signs keyless through GitHub's OIDC issuer and only completes in CI.

## The gate

`make check` is what CI blocks on, and the one command to run before opening a pull request:

```bash
make check
```

It runs a leg per CI job, cheapest first, so a gofmt slip costs two seconds rather than a full race test:

| Leg           | What it runs                                                                              |
| ------------- | ----------------------------------------------------------------------------------------- |
| `ci-drift`    | asserts the CI job list, the leg each job maps to, and `ci.yml` still agree               |
| `pin-check`   | fails on a workflow `uses:` not pinned to a full commit SHA with a `# vX.Y.Z` comment     |
| `fmt-check`   | fails on gofmt or goimports drift                                                         |
| `tidy-check`  | fails on `go.mod` or `go.sum` drift, restoring both either way                            |
| `harness`     | shellcheck and shfmt over the e2e suites, then their own tests                            |
| `vet`         | `go vet`                                                                                  |
| `build`       | compiles every package                                                                    |
| `lint`        | golangci-lint                                                                             |
| `test`        | `go test -race -count=1` over every package but `internal/server`, then the `site` module |
| `test-server` | `go test -race -count=1` over `internal/server`                                           |

Run a leg on its own with `make test`, `make test-server`, `make lint`, `make vet`, `make fmt`, or `make tidy`.

**Two gate jobs have no leg: `test-freebsd` and `reproducible`.** `test-freebsd` runs `go test ./...` on a FreeBSD 15.1 kernel in a VM, which no workstation or Linux runner can boot.
`reproducible` runs the full GoReleaser pipeline twice, which needs the pinned `goreleaser` and `syft` that `make depend` does not install, and takes minutes `make check` should not spend on every edit.
So `make check` passing says nothing about either.
The Makefile lists both in `CI_ONLY_GATE_JOBS`, and `make ci-drift` accepts them in the gate without a leg on that basis alone.

A failure in either fails `gate`, the one check branch protection requires, so it holds the merge; `gate` runs under `if: always()` and passes only when every job it names succeeded, because GitHub counts a skipped required check as passing.
Reproduce a `test-freebsd` failure on a FreeBSD host as an unprivileged user with `TMPDIR` set to a directory that user's own group owns, the way the job runs it.

**The gate's tools are pinned, so a package manager upgrade does not change its result.** The Makefile runs `shfmt`, `goimports` and `golangci-lint` with `go run` at the versions in `SHFMT_VERSION`, `GOIMPORTS_VERSION` and `GOLANGCI_VERSION`, on your workstation and in CI alike, so none of them needs installing.
`shellcheck` is not a Go program: `scripts/shellcheck.sh` downloads the release it names into `.tools/` on first use, refuses an archive whose SHA-256 differs from the one it records, and runs that copy from then on.
The first `make lint` builds `golangci-lint` and takes about a minute; later runs use Go's build cache.

Upstream publishes `shellcheck` for macOS and Linux on `x86_64` and `aarch64`, and `make harness` fails with a message naming the platform anywhere else.

## End-to-end tests

`make check` is unit tests and linters.
`test/e2e/` is the other half: it ships a build to four hosts, a Linux pair and a FreeBSD pair, and drives `apt-get`, `pip`, `helm`, `npm`, `cargo`, `go`, `git`, `curl`, `pkg`, and `make fetch` against a running server, then writes a findings file.
The FreeBSD server guest is the only place the storage layer's extattr and ACL calls run on both ZFS and UFS with ACLs, as root and unprivileged; the `test-freebsd` CI job runs them once, unprivileged, on whatever filesystem its VM image carries.

It needs four scratch guests and several minutes, so it runs by hand rather than in CI:

```bash
make e2e
```

[`test/e2e/README.md`](test/e2e/README.md) covers the host requirements, what the run measures, and how to read the result.
The guests are named in an uncommitted `test/e2e/hosts.env`; copy `test/e2e/hosts.env.example` to create it.
The suites are destructive by design, so name nothing you care about.

## Pull requests

Keep the subject terse and let the diff carry the rest.
A commit body earns its place when it answers something the diff cannot show: the alternative that lost, the constraint that forced this design, a failure that arrives with no error, or the commit it corrects.

Keep each prose paragraph focused on one topic, and move long table explanations into named sections.
Use one sentence per source line; a rendered paragraph still needs a blank line to end it.
The site tests reject prose paragraphs and table cells over 180 words, excluding code examples.

Examples in documentation and help text use fictional names.
A real package, company, or host appears only when something on the wire has to resolve to it: registry hosts, tool names, and actual `go.mod` dependencies.
`cmd/bodega/example_names_test.go` enforces that, and also resolves every relative link in the Markdown, because nothing else does.

## License

bodega is licensed under the terms in [`LICENSE`](LICENSE), which cover every file in the repository unless a file says otherwise.
A contribution is licensed under those same terms, as [GitHub's terms of service](https://docs.github.com/en/site-policy/github-terms/github-terms-of-service#6-contributions-under-repository-license) provide for any repository carrying a license, and you keep the copyright in what you wrote.
There is no contributor license agreement and no sign-off to add.

## Reporting a bug or requesting a feature

Open an issue with the [bug report or feature request form](https://github.com/ravinald/bodega/issues/new/choose).
Both forms ask which area of bodega the issue is about: serving packages, the API, login, policy, stats, the TUI and so on.
The bug form also wants the output of `bodega --version`, because no bug gets triaged without it, and takes a package type and OS where they apply.

Filing from the command line skips the form, so write the body with the form's headings in the same order.
A bug report:

```bash
gh issue create --label bug --title "apt: InRelease served stale after a mirror sync" --body "$(cat <<'EOF'
### bodega version
bodega v0.4.0 (commit 1a2b3c4, built 2026-12-01T00:00:00Z)

### Area
Serving packages to a client

### Package type
apt

### OS
Ubuntu 26.04

### What happened
...

### What you expected
...

### Steps to reproduce
...

### Logs or doctor output
...
EOF
)"
```

A feature request takes `--label feature` and the headings `### Area`, `### Problem`, `### Proposed change`, `### Alternatives or workarounds` and `### Package type`.
`### Area` takes one of the form's options word for word, so a filed issue sorts the same way as one from the form.
Leave out an optional heading you have nothing for, and redact tokens, credentials and bucket names from anything you paste.

## Reporting a vulnerability

Do not open an issue.
Report it privately through [GitHub's vulnerability reporting](https://github.com/ravinald/bodega/security/advisories/new), or by email; [`SECURITY.md`](SECURITY.md) has the address and the response commitment.
