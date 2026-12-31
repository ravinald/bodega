// Package server implements the bodega HTTP package server.
//
// The server proxies stored package artifacts to standard package manager
// clients (apt, pip) and exposes a REST API for manifest inspection. Which
// backend holds the bytes is the manifest entry's business, not the handler's.
package server

import (
	"github.com/klauspost/compress/gzhttp"

	"cmp"
	"context"
	cryptoRand "crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ravinald/bodega/internal/admit"
	"github.com/ravinald/bodega/internal/aptsources"
	"github.com/ravinald/bodega/internal/attest"
	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/builder"
	"github.com/ravinald/bodega/internal/clientconf"
	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/distinfo"
	"github.com/ravinald/bodega/internal/idp"
	"github.com/ravinald/bodega/internal/inventory"
	"github.com/ravinald/bodega/internal/inventory/reconcile"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/notify"
	"github.com/ravinald/bodega/internal/policy"
	"github.com/ravinald/bodega/internal/storage"
)

// contentTypes maps file extensions to MIME types for proxied responses.
var contentTypes = map[string]string{
	".deb":    "application/vnd.debian.binary-package",
	".whl":    "application/zip",
	".bundle": "application/octet-stream",
	".gz":     "application/gzip",
	".bz2":    "application/x-bzip2",
	".xz":     "application/x-xz",
	".asc":    "text/plain; charset=utf-8",
	".html":   "text/html; charset=utf-8",
	".json":   "application/json",
	".txt":    "text/plain; charset=utf-8",
	".zip":    "application/zip",
	".tgz":    "application/gzip",
	".yaml":   "text/yaml; charset=utf-8",
	".yml":    "text/yaml; charset=utf-8",
	".mod":    "text/plain; charset=utf-8",
	".info":   "application/json",
}

// Server is the bodega HTTP package server.
type Server struct {
	// ociBearers are the bearers the OCI token endpoint minted.
	ociBearers ociBearerStore
	cfg        *config.Config
	store      *manifest.Store
	stores     storage.Resolver
	mux        *http.ServeMux
	// routePatterns is every pattern registerRoutes put on the mux, in
	// registration order. Read by the OpenAPI conformance test.
	routePatterns []string
	addr          string
	logger        *slog.Logger
	cache         CacheConfig
	auditDB       *audit.DB
	// auditQueue writes the cache and serve_fetch rows off the response
	// path. newServer sets it whenever it opens auditDB.
	auditQueue *auditQueue
	// stats holds the storage measurement and the per-window reports the
	// /api/v1/stats route serves from.
	stats  statsState
	policy *policy.Checker
	// indexFilter decides which versions a proxied index withholds; nil with
	// no audit database, which holds its switch. publishTimes caches the
	// upstream publish times it decides by.
	indexFilter  *policy.IndexFilter
	publishTimes publishTimes
	// osvAPIEndpoint replaces api.osv.dev for the npm audit route's fallback
	// queries; only a test sets it.
	osvAPIEndpoint string
	discoverMode   string             // "" or "observe" — see internal/server/discovery.go
	discovery      *DiscoveryRecorder // nil when discover_mode == "" or auditDB == nil
	denyNets       []*net.IPNet
	adminNets      []*net.IPNet // CIDRs allowed to reach the admin surface (admin_permit_cidr)
	adminErr       error        // set when admin_permit_cidr parses to nothing; Start refuses on it
	auditErr       error        // set when the configured audit sink will not record; Start refuses on it
	pepperErr      error        // set when the pepper in force is unreadable; Start refuses on it
	spool          *spoolLimiter
	spoolErr       error // set when spool_dir cannot be created or written; Start refuses on it
	// inventory runs the configured inventory sources; inventoryErr is set
	// when inventory_sources does not configure, and Start refuses on it.
	inventory    *inventory.Frame
	reconciler   *reconcile.Reconciler
	inventoryErr error
	// fills holds a proxied key from the moment its bytes reach the store
	// until its origin row does, so a hit arriving inside that window can
	// still name the fetch it is reading. See internal/server/proxy.go.
	fills cacheFills
	// staleRefreshes holds the cache keys whose stale copy is being refreshed
	// from upstream, so a second request for one serves the copy rather than
	// starting a second fetch. See claimStaleRefresh.
	staleRefreshes sync.Map

	// ociTokens holds the Bearer tokens the OCI registries issued, per
	// registry and scope, until each expires.
	ociTokens ociTokenCache

	// rpmPrimaries holds each repository tree's parsed primary until
	// repomd.xml names a new one. See rpmPrimary.
	rpmPrimaries rpmPrimaryCache
	// rpmServed is the repomd.xml each client holds, which its
	// repomd.xml.asc is signed over.
	rpmServed rpmServedRepomds
	// rpmVerified is the cached packages already hashed against primary.
	rpmVerified rpmVerifiedObjects
	// rpmProfileBuilds is each profile's filtered primary, filelists and
	// other per repository tree. See rpmProfileFiles.
	rpmProfileBuilds rpmProfileBuilds
	// mavenArtifacts names the Maven artifacts a version's own file was asked
	// for, which is what tells mavenMetadataGate a metadata path's artifact
	// reading is a real artifact. See mavenArtifactKnown.
	mavenArtifacts mavenArtifactSet
	// mavenOrigins is the maven_upstreams root each Maven file this process
	// fetched came from, so its companions are asked of the same one. See
	// mavenUpstreamOrder.
	mavenOrigins mavenOriginSet
	// trustedNets are the proxies whose forwarded headers are believed.
	// trustedNetsSet distinguishes "operator wrote an empty list" from
	// "operator wrote nothing": the first trusts no header from anyone, the
	// second takes the built-in loopback + RFC1918 default. Collapsing them
	// would silently restore header trust to a deployment that removed it.
	trustedNets    []*net.IPNet
	trustedNetsSet bool
	pepper         string     // pepper for token hash verification
	quiet          bool       // suppress stderr startup banner (slog output unaffected)
	mu             sync.Mutex // protects store mutations (CRUD API)

	// acl is the live answer for all three CIDR lists, resolved from the audit
	// database over the three fields above. Held behind an atomic pointer and
	// a TTL rather than rebuilt on the handler chain, because the chain is
	// built once at Start and an operator changing a list on a running server
	// has nothing to rebuild it. See internal/server/acl.go.
	acl   atomic.Pointer[aclSet]
	aclAt atomic.Int64 // UnixNano the cached set was resolved
	aclMu sync.Mutex   // serializes refreshes so a stale cache costs one query

	// identity is the live answer for the identity binding table, held the
	// same way and on the same TTL as acl. See internal/server/identity.go.
	identity   atomic.Pointer[identitySet]
	identityAt atomic.Int64
	identityMu sync.Mutex
	// profiles is the live answer for the profile binding table, held the same
	// way and on the same TTL as acl and identity. See
	// internal/server/profile.go.
	profiles   atomic.Pointer[profileSet]
	profilesAt atomic.Int64
	profileMu  sync.Mutex

	// aptSign is the signing key and the two served renderings of its public
	// half. nil when no key is installed, which is a supported configuration:
	// signed and unsigned coexist at the same URLs, and the signature is
	// metadata a client opts into checking.
	//
	// Atomic and swapped whole because SIGHUP re-reads the key while request
	// handlers are reading it. Whole matters as much as atomic: a keyring
	// route answering from the incoming key while InRelease still carried the
	// outgoing signature is a client being told the archive is forged.
	aptSign atomic.Pointer[aptSigning]

	// pkgSign is the key a generated FreeBSD pkg catalogue is signed with,
	// and the public half every archive carries as a member. nil when no key
	// is installed, which is a supported configuration: pkg's own
	// signature_type defaults to NONE.
	//
	// Held and swapped exactly as aptSign is, and for the same reason: SIGHUP
	// re-reads the key while request handlers are reading it. A mirrored
	// repository never reaches this — its archives carry FreeBSD's signature
	// and bodega adds none.
	pkgSign atomic.Pointer[pkgSigning]

	// attestSign is the key attestations are signed with and the public set
	// GET /api/v1/attestation/keys serves. nil when no key is installed.
	// Swapped whole on SIGHUP for the reason aptSign is.
	attestSign atomic.Pointer[attestSigning]
	// attestNoKeyWarned keeps the no-key WARN to one line per process.
	attestNoKeyWarned atomic.Bool
	// attest signs the envelope for each proxy pin; nil when the audit store
	// keeps no admissions table to re-read, which setupAttestation says once.
	attest *attest.Emitter
	// revet is the re-vet schedule and webhook; nil with no audit store.
	revet *revetState
	// oidc verifies the ID tokens POST /api/v1/auth/exchange trades for a
	// bodega token; nil when oidc_providers is empty. oidcClient is the HTTP
	// client discovery and key fetches use, nil for the default.
	oidc       *idp.Registry
	oidcClient *http.Client
	// signins counts refused web sign-ins per client address.
	signins signinLimiter
	// oidcFlows holds the browser sign-ins started and not yet completed.
	oidcFlows oidcFlowStore

	// freeBSDCat holds each generated repository's three root files, keyed by
	// ABI and repository. Building one reads every package object in the
	// repository to digest it, and a fleet's `pkg update` cron would
	// otherwise pay for that per host.
	freeBSDCat sync.Map
	// freeBSDBuild serializes rebuilds of one repository, so three root-file
	// requests from one `pkg update` produce one build rather than three.
	freeBSDBuild keyedMutex

	// ociMembers serializes the read-modify-write of one repository's oci
	// member records; see oci_verdict.go.
	ociMembers keyedMutex

	// aptSnap is the generated apt index. Held whole so Release and the
	// Packages bodies it digests are always served from one generation.
	aptSnap atomic.Pointer[aptSnapshot]
	// aptMirrorHolds is what aptSnapshot.mirrorUnavailable would hold while
	// no snapshot has been built: the 503 body per mirrored codename hosts may
	// hold a rewrite of, set by a failed rebuild and replaced by the first
	// snapshot published, which carries every hold its group rewrites did not
	// resolve into its own mirrorUnavailable.
	aptMirrorHolds atomic.Pointer[map[string]string]
	// aptMirrorPromised is the mirrored codenames the startup snapshot
	// promised bodega's key; see aptMirrorPromisedGroup.
	aptMirrorPromised atomic.Pointer[map[string]bool]
	// aptBannerWithheld is the mirrored codenames the last printed banner left
	// out, space-joined, or nil when it left none out; see
	// reprintAptSourcesBanner.
	aptBannerWithheld atomic.Pointer[string]
	// aptPoolHides is the mirrored apt hides the pool refuses, installed by
	// refreshAptPoolHides rather than with the snapshot: a hide is the control
	// an operator reaches for on a known-bad build, and the rebuild that drops
	// it from the index can take a minute and a half.
	aptPoolHides   atomic.Pointer[aptHidesByArchive]
	aptPoolHidesMu sync.Mutex
	// aptRebuild serializes rebuildAptSnapshot from its first read through
	// publication. A mirrored codename's recorded rewrite Date is read, then
	// upserted or cleared, across upstream I/O; two overlapping rebuilds would
	// each act on the other's stale read, and one could clear a Date the other
	// had just served and publish proxy state over it.
	aptRebuild sync.Mutex

	// distinfo is the ports tree's digest index, or nil when
	// distfiles_ports_tree is unset. Nil is what makes /distfiles/ answer
	// every request 404 rather than admit a file against nothing.
	distinfo *distinfo.Tree

	// gitTool is the resolved git toolchain the smart-HTTP path executes,
	// or nil when git-http-backend could not be found at startup. Nil is what
	// leaves POST /git/{namespace}/{path...} unregistered, so a clone fails
	// with a method the mux never answers rather than per-request inside a
	// handler that cannot work.
	gitTool *gitTool
	// gitClone serializes the first clone of each mirror, so concurrent first
	// requests for one repository produce one `git clone --mirror`.
	gitClone keyedMutex
	// gitMirrors lets a request stop waiting on a first mirror without
	// stopping the clone, and lets the requests behind it find the same one.
	gitMirrors gitMirrorJobs

	// aptPool caches the pool listing behind metadata_ttl. Every apt-touching
	// API write rebuilds the snapshot and the rebuild lists the whole pool, so
	// a burst of writes paid for a full listing each — multiplied by the
	// number of backends once the listing fans out.
	aptPool atomic.Pointer[aptPoolListing]
	// aptUpstreamIdx caches the upstream index documents a filtered codename
	// is generated from, behind metadata_ttl. Every profile write signals a
	// reload and a reload rebuilds the snapshot, so without it an operator
	// adding twenty entries would refetch the base's Packages twenty times
	// from an archive that republishes it daily.
	aptUpstreamIdx sync.Map
	// metaRelease holds the last good copy of each Ubuntu meta-release index,
	// so an upgrade window keeps working while changelogs.ubuntu.com does not.
	metaRelease metaReleaseCache
	// metaReleaseHosts is the release each Ubuntu host last reported, by
	// host key, so its index keeps its own release.
	metaReleaseHosts metaReleaseHosts
	// aptReleaseRecorded holds, per codename, the identity of the last
	// Release whose digests reached the audit database, so the readers
	// sharing one Release do not rewrite its rows on every read.
	aptReleaseRecorded sync.Map
	// aptReleaseSiblings holds, per codename, what the last Release recorded
	// for it publishes side by side: for each Packages digest, the digests of
	// the same index's other compressions. They list the same paragraphs, so
	// the age gate records a second one from the first rather than parsing it.
	aptReleaseSiblings sync.Map
	// aptReleaseFiles holds, per apt_upstreams key, every file the last
	// Release recorded for it digests, path by directory and lowercase SHA256, so a by-hash
	// fetch's audit row can name the index it delivered.
	aptReleaseFiles sync.Map

	// aptRoutes remembers which configured archive answered for each pool
	// path, because a pool request carries no codename to resolve it by.
	aptRoutes aptRouteCache
	// aptVendorKeys holds the vendor keys /apt/keys/ has verified.
	aptVendorKeys aptVendorKeys
	// aptMirror serializes concurrent misses for one mirrored object, so a
	// fleet running `apt install` at the same minute makes one upstream fetch
	// of a .deb rather than one per host.
	aptMirror keyedMutex
	// aptOSVUnchecked holds the releases the OSV gate has already logged as
	// unable to answer for a mirrored .deb, so a fleet's installs log the gap
	// once rather than once per artifact.
	aptOSVUnchecked sync.Map
	// aptPoolIdx maps each mirrored pool object to its Packages paragraph,
	// which is where the OSV gate reads the epoch the pool filename drops and
	// where a pool fetch learns the root, size and SHA256 it must have. It
	// holds one index per apt archive.
	aptPoolIdx aptPoolIndexes
	// aptServed holds the paragraphs of every listed Packages file a client
	// was served, so a pool index build that cannot read an index still knows
	// what apt was told to expect.
	aptServed aptServedIndexes
	// aptMeasured holds the SHA256 bodega read off each cached pool object,
	// against the store's identity for that object.
	aptMeasured aptMeasuredDigests

	// reloadSignals, when set, is a SIGHUP channel the caller registered
	// before New. Start otherwise registers its own.
	reloadSignals chan os.Signal

	// certs is the listener's certificate while Start serves TLS, and nil
	// otherwise. Start writes it and the reload goroutine reads it.
	certs atomic.Pointer[certReloader]
	// certPollEvery overrides certPollInterval when positive.
	certPollEvery time.Duration

	// memory is the Go memory limit serve applied before New, for the banner,
	// /api/v1/status and the pool index's check against its live heap.
	memory MemoryLimit
}

// MemoryLimit is the Go memory limit in force and where it came from. Source
// is config (a memory_limit size), env (GOMEMLIMIT, left as the runtime read
// it), cgroup or physical (a memory_limit percentage of BasisBytes, the
// cgroup's memory.max or MemTotal), or none. LimitBytes is 0 under none.
type MemoryLimit struct {
	LimitBytes int64  `json:"limit_bytes"`
	Source     string `json:"source"`
	BasisBytes int64  `json:"basis_bytes"`
}

// String is the limit as one line of the banner and the startup log.
func (m MemoryLimit) String() string {
	switch {
	case m.LimitBytes <= 0:
		return "no memory limit (source " + cmp.Or(m.Source, "none") + "); set memory_limit to bound the heap"
	case m.BasisBytes > 0:
		return fmt.Sprintf("memory limit %d bytes (source %s, %.0f%% of %d bytes)", m.LimitBytes, m.Source, 100*float64(m.LimitBytes)/float64(m.BasisBytes), m.BasisBytes)
	default:
		return fmt.Sprintf("memory limit %d bytes (source %s)", m.LimitBytes, m.Source)
	}
}

// memoryBanner is the startup banner's line for the memory limit.
func (s *Server) memoryBanner() string { return "  " + s.memory.String() + "\n" }

// SetMemoryLimit records the limit serve applied, for reporting. It does not
// apply one: that is debug.SetMemoryLimit's, before New.
func (s *Server) SetMemoryLimit(m MemoryLimit) { s.memory = m }

// SetReloadSignals hands Start a channel already registered for SIGHUP.
// serve registers it before loading anything, because New builds the first
// apt index and that can take tens of seconds: a SIGHUP in that window with no
// handler registered takes Go's default action and kills the process, and one
// buffered here is acted on as soon as Start runs.
func (s *Server) SetReloadSignals(ch chan os.Signal) { s.reloadSignals = ch }

// SetQuiet suppresses the human-facing stderr startup banner. Log-level
// routed events are unaffected. Default is false.
func (s *Server) SetQuiet(q bool) { s.quiet = q }

// New constructs a Server and registers all routes.
// stores may be nil — package-serving endpoints return 503 in that case.
// logger may be nil — a no-op logger is used in that case.
func New(cfg *config.Config, store *manifest.Store, stores storage.Resolver, addr string, logger *slog.Logger) *Server {
	return newServer(cfg, store, stores, addr, logger)
}

// openAuditStore is audit.OpenWithSink. This package's tests replace it so
// each test server starts from a copy of one migrated database instead of
// committing every migration to disk again.
var openAuditStore = audit.OpenWithSink

func newServer(cfg *config.Config, store *manifest.Store, stores storage.Resolver, addr string, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	s := &Server{
		cfg:    cfg,
		store:  store,
		stores: stores,
		mux:    http.NewServeMux(),
		addr:   addr,
		logger: logger,
	}
	// Wire proxy/cache config.
	ttl, _ := time.ParseDuration(cfg.MetadataTTL)
	if ttl == 0 {
		ttl = time.Hour
	}
	// Load has refused a value that does not parse, so a zero here is a
	// Config built in code and takes the default.
	grace, _ := time.ParseDuration(cfg.StaleGrace)
	if grace <= 0 {
		grace, _ = time.ParseDuration(config.DefaultStaleGrace)
	}
	notFound := make(map[string]time.Duration, len(cfg.NotFoundTTL))
	for typ, v := range cfg.NotFoundTTL {
		if d, err := time.ParseDuration(v); err == nil {
			notFound[typ] = d
		}
	}
	s.cache = CacheConfig{
		Enabled:     cfg.ProxyCacheEnabled,
		MetadataTTL: ttl,
		StaleGrace:  grace,
		NotFoundTTL: notFound,
	}
	s.rpmProfileBuilds.timeout, _ = time.ParseDuration(cfg.RpmProfileBuildTimeout)
	s.rpmProfileBuilds.coldWait, _ = time.ParseDuration(cfg.RpmProfileColdWait)
	setPrivateUpstreamHosts(cfg.PrivateUpstreamHosts)
	upstreamPostQuantum.Store(cfg.UpstreamPostQuantum())
	builder.SetUpstreamPostQuantum(cfg.UpstreamPostQuantum())
	if !cfg.UpstreamPostQuantum() {
		logger.Warn("outbound TLS key exchange is classical: upstream_tls_post_quantum is false",
			"key", "upstream_tls_post_quantum",
			"reason", "it exists for a TLS-inspecting proxy or firewall that drops the larger post-quantum ClientHello; "+
				"upstream traffic recorded now can be decrypted once a quantum computer can break X25519")
	}
	if d, _ := time.ParseDuration(cfg.UpstreamConnectTimeout); d > 0 {
		upstreamConnectTimeout.Store(int64(d))
	}
	// Proxy spool. Resolved and probed here, refused in Start: the spool is
	// disk the server spends on behalf of every proxy client, and the default
	// location shares a filesystem with the audit database and the local
	// store, so an operator who is going to be surprised by where it lands
	// should be surprised at startup rather than at the first large fetch.
	spoolDir := cfg.ResolveSpoolDir()
	s.spool = newSpoolLimiter(spoolDir, cfg.SpoolMaxArtifactBytes, cfg.SpoolMaxTotalBytes)
	if err := ensureSpoolDir(spoolDir); err != nil {
		s.spoolErr = err
	} else {
		logger.Info("proxy spool ready", "spool_dir", spoolDir,
			"spool_max_artifact_bytes", cfg.SpoolMaxArtifactBytes,
			"spool_max_total_bytes", cfg.SpoolMaxTotalBytes)
	}

	if len(cfg.DenyList) > 0 {
		nets, err := ParseDenyList(cfg.DenyList)
		if err != nil {
			logger.Error("invalid deny list entry", "error", err)
		} else {
			s.denyNets = nets
			logger.Info("deny list loaded", "entries", len(nets))
		}
	}
	// Parse admin permit CIDRs for the admin surface: the mutation verbs and
	// the four admin read endpoints. Held for Start to refuse on rather than
	// logged and discarded, because an admin list bodega cannot read is not a
	// list it may substitute a default for.
	if nets, err := parseAdminPermitCIDR(cfg.AdminPermitCIDR); err != nil {
		s.adminErr = err
	} else if len(nets) > 0 {
		s.adminNets = nets
		logger.Info("admin permit CIDRs loaded", "entries", len(nets))
	}
	// trusted_proxies. A non-nil slice, empty included, is an explicit answer.
	if cfg.TrustedProxies != nil {
		nets, err := ParseDenyList(cfg.TrustedProxies)
		if err != nil {
			logger.Error("invalid trusted_proxies entry", "error", err)
		} else {
			if nets == nil {
				nets = []*net.IPNet{}
			}
			s.trustedNets = nets
			s.trustedNetsSet = true
			logger.Info("trusted proxies loaded", "entries", len(nets))
		}
	}
	// Load or create pepper for token auth. An unreadable pepper is held for
	// Start to refuse on rather than worked around: the server would otherwise
	// hash against a second pepper while the admin mints against the first,
	// and the only symptom is a 401 naming the credential.
	pst, err := audit.LoadOrCreatePepper(audit.DefaultPepperPaths)
	switch {
	case err == nil:
		s.pepper = pst.Pepper
		if pst.Created {
			logger.Info("pepper file created (first run)", "path", pst.Path)
		}
	case errors.As(err, new(*audit.PepperUnreadableError)):
		s.pepperErr = err
	case errors.As(err, new(*audit.PepperHandoffError)):
		// This process wrote the pepper and can read it; what failed is the
		// hand-off to the account the unit runs as. Refusing the start would
		// take the repository down over a token path that works for whoever
		// is serving now, so it is logged and `bodega token generate` is what
		// refuses to mint against it.
		s.pepper = pst.Pepper
		logger.Error("pepper created but not handed to the service account; a token minted by another account will be refused",
			"path", pst.Path, "error", err)
	default:
		logger.Error("could not load or create pepper file — token auth will not work and the read API publishes no binary download links", "error", err)
	}
	for _, c := range pst.Shadowed {
		args := []any{"in_force", pst.Path, "ignored", c.Path}
		if c.Err != nil {
			args = append(args, "error", c.Err)
		}
		logger.Error("a second pepper is present and ignored; tokens minted against it are refused until it becomes the one in force",
			args...)
	}
	// Open the audit store and attach the configured sink. Held for Start to
	// refuse on, not logged and continued: a proxy that cannot record who it
	// refused is a proxy whose refusals are unauditable, and an audit store
	// that fails open silently is the defect this design exists to prevent.
	// The same posture the plaintext listener already has — bodega would
	// rather not start than serve something the operator did not ask for.
	//
	// An unset audit_db is not a failure. It is an install that asked for no
	// audit trail, and it keeps serving with token auth and policy
	// enforcement off, as it did before.
	if dbPath := resolveAuditDBPath(cfg); dbPath != "" {
		sc := audit.SinkConfig{Kind: cfg.AuditSink, DSN: cfg.AuditSinkDSN}
		stopExtending := extendStartTimeout(startExtendEvery)
		db, err := openAuditStore(dbPath, sc)
		stopExtending()
		if err != nil {
			s.auditErr = fmt.Errorf("audit store unavailable: %w\n"+
				"  audit_db:   %s\n"+
				"  audit_sink: %s\n"+
				"bodega refuses to serve without the store that records its refusals. "+
				"Fix the destination, or clear audit_db to run with no audit trail at all",
				err, dbPath, firstNonEmptySink(cfg.AuditSink))
		} else {
			// The same two config keys the CLI applies to its own handle.
			// Without them audit_events limited nothing the server wrote and
			// timezone never reached GET /api/v1/audit, with no way for an
			// operator to tell which handle they were configuring.
			db.SetTimezone(cfg.Timezone)
			if len(cfg.AuditEvents) > 0 {
				db.SetEventFilter(cfg.AuditEvents)
				if !db.ShouldRecord(audit.EventDenied) {
					logger.Error("audit_events omits \"denied\", so no refusal this server makes will be recorded; add it or clear the key",
						"audit_events", strings.Join(cfg.AuditEvents, ","))
				}
			}
			// SinkName reports what audit.newSink actually built, which is
			// the sqlite sink for an empty audit_sink as much as for the
			// explicit string. Comparing against cfg.AuditSink instead skipped
			// the guard for every hand-built Config that leaves the key unset.
			if db.ReadOnly() && db.SinkName() == audit.SinkSQLite {
				// Record is a silent no-op on a read-only sqlite handle, so
				// every denial, lifecycle and fetch row would be discarded
				// without an error anywhere. Query still works, which is what
				// made it invisible: /api/v1/audit answered, it just stopped
				// growing. Same class as a sink that will not connect, so it
				// gets the same refusal.
				s.auditErr = fmt.Errorf("audit db %s is not writable by this process (uid %d): "+
					"every denial, fetch and lifecycle row would be dropped with no error anywhere. "+
					"Give the serving user write access, or point audit_db somewhere it has it",
					dbPath, os.Getuid())
			}
			s.auditDB = db
			s.auditQueue = newAuditQueue(db, logger, auditQueueSize)
			s.auditQueue.aptReleaseFile = s.aptReleaseFile
			s.policy = policy.NewChecker(db)
			s.indexFilter = policy.NewIndexFilter(db, admit.OSVChecker(cfg, db))
			logger.Info("audit store opened", "path", dbPath, "sink", db.SinkName(), "queryable", db.EventsQueryable())
			if !db.EventsQueryable() {
				// Not a failure: the operator chose a write-only sink. It
				// changes what the server answers, so it goes at Error, which
				// the shipped default log_level prints.
				logger.Error("audit_sink is write-only: GET /api/v1/audit answers 501, and `bodega discover list` and `bodega discover promote` refuse, rather than returning an empty page",
					"sink", db.SinkName())
			}
		}
	}
	// Discover mode: only meaningful with both an audit DB (to write rows)
	// and a non-empty mode. Validation of the mode value happens at config
	// load time, so we trust cfg.DiscoverMode here.
	s.discoverMode = cfg.DiscoverMode
	if s.discoverMode != "" && s.auditDB != nil {
		s.discovery = NewDiscoveryRecorder(s.auditDB, logger)
	}
	// Access control lists: copy the config file's values into the audit DB on
	// first sight, then resolve the live set the middleware chain reads.
	s.seedACLs(context.Background())
	_ = s.refreshACLs(context.Background())
	_ = s.refreshIdentities(context.Background())
	_ = s.refreshAptPoolHides(context.Background())
	s.setupInventory()

	// Resolve the git toolchain before routes are registered: whether
	// git-http-backend exists decides which routes exist.
	s.gitTool = resolveGitTool(cfg, logger)

	// Read in the background: a cold walk of a full ports tree takes the
	// better part of a minute, and a server that would not bind until it
	// finished would take every other type down with it. The route answers
	// 503 until the first read lands.
	if cfg.DistfilesPortsTree != "" {
		s.distinfo = distinfo.NewTreeIn(cfg.DistfilesPortsTree, cfg.DistfilesEnvironment(), distinfoRefresh, distinfoLogf(logger, cfg.DistfilesPortsTree, os.Getenv))
	}

	s.loadAptSigner()
	s.loadPkgSigner()
	s.loadAttestSigner()
	s.setupAttestation()
	s.setupRevet()
	s.setupOIDC()
	s.registerRoutes()

	// Build the first apt index here rather than in Start, so a Server can
	// never answer an apt request from an empty snapshot. loadStore has
	// already run LoadIndex by this point, so the manifests are current.
	// Local state only: what the upstreams add is read by the rebuild
	// aptRefreshLoop runs once Start has signaled readiness.
	s.publishLocalAptSnapshot(context.Background())
	return s
}

// firstNonEmptySink names the sink for an error message. config.Load defaults
// the key, but newServer is also reachable from tests holding a hand-built
// Config, and an error that says audit_sink is "" helps nobody.
func firstNonEmptySink(sink string) string {
	if sink == "" {
		return audit.SinkSQLite
	}
	return sink
}

// agePolicyBanner names the minimum publish age this instance admits against.
// A fresh install is seeded with one, and an operator who never reads
// docs/usage.md still has to learn from somewhere that a gate is on and which
// ecosystems it covers. An install with no gate says so for the same reason:
// silence reads identically either way.
//
// Only rows the age gate can date are counted. A row for an uncovered
// ecosystem changes no admission decision, so printing it would claim
// enforcement on an install where every gate that runs is off.
func (s *Server) agePolicyBanner() string {
	if s.auditDB == nil {
		return ""
	}
	rows, err := s.auditDB.ListAgePolicies(context.Background())
	if err != nil {
		return ""
	}
	covered := policy.AgeEcosystems()
	active := make([]string, 0, len(rows))
	for _, p := range rows {
		if p.Action == policy.ActionIgnore || !slices.Contains(covered, p.Ecosystem) {
			continue
		}
		active = append(active, fmt.Sprintf("%s %s (%s)",
			p.Ecosystem, policy.ShortDuration(time.Duration(p.MinAgeSeconds)*time.Second), p.Action))
	}
	if len(active) == 0 {
		return "minimum publish age: none enforced (bodega policy age set npm 7d warn)\n"
	}
	return "minimum publish age: " + strings.Join(active, ", ") + "\n"
}

// resolveAuditDBPath returns the audit database path from config, falling
// back to <log_dir>/audit.db when AuditDB is unset.
func resolveAuditDBPath(cfg *config.Config) string {
	if cfg.AuditDB != "" {
		return cfg.AuditDB
	}
	if cfg.LogDir != "" {
		return filepath.Join(cfg.LogDir, "audit.db")
	}
	return ""
}

// Handler returns the root http.Handler (with middleware applied).
// Useful for testing without starting a real TCP listener.
func (s *Server) Handler() http.Handler {
	return s.handler()
}

// handler builds the middleware chain around the mux.
func (s *Server) handler() http.Handler {
	h := apiCompression(s.mux)
	h = AuditMiddleware(s.auditQueue)(h)
	tokens := &tokenCache{db: s.auditDB, logger: s.logger}
	h = mutationAuth(s.adminNetsFunc(), tokens, s.auditDB, s.pepper, s.logger, s.selfAuthenticated)(h)
	h = s.ociLocalMiddleware(h)
	h = s.clientMiddleware(h)
	h = s.sessionCSRFMiddleware(h)
	h = principalMiddleware(tokens, s.pepper)(h)
	// Inside the deny list, so a refused address costs no token hash: a
	// deny-listed peer is the one client that can flood this server on
	// purpose. Outside everything that writes an audit row, so every row
	// downstream — the fetch, the denial, the discovery observation — names
	// the host and not only the address.
	h = IdentityMiddleware(s.identityFunc())(h)
	// Outside everything that reads a credential, so each of them finds the
	// session's token where it would otherwise hash a bearer one.
	h = s.sessionMiddleware(h)
	// Outside the session and every credential reader, so each reads the
	// token a minted OCI bearer stands for rather than the bearer.
	h = s.ociAuthMiddleware(tokens)(h)
	h = DenyListMiddleware(s.denyNetsFunc(), s.auditDB)(h)
	h = withAuditLogger(s.logger)(h)
	h = ociErrorMiddleware(h)
	h = RequestLogger(s.logger)(h)
	h = SecurityHeadersMiddleware(s.publicScheme)(h)
	// RealIPMiddleware is outermost so the trusted set it stashes is in the
	// context before SecurityHeadersMiddleware asks requestScheme whether the
	// peer may speak for the client. Inside out, trustedNetsFor would fall
	// back to the built-in default and honor X-Forwarded-Proto from an RFC
	// 1918 peer on an install that narrowed trusted_proxies.
	h = RealIPMiddleware(s.trustedNetsFunc())(h)
	return h
}

// apiCompression gzips the JSON API and the web page for a client that accepts
// it. /api/v1/packages carries every version's OSV severity record, which put
// a 1,939-package catalog at 29 MB per page load and 1.5 MB compressed.
//
// The package routes are left alone. apt, npm, pip and the registries check
// lengths and digests against the exact bytes an index names, and the
// artifacts behind them are compressed already.
func apiCompression(next http.Handler) http.Handler {
	gz := gzhttp.GzipHandler(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" || strings.HasPrefix(r.URL.Path, "/api/") {
			gz.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// guardPlaintext refuses to bind an unencrypted listener nobody requested.
//
// Three states arrive at the same hazard — half a certificate pair, an empty
// pair, and an empty pair on the port every client reads as TLS — and all
// three refuse through this one function. Two refusals for one hazard, worded
// differently, is how an operator learns to route around the second.
//
// allow_plaintext is the request. An empty tls_cert is not one: clearing the
// cert path in the TUI removes the key on the next Save, so the empty value
// reaches this function with nothing else having noticed.
func (s *Server) guardPlaintext() error {
	// Re-checked after config.Load has already run it: --tls-cert and
	// --tls-key are written into the Config afterwards, so a clean file plus
	// one flag reaches here as a half pair.
	if err := s.cfg.ValidateTLSPair(); err != nil {
		return err
	}
	if s.cfg.TLSCert != "" && s.cfg.TLSKey != "" {
		return nil
	}
	if s.cfg.AllowPlaintext {
		if tlsPort(s.addr) {
			// Error, not Warn: what this listener serves is unencrypted on the
			// one port every client assumes is not, and the shipped default
			// log_level maps to slog.LevelError, so a Warn here printed
			// nothing on the installs it was written for.
			s.logger.Error("serving plaintext HTTP on the port clients read as TLS; every request and response is in the clear",
				"addr", s.addr, "authorized_by", "allow_plaintext")
		}
		return nil
	}
	if tlsPort(s.addr) {
		return fmt.Errorf("refusing to serve plaintext HTTP on %s: tls_cert and tls_key are empty and clients reach that port expecting TLS; set both, or set allow_plaintext (--allow-plaintext) if something in front terminates TLS", s.addr)
	}
	return fmt.Errorf("refusing to serve plaintext HTTP on %s: tls_cert and tls_key are empty, which means nothing was configured rather than serve in the clear; set both, or set allow_plaintext (--allow-plaintext) to serve unencrypted on purpose", s.addr)
}

// tlsPort reports whether addr names the port clients read as TLS. A port is
// not authorization, but it is the strongest evidence available that whoever
// wrote listen_addr expected a certificate to be in play.
func tlsPort(addr string) bool {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	return port == "443" || port == "https"
}

// Start binds to s.addr and blocks until ctx is cancelled. When the context is
// done it initiates a graceful shutdown, giving in-flight requests up to 30
// seconds to complete.
func (s *Server) Start(ctx context.Context) error {
	// Every rpm profile build, and the build queued behind one, ends before
	// Start returns, on a serve error as on shutdown; canceling their context
	// first ends each at its next read or write.
	buildCtx, stopBuilds := context.WithCancel(ctx)
	defer s.rpmProfileBuilds.stop()
	defer stopBuilds()
	s.rpmProfileBuilds.setContext(buildCtx)
	srv := &http.Server{
		Addr:              s.addr,
		Handler:           s.handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		// Every route but two, which set their own deadline per response:
		// git smart-HTTP (gitBackendTimeout), and an apt pool request that
		// waited on a pool index build, which gets this whole timeout again
		// once the index exists, because that wait is bounded by the build,
		// not by the client. This bounds how long any caller, authenticated
		// or not, holds a connection open while being answered.
		WriteTimeout: 5 * time.Minute,
		IdleTimeout:  120 * time.Second,
	}

	if s.adminErr != nil {
		return s.adminErr
	}

	if s.auditErr != nil {
		return s.auditErr
	}

	if s.pepperErr != nil {
		return s.pepperErr
	}

	if s.spoolErr != nil {
		return s.spoolErr
	}

	// The notify block's sender starts before the listener, so a secret it
	// cannot read stops serve rather than every event being dropped later.
	var notifier *notify.Sender
	if s.cfg.Notify != nil && s.auditDB != nil {
		n, err := notify.Start(s.cfg.Notify, s.auditDB, s.logger)
		if err != nil {
			return err
		}
		notifier = n
	}

	// Ahead of the spool lock: a second server started to learn whether a
	// posture is refused must be told about the posture, and the lock would
	// answer first with a conflict that says nothing of it.
	if err := s.guardPlaintext(); err != nil {
		return err
	}

	spoolLock, err := lockSpoolDir(s.spool.dir)
	if err != nil {
		return err
	}
	defer func() { _ = spoolLock.Close() }()
	sweepSpoolLeftovers(s.spool.dir, s.logger)

	if s.inventoryErr != nil {
		return s.inventoryErr
	}

	// Before the listener, so no proxy fill or API admission runs before the
	// names already served are exempt from the name similarity check.
	if s.auditDB != nil && s.store != nil {
		if took, err := policy.TakeNameBaseline(ctx, s.auditDB, s.store.AllPackages()); err != nil {
			s.logger.Warn("name similarity baseline not recorded; names already in use are not exempt until it is", "error", err)
		} else if took {
			s.logger.Info("recorded the manifest store's package names and the admitted names as exempt from the name similarity check")
		}
	}

	// Configure TLS if cert/key are provided.
	if s.cfg.TLSCert != "" && s.cfg.TLSKey != "" {
		certs, err := newCertReloader(s.cfg.TLSCert, s.cfg.TLSKey, s.logger)
		if err != nil {
			return fmt.Errorf("load TLS certificate: %w", err)
		}
		minVer, err := s.cfg.ResolveTLSMinVersion()
		if err != nil {
			return err
		}
		srv.TLSConfig = &tls.Config{
			GetCertificate: certs.GetCertificate,
			MinVersion:     minVer,
		}
		s.certs.Store(certs)
		defer s.certs.Store(nil)
		every := s.certPollEvery
		if every <= 0 {
			every = certPollInterval
		}
		go certs.poll(ctx, every)
	}

	// Before the PID file and READY=1, either of which invites a SIGHUP.
	sighupCh := s.reloadSignals
	if sighupCh == nil {
		sighupCh = make(chan os.Signal, 1)
		signal.Notify(sighupCh, syscall.SIGHUP)
	}
	// Without this the handler goroutine outlives the server it belongs to and
	// keeps reloading global state on every later SIGHUP, so a process that
	// stops and restarts a server ends up with several of them racing.
	stopReloads := make(chan struct{})
	defer func() {
		signal.Stop(sighupCh)
		close(stopReloads)
	}()
	// The acknowledgment goes down before the PID file: a command that finds
	// the PID file and no acknowledgment takes it for a server that does not
	// confirm reloads, and warns that the change is unconfirmed.
	pidPath := filepath.Join(s.cfg.LogDir, pidFileName)
	ackPath := ""
	if err := os.MkdirAll(filepath.Dir(pidPath), 0o755); err == nil {
		ackPath = filepath.Join(s.cfg.LogDir, reloadAckFileName)
		if err := writeReloadAck(ackPath, time.Now(), nil); err != nil {
			s.logger.Warn("could not write the reload acknowledgment; every CLI write will warn that this server has not confirmed reading it",
				"path", ackPath, "error", err)
			ackPath = ""
		} else {
			defer func() { _ = os.Remove(ackPath) }()
		}
	}
	//nolint:gosec // G118: signal handler is server-lifecycle, intentionally decoupled from any request context.
	go s.serveReloads(sighupCh, stopReloads, ackPath)

	// Write PID file so CLI commands can signal us to reload.
	if err := os.MkdirAll(filepath.Dir(pidPath), 0o755); err == nil {
		if err := os.WriteFile(pidPath, []byte(fmt.Sprintf("%d\n", os.Getpid())), 0o644); err == nil {
			s.logger.Info("PID file written", "path", pidPath)
			defer func() { _ = os.Remove(pidPath) }()
		}
	}

	// Bind the listener synchronously so we can surface bind failures
	// (port in use, privilege denied, bad address) before spawning the
	// serve goroutine — and so the startup banner + sd_notify only fire
	// once the socket is actually accepting.
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", s.addr, err)
	}
	boundAddr := ln.Addr().String()

	tlsMode := srv.TLSConfig != nil
	if tlsMode {
		ln = tls.NewListener(ln, srv.TLSConfig)
	}

	// User-facing startup banner on stderr. Bypasses log-level so a
	// default-configured bodega serve gives immediate visual confirmation
	// that binding succeeded. --quiet (see SetQuiet) silences it for
	// scripting use; slog output is separately controlled by log_level.
	if !s.quiet {
		scheme := "http"
		if tlsMode {
			scheme = "https"
		}
		_, _ = fmt.Fprintf(os.Stderr, "bodega listening on %s://%s\n", scheme, boundAddr)
		_, _ = fmt.Fprint(os.Stderr, s.memoryBanner())
		_, _ = fmt.Fprint(os.Stderr, s.agePolicyBanner())
		banner, withheld := s.aptSourcesBannerWithheld()
		_, _ = fmt.Fprint(os.Stderr, banner)
		if len(withheld) > 0 {
			printed := strings.Join(withheld, " ")
			s.aptBannerWithheld.Store(&printed)
		}
	}
	if tlsMode {
		s.logger.Info("bodega server listening (TLS)", "addr", boundAddr)
	} else {
		s.logger.Info("bodega server listening", "addr", boundAddr)
	}

	s.warnShadowedBinaries()

	// Notify systemd we're ready. No-op outside systemd (NOTIFY_SOCKET unset).
	sdNotifyReady()

	// Lifecycle rows bracket every other row in the database, so a reader can
	// tell "nothing happened" from "the server was not running". Recorded here
	// rather than at the top of Start because a bind that failed never served
	// anything; the deferred stop pairs with this one on every exit path,
	// including the one where Serve returns an error.
	s.recordLifecycle(audit.EventServeStart, boundAddr, tlsMode)
	defer s.recordLifecycle(audit.EventServeStop, boundAddr, tlsMode)
	// Deferred after the stop row so it runs before it: srv.Shutdown has
	// returned by then, so every handler that queued a row has, and the stop
	// row still follows every row the run served.
	defer s.drainAuditQueue()
	// Deferred after the drain so it runs first: every handler has returned,
	// so nothing queues a notice after it, and the dropped rows it writes for
	// what it could not deliver still come before the stop row.
	defer closeNotifier(notifier)

	// Apt index refresh. Valid-Until is stamped when a snapshot is built and
	// does not move, so without this loop a long-running server eventually
	// serves an expired Release and every client fails apt update at once.
	// Its first rebuild reads the mirrored upstreams newServer left out, under
	// ctx, so a stop cancels it.
	// It also builds the apt pool indexes once that rebuild publishes; see
	// aptRefreshLoopClock.
	go s.aptRefreshLoop(ctx)

	// OIDC discovery left out of newServer for the same reason: an issuer
	// that answers slowly must not hold READY.
	go s.oidc.Discover(ctx)

	// The storage walk behind /api/v1/stats, on a timer and never on a
	// request: a listing per type prefix per backend.
	go s.storageUsageLoop(ctx)

	// The store opened with an empty cache. Filled in the background, so the
	// first page load after a restart does not read the catalog one manifest
	// at a time; requests meanwhile read through as before.
	go func() {
		start := time.Now()
		held := s.store.Warm(ctx, manifestWarmWorkers)
		s.logger.Info("manifest cache warmed", "packages", held, "elapsed", time.Since(start).Round(time.Millisecond))
	}()

	// Inventory pull polls and the retention sweep.
	go s.inventory.Run(ctx)

	// Scheduled re-vet; returns at once when revet_interval is unset.
	go s.revetLoop(ctx)

	// Discovery worker — drains the recorder's queue until ctx is cancelled.
	if s.discovery != nil {
		go s.discovery.Start(ctx)
		s.logger.Info("upstream discovery enabled", "mode", s.discoverMode)
	}

	// Start the serve loop.
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ln)
	}()

	// Wait for shutdown signal or server error.
	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		s.logger.Info("shutting down server...")
		// Tell systemd we're intentionally stopping so it can distinguish
		// a graceful shutdown from a crash.
		sdNotifyStopping()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		err := srv.Shutdown(shutdownCtx)
		if err != nil {
			s.logger.Error("graceful shutdown failed, forcing close", "error", err)
			_ = srv.Close()
		}
		// After the listener drains, while the spool lock is still held.
		removeAptIndexFiles(s.spool.dir, s.logger)
		if err != nil {
			return err
		}
		s.logger.Info("server stopped")
		return nil
	}
}

// notifyStopWait is how long a stopping server waits for queued
// notifications.
const notifyStopWait = 5 * time.Second

// closeNotifier gives the notify sender notifyStopWait to deliver what is
// queued; the rest is dropped with a notify audit event.
func closeNotifier(n *notify.Sender) {
	ctx, cancel := context.WithTimeout(context.Background(), notifyStopWait)
	defer cancel()
	n.Close(ctx)
}

// drainAuditQueue writes every queued audit row. The process exits after
// Start returns without closing the audit database, so this is the only
// point the queue is emptied on a clean stop. It has no total deadline: the
// queue bounds each batch's write and holds at most its capacity, so it
// returns once every accepted row is stored or reported lost.
func (s *Server) drainAuditQueue() {
	if s.auditQueue == nil {
		return
	}
	_ = s.auditQueue.flush(context.Background())
}

// recordLifecycle writes a serve_start or serve_stop row. The context is
// deliberately not the caller's: a stop is recorded while the shutdown context
// is already cancelled, and a lifecycle row that vanishes precisely when the
// server goes down is the one nobody can afford to lose.
func (s *Server) recordLifecycle(ev audit.EventType, addr string, tlsMode bool) {
	if s.auditDB == nil {
		return
	}
	// The spool bounds ride on the lifecycle row so a reader of the denial
	// table can tell a spool_budget_exhausted run from the one after someone
	// raised the key, without a second channel to correlate against.
	sp := s.spool.stats()
	details, err := json.Marshal(map[string]any{
		"addr":                     addr,
		"tls":                      tlsMode,
		"pid":                      os.Getpid(),
		"spool_dir":                sp.Dir,
		"spool_max_artifact_bytes": sp.MaxArtifactBytes,
		"spool_max_total_bytes":    sp.BudgetBytes,
	})
	if err != nil {
		details = []byte("{}")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.auditDB.Record(ctx, audit.Event{
		EventType: ev,
		Status:    "success",
		Details:   string(details),
		Actor:     audit.CurrentActor(),
	}); err != nil {
		s.logger.Error("could not record server lifecycle event",
			"event", string(ev), "error", err)
	}
}

const reloadRequested = "reload requested, re-reading manifests, the apt, pkg and attestation signing keys, the CIDR access lists, the identity bindings and the profile bindings"

// reload is what SIGHUP does: re-read everything the server holds outside its
// own memory and rebuild what is derived from it.
//
// The CIDR access lists are re-read here as well as behind their own cache
// TTL. The cache is what makes `bodega acl` land on a running server at all;
// the call here is what keeps `systemctl reload bodega` honest, because a
// reload that silently skipped the list an operator had just edited would be
// worse than having no reload.
//
// The signing key is re-read here rather than only at startup because the
// published rotation runbook has the operator write a key and reload. With
// only a restart honoring it, `generate --rotate` would leave the served
// keyring carrying the outgoing key alone while clients were being told to
// re-fetch, and `retire` would leave the process signing with a key no longer
// on disk until something restarted it and broke every client at once.
//
// Order matters three times. The key is installed before the rebuild, because
// the rebuild is what signs. The access lists, identity bindings and profile
// bindings are installed before it too: they are cheap to read and decide what
// every route serves, while the rebuild can take tens of seconds on a server
// mirroring several components, and a pin or an ACL change waiting behind it
// is served unenforced for that long. Nothing in the rebuild depends on them,
// because it reads profiles from the audit database itself
// (aptProfileViews) rather than from the set refreshProfiles stores. And a
// manifest read that fails does not abandon the rest: the key half of a reload
// staying inert because the backend hiccuped is the same trap in a rarer
// shape, and the hourly tick already treats a failed manifest read as
// non-fatal and rebuilds anyway.
func (s *Server) reload(ctx context.Context) {
	s.logger.Info(reloadRequested)
	s.reloadCertificate()
	_ = s.refreshAdmission(ctx)
	s.reloadIndex(ctx)
}

// reloadCertificate rereads the TLS pair on a server that terminates TLS. It
// runs on the signal's own goroutine, ahead of the rebuild, for the reason the
// access lists do: it is cheap, and a renewed certificate waiting behind an
// apt rebuild is an expired one served for that long.
func (s *Server) reloadCertificate() {
	if certs := s.certs.Load(); certs != nil {
		certs.reload()
	}
}

// refreshAdmission installs the state that decides who is served what. Every
// part is refreshed even when one fails; the error names each read that left
// a part holding what it held before.
func (s *Server) refreshAdmission(ctx context.Context) error {
	return errors.Join(
		s.refreshACLs(ctx),
		s.refreshIdentities(ctx),
		s.refreshProfiles(ctx),
		s.refreshAptPoolHides(ctx),
	)
}

// reloadIndex is the slow half of a reload: the manifests, the signing keys
// and the apt rebuild that signs with them.
func (s *Server) reloadIndex(ctx context.Context) {
	s.reloadManifests(ctx)
	s.warnShadowedBinaries()
	s.loadAptSigner()
	s.loadPkgSigner()
	s.loadAttestSigner()
	s.rebuildAptSnapshot(ctx)
	s.logger.Info("reload complete")
}

// serveReloads answers SIGHUP until stop closes. Admission state is installed
// on the signal's own goroutine, and the rebuild is handed to a second one
// that runs at most one at a time and coalesces whatever arrives meanwhile
// into one more pass.
//
// One goroutine doing both is what held a binding back for 23s on a server
// that had just started. Every `bodega profile` verb signals the server, so an
// operator scripting create, set and bind sent three SIGHUPs, and the
// `systemctl reload` after them queued behind the first one's rebuild: its
// refreshIdentities ran only once that rebuild returned.
//
// After admission state is installed it records, at ackPath, when that
// refresh began and whether every read in it succeeded. NotifyReload waits for
// a time after its own signal, which is how `identity bind` returns only once
// the next request will see the binding. The time is taken before the first
// read, so a write committed before the signal is inside the state it
// describes. A refresh that kept any part's previous state is recorded as
// failed, so the command warns instead of vouching for state never read.
func (s *Server) serveReloads(sig <-chan os.Signal, stop <-chan struct{}, ackPath string) {
	ctx := context.Background()
	rebuild := make(chan struct{}, 1)
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-rebuild:
				s.reloadIndex(ctx)
			}
		}
	}()
	for {
		select {
		case <-stop:
			return
		case <-sig:
			s.logger.Info(reloadRequested)
			started := time.Now()
			s.reloadCertificate()
			failed := s.refreshAdmission(ctx)
			if ackPath != "" {
				if err := writeReloadAck(ackPath, started, failed); err != nil {
					s.logger.Warn("could not acknowledge the reload; the command that sent it will warn after its wait",
						"path", ackPath, "error", err)
				}
			}
			select {
			case rebuild <- struct{}{}:
			default:
			}
		}
	}
}

// sd_notify: hand-rolled so bodega stays single-binary. No-op when
// $NOTIFY_SOCKET is unset.
func sdNotify(state string) {
	sock := os.Getenv("NOTIFY_SOCKET")
	if sock == "" {
		return
	}
	if strings.HasPrefix(sock, "@") {
		sock = "\x00" + sock[1:]
	}
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: sock, Net: "unixgram"})
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	_, _ = conn.Write([]byte(state))
}

// startExtendEvery leaves several messages inside the 180s TimeoutStartSec the
// shipped unit sets.
const startExtendEvery = 20 * time.Second

// extendStartTimeout keeps systemd from killing a start that is still opening
// the audit store, until the returned func is called. An upgrade can build an
// index over a large trail, which on a slow disk outlasts TimeoutStartSec, and
// a migration killed partway leaves the schema marked dirty for an operator to
// repair by hand.
func extendStartTimeout(every time.Duration) (stop func()) {
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				sdNotify(fmt.Sprintf("EXTEND_TIMEOUT_USEC=%d", (3 * every).Microseconds()))
			}
		}
	})
	return func() {
		close(done)
		wg.Wait()
	}
}

func sdNotifyReady()    { sdNotify("READY=1") }
func sdNotifyStopping() { sdNotify("STOPPING=1") }

// routeRecorder wires patterns into the mux and keeps the list. http.ServeMux
// does not report what was registered on it, and the OpenAPI document is
// hand-maintained: four operations were routed and undocumented because
// nothing could compare the two. The conformance test reads this.
type routeRecorder struct {
	mux      *http.ServeMux
	patterns []string
}

func (r *routeRecorder) HandleFunc(pattern string, h func(http.ResponseWriter, *http.Request)) {
	r.patterns = append(r.patterns, pattern)
	r.mux.HandleFunc(pattern, h)
}

// registerRoutes wires all URL patterns to their handler methods.
// Requires Go 1.22+ enhanced ServeMux patterns.
func (s *Server) registerRoutes() {
	m := &routeRecorder{mux: s.mux}
	defer func() { s.routePatterns = m.patterns }()

	// Web UI
	s.registerWebUI()

	// Health probe
	m.HandleFunc("GET /healthz", s.handleHealthz)

	// APT repository: generated index, served from a snapshot.
	// dists/{distpath...} carries Release, InRelease and Release.gpg;
	// handleAptDists splits them, since ServeMux has no mid-segment wildcard
	// for binary-{arch}. The keyring routes serve the loaded signing key and
	// 404 when there is none; .gpg is the dearmored form signed-by= wants, so
	// a client needs no gpg binary to consume it.
	m.HandleFunc("GET /apt/dists/{distpath...}", s.handleAptDists)
	m.HandleFunc("GET /apt/pool/{path...}", s.handleAptPool)
	// A named archive's dists/ and pool/. One pattern for both, because
	// "/apt/{archive}/dists/{distpath...}" overlaps "/apt/dists/{distpath...}"
	// on /apt/dists/dists/x with neither the more specific, and ServeMux
	// refuses to register that pair.
	m.HandleFunc("GET /apt/{archive}/{rest...}", s.handleAptArchive)
	m.HandleFunc("GET /apt/bodega-archive-keyring.gpg", s.handleAptKeyring)
	m.HandleFunc("GET /apt/bodega-archive-keyring.asc", s.handleAptPublicKey)
	m.HandleFunc("GET /apt/keys/{file...}", s.handleAptVendorKey)

	// PyPI simple index (PEP 503)
	m.HandleFunc("GET /pypi/simple/", s.handlePypiIndex)
	m.HandleFunc("GET /pypi/simple/{package}/", s.handlePypiPackage)

	// PyPI wheels (path... to support versioned subdirs like pypi/wheels/0.4.6/foo.whl)
	m.HandleFunc("GET /pypi/wheels/{path...}", s.handlePypiWheel)

	// Git bundles, and the namespaced smart-HTTP form. The bundle pattern is
	// the more specific of the two, so it keeps every path it already served;
	// {path...} takes the deeper paths a clone URL carries.
	m.HandleFunc("GET /git/{name}/{file}", s.handleGitBundle)
	m.HandleFunc("GET /git/{namespace}/{path...}", s.handleGitNamespace)
	if s.gitTool != nil {
		// The POST half of smart-HTTP exists only when the CGI that answers it
		// does. Without it a clone gets a 405 from the mux instead of reaching
		// a handler with no backend to exec.
		m.HandleFunc("POST /git/{namespace}/{path...}", s.handleGitNamespace)
	}

	// Binary downloads
	m.HandleFunc("GET /binaries/{path...}", s.handleBinary)

	// Go module proxy (GOPROXY protocol)
	m.HandleFunc("GET /go/{path...}", s.handleGomod)

	// Helm chart repository
	m.HandleFunc("GET /helm/index.yaml", s.handleHelmIndex)
	m.HandleFunc("GET /helm/charts/{file}", s.handleHelmChart)
	// {file} rather than a literal index.yaml: "/helm/{repo}/index.yaml" and
	// "/helm/charts/{file}" both match /helm/charts/index.yaml with neither
	// more specific, which the mux refuses at registration.
	m.HandleFunc("GET /helm/{repo}/{file}", s.handleHelmRepoIndex)
	m.HandleFunc("GET /helm/{repo}/charts/{file}", s.handleHelmRepoChart)

	// npm registry
	m.HandleFunc("GET /npm/{path...}", s.handleNpm)
	m.HandleFunc("POST /npm/-/npm/v1/security/advisories/bulk", s.handleNpmAuditBulk)

	// cargo sparse registry (sparse+https://bodega/cargo/)
	m.HandleFunc("GET /cargo/{path...}", s.handleCargo)

	// Maven repository layout (Maven, Gradle, sbt: <base>/maven/)
	m.HandleFunc("GET /maven/{path...}", s.handleMaven)

	// Publishing: the write half of npm, PyPI and Maven, in each native
	// client's protocol. Every other write method under the three prefixes is
	// routed to a handler that names what bodega accepts, rather than the
	// mux's bare 405, which npm and twine print with no reason.
	m.HandleFunc("PUT /npm/{path...}", s.handleNpmPublish)
	m.HandleFunc("POST /pypi/legacy/{$}", s.handlePypiUpload)
	m.HandleFunc("PUT /maven/{path...}", s.handleMavenPublish)
	for _, method := range []string{"POST", "PATCH", "DELETE"} {
		m.HandleFunc(method+" /npm/{path...}", s.handlePublishNotAllowed)
		m.HandleFunc(method+" /maven/{path...}", s.handlePublishNotAllowed)
	}
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		m.HandleFunc(method+" /pypi/{path...}", s.handlePublishNotAllowed)
	}

	// RubyGems registry (gem sources / Bundler source https://bodega/rubygems/)
	m.HandleFunc("GET /rubygems/{path...}", s.handleRubygems)

	// Composer repository (composer config repositories.bodega composer https://bodega/composer)
	m.HandleFunc("GET /composer/{path...}", s.handleComposer)

	// OCI registry: the pull-only mirror, and push under oci_local_registry.
	// Every push method reaches the handler, which answers one outside the
	// local namespace with the spec's 405 rather than the mux's bare one,
	// since docker and containerd print only the JSON body. A method-less
	// pattern would conflict with the web UI's GET /.
	for _, method := range []string{"GET", "POST", "PUT", "PATCH", "DELETE"} {
		m.HandleFunc(method+" /v2/{path...}", s.handleOCI)
	}

	// dnf repositories, pulled through from rpm_upstreams
	// (baseurl=https://bodega/rpm/<repo>/$releasever/$basearch/).
	m.HandleFunc("GET /rpm/{path...}", s.handleRpm)

	// FreeBSD pkg repository mirror. One route for the whole tree: the path a
	// pkg client composes is <abi>/<repo>/<rest>, and rest is a repository
	// root file or a catalogue record's own repopath, which carries any
	// number of segments.
	m.HandleFunc("GET /freebsd/{path...}", s.handleFreeBSD)
	// The same tree filtered for one profile: <abi>/<repo>/<rest> below the
	// profile name, so a record's repopath resolves under either root.
	m.HandleFunc("GET /freebsd-profile/{profile}/{path...}", s.handleFreeBSDProfile)

	// Ports distfiles, by distinfo name under the environment the client's
	// check measured: the path is what a client composes from
	// MASTER_SITE_OVERRIDE=<base>/distfiles/@${BODEGA_DISTFILES_ENV}/${DIST_SUBDIR}/.
	m.HandleFunc("GET /distfiles/{name...}", s.handleDistfiles)

	// Client configuration: the plan a host reads to learn which files it
	// installs, and each file rendered for that host.
	m.HandleFunc("GET /client/plan", s.handleClientPlan)
	m.HandleFunc("GET /client/plan.txt", s.handleClientPlanText)
	m.HandleFunc("GET /client/setup.sh", s.handleClientSetup)
	m.HandleFunc("GET /client/osquery-ship.sh", s.handleOsqueryShip)
	m.HandleFunc("GET /client/{system}", s.handleClientSystem)
	// The indexes do-release-upgrade reads first, rewritten to this server's
	// mirror: the plan points /etc/update-manager/meta-release here.
	m.HandleFunc("GET /ubuntu/meta-release", s.handleUbuntuMetaRelease)
	m.HandleFunc("GET /ubuntu/meta-release-lts", s.handleUbuntuMetaRelease)

	// REST API
	m.HandleFunc("GET /api/v1/packages", s.handleAPIPackages)
	m.HandleFunc("GET /api/v1/advisories", s.handleAPIAdvisories)
	m.HandleFunc("GET /api/v1/advisories/installed", s.handleAPIAdvisoriesInstalled)
	m.HandleFunc("GET /api/v1/packages/{type}", s.handleAPIPackagesByType)
	m.HandleFunc("GET /api/v1/packages/{type}/{name}", s.handleAPIPackage)
	m.HandleFunc("GET /api/v1/packages/{type}/{name}/{version}", s.handleAPIPackageVersion)
	m.HandleFunc("GET /api/v1/packages/{type}/{name}/{version}/attestation", s.handleAttestation)
	m.HandleFunc("GET /api/v1/attestation/keys", s.handleAttestationKeys)
	m.HandleFunc("GET /api/v1/status", s.handleAPIStatus)
	m.HandleFunc("GET /api/v1/config", s.handleAPIConfig)
	m.HandleFunc("GET /api/v1/metrics", s.handleAPIMetrics)
	m.HandleFunc("GET /api/v1/stats", s.handleAPIStats)
	m.HandleFunc("GET /api/v1/stats/hosts", s.handleAPIStatsHosts)

	// Mutation API
	m.HandleFunc("POST /api/v1/packages/import", s.handleBulkImport)
	m.HandleFunc("POST /api/v1/packages/{type}", s.handleCreateEntry)
	m.HandleFunc("DELETE /api/v1/packages/{type}/{name}", s.handleDeleteEntry)
	m.HandleFunc("PATCH /api/v1/packages/{type}/{name}/hide", s.handleToggleHidden)
	m.HandleFunc("PATCH /api/v1/packages/{type}/{name}/hide/{version}", s.handleToggleHidden)
	m.HandleFunc("PATCH /api/v1/packages/{type}/{name}/freeze", s.handleToggleFreeze)
	m.HandleFunc("PATCH /api/v1/packages/{type}/{name}/freeze/{version}", s.handleToggleFreeze)

	// Audit query
	m.HandleFunc("GET /api/v1/audit", s.handleAPIAudit)

	// Token management (mutation-gated)
	m.HandleFunc("GET /api/v1/tokens", s.handleListTokens)
	m.HandleFunc("POST /api/v1/tokens", s.handleCreateToken)
	m.HandleFunc("DELETE /api/v1/tokens/{id}", s.handleRevokeToken)

	// Host profiles
	m.HandleFunc("GET /api/v1/profiles/{name}/pins", s.handleAPIProfilePins)

	// Inventory push sources. One pattern for every instance; the frame
	// matches the instance and route, and only a route a source registered is
	// exempt from the admin gate.
	m.HandleFunc("POST /api/v1/inventory/sources/{instance}/{route...}", s.handleInventoryPush)

	// The hosts bodega holds reports for, one host's installed set
	// classified against what bodega served it, and the hosts whose latest
	// report holds a package. Admin reads: each names hosts.
	m.HandleFunc("GET /api/v1/inventory", s.handleAPIInventoryHosts)
	m.HandleFunc("GET /api/v1/inventory/{identity}", s.handleAPIInventory)
	m.HandleFunc("GET /api/v1/inventory/by-package/{type}/{name}", s.handleAPIInventoryByPackage)

	// Upstream allow-list policies (mutation-gated)
	m.HandleFunc("GET /api/v1/policies", s.handleListPolicies)
	m.HandleFunc("GET /api/v1/policies/report", s.handlePolicyReport)
	m.HandleFunc("POST /api/v1/policies", s.handleCreatePolicy)
	m.HandleFunc("DELETE /api/v1/policies/{id}", s.handleRevokePolicy)

	// Two-person overrides. Every route requires a token that names an
	// identity, by a binding or by its OIDC principal, which is what the
	// quorum counts; see overrideCaller.
	m.HandleFunc("GET /api/v1/overrides", s.handleListOverrides)
	m.HandleFunc("POST /api/v1/overrides", s.handleRequestOverride)
	m.HandleFunc("POST /api/v1/overrides/{id}/approve", s.handleApproveOverride)
	m.HandleFunc("POST /api/v1/overrides/{id}/reject", s.handleRejectOverride)

	// The refusal review queue (F50). The list is an admin or approve read;
	// the two resolutions are approve mutations and pass the mutation gate
	// before the handler requires an identity-bound token.
	m.HandleFunc("GET /api/v1/queue", s.handleListQueue)
	m.HandleFunc("POST /api/v1/queue/{id}/approve", s.handleApproveQueue)
	m.HandleFunc("POST /api/v1/queue/{id}/dismiss", s.handleDismissQueue)

	// Threat-feed re-vet: exempt from the admin gate, authenticated by an
	// HMAC over the body (see selfAuthenticated).
	m.HandleFunc("POST "+RevetWebhookPath, s.handleRevetWebhook)

	// OIDC: an ID token from a configured provider is exchanged for a scoped
	// bodega token, and bodega login lists the providers it can sign in
	// through. The exchange is exempt from the admin gate; the ID token is
	// the credential.
	m.HandleFunc("POST "+authExchangePath, s.handleAuthExchange)
	m.HandleFunc("GET "+authPathPrefix+"providers", s.handleAuthProviders)

	// Web sign-in: a pasted bodega token starts a cookie session that stands
	// in for it. Exempt from the admin gate like the exchange; the token is
	// the credential, and a session reaches only what its token would.
	m.HandleFunc("POST "+authSessionPath, s.handleSessionCreate)
	m.HandleFunc("GET "+authSessionPath, s.handleSessionGet)
	m.HandleFunc("DELETE "+authSessionPath, s.handleSessionDelete)

	// Browser sign-in through an OIDC provider: an authorization code flow
	// that ends in the same session, acting as a token minted for it.
	m.HandleFunc("GET "+authLoginPath+"{provider}", s.handleAuthLogin)
	m.HandleFunc("GET "+authCallbackPath, s.handleAuthCallback)
}

// requireAdmin gates the sensitive read endpoints, writing the refusal and
// the audit row when the caller is not permitted. It exists so that refusing
// a read of the audit trail is itself in the audit trail: these handlers sit
// behind the mutation middleware, not inside it, so nothing else would record
// them.
//
// Two conditions, in this order. The address must be in admin_permit_cidr,
// and the 403 says so by name, because a browser signed in with an admin
// token reads that refusal and must not report it as a failed sign-in. Then
// the caller must present a token or session, which the gate has already held
// to routeScope. Both refusals are 403. There is no tokenless exception, not
// even from loopback on a localhost-only server: every admin read can name a
// host, the operator's rule is that nobody who has not authenticated sees
// one, and a browser on the bodega host itself is as anonymous as any other.
// The localhost-only posture's tokenless mutations are a separate decision
// the mutation gate makes; a mutation that answers with the stored manifest
// passes it through the same withoutOrigin as a read.
//
// Returns true when the request may proceed.
func (s *Server) requireAdmin(w http.ResponseWriter, r *http.Request) bool {
	if !s.isAdminRequest(r) {
		s.logger.Warn("admin endpoint blocked: IP not in admin_permit_cidr",
			"client_ip", ClientIP(r), "method", r.Method, "path", r.URL.Path)
		recordDenial(s.auditDB, r, audit.DenialAdminOnly, adminCIDRDenial)
		http.Error(w, "Forbidden: "+ClientIP(r)+" is outside admin_permit_cidr, which every admin read requires whatever the credential; on the bodega host, bodega acl admin add {cidr} admits it", http.StatusForbidden)
		return false
	}
	if _, ok := tokenScopesOf(r); ok {
		return true
	}
	s.logger.Warn("admin endpoint blocked: no credential",
		"client_ip", ClientIP(r), "method", r.Method, "path", r.URL.Path)
	recordDenial(s.auditDB, r, audit.DenialTokenMissing, map[string]string{"route": "admin-read"})
	http.Error(w, "Forbidden: "+r.Method+" "+r.URL.Path+" needs a token holding admin, sent as Authorization: Bearer <token> or through a web sign-in. "+
		"No address stands in for one.", http.StatusForbidden)
	return false
}

// holdsAdmin reports whether the caller presented a token or session holding
// the admin scope. No address substitutes for one, loopback included.
func (s *Server) holdsAdmin(r *http.Request) bool {
	sc, ok := tokenScopesOf(r)
	return ok && sc.Allows(audit.ScopeAdmin, "")
}

// withoutOrigin drops the admit.MetaOrigin key, the hosts a capture came
// from, from every version of pm unless the caller holds admin. pm must be a
// copy manifest.PackageManifest.Public made, whose metadata maps are its own.
func (s *Server) withoutOrigin(r *http.Request, pm *manifest.PackageManifest) *manifest.PackageManifest {
	if pm == nil || s.holdsAdmin(r) {
		return pm
	}
	for i := range pm.Versions {
		delete(pm.Versions[i].Metadata, admit.MetaOrigin)
	}
	return pm
}

// withAptReleases sets each apt version's Releases, the releases the web UI
// files it under, from manifest.VersionEntry.AptReleases and the default
// suite, and its ReleaseVersions from versions, which aptReleaseVersions
// returns. Every other type is returned as it came, so its response does not
// change. pm must be a copy manifest.PackageManifest.Public made.
func (s *Server) withAptReleases(pm *manifest.PackageManifest, versions map[string]manifest.AptReleaseVersion) *manifest.PackageManifest {
	if pm == nil || pm.Type != manifest.TypeApt {
		return pm
	}
	for i := range pm.Versions {
		pm.Versions[i].Releases = pm.Versions[i].AptReleases(s.cfg.AptCodename)
		pm.Versions[i].ReleaseVersions = pm.Versions[i].AptReleaseVersions(s.cfg.AptCodename, versions)
	}
	return pm
}

// aptReleaseVersions is the upstream version of each apt release, by release
// name, from the mirrored Releases the audit database recorded, or nil for a
// response carrying no apt type, which then costs no query. A read that fails
// leaves every release bare, which is what the page showed before versions
// existed, rather than failing the package listing.
func (s *Server) aptReleaseVersions(ctx context.Context, typ string) map[string]manifest.AptReleaseVersion {
	if s.auditDB == nil || typ != manifest.TypeApt {
		return nil
	}
	byKey, err := s.auditDB.AptReleaseVersions(ctx)
	if err != nil {
		s.logger.Warn("could not read the recorded apt release versions, so apt releases are listed by name alone", "error", err)
		return nil
	}
	return manifest.AptReleaseVersionsByRelease(byKey, s.cfg.AptReleaseSuites())
}

// isAdminRequest checks whether the request originates from an IP in
// admin_permit_cidr. Used to gate sensitive read endpoints (audit, tokens,
// policies, config) that don't go through the mutation middleware, and it
// answers with the same predicate that middleware uses.
func (s *Server) isAdminRequest(r *http.Request) bool {
	return AdminPermits(s.aclNow().admin, net.ParseIP(ClientIP(r)))
}

// ---- Health ----------------------------------------------------------------

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "ok\n")
}

// ---- REST API --------------------------------------------------------------

// packagesResponse is the JSON envelope for /api/v1/packages: one key per
// manifest.AllTypes member, always present, empty array when the ecosystem
// holds nothing. A struct with fixed fields cannot say that — a missing key
// reads to a client as a type the server has never heard of, which is the
// same answer it gives for a typo.
type packagesResponse map[string][]*manifest.PackageManifest

func (s *Server) handleAPIPackages(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	summary := r.URL.Query().Get("summary") == "true"
	resp := make(packagesResponse, len(manifest.AllTypes))
	versions := s.aptReleaseVersions(ctx, manifest.TypeApt)
	for _, typ := range manifest.AllTypes {
		pkgs := loadPublicPackages(ctx, s.store, typ, []byte(s.pepper))
		for _, pm := range pkgs {
			s.withAptReleases(s.withoutOrigin(r, pm), versions)
		}
		if summary {
			pkgs = summarizePackages(pkgs)
		}
		resp[typ] = pkgs
	}
	writeJSON(w, http.StatusOK, resp)
}

// summarizePackages drops each version's OSV severity record, which is most of
// the list's weight once a catalog has been rescanned (22 MB of 29 MB on a
// 1,939-package catalog) and which only a single version's detail shows. The
// advisory ids stay, so a list reader can still count and filter on them.
// Public hands back fresh metadata maps, so deleting here leaves the cache as
// it was.
func summarizePackages(pkgs []*manifest.PackageManifest) []*manifest.PackageManifest {
	for _, pm := range pkgs {
		for i := range pm.Versions {
			delete(pm.Versions[i].Metadata, policy.OSVMetaSeverity)
		}
	}
	return pkgs
}

func (s *Server) handleAPIPackagesByType(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	t := r.PathValue("type")
	if !manifest.IsKnownType(t) {
		writeJSON(w, http.StatusNotFound, map[string]string{
			"error": fmt.Sprintf("unknown type %q — must be one of: %s", t, strings.Join(manifest.AllTypes, ", ")),
		})
		return
	}
	pkgs := loadPublicPackages(ctx, s.store, t, []byte(s.pepper))
	versions := s.aptReleaseVersions(ctx, t)
	for _, pm := range pkgs {
		s.withAptReleases(s.withoutOrigin(r, pm), versions)
	}
	writeJSON(w, http.StatusOK, pkgs)
}

func (s *Server) handleAPIPackage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	t := r.PathValue("type")
	name := r.PathValue("name")

	if !manifest.IsKnownType(t) {
		writeJSON(w, http.StatusNotFound, map[string]string{
			"error": fmt.Sprintf("unknown type %q", t),
		})
		return
	}
	pm, err := s.store.GetPackage(ctx, t, name)
	if err != nil {
		s.logger.Error("get package failed", "type", t, "name", name, "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if pm == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	writeJSON(w, http.StatusOK, packageResponse{
		PackageManifest: s.withAptReleases(s.withoutOrigin(r, pm.Public([]byte(s.pepper))), s.aptReleaseVersions(ctx, t)),
		ClientConfig:    s.clientFiles(r, t, pm),
	})
}

// packageResponse is GET /api/v1/packages/{type}/{name}: the manifest the
// read API publishes, with the client configuration for it beside the
// manifest's own keys. The version-scoped route leaves it off, because its
// body is a manifest an operator copies back into `pkg import`.
type packageResponse struct {
	*manifest.PackageManifest
	ClientConfig []clientconf.File `json:"client_config"`
}

// clientFiles renders what a client of pm installs, one file per variant the
// route serves: every served suite the package is published to, every ABI,
// every binary version. A hidden package gets none, since its routes 404 and
// configuration for it points a client at nothing.
func (s *Server) clientFiles(r *http.Request, t string, pm *manifest.PackageManifest) []clientconf.File {
	out := []clientconf.File{}
	if isPackageHidden(pm) {
		return out
	}
	in := clientconf.Inputs{Base: s.publicBase(r), GitUpstreams: s.cfg.GitUpstreams, BinaryUpstreams: s.cfg.BinaryUpstreams,
		RpmRepos: s.cfg.RpmRepoNames()}
	switch t {
	case manifest.TypeApt:
		in.Apt = s.aptSourcesForPackage(r, pm)
	case manifest.TypeFreeBSD:
		for _, repo := range s.freeBSDStatusFor(r).Repos {
			if repo.Repo == pm.Name {
				in.FreeBSD = append(in.FreeBSD, repo)
			}
		}
	case manifest.TypeGit:
		for _, ve := range pm.Versions {
			if !ve.Hidden {
				in.GitBundles = append(in.GitBundles, clientconf.GitBundle{Name: pm.Name, Ref: ve.Ref, Release: ve.IsRelease()})
			}
		}
	case manifest.TypeBinary:
		// No pepper, no link: the read API publishes the withheld alias for
		// every entry then, and a stored-name link would reach whichever
		// entry of the version comes first rather than this one.
		if s.pepper == "" {
			break
		}
		key := []byte(s.pepper)
		public := pm.Public(key)
		typeBackend := s.cfg.StorageByType[manifest.TypeBinary]
		for i, ve := range pm.Versions {
			if ve.Hidden {
				continue
			}
			p, ok := clientconf.NamespacedBinaryPath(pm.Name, s.cfg.BinaryUpstreams)
			if !ok {
				p, ok = pm.BinaryLinkName(key, typeBackend, i)
			}
			if ok {
				in.Binary = append(in.Binary, clientconf.BinaryLink{Filename: public.Versions[i].Filename, Path: p})
			}
		}
	}
	return append(out, clientconf.ForType(t, in)...)
}

// aptSourcesForPackage picks the rendered blocks for the served suites pm is
// published to, in the order /api/v1/status lists them, and the first block
// when it names none: an entry with no suites of its own is in the default.
// Picking from the status blocks keeps the mirrored and filtered codenames'
// trust forms, which a stanza rendered here from the suite alone would lose.
// A block is matched on the key it is served under, never its rendered
// codename: a vendor archive's noble is not where a package published to the
// default archive's noble lives.
func (s *Server) aptSourcesForPackage(r *http.Request, pm *manifest.PackageManifest) []aptsources.Sources {
	blocks := s.aptStatusFor(r).Sources
	want := map[string]bool{}
	captured := map[string]bool{}
	for _, ve := range pm.Versions {
		if ve.Hidden {
			continue
		}
		if len(ve.Suites) == 0 && ve.CaptureSuite != "" {
			captured[ve.CaptureSuite] = true
			continue
		}
		for _, suite := range ve.EffectiveSuites(s.cfg.AptCodename) {
			want[suite] = true
		}
	}
	var out []aptsources.Sources
	for _, b := range blocks {
		key := s.aptSourceKey(b)
		if want[key] || (b.Mirrored && b.Archive == "" && captured[aptPocketRelease(key)]) {
			out = append(out, b)
		}
	}
	if len(out) == 0 && len(blocks) > 0 {
		out = blocks[:1]
	}
	return out
}

// aptPocketRelease names the release a mirrored distribution suite belongs to:
// noble for noble, noble-updates, noble-security, noble-backports and
// noble-proposed, and "" for anything else.
//
// A version captured from a host's dpkg database names no suite. It reached
// that host through the distribution's mirrored pockets, so its client lines
// are those pockets, not the default suite, which is where entries bodega
// builds are published and which never lists a captured version. A vendor
// suite in the default archive (noble-auth-51) is not a pocket of noble.
func aptPocketRelease(suite string) string {
	if rel := manifest.AptSuiteRelease(suite); rel != suite {
		return rel
	}
	if strings.Contains(suite, "-") || strings.Contains(suite, "/") {
		return ""
	}
	return suite
}

// handleAPIPackageVersion returns a PackageManifest scoped to a single
// version — all top-level fields intact, Versions containing only the
// matching entry. The payload remains a valid PackageManifest so clients
// can round-trip it through `pkg import` or the editor. 404s when the
// package or the version is not found.
func (s *Server) handleAPIPackageVersion(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	t := r.PathValue("type")
	name := r.PathValue("name")
	version := r.PathValue("version")

	if !manifest.IsKnownType(t) {
		writeJSON(w, http.StatusNotFound, map[string]string{
			"error": fmt.Sprintf("unknown type %q", t),
		})
		return
	}
	pm, err := s.store.GetPackage(ctx, t, name)
	if err != nil {
		s.logger.Error("get package failed", "type", t, "name", name, "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if pm == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "package not found"})
		return
	}
	scoped := s.withAptReleases(s.withoutOrigin(r, pm.Public([]byte(s.pepper))), s.aptReleaseVersions(ctx, t)).ScopeToVersion(version)
	if scoped == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{
			"error": fmt.Sprintf("version %q not found in %s/%s", version, t, name),
		})
		return
	}
	writeJSON(w, http.StatusOK, scoped)
}

// Commit is the git SHA the running binary was built from. main stamps it at
// init, as it does builder.Version, because -ldflags reaches only package
// main and nothing under internal/ may import it. Empty means nothing wired
// main to this.
var Commit string

// statusResponse is the JSON shape for /api/v1/status.
type statusResponse struct {
	Healthy bool `json:"healthy"`
	// Version is the build stamp, omitted for a non-admin caller. A package
	// repository answers the whole fleet, so its build number is a public
	// statement of which advisories apply to it unless the field is gated the
	// way spool.Dir is.
	Version string `json:"version,omitempty"`
	// Commit is the full SHA the binary was built from, gated with Version
	// for the same reason: it names the build as exactly as the stamp does.
	Commit     string         `json:"commit,omitempty"`
	EntryCount map[string]int `json:"entry_count"`
	Apt        aptStatus      `json:"apt"`
	FreeBSD    freebsdStatus  `json:"freebsd"`
	Spool      spoolStats     `json:"spool"`
	// Memory is the Go memory limit in force, for an admin caller only: the
	// cgroup or host size it is a share of is a fact about the machine.
	Memory         *MemoryLimit         `json:"memory,omitempty"`
	BackendEntries []backendEntryStatus `json:"backend_entries,omitempty"`
	Error          string               `json:"error,omitempty"`
	// ClientSetupSHA256 is the digest of GET /client/setup.sh, published
	// here so a host can check the script before running it.
	ClientSetupSHA256 string `json:"client_setup_sha256"`
	// OsqueryShipSHA256 is the digest of GET /client/osquery-ship.sh.
	OsqueryShipSHA256 string `json:"osquery_ship_sha256"`
	// UpstreamTLSPostQuantum is upstream_tls_post_quantum in force, for an
	// admin caller only, so an opt-out to classical key exchange is visible
	// without reading the config file.
	UpstreamTLSPostQuantum *bool `json:"upstream_tls_post_quantum,omitempty"`
	// Inventory counts the mapped hosts by reporting state, for every
	// caller: it names no host, so a monitor alerting on a stale one holds
	// no credential that could list them. Omitted when no inventory source
	// is configured, or the counts could not be read.
	Inventory *reconcile.Health `json:"inventory,omitempty"`
}

// backendEntryStatus is one probe row, reported against the backend that
// answered it. backend carries no omitempty: a row that names no backend is
// the report this shape exists to replace, and a consumer cannot tell an
// absent name from a local install by looking at the key. healthy is this
// row's own probe, so a caller that cannot see error still learns which
// backend failed, and error is never omitted: an empty string there is a
// withheld or absent failure, and a missing key would read as a server that
// predates the field.
type backendEntryStatus struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Key     string `json:"key"`
	Present bool   `json:"present"`
	Frozen  bool   `json:"frozen,omitempty"`
	Backend string `json:"backend"`
	Healthy bool   `json:"healthy"`
	Error   string `json:"error"`
}

func (s *Server) handleAPIStatus(w http.ResponseWriter, r *http.Request) {
	spool := s.spool.stats()
	version, commit := builder.Version, Commit
	freebsd := s.freeBSDStatusFor(r)
	admin := s.isAdminRequest(r)
	if !admin {
		spool.Dir = ""
		version, commit = "", ""
		// key_error quotes a load failure, and pkgsign's likeliest one names
		// the key file by path and reports that its mode leaves the private
		// key readable beyond its owner. That is the storage root, the
		// filename and how to use them, handed to a caller already denied
		// spool.Dir. signed and fingerprint stay public: a fingerprint is
		// published on purpose and no client can verify a catalogue without
		// it.
		freebsd.KeyError = ""
		// A refusal quotes the entry's url, and the url may carry upstream
		// credentials. repo and abi stay public so a client can tell a
		// refused repository from an absent one.
		for i := range freebsd.Refused {
			if !freebsd.Refused[i].public {
				freebsd.Refused[i].Error = ""
			}
		}
	}
	entryCount := make(map[string]int, len(manifest.AllTypes))
	for _, typ := range manifest.AllTypes {
		entryCount[typ] = len(s.store.ListPackages(typ))
	}
	var memory *MemoryLimit
	var postQuantum *bool
	if admin {
		m := s.memory
		memory = &m
		pq := s.cfg.UpstreamPostQuantum()
		postQuantum = &pq
	}
	resp := statusResponse{
		Healthy:    true,
		Memory:     memory,
		Version:    version,
		Commit:     commit,
		Apt:        s.aptStatusFor(r),
		FreeBSD:    freebsd,
		Spool:      spool,
		EntryCount: entryCount,

		ClientSetupSHA256: clientSetupSHA256,
		OsqueryShipSHA256: osqueryShipSHA256,

		UpstreamTLSPostQuantum: postQuantum,
		Inventory:              s.inventoryHealth(r.Context()),
	}

	if s.stores == nil {
		resp.Healthy = false
		resp.Error = "storage backend not configured"
		writeJSON(w, http.StatusServiceUnavailable, resp)
		return
	}

	// Probe the apt pool on every backend, one row each. dists/ is generated
	// per request and never stored, so it cannot answer whether the object
	// store holds anything; the pool is what upload writes, and its prefix
	// names no codename.
	//
	// This is the inverse of the listing fan-out's policy, and deliberately.
	// A package index fails the whole request on a backend error, because a
	// short index is indistinguishable from packages having been withdrawn and
	// apt acts on the difference. A diagnostic exists to say which backend is
	// broken, so it reports every backend it could reach, marks the one it
	// could not, and calls the server unhealthy.
	for _, ns := range s.stores.All() {
		row := backendEntryStatus{
			Type:    manifest.TypeApt,
			Name:    "apt-pool",
			Key:     manifest.AptPoolPrefix,
			Backend: ns.Name,
		}
		keys, err := ns.Store.List(r.Context(), manifest.AptPoolPrefix)
		if err != nil {
			resp.Healthy = false
			resp.Error = "one or more storage backends failed to respond"
			// A local backend's List failure names the directory it could not
			// walk, a path under storage_path; an s3 backend's names the
			// bucket, which /api/v1/config keeps admin-only. healthy and backend
			// stay public: they say which backend is broken without saying
			// where it keeps its bytes.
			if admin {
				row.Error = err.Error()
			}
			s.logger.Error("object store probe failed", "backend", ns.Name, "prefix", manifest.AptPoolPrefix, "error", err)
		} else {
			row.Healthy = true
			row.Present = len(keys) > 0
		}
		resp.BackendEntries = append(resp.BackendEntries, row)
	}

	writeJSON(w, http.StatusOK, resp)
}

// configResponse is the non-sensitive subset of Config for /api/v1/config.
type configResponse struct {
	Bucket      string `json:"bucket"`
	Region      string `json:"region"`
	ManifestDir string `json:"manifest_dir"`
}

func (s *Server) handleAPIConfig(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	resp := configResponse{
		Bucket:      s.cfg.Bucket,
		Region:      s.cfg.Region,
		ManifestDir: s.cfg.ManifestDir,
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAPIMetrics(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	// Try cached metrics first (fast path).
	m, err := s.store.LoadMetrics(ctx)
	if err != nil || m == nil {
		// Fallback: compute on demand.
		m = s.store.ComputeMetrics(ctx)
	}
	writeJSON(w, http.StatusOK, m)
}

// ---- Mutation API ----------------------------------------------------------

func (s *Server) handleCreateEntry(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	t := r.PathValue("type")
	s.mu.Lock()
	defer s.mu.Unlock()

	if !manifest.IsKnownType(t) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": fmt.Sprintf("unknown type %q", t)})
		return
	}

	// All types accept a PackageManifest with at least one VersionEntry.
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20) // 1 MiB ceiling
	var pm manifest.PackageManifest
	if err := json.NewDecoder(r.Body).Decode(&pm); err != nil {
		if err.Error() == "http: request body too large" {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request body too large"})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	pm.Type = t

	// Conflict is checked before admission, which records its decision and
	// can take the provenance pin: a 409 stores nothing, so neither may
	// outlive it. A manifest both malformed and already present therefore
	// reports the clash.
	existing, _ := s.store.GetPackage(ctx, t, pm.Name)
	if existing != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "package already exists"})
		return
	}

	// An HTTP caller is not the process owner, so the audit rows this writes
	// carry no actor rather than the server's; the admission rows carry the
	// identity the request resolved to instead.
	dropped := admit.CarryBaseline(&pm, nil)
	res := admit.AdmitAs(ctx, s.policy, s.auditDB, s.cfg, &pm, admit.Who{Identity: Identity(r)})
	for _, warning := range append(baselineDropped(dropped), res.Warnings...) {
		s.logger.Warn("manifest accepted with a warning", "type", t, "name", pm.Name, "warning", warning)
	}
	switch res.Decision {
	case admit.Invalid:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": res.Reason})
		return
	case admit.PolicyBlocked:
		s.logger.Warn("create rejected by policy", "type", t, "name", pm.Name, "reason", res.Reason, "incident", res.Incident)
		f := admitRefusal(t, pm.Name, admitBlock{check: res.Check, version: res.Version, incident: res.Incident, details: res.Details})
		f.client = refusalClientAPI
		f.write(w, r)
		return
	}

	dated := admit.Result{}
	admit.RecordPublished(ctx, &pm, nil, &dated)
	for _, warning := range dated.Warnings {
		s.logger.Warn("manifest accepted with a warning", "type", t, "name", pm.Name, "warning", warning)
	}

	if err := s.store.SavePackage(ctx, &pm); err != nil {
		s.logger.Error("save package failed", "type", t, "name", pm.Name, "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if err := s.store.SaveIndex(ctx); err != nil {
		s.logger.Error("save index failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	s.recordPackageChange(r, audit.EventCreate, t, pm.Name, "", nil, manifestJSON(&pm))
	s.rebuildAptIndexAfterWrite(ctx, t)
	writeJSON(w, http.StatusCreated, &pm)
}

func (s *Server) handleDeleteEntry(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	t := r.PathValue("type")
	name := r.PathValue("name")
	s.mu.Lock()
	defer s.mu.Unlock()

	// Check frozen status.
	before, frozen, findErr := s.isFrozen(ctx, t, name)
	if findErr != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": findErr.Error()})
		return
	}
	if frozen {
		// Freeze is a protection control, so this row answers "who tried to
		// remove a pinned artifact". The middleware chain let the request
		// through — the caller cleared the admin gate — which is what makes
		// the attempt worth a record rather than noise.
		f := frozenRefusal(t, name)
		f.client = refusalClientAPI
		recordDenial(s.auditDB, r, audit.DenialFrozenEntry,
			map[string]string{"pkg_type": t, "pkg_name": name, "incident": f.incident})
		f.write(w, r)
		return
	}

	if err := s.store.DeletePackage(ctx, t, name); err != nil {
		s.logger.Error("delete package failed", "type", t, "name", name, "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if err := s.store.SaveIndex(ctx); err != nil {
		s.logger.Error("save index failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	s.recordPackageChange(r, audit.EventDelete, t, name, "", manifestJSON(before), nil)
	s.rebuildAptIndexAfterWrite(ctx, t)

	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "type": t, "name": name})
}

// rebuildAptIndexAfterWrite regenerates the apt snapshot when a mutation
// touched apt. Without it the snapshot outlives the write that invalidated it,
// which is the same stale-index defect the snapshot was introduced to fix,
// only slower. Other package types have no generated index to go stale, and
// the rebuild lists the pool, so it is not free.
//
// The request context is deliberately dropped. The write has already
// committed by this point, so a client that hangs up mid-response would
// otherwise cancel the pool listing and leave the index describing the state
// before its own write — a 201 that is honest about the write and silent
// about the index. The startup and SIGHUP paths detach for the same reason.
func (s *Server) rebuildAptIndexAfterWrite(_ context.Context, t string) {
	if t != manifest.TypeApt {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), aptRebuildTimeout)
	defer cancel()
	s.rebuildAptSnapshot(ctx)
}

// isFrozen loads a named package and reports whether all its versions are
// frozen, or an error if it is not found.
func (s *Server) isFrozen(ctx context.Context, t, name string) (*manifest.PackageManifest, bool, error) {
	pm, err := s.store.GetPackage(ctx, t, name)
	if err != nil {
		return nil, false, err
	}
	if pm == nil {
		return nil, false, fmt.Errorf("%s package %q not found", t, name)
	}
	// Consider the package frozen when all versions are frozen.
	if len(pm.Versions) == 0 {
		return pm, false, nil
	}
	for _, ve := range pm.Versions {
		if !ve.Frozen {
			return pm, false, nil
		}
	}
	return pm, true, nil
}

// manifestJSON is the form the CLI hands audit.FormatDiff, so a row written
// through the API diffs the same way as one written by bodega pkg.
func manifestJSON(pm *manifest.PackageManifest) []byte {
	b, _ := json.MarshalIndent(pm, "", "  ")
	return b
}

// recordPackageChange writes the lifecycle row for a package change made
// through the REST API, once the change is saved. Actor stays empty: an HTTP
// caller is not the process owner, so the row names the client address and
// the identity the request resolved to. The bounded context keeps a held
// audit writer from stalling the response past auditWriteTimeout.
func (s *Server) recordPackageChange(r *http.Request, ev audit.EventType, t, name, version string, before, after []byte) {
	if s.auditDB == nil {
		return
	}
	ctx, cancel := auditContext(r)
	defer cancel()
	if err := s.auditDB.Record(ctx, audit.Event{
		EventType:  ev,
		PkgType:    t,
		PkgName:    name,
		PkgVersion: version,
		ClientIP:   ClientIP(r),
		Identity:   Identity(r),
		Status:     "success",
		Details:    audit.FormatDiff(before, after),
	}); err != nil {
		s.logger.Error("audit write failed, package change not recorded", "event", ev, "type", t, "name", name, "error", err)
	}
}

// ---- Hide / Freeze API -----------------------------------------------------

func (s *Server) handleToggleHidden(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	t := r.PathValue("type")
	name := r.PathValue("name")
	version := r.PathValue("version") // empty if not in URL
	s.mu.Lock()
	defer s.mu.Unlock()

	pm, err := s.store.GetPackage(ctx, t, name)
	if err != nil || pm == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	before := manifestJSON(pm)
	for i := range pm.Versions {
		if version != "" && pm.Versions[i].Version != version {
			continue
		}
		pm.Versions[i].Hidden = !pm.Versions[i].Hidden
	}
	if err := s.store.SavePackage(ctx, pm); err != nil {
		s.logger.Error("save package failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	s.recordPackageChange(r, audit.EventHide, t, name, version, before, manifestJSON(pm))
	_ = s.store.SaveIndex(ctx)
	s.rebuildAptIndexAfterWrite(ctx, t)
	writeJSON(w, http.StatusOK, s.withoutOrigin(r, pm.Public([]byte(s.pepper))))
}

func (s *Server) handleToggleFreeze(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	t := r.PathValue("type")
	name := r.PathValue("name")
	version := r.PathValue("version")
	s.mu.Lock()
	defer s.mu.Unlock()

	pm, err := s.store.GetPackage(ctx, t, name)
	if err != nil || pm == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	before := manifestJSON(pm)
	for i := range pm.Versions {
		if version != "" && pm.Versions[i].Version != version {
			continue
		}
		pm.Versions[i].Frozen = !pm.Versions[i].Frozen
	}
	if err := s.store.SavePackage(ctx, pm); err != nil {
		s.logger.Error("save package failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	s.recordPackageChange(r, audit.EventFreeze, t, name, version, before, manifestJSON(pm))
	_ = s.store.SaveIndex(ctx)
	s.rebuildAptIndexAfterWrite(ctx, t)
	writeJSON(w, http.StatusOK, s.withoutOrigin(r, pm.Public([]byte(s.pepper))))
}

// ---- Audit API -------------------------------------------------------------

func (s *Server) handleAPIAudit(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	if s.auditDB == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "audit database not configured"})
		return
	}
	// 501 rather than 503: a write-only sink is a configuration this server
	// will keep having, so "try again later" would be a lie. An empty 200 on a
	// server that is recording everything is the worst available answer.
	if !s.auditDB.EventsQueryable() {
		writeJSON(w, http.StatusNotImplemented, map[string]string{
			"error": (&audit.UnqueryableSinkError{Sink: s.auditDB.SinkName(), Op: "the audit events this endpoint returns"}).Error(),
			"sink":  s.auditDB.SinkName(),
		})
		return
	}
	q := r.URL.Query()
	f := audit.Filter{
		EventType: audit.EventType(q.Get("type")),
		PkgType:   q.Get("pkg_type"),
		PkgName:   q.Get("name"),
		ClientIP:  q.Get("client"),
		Identity:  q.Get("identity"),
		Kind:      q.Get("kind"),
		Limit:     50,
	}
	if err := audit.ValidateFetchKind(f.Kind); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "kind: " + err.Error()})
		return
	}
	if since := q.Get("since"); since != "" {
		if t, err := time.Parse("2006-01-02", since); err == nil {
			f.Since = t
		} else if t, err := time.Parse(time.RFC3339, since); err == nil {
			f.Since = t
		}
	}
	if limit := q.Get("limit"); limit != "" {
		var n int
		if _, err := fmt.Sscanf(limit, "%d", &n); err == nil && n > 0 {
			f.Limit = n
		}
	}
	// Unlike since and limit, a cursor that does not parse is refused: read
	// newest first, a poller would take the wrong end of the window for the
	// next page and never notice.
	if after := q.Get("after_id"); after != "" {
		id, err := strconv.ParseInt(after, 10, 64)
		if err != nil || id < 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "after_id must be a non-negative integer, the ID of the last event read"})
			return
		}
		f.AfterID = &id
	}
	const maxAuditLimit = 5000
	if f.Limit > maxAuditLimit {
		f.Limit = maxAuditLimit
	}
	events, err := s.auditDB.Query(r.Context(), f)
	if err != nil {
		s.logger.Error("audit query failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, events)
}

// ---- Token API -------------------------------------------------------------

func (s *Server) handleListTokens(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	if s.auditDB == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "audit database not configured"})
		return
	}
	tokens, err := s.auditDB.ListTokens(r.Context())
	if err != nil {
		s.logger.Error("list tokens failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, tokens)
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	if s.auditDB == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "audit database not configured"})
		return
	}
	if s.pepper == "" {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "pepper not configured"})
		return
	}
	// The token records who minted it, so the override quorum can discount a
	// vote cast on a token the requester minted. That needs a caller with an
	// identity, in the localhost-only posture too. The token naming it is held
	// to superadmin here for the reason overrideCaller gives.
	createdBy, tok := s.overrideIdentity(r)
	if tok != nil && !authorizeScope(w, r, s.auditDB, s.logger, *tok) {
		return
	}
	if createdBy == "" {
		recordDenial(s.auditDB, r, audit.DenialTokenMissing, map[string]string{"route": "tokens"})
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "minting a token over the API requires a token bound to an identity " +
			"(bodega identity bind token <id> <identity>) or one from bodega login or POST /api/v1/auth/exchange, " +
			"sent as Authorization: Bearer <token>; on the bodega host, bodega token generate needs none"})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req struct {
		Label   string `json:"label"`
		Expiry  string `json:"expiry"`
		Comment string `json:"comment"`
		Scope   string `json:"scope"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if req.Label == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "label is required"})
		return
	}
	// No default scope: a token minted without saying what it is for would
	// otherwise be minted for everything.
	scope, err := audit.CanonicalScopes(req.Scope)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "scope: " + err.Error()})
		return
	}

	token, id, err := mintToken()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	hash := audit.HashToken(token, s.pepper)

	// Parse expiry.
	var expiresAt *time.Time
	expiry := req.Expiry
	if expiry == "" {
		expiry = "365d"
	}
	if expiry != "never" {
		t, err := parseTokenExpiry(expiry)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid expiry: " + err.Error()})
			return
		}
		expiresAt = &t
	}

	ctx := r.Context()
	if err := s.auditDB.InsertScopedToken(ctx, id, req.Label, hash, req.Comment, scope, createdBy, expiresAt); err != nil {
		s.logger.Error("insert token failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}

	resp := map[string]interface{}{
		"token": token,
		"id":    id,
		"label": req.Label,
		"scope": scope,
	}
	if expiresAt != nil {
		resp["expires_at"] = expiresAt.Format(time.RFC3339)
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) handleRevokeToken(w http.ResponseWriter, r *http.Request) {
	if s.auditDB == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "audit database not configured"})
		return
	}
	id := r.PathValue("id")
	found, err := s.auditDB.DeleteToken(r.Context(), id)
	if err != nil {
		s.logger.Error("revoke token failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "token not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked", "id": id})
}

// ---- Policy API ------------------------------------------------------------

func (s *Server) handleListPolicies(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	if s.auditDB == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "audit database not configured"})
		return
	}
	typeFilter := r.URL.Query().Get("type")
	var rules []audit.PolicyInfo
	var err error
	if typeFilter != "" {
		rules, err = s.auditDB.GetPoliciesByType(r.Context(), typeFilter)
	} else {
		rules, err = s.auditDB.ListPolicies(r.Context())
	}
	if err != nil {
		s.logger.Error("list policies failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, rules)
}

// handlePolicyReport serves the report `bodega policy report --json` prints,
// so a reader holding an admin token can watch a rollout without a shell on
// the bodega host.
func (s *Server) handlePolicyReport(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	if s.auditDB == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "audit database not configured"})
		return
	}
	if !s.auditDB.EventsQueryable() {
		writeJSON(w, http.StatusNotImplemented, map[string]string{
			"error": (&audit.UnqueryableSinkError{Sink: s.auditDB.SinkName(), Op: "the admission decisions this report reads"}).Error(),
			"sink":  s.auditDB.SinkName(),
		})
		return
	}
	since := r.URL.Query().Get("since")
	if since == "" {
		since = "7d"
	}
	window, err := config.ParseTTL(since)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "since: " + err.Error()})
		return
	}
	rep, err := policy.ReadReport(r.Context(), s.auditDB, s.store, time.Now().Add(-window))
	if err != nil {
		s.logger.Error("policy report failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleCreatePolicy(w http.ResponseWriter, r *http.Request) {
	if s.auditDB == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "audit database not configured"})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req struct {
		RegistryType       string `json:"registry_type"`
		Pattern            string `json:"pattern"`
		Comment            string `json:"comment"`
		ConfirmNearPopular string `json:"confirm_near_popular"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if err := policy.ValidateType(req.RegistryType); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if req.Pattern == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "pattern is required"})
		return
	}
	kind := policy.RuleKindForType(req.RegistryType)
	ctx := r.Context()

	// An existing rule is answered before the near-popular comparison, so a
	// client is never told to confirm a name it could not insert anyway.
	existing, ok, err := s.auditDB.FindPolicy(ctx, req.RegistryType, kind, req.Pattern)
	if err != nil {
		s.logger.Error("look up policy failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if ok {
		writeJSON(w, http.StatusConflict, map[string]string{
			"error": fmt.Sprintf("%s %s %q already exists", req.RegistryType, kind, req.Pattern),
			"id":    existing.ID,
		})
		return
	}

	check, err := policy.ConfirmNearPopular(ctx, s.auditDB, req.RegistryType, req.Pattern, req.ConfirmNearPopular)
	var near *policy.NearPopularError
	if errors.As(err, &near) {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":        err.Error(),
			"near_popular": near.Popular,
			"distance":     near.Distance,
		})
		return
	}
	if err != nil {
		s.logger.Warn("policy rule not compared with the popular names", "type", req.RegistryType, "pattern", req.Pattern, "error", err)
	}

	idBytes := make([]byte, 16)
	if _, err := cryptoRand.Read(idBytes); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	id := hex.EncodeToString(idBytes)

	rule := audit.PolicyInfo{
		ID:           id,
		RegistryType: req.RegistryType,
		RuleKind:     kind,
		Pattern:      req.Pattern,
		Comment:      req.Comment,
		CreatedBy:    "api",
	}
	if err := s.auditDB.InsertPolicy(ctx, rule); err != nil {
		s.logger.Error("insert policy failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if s.policy != nil {
		s.policy.Invalidate()
	}
	_ = s.auditDB.Record(ctx, audit.Event{
		EventType: audit.EventCreate,
		PkgType:   "policy",
		PkgName:   req.RegistryType + ":" + req.Pattern,
		ClientIP:  ClientIP(r),
		Status:    "success",
		Details:   fmt.Sprintf("id=%s kind=%s", id, kind) + check.AuditDetails(),
	})
	writeJSON(w, http.StatusCreated, rule)
}

func (s *Server) handleRevokePolicy(w http.ResponseWriter, r *http.Request) {
	if s.auditDB == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "audit database not configured"})
		return
	}
	id := r.PathValue("id")
	found, err := s.auditDB.DeletePolicyByID(r.Context(), id)
	if err != nil {
		s.logger.Error("revoke policy failed", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "policy not found"})
		return
	}
	if s.policy != nil {
		s.policy.Invalidate()
	}
	_ = s.auditDB.Record(r.Context(), audit.Event{
		EventType: audit.EventDelete,
		PkgType:   "policy",
		PkgName:   id,
		ClientIP:  ClientIP(r),
		Status:    "success",
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked", "id": id})
}

// parseTokenExpiry converts an expiry string to a time. Accepts "30d", "1y", "2027-01-01".
func parseTokenExpiry(s string) (time.Time, error) {
	now := time.Now().UTC()
	if strings.HasSuffix(s, "d") {
		var days int
		if _, err := fmt.Sscanf(s, "%dd", &days); err == nil && days > 0 {
			return now.AddDate(0, 0, days), nil
		}
	}
	if strings.HasSuffix(s, "y") {
		var years int
		if _, err := fmt.Sscanf(s, "%dy", &years); err == nil && years > 0 {
			return now.AddDate(years, 0, 0), nil
		}
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return t, nil
	}
	return time.Time{}, fmt.Errorf("expected duration (30d, 1y), date (2027-01-01), or 'never'")
}

// ---- Storage resolution ----------------------------------------------------

// typeStore returns the backend for regenerable, type-scoped objects:
// generated indexes, proxy-cache entries, attestation blobs and artifacts
// whose handler holds no manifest entry. Returns nil when no storage backend
// was configured, which every caller reports as 503 via requireStorage.
func (s *Server) typeStore(typ string) storage.ObjectStore {
	if s.stores == nil {
		return nil
	}
	return s.stores.ForType(typ)
}

// versionStore returns the backend recorded for one artifact.
//
// It reads the name on the version entry and never the config hierarchy. The
// hierarchy decides where the next write goes; an artifact already written is
// wherever it was written, so consulting it here would 404 everything placed
// under the previous rule. An empty recorded name is the default backend —
// see the contract on manifest.VersionEntry.Storage.
//
// A request whose manifest entry does not exist is not an error. Generated
// indexes, proxy-cache entries and attestation blobs carry no version to
// record a name against, and every one of them is regenerable, so
// the type rule is safe for them at both read and write.
func (s *Server) versionStore(ctx context.Context, typ, pkg, version string) (storage.ObjectStore, error) {
	if s.stores == nil {
		return nil, nil
	}
	if pkg == "" {
		return s.stores.ForType(typ), nil
	}
	pm, err := s.store.GetPackage(ctx, typ, pkg)
	if err != nil || pm == nil {
		return s.stores.ForType(typ), nil
	}
	for _, ve := range pm.Versions {
		if ve.Version == version || (version != "" && ve.Ref == version) {
			return s.stores.ByName(ve.Storage)
		}
	}
	return s.stores.ForType(typ), nil
}

// proxyVersion serves an artifact from the backend its manifest entry names.
//
// An unresolvable name is 502, not a fallback to another backend: the digest
// generateAptPackages publishes is recorded against one specific backend, so
// serving bytes from a different one is the signature the checksum machinery
// exists to flag.
func (s *Server) proxyVersion(w http.ResponseWriter, r *http.Request, typ, pkg, version, key string) {
	store, err := s.versionStore(r.Context(), typ, pkg, version)
	if err != nil {
		s.logger.Error("storage backend recorded for artifact is not configured",
			"type", typ, "package", pkg, "version", version, "key", key, "error", err)
		http.Error(w, "storage backend error", http.StatusBadGateway)
		return
	}
	s.serveArtifact(w, r, store, key, s.entryDigest(r.Context(), typ, pkg, version, key))
}

// entryDigest returns the ArtifactDigest a version entry recorded, when that
// entry's single artifact key is key. A version holding several objects (a
// pypi release's wheels, gomod's .zip beside .info and .mod) records a digest
// naming none of them in particular, so it is not lent to any.
func (s *Server) entryDigest(ctx context.Context, typ, pkg, version, key string) string {
	if s.store == nil || pkg == "" {
		return ""
	}
	pm, err := s.store.GetPackage(ctx, typ, pkg)
	if err != nil || pm == nil {
		return ""
	}
	for _, ve := range pm.Versions {
		if ve.Version != version && (version == "" || ve.Ref != version) {
			continue
		}
		if ve.ArtifactDigest == "" {
			return ""
		}
		if keys, err := manifest.ArtifactKeys(pm, ve); err == nil && len(keys) == 1 && keys[0] == key {
			return ve.ArtifactDigest
		}
		return ""
	}
	return ""
}

// proxyVersionOrRefuse serves the artifact its manifest entry names, and
// answers reason instead of a bare 404 when no backend holds it.
//
// It exists for the two routes that cannot proxy an uncatalogued name: pypi,
// where a wheel URL is read out of the simple index rather than composed, and
// helm, where the chart repository is recorded per version entry so there is no
// host to reach. A bare 404 on either reads as "no such artifact upstream",
// which is a different problem with a different fix; what is actually missing
// is the entry, and the operator needs to be told that and given the command.
//
// The Head is what separates the two answers, and a Head that errors falls
// through to proxyS3 rather than refusing: a backend that cannot be read has
// not established that the object is absent, and proxyS3 reports that as 502.
//
// reason reaches every caller, token or not, so a URL in it is cut the way a
// published manifest url is. logArgs carry what the operator needs and the
// caller does not.
func (s *Server) proxyVersionOrRefuse(w http.ResponseWriter, r *http.Request, typ, pkg, version, key, reason string, logArgs ...any) {
	store, err := s.versionStore(r.Context(), typ, pkg, version)
	if err != nil {
		s.logger.Error("storage backend recorded for artifact is not configured",
			"type", typ, "package", pkg, "version", version, "key", key, "error", err)
		http.Error(w, "storage backend error", http.StatusBadGateway)
		return
	}
	if !s.requireStorage(w, store) {
		return
	}
	status, headErr := store.Head(r.Context(), key)
	if headErr != nil {
		s.logger.Error("s3 head check failed", "key", key, "error", headErr)
	} else if status == nil || !status.Exists {
		s.logger.Info("refused an artifact no manifest entry names and no backend holds",
			append([]any{"type", typ, "package", pkg, "version", version, "key", key}, logArgs...)...)
		http.Error(w, reason, http.StatusNotFound)
		return
	}
	s.serveArtifact(w, r, store, key, s.entryDigest(r.Context(), typ, pkg, version, key))
}

// listFanout unions List across every backend a read of typ may reach.
//
// One backend failing fails the whole call. A partial index is worse than an
// error: a client cannot tell a short PEP 503 or Packages list from packages
// having been withdrawn, and acts on the difference.
//
// The union is sorted here rather than merged: ObjectStore.List guarantees each
// backend's own order, but concatenating two sorted lists is not sorted and
// deduplication drops entries from either one. Packages.gz is gzipped per
// request, so an unstable order changes the bytes and every client refetches.
func (s *Server) listFanout(ctx context.Context, typ, prefix string) ([]string, error) {
	if s.stores == nil {
		return nil, nil
	}
	seen := map[string]struct{}{}
	var keys []string
	for _, ns := range s.stores.Fanout(ctx, typ, s.recordedBackends(ctx, typ)) {
		got, err := ns.Store.List(ctx, prefix)
		if err != nil {
			return nil, fmt.Errorf("list %q on storage backend %q: %w", prefix, ns.Name, err)
		}
		for _, k := range got {
			if _, dup := seen[k]; dup {
				continue
			}
			seen[k] = struct{}{}
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys, nil
}

// recordedBackends returns every backend name the manifests hold for this
// type: the name on each version entry, plus each package's storage_policy for
// the versions it has not been applied to yet.
//
// The fan-out needs this because config cannot answer it. A package moved with
// 'bodega pkg move', or placed by its own policy, sits on a backend no
// storage_by_type key for its type names, and an index built without it would
// be short by exactly that package.
func (s *Server) recordedBackends(ctx context.Context, typ string) []string {
	seen := map[string]struct{}{}
	var names []string
	add := func(name string) {
		if name == "" {
			return
		}
		if _, dup := seen[name]; dup {
			return
		}
		seen[name] = struct{}{}
		names = append(names, name)
	}
	for _, pkg := range s.store.ListPackages(typ) {
		pm, err := s.store.GetPackage(ctx, typ, pkg)
		if err != nil || pm == nil {
			continue
		}
		add(pm.StoragePolicy)
		for _, ve := range pm.Versions {
			add(ve.Storage)
		}
	}
	return names
}

// ---- S3 proxy core ---------------------------------------------------------

// proxyS3 streams an object to the HTTP response from the given backend.
// It sets Content-Type from the file extension and Content-Length from the
// store's metadata. Returns 404 when the key does not exist.
//
// The backend is a parameter rather than something resolved in here from
// s3Key: a key carries the artifact's type but not its package or version, and
// placement is recorded per version, so the key cannot answer which backend
// holds it. Callers that hold a manifest entry resolve by its recorded name;
// callers serving regenerable, type-scoped objects pass typeStore.
func (s *Server) proxyS3(w http.ResponseWriter, r *http.Request, store storage.ObjectStore, s3Key string) {
	result, ok := s.openStored(w, r, store, s3Key)
	if !ok {
		return
	}
	defer func() { _ = result.Body.Close() }()
	s.serveStored(w, r, s3Key, result)
}

// serveArtifact is proxyS3 for a stored artifact: the serve_fetch row names
// the key it streamed and digest, or the digest recorded for the key when
// digest is "". Indexes and other regenerable documents go through proxyS3 and
// carry no key.
func (s *Server) serveArtifact(w http.ResponseWriter, r *http.Request, store storage.ObjectStore, key, digest string) {
	result, ok := s.openStored(w, r, store, key)
	if !ok {
		return
	}
	defer func() { _ = result.Body.Close() }()
	noteServed(r, key, digest)
	s.serveStored(w, r, key, result)
}

// openStored opens s3Key for streaming and answers the client itself when the
// backend errors or holds no such object; ok is false when it has, and the
// caller is done. The caller closes Body.
//
// Split out of proxyS3 so that a caller recording what it served can take the
// object's identity off this open rather than off an earlier Head. The two
// describe different objects whenever a writer landed between them.
func (s *Server) openStored(w http.ResponseWriter, r *http.Request, store storage.ObjectStore, s3Key string) (*storage.StreamResult, bool) {
	if !s.requireStorage(w, store) {
		return nil, false
	}
	result, err := store.GetStream(r.Context(), s3Key)
	if err != nil {
		s.logFor(r.Context()).Error("object proxy error", "key", s3Key, "error", err)
		http.Error(w, "upstream error", http.StatusBadGateway)
		return nil, false
	}
	if result == nil {
		http.NotFound(w, r)
		return nil, false
	}
	return result, true
}

// serveStored streams an already-open object to the response.
func (s *Server) serveStored(w http.ResponseWriter, r *http.Request, s3Key string, result *storage.StreamResult) {
	// Set Content-Type from extension, falling back to the backend's stored value.
	ct := contentTypeForKey(s3Key)
	if ct == "" {
		ct = result.ContentType
	}
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)

	if result.ContentLength > 0 {
		w.Header().Set("Content-Length", fmt.Sprintf("%d", result.ContentLength))
	}
	if result.ETag != "" {
		w.Header().Set("ETag", `"`+result.ETag+`"`)
	}

	w.WriteHeader(http.StatusOK)
	obs := inputObserverFor(r.Context())
	if obs == nil || result.ContentLength > maxUpstreamBody {
		if _, err := io.Copy(w, result.Body); err != nil {
			_ = failBodyTransfer(r.Context(), fmt.Errorf("stream %s from storage: %w", s3Key, err))
		}
		return
	}
	want := result.ContentLength
	if want <= 0 {
		want = -1
	}
	in := obs.wrap(r.Context(), result.Body, want, time.Time{})
	if _, err := io.Copy(w, in); err != nil {
		_ = failBodyTransfer(r.Context(), fmt.Errorf("stream %s from storage: %w", s3Key, err))
	}
	if err := in.drain(); err != nil {
		s.logFor(r.Context()).Warn("could not read a stored object to its end for its observer, so what bodega read goes unrecorded", "key", s3Key, "error", err)
	}
}

// bodyTransfer is the outcome of copying a response body, for a read bodega
// makes of its own routes. The status line is written before the copy starts,
// so a capturing writer holds 200 and whatever bytes arrived even when the
// copy failed; this is where the reader learns those bytes are not the
// document, which they can be mistaken for when they happen to parse.
type bodyTransfer struct {
	mu  sync.Mutex
	err error
}

type bodyTransferKey struct{}

func withBodyTransfer(ctx context.Context) (context.Context, *bodyTransfer) {
	t := &bodyTransfer{}
	return context.WithValue(ctx, bodyTransferKey{}, t), t
}

// failBodyTransfer records that the body being written under ctx was cut
// short by err, and reports whether there was a reader to record it for. That
// reader then owns the failure's record. Outside an own read there is none: a
// client's response has no reader in this process to tell.
func failBodyTransfer(ctx context.Context, err error) bool {
	t, _ := ctx.Value(bodyTransferKey{}).(*bodyTransfer)
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.err == nil {
		t.err = err
	}
	return true
}

func (t *bodyTransfer) failed() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.err
}

// ---- Helpers ---------------------------------------------------------------

// isImmutableArtifact reports whether a filename names bytes that never change
// under their own name.
func isImmutableArtifact(filename string) bool {
	switch path.Ext(filename) {
	case ".whl", ".deb", ".bundle", ".tgz":
		return true
	}
	return false
}

// Cache-Control directives, split by who is allowed to store the answer.
//
// A profile decides what the seven non-apt types return, so one URL answers
// two hosts with two documents. A shared cache cannot evaluate a profile: it
// stores the first answer and hands it to the next host, with no row written
// and no error anywhere. That is the enforcement bypassed rather than a
// refusal made illegible. Vary does not reach it either — a CIDR-identified
// host sends no request header to vary on.
//
// Which directive a route sends never depends on whether a profile is bound.
// Gated on that, a cache filled by an unidentified request would still answer
// a profiled one.
const (
	// cacheSharedImmutable is for bytes every host gets the same copy of. apt
	// is the one type bodega does not profile-enforce, so it keeps the shared
	// grant; F16 is where that changes.
	cacheSharedImmutable = "public, max-age=31536000, immutable"
	// cachePrivateImmutable keeps the client-side year and withdraws the
	// shared grant. RFC 9111 §3.5 would have withheld storage from a request
	// carrying Authorization on its own; "public" is what opted back in.
	cachePrivateImmutable = "private, max-age=31536000, immutable"
	// cachePrivate is the floor for a profile-enforced artifact whose filename
	// earns no freshness lifetime. Without it a shared cache may still store
	// the response under heuristic freshness and serve it to another class of
	// host.
	cachePrivate = "private"
	// cacheNoStore is for a filtered index: not merely unshared but unstored,
	// because the document is valid, parseable and wrong about what any other
	// host may install.
	cacheNoStore = "no-cache, no-store, must-revalidate"
)

// cacheSharedImmutableOn200 defers the Cache-Control header to a response that
// earns it, returning w unchanged for a filename that was never going to get
// one.
//
// Setting it up front is wrong in a way nothing local reveals: http.Error does
// not clear the header map, so a 403 from the allow-list and a 404 from an
// archive that does not publish the path both shipped a year-long "immutable".
// An operator who then runs "bodega policy add apt <host>" has fixed nothing
// for any client behind a caching proxy that believed the first answer, and
// has no way to reach into it.
func cacheSharedImmutableOn200(w http.ResponseWriter, filename string) http.ResponseWriter {
	if !isImmutableArtifact(filename) {
		return w
	}
	return &cacheDirectiveWriter{ResponseWriter: w, directive: cacheSharedImmutable}
}

// cachePrivateOn200 is the same deferral for an artifact route a profile
// gates. It always stamps something, because the question it answers is not
// how long the bytes stay fresh but whether a proxy may hand them to a host
// that asked with a different identity — and that is "no" for a cargo crate
// and a namespaced binary as much as for a wheel.
func cachePrivateOn200(w http.ResponseWriter, filename string) http.ResponseWriter {
	directive := cachePrivate
	if isImmutableArtifact(filename) {
		directive = cachePrivateImmutable
	}
	return &cacheDirectiveWriter{ResponseWriter: w, directive: directive}
}

// noSharedCache marks a document whose content a profile decides. Set before
// the handler writes anything, so a refusal on the same route carries it too.
func noSharedCache(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", cacheNoStore)
}

// cacheDirectiveWriter sets Cache-Control on the way out, once, and only when
// the status is 200.
//
// ReadFrom and Flush are forwarded explicitly. Embedding an interface promotes
// only that interface's methods, so without them a wrapped writer loses the
// sendfile path proxyS3's io.Copy takes and stops being an http.Flusher.
type cacheDirectiveWriter struct {
	http.ResponseWriter
	directive string
	started   bool
}

func (iw *cacheDirectiveWriter) WriteHeader(code int) {
	iw.begin(code)
	iw.ResponseWriter.WriteHeader(code)
}

func (iw *cacheDirectiveWriter) Write(b []byte) (int, error) {
	iw.begin(http.StatusOK)
	return iw.ResponseWriter.Write(b)
}

func (iw *cacheDirectiveWriter) ReadFrom(r io.Reader) (int64, error) {
	iw.begin(http.StatusOK)
	return io.Copy(iw.ResponseWriter, r)
}

func (iw *cacheDirectiveWriter) Flush() {
	if f, ok := iw.ResponseWriter.(http.Flusher); ok {
		iw.begin(http.StatusOK)
		f.Flush()
	}
}

// Unwrap lets a pypi refusal reach the connection to write its own status
// line; see refusal.writeWithReasonPhrase.
func (iw *cacheDirectiveWriter) Unwrap() http.ResponseWriter { return iw.ResponseWriter }

func (iw *cacheDirectiveWriter) begin(code int) {
	if iw.started {
		return
	}
	iw.started = true
	if code == http.StatusOK {
		iw.ResponseWriter.Header().Set("Cache-Control", iw.directive)
	}
}

// contentTypeForKey returns the MIME type for a given object key based on extension.
func contentTypeForKey(key string) string {
	return contentTypes[strings.ToLower(path.Ext(key))]
}

// writeJSON serialises v as JSON and writes it with the given status code.
func writeJSON(w http.ResponseWriter, code int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

// wheelDistName extracts the distribution (package) name from a wheel filename.
// Wheel format: {distribution}-{version}(-{build tag})?-{python tag}-{abi tag}-{platform tag}.whl
func wheelDistName(filename string) string {
	filename = strings.TrimSuffix(filename, ".whl")
	parts := strings.SplitN(filename, "-", 2)
	return parts[0]
}

// uniquePackageNames scans object keys under pypi/wheels/ and returns the sorted
// list of unique normalised package names found.
func uniquePackageNames(keys []string) []string {
	seen := make(map[string]struct{})
	var names []string
	for _, key := range keys {
		filename := path.Base(key)
		if !strings.HasSuffix(filename, ".whl") {
			continue
		}
		dist := wheelDistName(filename)
		norm := manifest.CanonicalPypiName(dist)
		if _, ok := seen[norm]; !ok {
			seen[norm] = struct{}{}
			names = append(names, norm)
		}
	}
	// Return stable order.
	sortStrings(names)
	return names
}

// sortStrings sorts a string slice in place without importing sort
// (uses a simple insertion sort — package index lists are small).
func sortStrings(ss []string) {
	for i := 1; i < len(ss); i++ {
		key := ss[i]
		j := i - 1
		for j >= 0 && ss[j] > key {
			ss[j+1] = ss[j]
			j--
		}
		ss[j+1] = key
	}
}

// ---- PackageManifest helpers -----------------------------------------------

// loadPublicPackages loads every PackageManifest of one type from the store,
// each as manifest.PackageManifest.Public returns it under key: the read
// routes take no token.
func loadPublicPackages(ctx context.Context, store *manifest.Store, typ string, key []byte) []*manifest.PackageManifest {
	names := store.ListPackages(typ)
	out := make([]*manifest.PackageManifest, 0, len(names))
	for _, name := range names {
		pm, err := store.GetPackage(ctx, typ, name)
		if err != nil || pm == nil {
			continue
		}
		out = append(out, pm.Public(key))
	}
	return out
}

// isPackageHidden returns true when any version of the package is marked hidden,
// or when all versions are hidden. Uses first-version semantics for single-version packages.
func isPackageHidden(pm *manifest.PackageManifest) bool {
	if len(pm.Versions) == 0 {
		return false
	}
	// For multi-version packages, treat as hidden only when ALL versions are hidden.
	for _, ve := range pm.Versions {
		if !ve.Hidden {
			return false
		}
	}
	return true
}

// catalogEntry reads the manifest entry a download route decides by, nil when
// no entry names the package, and answers 502 and reports false when the read
// fails. A failed read taken for a missing entry skips the hidden check, the
// version constraint and a published name's claim, and a route that fetches
// uncataloged names then serves what the entry withholds. The cause stays in
// the log: it can name the backend.
func (s *Server) catalogEntry(w http.ResponseWriter, r *http.Request, typ, name string) (*manifest.PackageManifest, bool) {
	pm, err := s.store.GetPackage(r.Context(), typ, name)
	if err != nil {
		s.catalogReadFailed(w, r, typ, name, err)
		return nil, false
	}
	return pm, true
}

func (s *Server) catalogReadFailed(w http.ResponseWriter, r *http.Request, typ, name string, err error) {
	s.logFor(r.Context()).Error("catalog read failed", "type", typ, "package", name, "error", err)
	http.Error(w, "catalog read failed", http.StatusBadGateway)
}

// refuseIfHidden answers a request for a hidden package, or for a version the
// caller found hidden, and reports whether it did. Every download route calls
// it before it reads the entry's mode, since the cache, the upstream and
// hosted storage each serve bytes without reading the flag.
func (s *Server) refuseIfHidden(w http.ResponseWriter, r *http.Request, pm *manifest.PackageManifest, version string, versionHidden bool) bool {
	switch {
	case pm == nil:
		return false
	case isPackageHidden(pm):
		s.refuseHidden(w, r, pm.Type, pm.Name, "")
	case versionHidden:
		s.refuseHidden(w, r, pm.Type, pm.Name, version)
	default:
		return false
	}
	return true
}

// hiddenAtKey reports whether the entries of pm stored at key are hidden, for
// a type whose request names an object rather than a version. An object a
// visible entry also names stays served: two apt suites or two binary
// platforms can share a version, and an index still lists the visible one.
func hiddenAtKey(pm *manifest.PackageManifest, key string) (version string, hidden bool) {
	if pm == nil {
		return "", false
	}
	for _, ve := range pm.Versions {
		keys, err := manifest.ArtifactKeys(pm, ve)
		if err != nil || !slices.Contains(keys, key) {
			continue
		}
		if !ve.Hidden {
			return "", false
		}
		if version, hidden = ve.Version, true; version == "" {
			version = ve.Ref
		}
	}
	return version, hidden
}

// withoutHidden narrows an index filter to the versions pm does not hide. The
// index and the artifact route have to agree: a listed version the route
// refuses stops an install partway, where an absent one lets the resolver pick
// another. permit comes back unchanged when nothing is hidden, so nil keeps
// meaning that the document is served as it is.
func withoutHidden(pm *manifest.PackageManifest, permit func(string) bool) func(string) bool {
	if pm == nil {
		return permit
	}
	hidden := &manifest.PackageManifest{Type: pm.Type}
	for _, ve := range pm.Versions {
		if ve.Hidden {
			hidden.Versions = append(hidden.Versions, ve)
		}
	}
	if len(hidden.Versions) == 0 {
		return permit
	}
	return func(v string) bool { return !isVersionHidden(hidden, v) && (permit == nil || permit(v)) }
}

// packageMode returns the effective mode for a package, derived from the first version entry.
// Defaults to ModeHosted when no versions are set.
func packageMode(pm *manifest.PackageManifest) string {
	for _, ve := range pm.Versions {
		return ve.EffectiveMode()
	}
	return manifest.ModeHosted
}

// packageVersionConstraint returns the VersionConstraint and Version from the first version entry.
func packageVersionConstraint(pm *manifest.PackageManifest) (constraint, version string) {
	for _, ve := range pm.Versions {
		return ve.VersionConstraint, ve.Version
	}
	return "", ""
}
