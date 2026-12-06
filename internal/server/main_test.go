package server

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/sigstore/sigstore-go/pkg/root"

	"github.com/ravinald/bodega/internal/admit"
	"github.com/ravinald/bodega/internal/aptsign"
	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/policy"
	"github.com/ravinald/bodega/internal/provenance"
)

// TestMain points the host-wide search paths at a scratch directory before any
// test builds a Server, and stops the import path's publish-time reads at the
// loopback interface, so an import test never reaches a public registry, GitHub,
// Sigstore or sum.golang.org.
//
// New() reads the apt signing key from /etc/bodega/apt-signing.key and the
// token pepper from /etc/bodega/pepper or the user's config directory, none of
// which a test can neutralize by passing a different config. Left alone, this
// package passes or fails on whether the host running it has bodega installed
// and signing — a workstation running the service, a CI runner built from the
// deploy image — and every run writes a pepper into the developer's own config
// directory on the way past. A gate that is green only on the machine that
// wrote it proves nothing.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "bodega-server-test")
	if err != nil {
		panic(err)
	}
	aptsign.SystemKeyPath = filepath.Join(dir, "etc", aptsign.KeyFileName)
	audit.DefaultPepperPaths = []string{filepath.Join(dir, "etc", "pepper")}
	// Unset rather than redirected: a test that wants a key installed at
	// position 1 sets this itself, and t.Setenv restores it to unset.
	_ = os.Unsetenv(aptsign.CredentialsEnv)
	// A fresh audit database seeds an npm and pypi age gate, which dates every
	// proxied version against the public registry. No check here may depend on
	// reaching it; the tests of the gate itself install their own.
	fetchCheckers = func(*config.Config, *audit.DB) []policy.VersionChecker { return nil }

	admit.NewPublishReader = func() *policy.AgeChecker {
		ac := policy.NewAgeChecker(nil)
		ac.HTTP = &http.Client{Transport: loopbackOnly{}}
		return ac
	}
	admit.NewProvenanceVerifier = func(*config.Config) *provenance.Verifier {
		v := provenance.NewVerifier("")
		v.HTTP = &http.Client{Transport: loopbackOnly{}}
		v.Root = func(context.Context) (root.TrustedMaterial, error) {
			return nil, errors.New("a test binary fetches no Sigstore trusted root")
		}
		return v
	}

	admit.NewChecksumDatabase = func(cfg *config.Config, trees provenance.ChecksumDatabaseStore, events provenance.EventRecorder, readOnly bool) *provenance.ChecksumDatabase {
		c := admit.ChecksumDatabaseConfig(cfg, trees, events, readOnly)
		c.HTTP = &http.Client{Transport: loopbackOnly{}}
		return provenance.NewChecksumDatabase(c)
	}

	openAuditStore = auditFromTemplate(dir)

	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// loopbackOnly refuses every host but this one. Swapping the reader's
// endpoints is not enough: an entry's url overrides them, and the catalogs
// these tests import name the public registries.
type loopbackOnly struct{}

func (loopbackOnly) RoundTrip(r *http.Request) (*http.Response, error) {
	if ip := net.ParseIP(r.URL.Hostname()); ip == nil || !ip.IsLoopback() {
		return nil, fmt.Errorf("test binary refuses %s: only a loopback stub may be read", r.URL.Host)
	}
	return http.DefaultTransport.RoundTrip(r)
}

// auditTemplate is the one audit database this test binary migrates. Every
// migration commits and fsyncs on its own, which made opening a fresh store
// the largest single cost of building a test server.
var auditTemplate struct {
	once   sync.Once
	data   []byte
	err    error
	builds atomic.Int32
}

// auditFromTemplate opens the store at path the way newServer does, first
// writing a copy of the migrated template there when nothing is at path yet.
// A path that already holds a database, or whose directory does not exist,
// opens untouched, so a test that seeds an old schema, seals a file read-only
// or blocks the directory still meets the real open, migrations included.
func auditFromTemplate(dir string) func(string, audit.SinkConfig) (*audit.DB, error) {
	return func(path string, sc audit.SinkConfig) (*audit.DB, error) {
		if err := seedAuditFromTemplate(dir, path); err != nil {
			return nil, err
		}
		return audit.OpenWithSink(path, sc)
	}
}

func seedAuditFromTemplate(dir, path string) error {
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if fi, err := os.Stat(filepath.Dir(path)); err != nil || !fi.IsDir() {
		return nil
	}
	auditTemplate.once.Do(func() {
		auditTemplate.builds.Add(1)
		auditTemplate.data, auditTemplate.err = buildAuditTemplate(filepath.Join(dir, "audit-template.db"))
	})
	if auditTemplate.err != nil {
		return fmt.Errorf("migrate the test audit template: %w", auditTemplate.err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(auditTemplate.data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// buildAuditTemplate runs the real open, migrations and fresh-install seeding
// included, then reads back the single file it leaves: closing the last
// connection checkpoints the WAL into the database and removes it.
func buildAuditTemplate(path string) ([]byte, error) {
	db, err := audit.Open(path)
	if err != nil {
		return nil, err
	}
	if err := db.Close(); err != nil {
		return nil, err
	}
	if _, err := os.Stat(path + "-wal"); err == nil {
		return nil, fmt.Errorf("%s-wal survived close: the template would miss committed pages", path)
	}
	return os.ReadFile(path)
}

// Two test servers migrate one template between them, and each gets its own
// copy: a token minted through one is absent from the other.
func TestTestServersCopyOneMigratedAuditTemplate(t *testing.T) {
	a := newInventoryServer(t, []string{"10.0.0.0/8"})
	b := newInventoryServer(t, []string{"10.0.0.0/8"})
	if n := auditTemplate.builds.Load(); n != 1 {
		t.Fatalf("audit migrations ran for %d templates in this binary, want 1", n)
	}
	ctx := context.Background()
	if err := a.auditDB.InsertScopedToken(ctx, "only-in-a", "only-in-a", audit.HashToken("bodega_ak_only_in_a", invPepper), "", audit.ScopeRead, "test-operator", nil); err != nil {
		t.Fatal(err)
	}
	has := func(s *Server) bool {
		toks, err := s.auditDB.ListTokens(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, tok := range toks {
			if tok.ID == "only-in-a" {
				return true
			}
		}
		return false
	}
	if !has(a) {
		t.Fatal("the token written through the first server is not in its own database")
	}
	if has(b) {
		t.Fatal("the token written through the first server is in the second server's database: the copies share storage")
	}
}
