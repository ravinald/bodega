package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/version"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/mod/modfile"

	"github.com/ravinald/bodega/internal/config"
)

// startTLSListener starts the real listener on tls_cert/tls_key with the
// given tls_min_version and returns its address once it answers a handshake.
func startTLSListener(t *testing.T, minVersion string) string {
	t.Helper()
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	WriteTestCertPair(t, certPath, keyPath, "pq", time.Now().Add(time.Hour))
	addr := reservePort(t)
	s := newGuardServer(t, &config.Config{TLSCert: certPath, TLSKey: keyPath, TLSMinVersion: minVersion, LogDir: t.TempDir()}, addr)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Start(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Logf("Start returned %v after cancellation", err)
			}
		case <-time.After(30 * time.Second):
			t.Error("Start did not return within 30s of cancellation")
		}
	})
	waitFor(t, func() bool { return ServedCommonName(addr) == "pq" })
	return addr
}

// handshakeWith dials addr offering only the given groups and TLS versions.
func handshakeWith(addr string, curves []tls.CurveID, minV, maxV uint16) (tls.ConnectionState, error) {
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // self-signed fixture; the subject is the key exchange
		CurvePreferences:   curves,
		MinVersion:         minV,
		MaxVersion:         maxV,
	})
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer func() { _ = conn.Close() }()
	return conn.ConnectionState(), nil
}

func TestListenerNegotiatesPostQuantumKeyExchange(t *testing.T) {
	for _, minVersion := range []string{"1.3", "1.2"} {
		t.Run("tls_min_version="+minVersion, func(t *testing.T) {
			addr := startTLSListener(t, minVersion)

			st, err := handshakeWith(addr, []tls.CurveID{tls.X25519MLKEM768}, tls.VersionTLS13, tls.VersionTLS13)
			if err != nil {
				t.Fatalf("a client offering only X25519MLKEM768 failed the handshake: %v", err)
			}
			if st.CurveID != tls.X25519MLKEM768 {
				t.Errorf("negotiated %v, want X25519MLKEM768", st.CurveID)
			}

			st, err = handshakeWith(addr, []tls.CurveID{tls.X25519}, tls.VersionTLS12, 0)
			if err != nil {
				t.Fatalf("a client offering only X25519 failed the handshake: %v", err)
			}
			if st.CurveID != tls.X25519 {
				t.Errorf("classical-only client negotiated %v, want X25519", st.CurveID)
			}

			st, err = handshakeWith(addr, nil, tls.VersionTLS12, tls.VersionTLS12)
			switch {
			case minVersion == "1.3" && err == nil:
				t.Errorf("a TLS 1.2 client connected to a listener floored at 1.3")
			case minVersion == "1.2" && err != nil:
				t.Errorf("a TLS 1.2 client failed the handshake: %v", err)
			case minVersion == "1.2" && st.Version != tls.VersionTLS12:
				t.Errorf("negotiated version %x, want TLS 1.2", st.Version)
			}
		})
	}
}

// newMLKEMOnlyServer is an HTTPS server that completes a handshake only with
// a client offering X25519MLKEM768, so a client that connects has negotiated
// it.
func newMLKEMOnlyServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	srv.TLS = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// trusting returns a copy of tr that also trusts srv's certificate, keeping
// every other TLS setting tr carries.
func trusting(tr *http.Transport, srv *httptest.Server) *http.Transport {
	c := tr.Clone()
	if c.TLSClientConfig == nil {
		c.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	c.TLSClientConfig.RootCAs = pool
	return c
}

func TestUpstreamTransportNegotiatesPostQuantumKeyExchange(t *testing.T) {
	srv := newMLKEMOnlyServer(t)
	client := &http.Client{Timeout: 10 * time.Second, Transport: trusting(upstreamTransport, srv)}
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("upstream transport failed against an X25519MLKEM768-only server: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.TLS == nil || resp.TLS.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("connection state %+v, want X25519MLKEM768", resp.TLS)
	}
}

// configImportPath is the package whose UpstreamCurvePreferences is the one
// CurvePreferences value allowed to be classical: upstream_tls_post_quantum
// set false.
const configImportPath = "github.com/ravinald/bodega/internal/config"

// isUpstreamCurveCall reports whether e calls config.UpstreamCurvePreferences
// through f's import of configImportPath, under whatever name f gives it. A
// function of that name in any other package is not the exemption.
func isUpstreamCurveCall(f *ast.File, e ast.Expr) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "UpstreamCurvePreferences" {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	for _, imp := range f.Imports {
		if strings.Trim(imp.Path.Value, "`\"") != configImportPath {
			continue
		}
		name := "config"
		if imp.Name != nil {
			name = imp.Name.Name
		}
		return pkg.Name == name
	}
	return false
}

// goDebugSettings returns what follows a //go:debug directive in text, parsed
// as Go 1.27.4's cmd/go/internal/load.ParseGoDebug does: the prefix, then the
// first space or tab. ok is false for any other comment.
func goDebugSettings(text string) (settings string, ok bool) {
	if !strings.HasPrefix(text, "//go:debug") {
		return "", false
	}
	i := strings.IndexAny(text, " \t")
	if i < 0 {
		return "", false
	}
	return strings.TrimSpace(text[i:]), true
}

// curvePreferenceViolations names each place in files that sets
// CurvePreferences to anything but a list led by tls.X25519MLKEM768 or a call
// to config.UpstreamCurvePreferences, and each //go:debug directive that
// turns tlsmlkem off.
func curvePreferenceViolations(fset *token.FileSet, files []*ast.File) []string {
	var out []string
	pqFirst := func(e ast.Expr) bool {
		lit, ok := e.(*ast.CompositeLit)
		if !ok || len(lit.Elts) == 0 {
			return false
		}
		sel, ok := lit.Elts[0].(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "X25519MLKEM768" {
			return false
		}
		pkg, ok := sel.X.(*ast.Ident)
		return ok && pkg.Name == "tls"
	}
	isCurvePrefs := func(e ast.Expr) bool {
		switch x := e.(type) {
		case *ast.Ident:
			return x.Name == "CurvePreferences"
		case *ast.SelectorExpr:
			return x.Sel.Name == "CurvePreferences"
		}
		return false
	}
	for _, f := range files {
		for _, cg := range f.Comments {
			for _, c := range cg.List {
				if rest, ok := goDebugSettings(c.Text); ok && godebugDisablesMLKEM(rest) {
					out = append(out, fmt.Sprintf("%s: %s", fset.Position(c.Pos()), c.Text))
				}
			}
		}
		allowed := func(e ast.Expr) bool { return pqFirst(e) || isUpstreamCurveCall(f, e) }
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.KeyValueExpr:
				if isCurvePrefs(x.Key) && !allowed(x.Value) {
					out = append(out, fmt.Sprintf("%s: CurvePreferences without tls.X25519MLKEM768 first", fset.Position(x.Pos())))
				}
			case *ast.AssignStmt:
				for i, lhs := range x.Lhs {
					if isCurvePrefs(lhs) && (i >= len(x.Rhs) || !allowed(x.Rhs[i])) {
						out = append(out, fmt.Sprintf("%s: CurvePreferences without tls.X25519MLKEM768 first", fset.Position(x.Pos())))
					}
				}
			}
			return true
		})
	}
	return out
}

// godebugDisablesMLKEM reports whether a comma-separated godebug setting list
// turns tlsmlkem off.
func godebugDisablesMLKEM(settings string) bool {
	for _, kv := range strings.Split(settings, ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(kv), "=")
		if strings.TrimSpace(k) == "tlsmlkem" && strings.TrimSpace(v) == "0" {
			return true
		}
	}
	return false
}

// goModViolations names each setting in a go.mod that would stop a build
// negotiating X25519MLKEM768 by default: a go line older than 1.24, where it
// became the default, or a godebug tlsmlkem=0.
func goModViolations(data []byte) ([]string, error) {
	f, err := modfile.Parse("go.mod", data, nil)
	if err != nil {
		return nil, err
	}
	var out []string
	if f.Go == nil || version.Compare("go"+f.Go.Version, "go1.24") < 0 {
		out = append(out, "go.mod: go line below 1.24")
	}
	for _, g := range f.Godebug {
		if g.Key == "tlsmlkem" && g.Value == "0" {
			out = append(out, "go.mod: godebug tlsmlkem=0")
		}
	}
	return out, nil
}

// parseNonTestGo parses every non-test Go file under the given directories.
func parseNonTestGo(t *testing.T, fset *token.FileSet, dirs ...string) []*ast.File {
	t.Helper()
	var files []*ast.File
	for _, dir := range dirs {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && d.Name() == "testdata" {
				return filepath.SkipDir
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			f, err := parser.ParseFile(fset, path, nil, parser.ParseComments|parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			files = append(files, f)
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", dir, err)
		}
	}
	return files
}

// TestNothingTurnsOffPostQuantumKeyExchange holds X25519MLKEM768 in place:
// it is negotiated only because Go's default group list leads with it, and
// any of these settings would drop it without an error anywhere.
func TestNothingTurnsOffPostQuantumKeyExchange(t *testing.T) {
	root := filepath.Join("..", "..")
	fset := token.NewFileSet()
	files := parseNonTestGo(t, fset, filepath.Join(root, "cmd"), filepath.Join(root, "internal"))
	if len(files) < 50 {
		t.Fatalf("parsed only %d files under cmd/ and internal/; the walk is not reading the tree", len(files))
	}
	for _, v := range curvePreferenceViolations(fset, files) {
		t.Error(v)
	}
	data, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	vs, err := goModViolations(data)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range vs {
		t.Error(v)
	}
}

// TestPostQuantumGuardCatchesEachSetting proves the guard above can fail: each
// source here is one way to remove X25519MLKEM768.
func TestPostQuantumGuardCatchesEachSetting(t *testing.T) {
	sources := map[string]struct {
		src string
		bad bool
	}{
		"literal without pq":     {`package p; import "crypto/tls"; var c = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}`, true},
		"pq second":              {`package p; import "crypto/tls"; var c = tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.X25519MLKEM768}}`, true},
		"assigned from a var":    {`package p; import "crypto/tls"; var l []tls.CurveID; func f(c *tls.Config) { c.CurvePreferences = l }`, true},
		"empty list":             {`package p; import "crypto/tls"; func f(c *tls.Config) { c.CurvePreferences = []tls.CurveID{} }`, true},
		"go:debug off":           {"//go:debug tlsmlkem=0\npackage main", true},
		"go:debug among others":  {"//go:debug x509sha1=1,tlsmlkem=0\npackage main", true},
		"go:debug after a tab":   {"//go:debug\ttlsmlkem=0\npackage main", true},
		"go:debug extra spaces":  {"//go:debug   tlsmlkem=0\npackage main", true},
		"another config func":    {`package p; import ("crypto/tls"; "github.com/ravinald/bodega/internal/config"); var c = &tls.Config{CurvePreferences: config.ClassicalCurves()}`, true},
		"same name elsewhere":    {`package p; import ("crypto/tls"; "example.com/other"); var c = &tls.Config{CurvePreferences: other.UpstreamCurvePreferences(false)}`, true},
		"other pkg named config": {`package p; import ("crypto/tls"; config "example.com/other"); var c = &tls.Config{CurvePreferences: config.UpstreamCurvePreferences(false)}`, true},
		"local func":             {`package p; import "crypto/tls"; func UpstreamCurvePreferences(bool) []tls.CurveID { return nil }; var c = &tls.Config{CurvePreferences: UpstreamCurvePreferences(false)}`, true},
		"the opt-out":            {`package p; import ("crypto/tls"; "github.com/ravinald/bodega/internal/config"); var c = &tls.Config{CurvePreferences: config.UpstreamCurvePreferences(false)}`, false},
		"the opt-out renamed":    {`package p; import ("crypto/tls"; cfg "github.com/ravinald/bodega/internal/config"); func f(c *tls.Config) { c.CurvePreferences = cfg.UpstreamCurvePreferences(true) }`, false},
		"pq first":               {`package p; import "crypto/tls"; var c = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}`, false},
		"pq first assigned":      {`package p; import "crypto/tls"; func f(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768} }`, false},
		"go:debug other":         {"//go:debug tlsmlkem=1\npackage main", false},
		"no setting":             {`package p; import "crypto/tls"; var c = &tls.Config{MinVersion: tls.VersionTLS13}`, false},
	}
	for name, tc := range sources {
		t.Run(name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, "x.go", tc.src, parser.ParseComments)
			if err != nil {
				t.Fatal(err)
			}
			got := curvePreferenceViolations(fset, []*ast.File{f})
			if (len(got) > 0) != tc.bad {
				t.Errorf("violations %q, want any=%v", got, tc.bad)
			}
		})
	}

	mods := map[string]bool{
		"module m\n\ngo 1.23\n":                                 true,
		"module m\n\ngo 1.22.5\n":                               true,
		"module m\n\ngo 1.27.0\n\ngodebug tlsmlkem=0\n":         true,
		"module m\n\ngo 1.27.0\n\ngodebug (\n\ttlsmlkem=0\n)\n": true,
		"module m\n\ngo 1.24\n":                                 false,
		"module m\n\ngo 1.27.0\n\ngodebug x509sha1=1\n":         false,
	}
	for mod, bad := range mods {
		got, err := goModViolations([]byte(mod))
		if err != nil {
			t.Fatalf("%q: %v", mod, err)
		}
		if (len(got) > 0) != bad {
			t.Errorf("%q: violations %q, want any=%v", mod, got, bad)
		}
	}
}

func TestReviewF132AdminStatusShowsOptOut(t *testing.T) {
	cfg := &config.Config{AdminPermitCIDR: []string{"127.0.0.0/8"}, LogDir: t.TempDir()}
	if err := json.Unmarshal([]byte(`{"upstream_tls_post_quantum":false}`), cfg); err != nil {
		t.Fatal(err)
	}
	s := newGuardServer(t, cfg, "127.0.0.1:0")
	req := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	req.RemoteAddr = "127.0.0.1:40000"
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	var got map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if raw := string(got["upstream_tls_post_quantum"]); raw != "false" {
		t.Fatalf("admin status upstream_tls_post_quantum = %q; want false", raw)
	}
}

func TestReviewF132FIPSListener(t *testing.T) {
	if !strings.Contains(os.Getenv("GODEBUG"), "fips140=on") {
		t.Skip("run with GODEBUG=fips140=on")
	}
	addr := startTLSListener(t, "1.3")
	st, err := handshakeWith(addr, []tls.CurveID{tls.X25519MLKEM768}, tls.VersionTLS13, tls.VersionTLS13)
	if err != nil {
		t.Fatal(err)
	}
	if st.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("FIPS listener negotiated %v; want X25519MLKEM768", st.CurveID)
	}
}

func TestReviewF132GuardRejectsTabDirective(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "main.go", "//go:debug\ttlsmlkem=0\npackage main\nfunc main() {}\n", parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	if got := curvePreferenceViolations(fset, []*ast.File{f}); len(got) == 0 {
		t.Fatal("guard accepted //go:debug followed by a tab and tlsmlkem=0; Go accepts this directive and disables ML-KEM")
	}
}

// helloRecordingServer is an HTTPS server whose only key-exchange group is
// curve, and which records the groups each ClientHello offered.
func helloRecordingServer(t *testing.T, curve tls.CurveID) (*httptest.Server, func() []tls.CurveID) {
	t.Helper()
	var mu sync.Mutex
	var offered []tls.CurveID
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	srv.TLS = &tls.Config{
		CurvePreferences: []tls.CurveID{curve},
		MinVersion:       tls.VersionTLS12,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			mu.Lock()
			defer mu.Unlock()
			offered = append([]tls.CurveID(nil), hello.SupportedCurves...)
			return nil, nil
		},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, func() []tls.CurveID {
		mu.Lock()
		defer mu.Unlock()
		return offered
	}
}

// withUpstreamPostQuantum builds a Server with upstream_tls_post_quantum set
// to on, which applies it process-wide, and restores the default afterward.
func withUpstreamPostQuantum(t *testing.T, on bool) *config.Config {
	t.Helper()
	cfg := &config.Config{UpstreamTLSPostQuantum: &on, LogDir: t.TempDir()}
	newGuardServer(t, cfg, "127.0.0.1:0")
	t.Cleanup(func() { upstreamPostQuantum.Store(true) })
	return cfg
}

func TestUpstreamCurvePreferences(t *testing.T) {
	if got := config.UpstreamCurvePreferences(true); got != nil {
		t.Errorf("post-quantum on: %v, want nil (Go's default list)", got)
	}
	want := []tls.CurveID{tls.X25519, tls.CurveP256}
	if got := config.UpstreamCurvePreferences(false); !slices.Equal(got, want) {
		t.Errorf("post-quantum off: %v, want %v", got, want)
	}
	if (&config.Config{}).UpstreamPostQuantum() != true {
		t.Error("upstream_tls_post_quantum unset reads as false")
	}
}

// TestUpstreamOptOutIsClassical sets upstream_tls_post_quantum false and
// drives every upstream client in this package: each connects to a server
// that accepts only X25519 and offers no X25519MLKEM768 key share, while the
// listener still negotiates X25519MLKEM768.
func TestUpstreamOptOutIsClassical(t *testing.T) {
	cfg := withUpstreamPostQuantum(t, false)

	srv, offered := helloRecordingServer(t, tls.X25519)
	client := &http.Client{Timeout: 10 * time.Second, Transport: trusting(upstreamTLSTransport(), srv)}
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("opted-out upstream transport failed against an X25519-only server: %v", err)
	}
	_ = resp.Body.Close()
	if resp.TLS.CurveID != tls.X25519 {
		t.Errorf("negotiated %v, want X25519", resp.TLS.CurveID)
	}
	if slices.Contains(offered(), tls.X25519MLKEM768) {
		t.Errorf("ClientHello offered %v; the opt-out must send no X25519MLKEM768 key share", offered())
	}

	// The clients themselves verify against the system roots, so the
	// handshake fails on the fixture's certificate; the ClientHello each one
	// sent is what is under test.
	for name, rt := range map[string]http.RoundTripper{
		"upstreamClient":          upstreamClient.Transport,
		"ociTokenClient":          ociTokenClient.Transport,
		"distfilesUpstreamClient": distfilesUpstreamClient.Transport,
		"index filter (publish)":  roundTripFunc(upstreamTLSTransport().RoundTrip),
	} {
		srv, offered := helloRecordingServer(t, tls.X25519)
		req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
		if resp, err := rt.RoundTrip(req); err == nil {
			_ = resp.Body.Close()
		}
		got := offered()
		if len(got) == 0 || slices.Contains(got, tls.X25519MLKEM768) {
			t.Errorf("%s offered %v; want classical groups only", name, got)
		}
	}

	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	WriteTestCertPair(t, certPath, keyPath, "pq-opt-out", time.Now().Add(time.Hour))
	cfg.TLSCert, cfg.TLSKey = certPath, keyPath
	addr := reservePort(t)
	s := newGuardServer(t, cfg, addr)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Start(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	waitFor(t, func() bool { return ServedCommonName(addr) == "pq-opt-out" })
	st, err := handshakeWith(addr, []tls.CurveID{tls.X25519MLKEM768}, tls.VersionTLS13, tls.VersionTLS13)
	if err != nil || st.CurveID != tls.X25519MLKEM768 {
		t.Errorf("listener with the opt-out set negotiated %v (err %v), want X25519MLKEM768", st.CurveID, err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestFIPSOutbound runs under GODEBUG=fips140=on, through TestFIPSMode. FIPS
// 140-3 mode permits X25519MLKEM768 and not X25519, so the default transport
// negotiates the hybrid and the classical opt-out falls to P-256.
func TestFIPSOutbound(t *testing.T) {
	if !strings.Contains(os.Getenv("GODEBUG"), "fips140=on") {
		t.Skip("run with GODEBUG=fips140=on")
	}
	srv := newMLKEMOnlyServer(t)
	resp, err := (&http.Client{Timeout: 10 * time.Second, Transport: trusting(upstreamTransport, srv)}).Get(srv.URL)
	if err != nil {
		t.Fatalf("FIPS upstream transport: %v", err)
	}
	_ = resp.Body.Close()
	if resp.TLS.CurveID != tls.X25519MLKEM768 {
		t.Errorf("FIPS upstream transport negotiated %v, want X25519MLKEM768", resp.TLS.CurveID)
	}

	classical := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	classical.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	classical.StartTLS()
	t.Cleanup(classical.Close)
	resp, err = (&http.Client{Timeout: 10 * time.Second, Transport: trusting(upstreamClassicalTransport, classical)}).Get(classical.URL)
	if err != nil {
		t.Fatalf("FIPS classical transport: %v", err)
	}
	_ = resp.Body.Close()
	if resp.TLS.CurveID != tls.CurveP256 {
		t.Errorf("FIPS classical transport negotiated %v, want P-256", resp.TLS.CurveID)
	}

	addr := startTLSListener(t, "1.3")
	if _, err := handshakeWith(addr, []tls.CurveID{tls.X25519}, tls.VersionTLS12, 0); err == nil {
		t.Error("an X25519-only client connected to a FIPS listener; FIPS 140-3 mode does not permit X25519")
	}
	if st, err := handshakeWith(addr, []tls.CurveID{tls.CurveP256}, tls.VersionTLS12, 0); err != nil || st.CurveID != tls.CurveP256 {
		t.Errorf("a P-256 client against a FIPS listener negotiated %v (err %v)", st.CurveID, err)
	}
}

// TestFIPSMode runs the FIPS tests in a child of this test binary with
// GODEBUG=fips140=on, which has to be set before the process starts.
func TestFIPSMode(t *testing.T) {
	runUnderFIPS(t, "TestReviewF132FIPSListener", "TestFIPSOutbound")
}

func runUnderFIPS(t *testing.T, tests ...string) {
	t.Helper()
	if strings.Contains(os.Getenv("GODEBUG"), "fips140=on") {
		t.Skip("already the FIPS child")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^("+strings.Join(tests, "|")+")$", "-test.v", "-test.count=1", "-test.timeout=5m")
	cmd.Env = append(os.Environ(), "GODEBUG=fips140=on")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("FIPS child failed: %v\n%s", err, out)
	}
	for _, name := range tests {
		if !strings.Contains(string(out), "--- PASS: "+name+" ") {
			t.Errorf("%s did not pass under GODEBUG=fips140=on:\n%s", name, out)
		}
	}
}
