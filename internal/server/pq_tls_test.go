package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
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
	"path/filepath"
	"strings"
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

// curvePreferenceViolations names each place in files that sets
// CurvePreferences to anything but a list led by tls.X25519MLKEM768, and each
// //go:debug directive that turns tlsmlkem off.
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
				if rest, ok := strings.CutPrefix(c.Text, "//go:debug "); ok && godebugDisablesMLKEM(rest) {
					out = append(out, fmt.Sprintf("%s: %s", fset.Position(c.Pos()), c.Text))
				}
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.KeyValueExpr:
				if isCurvePrefs(x.Key) && !pqFirst(x.Value) {
					out = append(out, fmt.Sprintf("%s: CurvePreferences without tls.X25519MLKEM768 first", fset.Position(x.Pos())))
				}
			case *ast.AssignStmt:
				for i, lhs := range x.Lhs {
					if isCurvePrefs(lhs) && (i >= len(x.Rhs) || !pqFirst(x.Rhs[i])) {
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
		"literal without pq":    {`package p; import "crypto/tls"; var c = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}`, true},
		"pq second":             {`package p; import "crypto/tls"; var c = tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.X25519MLKEM768}}`, true},
		"assigned from a var":   {`package p; import "crypto/tls"; var l []tls.CurveID; func f(c *tls.Config) { c.CurvePreferences = l }`, true},
		"empty list":            {`package p; import "crypto/tls"; func f(c *tls.Config) { c.CurvePreferences = []tls.CurveID{} }`, true},
		"go:debug off":          {"//go:debug tlsmlkem=0\npackage main", true},
		"go:debug among others": {"//go:debug x509sha1=1,tlsmlkem=0\npackage main", true},
		"pq first":              {`package p; import "crypto/tls"; var c = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}`, false},
		"pq first assigned":     {`package p; import "crypto/tls"; func f(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768} }`, false},
		"go:debug other":        {"//go:debug tlsmlkem=1\npackage main", false},
		"no setting":            {`package p; import "crypto/tls"; var c = &tls.Config{MinVersion: tls.VersionTLS13}`, false},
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
