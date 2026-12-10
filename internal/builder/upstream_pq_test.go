package builder

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
)

// tlsServerRecording is an HTTPS server whose only key-exchange group is
// curve, and which records the groups each ClientHello offered.
func tlsServerRecording(t *testing.T, curve tls.CurveID) (*httptest.Server, func() []tls.CurveID) {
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

// trustingClient is upstreamClient on the transport upstream_tls_post_quantum
// selects, trusting srv's certificate and keeping every other TLS setting.
func trustingClient(srv *httptest.Server) *http.Client {
	tr := upstreamTLSTransport().Clone()
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	tr.TLSClientConfig.RootCAs = pool
	client := *upstreamClient
	client.Transport = tr
	return &client
}

// TestUpstreamClientNegotiatesPostQuantumKeyExchange connects the builder's
// upstream client to a server that accepts only X25519MLKEM768.
func TestUpstreamClientNegotiatesPostQuantumKeyExchange(t *testing.T) {
	srv, _ := tlsServerRecording(t, tls.X25519MLKEM768)
	resp, err := trustingClient(srv).Get(srv.URL)
	if err != nil {
		t.Fatalf("builder upstream client failed against an X25519MLKEM768-only server: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.TLS == nil || resp.TLS.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("connection state %+v, want X25519MLKEM768", resp.TLS)
	}
}

// TestUpstreamClientOptOutIsClassical sets upstream_tls_post_quantum false:
// the client connects to an X25519-only server and offers no X25519MLKEM768
// key share, through the transport upstreamClient itself carries.
func TestUpstreamClientOptOutIsClassical(t *testing.T) {
	SetUpstreamPostQuantum(false)
	t.Cleanup(func() { SetUpstreamPostQuantum(true) })

	srv, offered := tlsServerRecording(t, tls.X25519)
	resp, err := trustingClient(srv).Get(srv.URL)
	if err != nil {
		t.Fatalf("opted-out builder client failed against an X25519-only server: %v", err)
	}
	_ = resp.Body.Close()
	if resp.TLS.CurveID != tls.X25519 || slices.Contains(offered(), tls.X25519MLKEM768) {
		t.Errorf("negotiated %v offering %v; want X25519 with no X25519MLKEM768 key share", resp.TLS.CurveID, offered())
	}

	// upstreamClient verifies against the system roots and refuses the
	// fixture's certificate; the ClientHello it sent is what is under test.
	srv, offered = tlsServerRecording(t, tls.X25519)
	if resp, err := upstreamClient.Get(srv.URL); err == nil {
		_ = resp.Body.Close()
	}
	if got := offered(); len(got) == 0 || slices.Contains(got, tls.X25519MLKEM768) {
		t.Errorf("upstreamClient offered %v; want classical groups only", got)
	}
}

// TestFIPSUpstreamClient runs under GODEBUG=fips140=on, through
// TestFIPSMode: the hybrid is permitted there and X25519 is not, so the
// opt-out falls to P-256.
func TestFIPSUpstreamClient(t *testing.T) {
	if !strings.Contains(os.Getenv("GODEBUG"), "fips140=on") {
		t.Skip("run with GODEBUG=fips140=on")
	}
	srv, _ := tlsServerRecording(t, tls.X25519MLKEM768)
	resp, err := trustingClient(srv).Get(srv.URL)
	if err != nil {
		t.Fatalf("FIPS builder client: %v", err)
	}
	_ = resp.Body.Close()
	if resp.TLS.CurveID != tls.X25519MLKEM768 {
		t.Errorf("FIPS builder client negotiated %v, want X25519MLKEM768", resp.TLS.CurveID)
	}

	SetUpstreamPostQuantum(false)
	t.Cleanup(func() { SetUpstreamPostQuantum(true) })
	srv, _ = tlsServerRecording(t, tls.CurveP256)
	resp, err = trustingClient(srv).Get(srv.URL)
	if err != nil {
		t.Fatalf("FIPS opted-out builder client: %v", err)
	}
	_ = resp.Body.Close()
	if resp.TLS.CurveID != tls.CurveP256 {
		t.Errorf("FIPS opted-out builder client negotiated %v, want P-256", resp.TLS.CurveID)
	}
}

// TestFIPSMode runs TestFIPSUpstreamClient in a child of this test binary
// with GODEBUG=fips140=on, which has to be set before the process starts.
func TestFIPSMode(t *testing.T) {
	if strings.Contains(os.Getenv("GODEBUG"), "fips140=on") {
		t.Skip("already the FIPS child")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestFIPSUpstreamClient$", "-test.v", "-test.count=1", "-test.timeout=5m")
	cmd.Env = append(os.Environ(), "GODEBUG=fips140=on")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "--- PASS: TestFIPSUpstreamClient ") {
		t.Fatalf("TestFIPSUpstreamClient under GODEBUG=fips140=on: %v\n%s", err, out)
	}
}
