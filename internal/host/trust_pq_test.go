package host

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
)

// tlsServerOffering is an HTTPS server whose only key-exchange group is
// curve, at TLS 1.3.
func tlsServerOffering(t *testing.T, curve tls.CurveID) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = &tls.Config{CurvePreferences: []tls.CurveID{curve}, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func TestDialChainNegotiatesPostQuantumKeyExchange(t *testing.T) {
	srv := tlsServerOffering(t, tls.X25519MLKEM768)
	chain, err := dialChain(srv.Listener.Addr().String(), true)
	if err != nil {
		t.Fatalf("dialChain failed against an X25519MLKEM768-only server: %v", err)
	}
	if len(chain) == 0 {
		t.Fatal("dialChain returned no certificate")
	}
}

func TestKeyExchangeRow(t *testing.T) {
	if _, ok := KeyExchange("", nil); ok {
		t.Error("an empty base URL produced a row")
	}

	f, ok := KeyExchange(tlsServerOffering(t, tls.X25519MLKEM768).URL, nil)
	if !ok || f.Check != "tls-key-exchange" || f.Status != StatusOK || !strings.Contains(f.Detail, "X25519MLKEM768") {
		t.Errorf("post-quantum server: %+v", f)
	}

	f, _ = KeyExchange(tlsServerOffering(t, tls.X25519).URL, nil)
	if f.Status != StatusWarn || !f.IsFinding() {
		t.Errorf("classical-only server status = %s, want a finding", f.Status)
	}
	for _, want := range []string{"negotiates X25519 ", "the TLS terminator in front of bodega does not offer a post-quantum key exchange"} {
		if !strings.Contains(f.Detail, want) {
			t.Errorf("detail %q lacks %q", f.Detail, want)
		}
	}
	if !strings.Contains(f.Remediation, "ssl_ecdh_curve X25519MLKEM768:X25519;") {
		t.Errorf("remediation %q does not name the nginx setting", f.Remediation)
	}

	f, _ = KeyExchange("http://bodega.internal", func(string) (tls.ConnectionState, error) {
		t.Error("a plain-http URL was dialed")
		return tls.ConnectionState{}, nil
	})
	if f.Status != StatusNA {
		t.Errorf("plain-http status = %s, want N/A", f.Status)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Close()
	f, _ = KeyExchange(strings.Replace(srv.URL, "http:", "https:", 1), nil)
	if f.Status != StatusSkip {
		t.Errorf("unreachable server status = %s, want SKIPPED", f.Status)
	}
}

// helloRecorder is an HTTPS server whose only key-exchange group is curve,
// and which records the groups each ClientHello offered.
func helloRecorder(t *testing.T, curve tls.CurveID) (*httptest.Server, func() []tls.CurveID) {
	t.Helper()
	var mu sync.Mutex
	var offered []tls.CurveID
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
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

// TestDialChainOptOutIsClassical: with upstream_tls_post_quantum false the
// certificate probe connects to an X25519-only server and offers no
// X25519MLKEM768 key share, through the TrustProbe field doctor sets. The
// tls-key-exchange row keeps Go's default list: it measures what a client of
// bodega gets, not this host's opt-out.
func TestDialChainOptOutIsClassical(t *testing.T) {
	srv, offered := helloRecorder(t, tls.X25519)
	chain, err := dialChain(srv.Listener.Addr().String(), false)
	if err != nil || len(chain) == 0 {
		t.Fatalf("opted-out dialChain against an X25519-only server: %d certificates, %v", len(chain), err)
	}
	if got := offered(); slices.Contains(got, tls.X25519MLKEM768) {
		t.Errorf("dialChain offered %v; want classical groups only", got)
	}

	srv, offered = helloRecorder(t, tls.X25519)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	s := &served{t: TrustProbe{ClassicalKeyExchange: true, System: func([]*x509.Certificate, string) error { return nil }}, u: u}
	if err := s.get(); err != nil {
		t.Fatalf("probe with ClassicalKeyExchange: %v", err)
	}
	if got := offered(); len(got) == 0 || slices.Contains(got, tls.X25519MLKEM768) {
		t.Errorf("the probe offered %v; want classical groups only", got)
	}

	f, _ := KeyExchange(tlsServerOffering(t, tls.X25519MLKEM768).URL, nil)
	if f.Status != StatusOK {
		t.Errorf("tls-key-exchange row against a hybrid server = %s, want OK", f.Status)
	}
}

// TestFIPSDialChain runs under GODEBUG=fips140=on, through TestFIPSMode.
func TestFIPSDialChain(t *testing.T) {
	if !strings.Contains(os.Getenv("GODEBUG"), "fips140=on") {
		t.Skip("run with GODEBUG=fips140=on")
	}
	st, err := handshakeOffering(tlsServerOffering(t, tls.X25519MLKEM768).Listener.Addr().String(), true)
	if err != nil || st.CurveID != tls.X25519MLKEM768 {
		t.Errorf("FIPS probe negotiated %v (err %v), want X25519MLKEM768", st.CurveID, err)
	}
	st, err = handshakeOffering(tlsServerOffering(t, tls.CurveP256).Listener.Addr().String(), false)
	if err != nil || st.CurveID != tls.CurveP256 {
		t.Errorf("FIPS opted-out probe negotiated %v (err %v), want P-256", st.CurveID, err)
	}
}

// TestFIPSMode runs TestFIPSDialChain in a child of this test binary with
// GODEBUG=fips140=on, which has to be set before the process starts.
func TestFIPSMode(t *testing.T) {
	if strings.Contains(os.Getenv("GODEBUG"), "fips140=on") {
		t.Skip("already the FIPS child")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestFIPSDialChain$", "-test.v", "-test.count=1", "-test.timeout=5m")
	cmd.Env = append(os.Environ(), "GODEBUG=fips140=on")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "--- PASS: TestFIPSDialChain ") {
		t.Fatalf("TestFIPSDialChain under GODEBUG=fips140=on: %v\n%s", err, out)
	}
}
