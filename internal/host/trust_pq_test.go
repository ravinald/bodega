package host

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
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
	chain, err := dialChain(srv.Listener.Addr().String())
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
