package builder

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestUpstreamClientNegotiatesPostQuantumKeyExchange connects the builder's
// upstream client to a server that accepts only X25519MLKEM768. The client
// keeps every TLS setting its transport carries and gains only trust in the
// test server's certificate.
func TestUpstreamClientNegotiatesPostQuantumKeyExchange(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	srv.TLS = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	rt := upstreamClient.Transport
	if rt == nil {
		rt = http.DefaultTransport
	}
	base, ok := rt.(*http.Transport)
	if !ok {
		t.Fatalf("upstreamClient's transport is %T; this test needs an *http.Transport to add the fixture's root", rt)
	}
	tr := base.Clone()
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	tr.TLSClientConfig.RootCAs = pool
	client := *upstreamClient
	client.Transport = tr

	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("builder upstream client failed against an X25519MLKEM768-only server: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.TLS == nil || resp.TLS.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("connection state %+v, want X25519MLKEM768", resp.TLS)
	}
}
