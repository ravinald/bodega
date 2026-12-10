package main

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func tlsServerWith(t *testing.T, curve tls.CurveID) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	srv.TLS = &tls.Config{CurvePreferences: []tls.CurveID{curve}, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// TestDoctorCATransportNegotiatesPostQuantumKeyExchange is the client
// --configure --ca-file fetches the plan through.
func TestDoctorCATransportNegotiatesPostQuantumKeyExchange(t *testing.T) {
	srv := tlsServerWith(t, tls.X25519MLKEM768)
	client := &http.Client{Timeout: 10 * time.Second, Transport: caTransport([]*x509.Certificate{srv.Certificate()})}
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("doctor's CA transport failed against an X25519MLKEM768-only server: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.TLS == nil || resp.TLS.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("connection state %+v, want X25519MLKEM768", resp.TLS)
	}
}

func keyExchangeRow(out string) string {
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "tls-key-exchange") {
			return line
		}
	}
	return ""
}

// TestDoctorPrintsKeyExchangeRow runs the report against --url and reads the
// row it prints for each kind of server.
func TestDoctorPrintsKeyExchangeRow(t *testing.T) {
	prevExit := doctorExit
	doctorExit = func(int) {}
	t.Cleanup(func() { doctorExit = prevExit })

	out, err := runDoctor(t, "--url", tlsServerWith(t, tls.X25519MLKEM768).URL)
	if row := keyExchangeRow(out); err != nil || !strings.Contains(row, "OK") || !strings.Contains(row, "X25519MLKEM768") {
		t.Errorf("post-quantum server row = %q (err %v):\n%s", row, err, out)
	}

	out, _ = runDoctor(t, "--url", tlsServerWith(t, tls.X25519).URL)
	if row := keyExchangeRow(out); !strings.Contains(row, "WARN") || !strings.Contains(row, "negotiates X25519 ") {
		t.Errorf("classical-only server row = %q:\n%s", row, out)
	}
	if !strings.Contains(out, "ssl_ecdh_curve X25519MLKEM768:X25519;") {
		t.Errorf("the remediation does not name the nginx setting:\n%s", out)
	}

	out, _ = runDoctor(t, "--url", "http://bodega.internal")
	if row := keyExchangeRow(out); !strings.Contains(row, "N/A") {
		t.Errorf("plain-http row = %q:\n%s", row, out)
	}
}

// TestDocsDescribePostQuantumKeyExchange holds the TLS section of usage.md
// and the threat model to what the listener, the clients and the
// tls-key-exchange row do.
func TestDocsDescribePostQuantumKeyExchange(t *testing.T) {
	usage := readDoc(t, "usage.md")
	start := strings.Index(usage, "\n### TLS\n")
	end := strings.Index(usage, "#### Certificate renewal")
	if start < 0 || end < start {
		t.Fatal("the TLS section moved")
	}
	section := usage[start:end]
	for _, want := range []string{
		"The listener and every outbound connection bodega makes",
		"`X25519MLKEM768`",
		"The group exists only in TLS 1.3",
		"A client that offers only classical groups still connects",
		"nginx built against OpenSSL 3.5 or later with `ssl_ecdh_curve X25519MLKEM768:X25519;`",
		"an AWS ALB on a post-quantum TLS security policy",
		"`tls-key-exchange` row",
	} {
		if !strings.Contains(section, want) {
			t.Errorf("usage.md's TLS section lacks %q", want)
		}
	}

	threat := readDoc(t, "threat-model.md")
	start = strings.Index(threat, "### A quantum adversary")
	if start < 0 {
		t.Fatal("threat-model.md has no quantum adversary section")
	}
	section = threat[start:]
	if next := strings.Index(section[1:], "\n#"); next > 0 {
		section = section[:next+1]
	}
	for _, want := range []string{
		"TLS key exchange is post-quantum.",
		"known gaps",
		"**The TLS certificate.**",
		"no WebPKI certificate authority issues ML-DSA certificates",
		"**The apt and attestation signing keys.**",
		"**State backups encrypted with `age`.**",
	} {
		if !strings.Contains(section, want) {
			t.Errorf("threat-model.md's quantum section lacks %q", want)
		}
	}
}
