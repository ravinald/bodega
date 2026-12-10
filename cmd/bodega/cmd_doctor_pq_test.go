package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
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

	"github.com/ravinald/bodega/internal/config"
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
	client := &http.Client{Timeout: 10 * time.Second, Transport: caTransport([]*x509.Certificate{srv.Certificate()}, true)}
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

func TestReviewF132OptOutSurvivesConfigLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"upstream_tls_post_quantum":false}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(config.EnvConfigFile, path)
	cfg, err := config.Load("", "", "", "", false, false)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]json.RawMessage
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if raw := string(got["upstream_tls_post_quantum"]); raw != "false" {
		t.Fatalf("loaded upstream_tls_post_quantum = %q; want false retained in effective config", raw)
	}
}

func TestReviewF132DoctorReportsClassicalOutbound(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"upstream_tls_post_quantum":false,"public_url":"http://bodega.internal"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(config.EnvConfigFile, path)
	t.Setenv("HOME", t.TempDir())
	prevExit := doctorExit
	doctorExit = func(int) {}
	t.Cleanup(func() { doctorExit = prevExit })
	cmd := newDoctorCmd(&globalFlags{})
	cmd.SetArgs([]string{})
	var err error
	out := capture(t, func() { err = cmd.Execute() })
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(out, "\n") {
		lower := strings.ToLower(line)
		if strings.Contains(line, "WARN") && strings.Contains(lower, "outbound") && strings.Contains(lower, "classical") {
			return
		}
	}
	t.Fatal("doctor with upstream_tls_post_quantum=false printed no WARN saying outbound key exchange is classical")
}

func TestReviewF132OptOutDocs(t *testing.T) {
	usage := readDoc(t, "usage.md")
	_, tlsSection, ok := strings.Cut(usage, "\n### TLS\n")
	if !ok {
		t.Fatal("missing TLS section")
	}
	tlsSection, _, _ = strings.Cut(tlsSection, "\n### ")
	_, configSection, ok := strings.Cut(usage, "\n## Configuration\n")
	if !ok {
		t.Fatal("missing configuration reference")
	}
	configSection, _, _ = strings.Cut(configSection, "\n## ")
	for name, section := range map[string]string{"TLS": tlsSection, "configuration reference": configSection} {
		t.Run(name, func(t *testing.T) {
			if !strings.Contains(section, "upstream_tls_post_quantum") {
				t.Errorf("%s does not document upstream_tls_post_quantum", name)
			}
		})
	}
	t.Run("FIPS", func(t *testing.T) {
		if !strings.Contains(tlsSection, "fips140=on") {
			t.Error("TLS section does not document GODEBUG=fips140=on")
		}
	})
}

// recordingServer is tlsServerWith, recording the groups each ClientHello
// offered.
func recordingServer(t *testing.T, curve tls.CurveID) (*httptest.Server, func() []tls.CurveID) {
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

// TestDoctorOptOutIsClassical: with upstream_tls_post_quantum false in the
// config, doctor's CA transport and certificate probe connect to an
// X25519-only server and offer no X25519MLKEM768 key share, and the
// tls-key-exchange row still offers Go's default list, so a hybrid-capable
// terminator reads OK.
func TestDoctorOptOutIsClassical(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"upstream_tls_post_quantum":false}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(config.EnvConfigFile, path)
	t.Setenv("HOME", t.TempDir())
	if outboundPostQuantum(&globalFlags{}) {
		t.Fatal("outboundPostQuantum read true from a config setting upstream_tls_post_quantum false")
	}

	srv, offered := recordingServer(t, tls.X25519)
	client := &http.Client{Timeout: 10 * time.Second, Transport: caTransport([]*x509.Certificate{srv.Certificate()}, false)}
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("opted-out CA transport against an X25519-only server: %v", err)
	}
	_ = resp.Body.Close()
	if resp.TLS.CurveID != tls.X25519 || slices.Contains(offered(), tls.X25519MLKEM768) {
		t.Errorf("negotiated %v offering %v; want X25519 with no X25519MLKEM768 key share", resp.TLS.CurveID, offered())
	}

	prevExit, prevPQ := doctorExit, doctorPostQuantum
	doctorExit = func(int) {}
	t.Cleanup(func() { doctorExit, doctorPostQuantum = prevExit, prevPQ })
	cmd := newDoctorCmd(&globalFlags{})
	cmd.SetArgs([]string{"--url", tlsServerWith(t, tls.X25519MLKEM768).URL})
	out := capture(t, func() { _ = cmd.Execute() })
	if row := keyExchangeRow(out); !strings.Contains(row, "OK") {
		t.Errorf("tls-key-exchange row with the opt-out set = %q, want OK against a hybrid server:\n%s", row, out)
	}
	if doctorPostQuantum || !doctorTrustProbe().ClassicalKeyExchange {
		t.Error("the doctor run did not carry the opt-out to its certificate probe")
	}
}

// TestFIPSDoctorCATransport runs under GODEBUG=fips140=on, through
// TestFIPSMode.
func TestFIPSDoctorCATransport(t *testing.T) {
	if !strings.Contains(os.Getenv("GODEBUG"), "fips140=on") {
		t.Skip("run with GODEBUG=fips140=on")
	}
	for _, tc := range []struct {
		postQuantum bool
		server      tls.CurveID
	}{{true, tls.X25519MLKEM768}, {false, tls.CurveP256}} {
		srv := tlsServerWith(t, tc.server)
		client := &http.Client{Timeout: 10 * time.Second, Transport: caTransport([]*x509.Certificate{srv.Certificate()}, tc.postQuantum)}
		resp, err := client.Get(srv.URL)
		if err != nil {
			t.Fatalf("FIPS CA transport (post-quantum %v): %v", tc.postQuantum, err)
		}
		_ = resp.Body.Close()
		if resp.TLS.CurveID != tc.server {
			t.Errorf("FIPS CA transport (post-quantum %v) negotiated %v, want %v", tc.postQuantum, resp.TLS.CurveID, tc.server)
		}
	}
}

// TestFIPSMode runs TestFIPSDoctorCATransport in a child of this test binary
// with GODEBUG=fips140=on, which has to be set before the process starts.
func TestFIPSMode(t *testing.T) {
	if strings.Contains(os.Getenv("GODEBUG"), "fips140=on") {
		t.Skip("already the FIPS child")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestFIPSDoctorCATransport$", "-test.v", "-test.count=1", "-test.timeout=5m")
	cmd.Env = append(os.Environ(), "GODEBUG=fips140=on")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "--- PASS: TestFIPSDoctorCATransport ") {
		t.Fatalf("TestFIPSDoctorCATransport under GODEBUG=fips140=on: %v\n%s", err, out)
	}
}

func TestReviewF132DoctorPlanOptOutWithoutCAFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"upstream_tls_post_quantum":false}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(config.EnvConfigFile, path)
	t.Setenv("HOME", t.TempDir())
	prev := doctorPostQuantum
	t.Cleanup(func() { doctorPostQuantum = prev })

	srv, offered := recordingServer(t, tls.X25519)
	cmd := newDoctorCmd(&globalFlags{})
	cmd.SetArgs([]string{"--configure", "npm", "--url", srv.URL})
	var err error
	_ = capture(t, func() { err = cmd.Execute() })
	got := offered()
	if len(got) == 0 {
		t.Fatalf("doctor did not reach the plan server: %v", err)
	}
	if slices.Contains(got, tls.X25519MLKEM768) {
		t.Fatalf("doctor --configure without --ca-file offered %v with upstream_tls_post_quantum=false; want classical groups only", got)
	}
}

// TestDoctorClientFollowsOptOut covers every doctor request to a bodega
// server: the plan fetch, the OCI registry row and the apt roots row all
// build their client through doctorClient.
func TestDoctorClientFollowsOptOut(t *testing.T) {
	prev := doctorPostQuantum
	t.Cleanup(func() { doctorPostQuantum = prev })
	for _, postQuantum := range []bool{true, false} {
		doctorPostQuantum = postQuantum
		srv, offered := recordingServer(t, tls.X25519)
		client, err := doctorClient(srv.URL, "", false, []*x509.Certificate{srv.Certificate()})
		if err != nil {
			t.Fatal(err)
		}
		var out any
		_ = getJSON(client, "/", &out)
		got := offered()
		if len(got) == 0 {
			t.Fatalf("postQuantum=%v: no ClientHello reached the server", postQuantum)
		}
		if slices.Contains(got, tls.X25519MLKEM768) != postQuantum {
			t.Fatalf("postQuantum=%v: client offered %v", postQuantum, got)
		}
	}
}
