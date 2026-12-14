package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ravinald/bodega/internal/host"
)

// stubAptSandbox is an aptSandboxHost over a fixture root whose sources file
// at path holds content, run as root, with _apt present unless noUser is
// set. fetch answers for each user from blocked; fetched logs each call.
// The environment is empty.
func stubAptSandbox(t *testing.T, path, content string, noUser bool, blocked map[string]error) (*aptSandboxHost, *[]string) {
	t.Helper()
	root := t.TempDir()
	if path != "" {
		p := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var fetched []string
	return &aptSandboxHost{
		goos:   "linux",
		root:   root,
		getenv: func(string) string { return "" },
		euid:   func() int { return 0 },
		lookupUser: func(name string) error {
			if noUser {
				return user.UnknownUserError(name)
			}
			return nil
		},
		fetch: func(req aptFetch, as string) error {
			fetched = append(fetched, as+" "+req.URL)
			return blocked[as]
		},
	}, &fetched
}

const bodegaSourcesFixture = "Types: deb\nURIs: https://bodega.example.test:8443/apt/\nSuites: noble\nComponents: main\n"

func TestAptSandboxReach(t *testing.T) {
	refused := errors.New("Failed to fetch https://bodega.example.test:8443/healthz  Could not connect to bodega.example.test:8443, connection timed out")

	t.Run("_apt blocked and root reaches: FAIL naming _apt", func(t *testing.T) {
		h, fetched := stubAptSandbox(t, "/etc/apt/sources.list.d/bodega.sources", bodegaSourcesFixture, false, map[string]error{"_apt": refused})
		f, ok := h.finding("")
		if !ok || f.Status != host.StatusFail || f.Check != "apt-sandbox-reach" {
			t.Fatalf("got %v %+v, want a FAIL apt-sandbox-reach row", ok, f)
		}
		for _, want := range []string{"_apt", "https://bodega.example.test:8443/healthz", "connection timed out"} {
			if !strings.Contains(f.Detail, want) {
				t.Errorf("detail %q does not name %q", f.Detail, want)
			}
		}
		if !strings.Contains(f.Remediation, "_apt") {
			t.Errorf("remediation %q does not name _apt", f.Remediation)
		}
		want := []string{"root https://bodega.example.test:8443/healthz", "_apt https://bodega.example.test:8443/healthz"}
		if strings.Join(*fetched, "\n") != strings.Join(want, "\n") {
			t.Errorf("fetched %q, want %q", *fetched, want)
		}
	})

	t.Run("both reach: OK", func(t *testing.T) {
		h, _ := stubAptSandbox(t, "/etc/apt/sources.list.d/bodega.sources", bodegaSourcesFixture, false, nil)
		f, ok := h.finding("")
		if !ok || f.Status != host.StatusOK || !strings.Contains(f.Detail, "_apt") {
			t.Fatalf("got %v %+v, want an OK row naming _apt", ok, f)
		}
	})

	t.Run("--url names the server a one-line source reads", func(t *testing.T) {
		h, fetched := stubAptSandbox(t, "/etc/apt/sources.list", "deb https://bodega.example.test/apt noble main\n", false, map[string]error{"_apt": refused})
		f, ok := h.finding("https://bodega.example.test/")
		if !ok || f.Status != host.StatusFail {
			t.Fatalf("got %v %+v, want a FAIL row", ok, f)
		}
		if (*fetched)[0] != "root https://bodega.example.test/healthz" {
			t.Errorf("fetched %q", *fetched)
		}
	})

	t.Run("root does not reach either: SKIPPED without fetching as _apt", func(t *testing.T) {
		h, fetched := stubAptSandbox(t, "/etc/apt/sources.list.d/bodega.sources", bodegaSourcesFixture, false, map[string]error{"root": refused, "_apt": refused})
		if f, ok := h.finding(""); !ok || f.Status != host.StatusSkip {
			t.Fatalf("got %v %+v, want a SKIPPED row", ok, f)
		}
		// A second fetch can only time out too, adding up to its timeout
		// to doctor for a verdict root's failure already settles.
		if want := []string{"root https://bodega.example.test:8443/healthz"}; strings.Join(*fetched, "\n") != strings.Join(want, "\n") {
			t.Errorf("fetched %q, want %q", *fetched, want)
		}
	})

	t.Run("not root: SKIPPED without fetching", func(t *testing.T) {
		h, fetched := stubAptSandbox(t, "/etc/apt/sources.list.d/bodega.sources", bodegaSourcesFixture, false, nil)
		h.euid = func() int { return 1000 }
		if f, ok := h.finding(""); !ok || f.Status != host.StatusSkip || !strings.Contains(f.Remediation, "sudo") {
			t.Fatalf("got %v %+v, want a SKIPPED row asking for root", ok, f)
		}
		if len(*fetched) != 0 {
			t.Errorf("fetched %q as non-root", *fetched)
		}
	})

	notApplicable := []struct {
		name, path, content, base string
		noUser                    bool
	}{
		{name: "no _apt user", path: "/etc/apt/sources.list.d/bodega.sources", content: bodegaSourcesFixture, noUser: true},
		{name: "apt reads only the distro", path: "/etc/apt/sources.list", content: "deb http://deb.debian.org/debian trixie main\n"},
		{name: "apt sources name another server than --url", path: "/etc/apt/sources.list", content: "deb https://other.example.test/apt noble main\n", base: "https://bodega.example.test"},
		{name: "no apt sources at all"},
	}
	for _, tc := range notApplicable {
		t.Run(tc.name+": no row", func(t *testing.T) {
			h, fetched := stubAptSandbox(t, tc.path, tc.content, tc.noUser, nil)
			if f, ok := h.finding(tc.base); ok {
				t.Fatalf("got row %+v, want none", f)
			}
			if len(*fetched) != 0 {
				t.Errorf("fetched %q", *fetched)
			}
		})
	}

	t.Run("off Linux: no row", func(t *testing.T) {
		h, _ := stubAptSandbox(t, "/etc/apt/sources.list.d/bodega.sources", bodegaSourcesFixture, false, nil)
		h.goos = "freebsd"
		if _, ok := h.finding(""); ok {
			t.Fatal("got a row off Linux")
		}
	})
}

// TestAptSandboxReachReadsAptConfig holds that both fetches go the way apt's
// configuration sends apt: through its proxy, verified with its CAInfo.
func TestAptSandboxReachReadsAptConfig(t *testing.T) {
	h, _ := stubAptSandbox(t, "/etc/apt/sources.list.d/bodega.sources", bodegaSourcesFixture, false, nil)
	conf := filepath.Join(h.root, "etc/apt/apt.conf.d/90bodega")
	if err := os.MkdirAll(filepath.Dir(conf), 0o755); err != nil {
		t.Fatal(err)
	}
	body := "Acquire::http::Proxy \"http://proxy.example.test:3128\";\nAcquire::https::bodega.example.test::CAInfo \"/etc/ssl/bodega-ca.pem\";\n"
	if err := os.WriteFile(conf, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	var got []aptFetch
	h.fetch = func(req aptFetch, _ string) error { got = append(got, req); return nil }
	if f, ok := h.finding(""); !ok || f.Status != host.StatusOK {
		t.Fatalf("got %v %+v, want an OK row", ok, f)
	}
	want := aptFetch{URL: "https://bodega.example.test:8443/healthz", Proxy: "http://proxy.example.test:3128", CAInfo: filepath.Join(h.root, "/etc/ssl/bodega-ca.pem")}
	if len(got) != 2 || got[0] != want || got[1] != want {
		t.Errorf("fetched %+v, want %+v as root and as _apt", got, want)
	}

	t.Run("Proxy-Auto-Detect: SKIPPED without fetching", func(t *testing.T) {
		if err := os.WriteFile(conf, []byte("Acquire::https::Proxy-Auto-Detect \"/usr/bin/detect-proxy\";\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		got = nil
		if f, ok := h.finding(""); !ok || f.Status != host.StatusSkip || !strings.Contains(f.Detail, "Proxy-Auto-Detect") {
			t.Fatalf("got %v %+v, want a SKIPPED row naming Proxy-Auto-Detect", ok, f)
		}
		if len(got) != 0 {
			t.Errorf("fetched %+v", got)
		}
	})
}

// TestAptSandboxFetchRunsItself starts this binary as the fetch child, as
// doctor does, and holds that the child's GET answers for the status and
// goes through the proxy it is given.
func TestAptSandboxFetchRunsItself(t *testing.T) {
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(status)
	}))
	defer srv.Close()
	if err := aptSandboxFetch(aptFetch{URL: srv.URL + "/healthz"}, "root"); err != nil {
		t.Fatalf("a 200 fetched: %v", err)
	}
	status = http.StatusServiceUnavailable
	err := aptSandboxFetch(aptFetch{URL: srv.URL + "/healthz"}, "root")
	if err == nil || !strings.Contains(err.Error(), "503") || errors.Is(err, errAptSandboxUnstarted) {
		t.Fatalf("a 503 gave %v, want the child's error naming 503", err)
	}
	// A host under .invalid never resolves, so only the proxy answers it.
	status = http.StatusOK
	if err := aptSandboxFetch(aptFetch{URL: "http://bodega.invalid/healthz", Proxy: srv.URL}, "root"); err != nil {
		t.Fatalf("through the proxy: %v", err)
	}
	err = aptSandboxFetch(aptFetch{URL: "http://bodega.invalid/healthz"}, "no-such-user-bodega-test")
	if !errors.Is(err, errAptSandboxUnstarted) {
		t.Fatalf("an absent user gave %v, want errAptSandboxUnstarted", err)
	}
}
