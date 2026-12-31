package config_test

import (
	"strings"
	"testing"

	"github.com/ravinald/bodega/internal/config"
)

// A repository name becomes the segment after /helm/, where "charts" and
// "index.yaml" already name the cataloged chart route and the generated
// index. Either one loaded would hand bodega's own helm paths to an upstream.
func TestLoad_HelmUpstreamsRefusesTakenPaths(t *testing.T) {
	for _, tc := range []struct{ name, body, wantIn string }{
		{"charts", `{"helm_upstreams":{"charts":{"url":"https://charts.example.com/"}}}`, "charts"},
		{"charts in another case", `{"helm_upstreams":{"Charts":{"url":"https://charts.example.com/"}}}`, "charts"},
		{"index.yaml", `{"helm_upstreams":{"index.yaml":{"url":"https://charts.example.com/"}}}`, "index.yaml"},
		{"revalidate", `{"helm_upstreams":{"example":{"url":"https://charts.example.com/","revalidate":["index.yaml"]}}}`, "revalidate"},
		{"url has no trailing slash", `{"helm_upstreams":{"example":{"url":"https://charts.example.com"}}}`, "example"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeConfig(t, tc.body)
			cfg, err := config.Load(t.TempDir(), "", "", "", false, false)
			if err == nil {
				t.Fatalf("Load accepted %s: %+v", tc.body, cfg.HelmUpstreams)
			}
			if !strings.Contains(err.Error(), tc.wantIn) || !strings.Contains(err.Error(), "helm_upstreams") {
				t.Errorf("error %q does not name helm_upstreams and %q, so the operator cannot tell which entry to fix", err, tc.wantIn)
			}
		})
	}
}

// Adding a repository must not open it: an unwritten mode loads as catalog.
func TestLoad_HelmUpstreamsDefaultsToCatalog(t *testing.T) {
	writeConfig(t, `{"helm_upstreams":{
	  "absent": {"url": "https://charts.example.com/"},
	  "open":   {"url": "https://charts.example.org/stable/", "mode": "open"}
	}}`)
	cfg, err := config.Load(t.TempDir(), "", "", "", false, false)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := cfg.HelmUpstreams["absent"].Mode; got != config.UpstreamModeCatalog {
		t.Errorf("helm_upstreams[\"absent\"].Mode = %q, want %q", got, config.UpstreamModeCatalog)
	}
	if got := cfg.HelmUpstreams["open"].Mode; got != config.UpstreamModeOpen {
		t.Errorf("helm_upstreams[\"open\"].Mode = %q, want %q", got, config.UpstreamModeOpen)
	}
}
