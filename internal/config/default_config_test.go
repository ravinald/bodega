package config

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// TestDefaultConfigContent guards the hand-written JSON literal in
// defaultConfigContent. A syntax error there fails silently in production:
// loadFileConfig skips a file it cannot parse, so the operator gets built-in
// defaults with no warning that their config file is unreadable. The value
// assertions catch the generated file drifting from the defaults Load applies.
func TestDefaultConfigContent(t *testing.T) {
	var got map[string]any
	if err := json.Unmarshal(defaultConfigContent(), &got); err != nil {
		t.Fatalf("defaultConfigContent is not valid JSON: %v", err)
	}

	want := map[string]any{
		"storage_backend": "local",
		"storage_path":    "/var/lib/bodega",
		"listen_addr":     DefaultListenAddr,
		"apt_codename":    "noble",
		"apt_suites":      []any{"noble"},
		"region":          DefaultRegion,
		"build_root":      DefaultBuildRoot,
		"log_dir":         DefaultLogDir,
		"metadata_ttl":    "1h",
		// Written out so an operator sees both upstream waits exist.
		"upstream_connect_timeout": DefaultUpstreamConnectTimeout,
		"stale_grace":              DefaultStaleGrace,
		// Written out rather than left to the default: an operator sizing a
		// spool volume needs the number in front of them, and 0 in the file
		// means "no ceiling" rather than "use the default".
		"spool_dir":                "",
		"spool_max_artifact_bytes": float64(DefaultSpoolMaxArtifactBytes),
		"spool_max_total_bytes":    float64(DefaultSpoolMaxTotalBytes),
		"admin_permit_cidr":        []any{"127.0.0.0/8", "::1/128"},
		// null rather than a list: the generated file has to teach the
		// tri-state, and an empty list here would ship every new install
		// trusting no proxy at all.
		"trusted_proxies": nil,
		"tls_min_version": DefaultTLSMinVersion,
		// Empty rather than a worked example: a namespace shipped in every
		// generated config is a namespace every install serves. For
		// binary_upstreams an empty map is also what keeps the un-namespaced
		// /binaries/ route serving from storage.
		"git_upstreams":     map[string]any{},
		"binary_upstreams":  map[string]any{},
		"helm_upstreams":    map[string]any{},
		"apt_architectures": []any{"amd64", "arm64"},
	}
	if c, _ := got["_comment_apt_architectures"].(string); !strings.Contains(c, "probed") {
		t.Errorf("generated config's _comment_apt_architectures = %q, want it to say what a host of an unlisted architecture gets", c)
	}
	for k, v := range want {
		if _, ok := got[k]; !ok {
			t.Errorf("generated config omits %q, so an operator gets no hint the knob exists", k)
			continue
		}
		if a, b := toJSON(t, got[k]), toJSON(t, v); a != b {
			t.Errorf("generated config %q = %s, want %s", k, a, b)
		}
	}
}

func toJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal %#v: %v", v, err)
	}
	return string(b)
}

// web_session_ttl ships in the generated config and in the configuration
// reference, and the web sign-in section sits beside `bodega login` and says
// what a session reaches from outside admin_permit_cidr.
func TestWebSessionTTLSampledAndDocumented(t *testing.T) {
	var got map[string]any
	if err := json.Unmarshal(defaultConfigContent(), &got); err != nil {
		t.Fatal(err)
	}
	if got["web_session_ttl"] != "8h" {
		t.Errorf("generated config web_session_ttl = %v, want \"8h\"", got["web_session_ttl"])
	}
	raw, err := os.ReadFile("../../docs/usage.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	if !strings.Contains(doc, "\n`web_session_ttl` (default `8h`)") {
		t.Error("usage.md configuration reference does not describe web_session_ttl")
	}
	_, after, ok := strings.Cut(doc, "\n### bodega login")
	if !ok {
		t.Fatal("usage.md has no `bodega login` section")
	}
	_, section, ok := strings.Cut(after, "\n### ")
	if !ok || !strings.HasPrefix(section, "Web sign-in\n") {
		t.Fatal("usage.md's section after `bodega login` is not Web sign-in")
	}
	section, _, _ = strings.Cut(section, "\n### ")
	for _, want := range []string{
		"POST /api/v1/auth/session",
		"DELETE /api/v1/auth/session",
		"`admin_permit_cidr` applies to the browser's address unchanged",
		"from outside it",
		"`trusted_proxies`",
	} {
		if !strings.Contains(section, want) {
			t.Errorf("usage.md Web sign-in section does not say %q", want)
		}
	}
}
