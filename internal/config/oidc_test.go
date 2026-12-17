package config_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ravinald/bodega/internal/config"
)

func TestLoadValidatesOIDCProviders(t *testing.T) {
	const rule = `"rules":[{"claims":{"repository":"acme/app"},"scopes":"read,write:npm"}]`
	cases := []struct{ body, err string }{
		{`{"oidc_providers":[{"issuer":"https://token.actions.githubusercontent.com","audience":"https://bodega",` + rule + `}],"oidc_token_ttl":"5m"}`, ""},
		{`{"oidc_providers":[{"issuer":"http://127.0.0.1:9999","client_id":"cli",` + rule + `}]}`, ""},
		{`{"oidc_token_ttl":"soon"}`, `invalid oidc_token_ttl "soon"`},
		{`{"oidc_providers":[{"issuer":"http://idp.example","audience":"a",` + rule + `}]}`, "must be https"},
		{`{"oidc_providers":[{"issuer":"https://idp.example",` + rule + `}]}`, "set audience"},
		{`{"oidc_providers":[{"issuer":"https://idp.example","audience":"a","rules":[]}]}`, "no rules"},
		{`{"oidc_providers":[{"issuer":"https://idp.example","audience":"a","rules":[{"claims":{},"scopes":"read"}]}]}`, "no claims to match"},
		{`{"oidc_providers":[{"issuer":"https://idp.example","audience":"a","rules":[{"claims":{"sub":"*"},"scopes":"read"}]}]}`, "matches anything"},
		{`{"oidc_providers":[{"issuer":"https://idp.example","audience":"a","rules":[{"claims":{"sub":"x"},"scopes":"root"}]}]}`, "unknown scope"},
		{`{"oidc_providers":[{"issuer":"https://idp.example","audience":"a","rules":[{"claims":{"groups":"oncall-primary"},"scopes":"read,approve"},{"claims":{"sub":"x"},"scopes":"superadmin"}]}]}`, ""},
		{`{"oidc_providers":[{"issuer":"https://idp.example","audience":"a","rules":[{"claims":{"sub":"x"},"scopes":"inventory"}]}]}`, "cannot grant inventory"},
		{`{"oidc_providers":[{"issuer":"https://idp.example","audience":"a",` + rule + `},{"issuer":"https://idp.example","audience":"b",` + rule + `}]}`, "configured twice"},
	}
	for _, tc := range cases {
		writeConfig(t, tc.body)
		_, err := config.Load(t.TempDir(), "", "", "", false, false)
		switch {
		case tc.err == "" && err != nil:
			t.Errorf("%s: %v", tc.body, err)
		case tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)):
			t.Errorf("%s: err = %v, want one containing %q", tc.body, err, tc.err)
		}
	}
}

// 7(f): a secret written into the config is refused at load, and
// client_secret_file is read from its file, trimmed.
func TestLoadRefusesInlineClientSecret(t *testing.T) {
	const rule = `"rules":[{"claims":{"email":"*@acme.test"},"scopes":"read"}]`
	writeConfig(t, `{"oidc_providers":[{"issuer":"https://idp.example","client_id":"web","client_secret":"hunter2",`+rule+`}]}`)
	_, err := config.Load(t.TempDir(), "", "", "", false, false)
	if err == nil || !strings.Contains(err.Error(), "client_secret_file") || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("inline client_secret: err = %v, want a refusal naming client_secret_file and not the secret", err)
	}
	writeConfig(t, `{"oidc_providers":[{"issuer":"https://idp.example","audience":"a","client_secret_file":"/x",`+rule+`}]}`)
	if _, err := config.Load(t.TempDir(), "", "", "", false, false); err == nil || !strings.Contains(err.Error(), "without client_id") {
		t.Errorf("client_secret_file without client_id: err = %v", err)
	}

	path := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(path, []byte("  s3cret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeConfig(t, `{"oidc_providers":[{"issuer":"https://idp.example","client_id":"web","client_secret_file":"`+path+`",`+rule+`}]}`)
	cfg, err := config.Load(t.TempDir(), "", "", "", false, false)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := cfg.OIDCProviders[0].ClientSecret(); err != nil || got != "s3cret" {
		t.Errorf("ClientSecret() = %q, %v; want s3cret", got, err)
	}
	if got, err := (config.OIDCProvider{}).ClientSecret(); err != nil || got != "" {
		t.Errorf("public client ClientSecret() = %q, %v; want empty", got, err)
	}
	empty := filepath.Join(t.TempDir(), "empty")
	_ = os.WriteFile(empty, nil, 0o600)
	if _, err := (config.OIDCProvider{ClientSecretFile: empty}).ClientSecret(); err == nil {
		t.Error("an empty client_secret_file read as a secret")
	}
}

func TestResolveOIDCTokenTTL(t *testing.T) {
	if got := (&config.Config{}).ResolveOIDCTokenTTL(); got != 15*time.Minute {
		t.Errorf("default = %s, want 15m", got)
	}
	if got := (&config.Config{OIDCTokenTTL: "5m"}).ResolveOIDCTokenTTL(); got != 5*time.Minute {
		t.Errorf("5m = %s", got)
	}
}

// web_session_ttl defaults to 8h and Load refuses one that is not a positive
// duration.
func TestLoadValidatesWebSessionTTL(t *testing.T) {
	if got := (&config.Config{}).ResolveWebSessionTTL(); got != 8*time.Hour {
		t.Errorf("default = %s, want 8h", got)
	}
	cases := []struct{ body, err string }{
		{`{"web_session_ttl":"30m"}`, ""},
		{`{"web_session_ttl":"soon"}`, `invalid web_session_ttl "soon"`},
		{`{"web_session_ttl":"0s"}`, `invalid web_session_ttl "0s"`},
		{`{"web_session_ttl":"-1h"}`, `invalid web_session_ttl "-1h"`},
	}
	for _, tc := range cases {
		writeConfig(t, tc.body)
		cfg, err := config.Load(t.TempDir(), "", "", "", false, false)
		switch {
		case tc.err == "" && err != nil:
			t.Errorf("%s: %v", tc.body, err)
		case tc.err == "" && cfg.ResolveWebSessionTTL() != 30*time.Minute:
			t.Errorf("%s: resolved %s, want 30m", tc.body, cfg.ResolveWebSessionTTL())
		case tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)):
			t.Errorf("%s: err = %v, want one containing %q", tc.body, err, tc.err)
		}
	}
}

// Load accepts a web_origins entry only when it is an origin, and drops the
// trailing slash a copied URL carries.
func TestLoadValidatesWebOrigins(t *testing.T) {
	writeConfig(t, `{"web_origins":["https://admin.example.com/", " http://127.0.0.1:8080 "]}`)
	cfg, err := config.Load(t.TempDir(), "", "", "", false, false)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"https://admin.example.com", "http://127.0.0.1:8080"}; !slices.Equal(cfg.WebOrigins, want) {
		t.Errorf("web_origins = %q, want %q", cfg.WebOrigins, want)
	}
	for _, bad := range []string{"admin.example.com", "https://admin.example.com/pkg/", "https://user@admin.example.com", "https://admin.example.com?x", "ftp://admin.example.com", "*", "null"} {
		writeConfig(t, `{"web_origins":["`+bad+`"]}`)
		if _, err := config.Load(t.TempDir(), "", "", "", false, false); err == nil || !strings.Contains(err.Error(), "web_origins entry") {
			t.Errorf("%q: err = %v, want a web_origins refusal", bad, err)
		}
	}
}

// A listed origin is trusted as this server's page, so Load refuses one in
// plain http that anyone on the network path could serve, and keeps http for
// loopback, where nobody else can.
func TestLoadRefusesPlainHTTPWebOriginOffLoopback(t *testing.T) {
	for _, bad := range []string{"http://10.0.0.5:8080", "http://admin.example.com"} {
		writeConfig(t, `{"web_origins":["`+bad+`"]}`)
		_, err := config.Load(t.TempDir(), "", "", "", false, false)
		if err == nil || !strings.Contains(err.Error(), `web_origins entry "`+bad+`"`) || !strings.Contains(err.Error(), "https is required off loopback") {
			t.Errorf("%q: err = %v, want a refusal naming the entry and requiring https off loopback", bad, err)
		}
	}
	for _, good := range []string{"http://127.0.0.1:8080", "http://localhost:8080", "http://[::1]:8080", "https://admin.example.com", "https://admin.example.com:8443"} {
		writeConfig(t, `{"web_origins":["`+good+`"]}`)
		cfg, err := config.Load(t.TempDir(), "", "", "", false, false)
		if err != nil {
			t.Errorf("%q: %v", good, err)
			continue
		}
		if !slices.Equal(cfg.WebOrigins, []string{good}) {
			t.Errorf("%q: web_origins = %q", good, cfg.WebOrigins)
		}
	}
}

// The credentials file is 0600 in a 0700 directory, a wider file is narrowed
// on the next save, and an expired credential is not used.
func TestLoginCredentialStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bodega", "credentials.json")
	exp := time.Now().Add(10 * time.Minute).UTC().Truncate(time.Second)
	if err := config.SaveLoginCredential(path, "https://bodega.example/", config.LoginCredential{Token: "t1", ExpiresAt: exp, Subject: "alice"}); err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]os.FileMode{path: 0o600, filepath.Dir(path): 0o700} {
		fi, err := os.Stat(p)
		if err != nil || fi.Mode().Perm() != want {
			t.Errorf("%s mode = %v, %v; want %v", p, fi.Mode().Perm(), err, want)
		}
	}
	got, ok := config.LoadLoginCredential(path, "https://bodega.example", time.Now())
	if !ok || got.Token != "t1" || !got.ExpiresAt.Equal(exp) || got.Subject != "alice" {
		t.Errorf("load = %+v, %v", got, ok)
	}
	if _, ok := config.LoadLoginCredential(path, "https://bodega.example", exp.Add(time.Second)); ok {
		t.Error("an expired credential was returned")
	}
	if _, ok := config.LoadLoginCredential(path, "https://other.example", time.Now()); ok {
		t.Error("a credential was returned for another server")
	}

	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := config.SaveLoginCredential(path, "https://other.example", config.LoginCredential{Token: "t2", ExpiresAt: exp}); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode after re-save = %v, want 0600", fi.Mode().Perm())
	}
	if got, ok := config.LoadLoginCredential(path, "https://bodega.example", time.Now()); !ok || got.Token != "t1" {
		t.Error("saving a second server dropped the first")
	}
}

func TestResolveTokenForPrefersEnvThenLoginThenFile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	cfg := &config.Config{Token: "from-file"}
	t.Setenv(config.EnvToken, "")
	if got := cfg.ResolveTokenFor("https://bodega.example"); got != "from-file" {
		t.Errorf("no login: %q, want the config file's token", got)
	}
	path, err := config.LoginCredentialsPath()
	if err != nil {
		t.Fatal(err)
	}
	if err := config.SaveLoginCredential(path, "https://bodega.example", config.LoginCredential{Token: "from-login", ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if got := cfg.ResolveTokenFor("https://bodega.example"); got != "from-login" {
		t.Errorf("after login: %q, want the login token", got)
	}
	t.Setenv(config.EnvToken, "from-env")
	if got := cfg.ResolveTokenFor("https://bodega.example"); got != "from-env" {
		t.Errorf("with $BODEGA_TOKEN: %q", got)
	}
}
