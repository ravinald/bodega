package config_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ravinald/bodega/internal/config"
	// Register the cyclonedx source type and the malware-list integration
	// type, which the inventory_sources and integrations overrides below
	// name; Load refuses a type nothing registered.
	_ "github.com/ravinald/bodega/internal/integration/malwarelist"
	_ "github.com/ravinald/bodega/internal/inventory/cyclonedx"
)

// isolateConfig points loadFileConfig at a path in t.TempDir() that does not
// exist, so a host-level /etc/bodega/config.json cannot leak into the test.
func isolateConfig(t *testing.T) {
	t.Helper()
	t.Setenv(config.EnvConfigFile, filepath.Join(t.TempDir(), "no-such-config.json"))
	t.Setenv(config.EnvBucket, "")
	t.Setenv(config.EnvRegion, "")
	t.Setenv(config.EnvBuildRoot, "")
	t.Setenv(config.EnvListenAddr, "")
}

func TestLoad_Defaults(t *testing.T) {
	isolateConfig(t)

	cfg, err := config.Load(t.TempDir(), "", "", "", false, false)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Region != config.DefaultRegion {
		t.Errorf("Region = %q, want %q", cfg.Region, config.DefaultRegion)
	}
	if cfg.BuildRoot != config.DefaultBuildRoot {
		t.Errorf("BuildRoot = %q, want %q", cfg.BuildRoot, config.DefaultBuildRoot)
	}
	if cfg.Bucket != "" {
		t.Errorf("Bucket = %q, want empty", cfg.Bucket)
	}
}

func TestLoad_FlagOverridesEnv(t *testing.T) {
	isolateConfig(t)
	t.Setenv(config.EnvBucket, "env-bucket")

	cfg, err := config.Load(t.TempDir(), "flag-bucket", "", "", false, false)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Bucket != "flag-bucket" {
		t.Errorf("Bucket = %q, want flag-bucket (flag should override env)", cfg.Bucket)
	}
}

func TestLoad_EnvOverridesDefault(t *testing.T) {
	isolateConfig(t)
	t.Setenv(config.EnvRegion, "eu-west-1")

	cfg, err := config.Load(t.TempDir(), "", "", "", false, false)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Region != "eu-west-1" {
		t.Errorf("Region = %q, want eu-west-1", cfg.Region)
	}
}

// TestResolveListenAddr walks the full precedence chain: flag > env >
// config-file > built-in default.
func TestResolveListenAddr(t *testing.T) {
	isolateConfig(t)

	// 1. Built-in default when nothing is set.
	cfg, err := config.Load(t.TempDir(), "", "", "", false, false)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := cfg.ResolveListenAddr(""); got != config.DefaultListenAddr {
		t.Errorf("no overrides: got %q, want %q", got, config.DefaultListenAddr)
	}

	// 2. Config file wins over default.
	cfgFile := filepath.Join(t.TempDir(), "bodega.json")
	if err := os.WriteFile(cfgFile, []byte(`{"listen_addr": ":9090"}`), 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}
	t.Setenv(config.EnvConfigFile, cfgFile)
	cfg, err = config.Load(t.TempDir(), "", "", "", false, false)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := cfg.ResolveListenAddr(""); got != ":9090" {
		t.Errorf("config-file only: got %q, want :9090", got)
	}

	// 3. Env var wins over config file.
	t.Setenv(config.EnvListenAddr, ":9091")
	if got := cfg.ResolveListenAddr(""); got != ":9091" {
		t.Errorf("env over config: got %q, want :9091", got)
	}

	// 4. Flag wins over env.
	if got := cfg.ResolveListenAddr("127.0.0.1:9092"); got != "127.0.0.1:9092" {
		t.Errorf("flag over env: got %q, want 127.0.0.1:9092", got)
	}
}

// TestLoad_ConfigFileOverride verifies that BODEGA_CONFIG_FILE points the
// loader at a specific file, bypassing /etc/bodega/config.json.
func TestLoad_ConfigFileOverride(t *testing.T) {
	t.Setenv(config.EnvBucket, "")
	t.Setenv(config.EnvRegion, "")
	t.Setenv(config.EnvBuildRoot, "")

	path := filepath.Join(t.TempDir(), "bodega.json")
	body := []byte(`{"bucket": "override-bucket", "region": "ap-southeast-2"}`)
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatalf("write override config: %v", err)
	}
	t.Setenv(config.EnvConfigFile, path)

	cfg, err := config.Load(t.TempDir(), "", "", "", false, false)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Bucket != "override-bucket" {
		t.Errorf("Bucket = %q, want override-bucket (from %s)", cfg.Bucket, path)
	}
	if cfg.Region != "ap-southeast-2" {
		t.Errorf("Region = %q, want ap-southeast-2", cfg.Region)
	}
}

// fillConfig sets every settable (JSON-visible) field on cfg to a distinct
// non-zero value. It fails the test on a field whose kind it does not know how
// to fill, so adding a field to Config without teaching this helper is a test
// failure rather than a silently uncovered key.
func fillConfig(t *testing.T, cfg *config.Config) {
	t.Helper()

	// discover_mode is validated by Load, so it cannot take a generated value.
	// apt_suites is normalized by Load — apt_codename first, then the rest, no
	// duplicates — so it has to be filled in the shape Load would produce.
	// storage_backends keys and storage_by_type values are validated against
	// each other, so a generated value would fail Load: the name has to exist
	// and the driver has to be non-empty.
	overrides := map[string]any{
		"discover_mode": "observe",
		// The non-default value, so a save that drops the pointer fails.
		"upstream_tls_post_quantum": new(bool),
		// Both validated by Load: the tree must be absolute and the upstream
		// an https base ending in "/".
		"distfiles_ports_tree": "/usr/ports",
		"distfiles_upstream":   "https://distfiles.example/",
		// Validated by Load: a variable name, and an absolute client-host
		// path whose alternatives are "absent" or an absolute snapshot. An
		// empty list is the declaration of an undefined variable, so the
		// round trip has to keep it apart from a missing key.
		"distfiles_environment_variables": map[string][]string{"LOCALBASE": {"/usr/local"}, "PKGNAMESUFFIX": {}},
		"distfiles_environment_files":     map[string][]string{"/usr/local/etc/aspell.ver": {"absent", "/etc/bodega/aspell.ver"}},
		// Load validates this one, so the reflective "value-<tag>" filler
		// cannot reach it. 1.2 rather than the 1.3 default, so the round trip
		// would still catch a Save that dropped the key and let the default
		// stand in for a persisted value.
		"tls_min_version": "1.2",
		// audit_sink and audit_sink_dsn are cross-validated: sqlite refuses a
		// dsn, postgres and jsonl require one. jsonl with an absolute path is
		// a real combination and is not the default, so a Save that dropped
		// either key still fails here.
		"audit_sink":     "jsonl",
		"audit_sink_dsn": "/var/log/bodega/audit.jsonl",
		"apt_suites":     []string{"value-apt_codename", "apt_suites-one"},
		"storage_backends": map[string]config.StorageSpec{
			"bulk":   {Driver: "local", Path: "/mnt/bulk", Prefix: "cold/"},
			"linode": {Driver: "s3", Bucket: "b", Region: "us-ord", Endpoint: "https://us-ord-1.linodeobjects.com", PathStyle: true, Checksums: "when_required"},
		},
		// Load validates both: a URL, and one of two values. when_required
		// is the one that is not the SDK's default.
		"endpoint":         "https://s3.example.net",
		"checksums":        "when_required",
		"storage_by_type":  map[string]string{"apt": "bulk"},
		"storage_by_group": map[string]string{"mirror-set": "bulk"},
		// Load parses each value as a duration.
		"not_found_ttl": map[string]string{"maven": "720h"},
		// git_upstreams, binary_upstreams and helm_upstreams keys and values are
		// all validated, and an empty mode is defaulted by Load, so the round
		// trip only measures Save when the filled value is already the shape Load
		// would produce.
		"git_upstreams": map[string]config.GitUpstream{
			"corp": {URL: "https://git.corp.example/", Mode: config.UpstreamModeOpen},
		},
		"binary_upstreams": map[string]config.BinaryUpstream{
			"example-vendor": {URL: "https://downloads.example.com/", Mode: config.UpstreamModeOpen},
		},
		"helm_upstreams": map[string]config.HelmUpstream{
			"example": {URL: "https://charts.example.com/", Mode: config.UpstreamModeCatalog},
		},
		// The codename is deliberately not one the slice filler produces for
		// apt_suites: Load refuses a codename in both, so a collision here
		// would fail the round trip for the right reason and the wrong test.
		// The URL carries no trailing slash because Load trims one.
		"apt_upstreams": map[string][]config.AptUpstream{
			"mirrored-noble": {{URL: "https://archive.ubuntu.com/ubuntu"}},
		},
		// Load refuses an archive naming a codename apt_upstreams does not
		// mirror, so this one names the codename above.
		"apt_archives": map[string][]string{"ubuntu": {"mirrored-noble"}},
		// Explicit rather than left to the numeric filler: Load refuses a
		// per-artifact ceiling above the shared budget, so two values assigned
		// by field position would pass or fail on the order of the struct.
		"spool_max_artifact_bytes": int64(1 << 20),
		"spool_max_total_bytes":    int64(4 << 20),
		// Load parses this one, so the string filler's "value-<key>" is
		// refused before the round trip can measure anything.
		"osv_db_max_age":            "72h",
		"freebsd_vuxml_url":         "https://vuxml.example.org/freebsd/vuln.xml.xz",
		"upstream_connect_timeout":  "2s",
		"stale_grace":               "1s",
		"rpm_profile_build_timeout": "20m",
		"rpm_profile_cold_wait":     "20s",
		// Load parses or enumerates these three.
		"revet_interval": "24h",
		"revet_rate":     2.5,
		"revet_on_block": "hide",
		// Load parses the first and holds the second to 2 or more.
		"override_max_ttl": "14d",
		"override_quorum":  3,
		// Load accepts age alone.
		"override_single_operator": []string{"age"},
		// Load requires an absolute URL and secret path, and known events.
		"notify": &config.Notify{WebhookURL: "https://hooks.example.com/bodega", WebhookSecretFile: "/etc/bodega/notify.key", //nolint:gosec // G101: a path to a key file, not a credential
			Events: []string{"queue_open"}},
		// Load runs every instance through the source registry, so the
		// filled value has to be one a registered type accepts. Numbers are
		// float64 because that is what a JSON object decodes them to.
		"inventory_sources": map[string]config.InventorySource{
			"hosts": {"type": "cyclonedx", "enabled": true, "max_body_bytes": float64(1 << 20)},
		},
		"integrations": map[string]config.Integration{
			"aikido": {"type": "malware-list", "enabled": true, "refresh_interval": "12h"},
		},
		// Load refuses a relative directory, so the filler's strings cannot
		// stand in.
		"osquery_scan_dirs": config.OsqueryScanDirs{
			Default:  config.OsqueryDirs{Python: []string{"/usr/lib/python3/dist-packages"}},
			Profiles: map[string]config.OsqueryDirs{"web": {NPM: []string{"/srv/app"}}},
		},
		// Load requires an https issuer and scopes that parse.
		"oidc_providers": []config.OIDCProvider{{
			Name: "github", Issuer: "https://token.actions.githubusercontent.com", Audience: "https://bodega.example",
			Rules: []config.OIDCRule{{Claims: map[string]string{"repository": "acme/app"}, Scopes: "read,write:npm"}},
		}},
		"oidc_token_ttl":  "10m",
		"web_session_ttl": "4h",
		// Load requires origins, scheme://host[:port] with no path.
		"web_origins": []string{"https://admin.example.com", "http://127.0.0.1:8080"},
		// Load requires an https URL.
		"gomod_sumdb_url": "https://sum.example.com",
		// Load requires a verifier key naming sum.golang.org, and patterns
		// path.Match reads.
		"gomod_sumdb_key": testSumdbKey,
		"gomod_nosumdb":   "*.corp.example.com,github.com/example-corp/*",
		// Load refuses both Maven keys together and folds the single one
		// into the list, so the round trip carries the list alone.
		"maven_upstream":    "",
		"maven_upstreams":   []string{"https://maven.example.com/maven2", "https://plugins.example.com/m2"},
		"rubygems_upstream": "https://gems.example.com",
		"composer_upstream": "https://packagist.example.com",
		// Load requires registry hostnames for keys and https URLs for values.
		"oci_upstreams":     map[string]string{"registry.example.com": "https://registry.example.com"},
		"rpm_upstreams":     map[string]config.RpmUpstream{"rocky-baseos": {URL: "https://dl.rockylinux.org/pub/rocky/$releasever/BaseOS/$basearch/os/"}, "mirror": {URL: "https://rocky.example.com/$releasever/BaseOS/$basearch/os/", OSVEcosystem: "Rocky Linux"}},
		"oci_token_hosts":   []string{"auth.example.com"},
		"gomod_upstream":    "https://goproxy.example.com",
		"npm_upstream":      "https://npm.example.com",
		"pypi_upstream":     "https://pypi.example.com",
		"cargo_upstream":    "https://index.example.com",
		"cargo_dl_upstream": "https://crates.example.com/crates",
		// Load requires an http(s) prefix ending in / and an absolute path.
		"helm_keyrings": map[string]string{"https://charts.example.com/": "/etc/bodega/charts-example.gpg"},
		// Load requires a bare hostname and stores it lowercased.
		"private_upstream_hosts": []string{"registry.example.internal", "10.0.0.5"},
		// Load requires Debian architecture names.
		"apt_architectures": []string{"amd64", "riscv64"},
		// Load requires an IEC size, a percentage or off.
		"memory_limit": "3GiB",
		// Validated: a registry hostname no oci_upstreams key names, and a
		// Go duration.
		"oci_local_registry": "images.corp.example",
		"oci_upload_ttl":     "2h",
	}

	v := reflect.ValueOf(cfg).Elem()
	typ := v.Type()
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		tag := strings.Split(f.Tag.Get("json"), ",")[0]
		if tag == "-" || f.PkgPath != "" {
			continue
		}
		if over, ok := overrides[tag]; ok {
			v.Field(i).Set(reflect.ValueOf(over))
			continue
		}
		switch f.Type.Kind() {
		case reflect.String:
			v.Field(i).SetString("value-" + tag)
		case reflect.Int, reflect.Int64:
			v.Field(i).SetInt(int64(i + 1))
		case reflect.Bool:
			v.Field(i).SetBool(true)
		case reflect.Slice:
			if f.Type.Elem().Kind() != reflect.String {
				t.Fatalf("fillConfig: unhandled slice element type %s for field %s — extend fillConfig", f.Type.Elem(), f.Name)
			}
			v.Field(i).Set(reflect.ValueOf([]string{tag + "-one", tag + "-two"}))
		case reflect.Map:
			t.Fatalf("fillConfig: map field %s has no override — a map's values are usually cross-validated, so give it an explicit one", f.Name)
		default:
			t.Fatalf("fillConfig: unhandled kind %s for field %s — extend fillConfig", f.Type.Kind(), f.Name)
		}
	}
}

// TestSaveLoadRoundTrip is the guard against Config.Save() dropping keys. It
// walks Config by reflection rather than naming fields, so a key added to the
// struct and forgotten in the persistence path fails here instead of vanishing
// from an operator's config file on the next TUI edit.
func TestSaveLoadRoundTrip(t *testing.T) {
	isolateConfig(t)
	path := filepath.Join(t.TempDir(), "config.json")
	t.Setenv(config.EnvConfigFile, path)

	var want config.Config
	fillConfig(t, &want)
	// json:"-" fields come from Load's arguments, never from the file.
	want.LocalConfig = true
	want.Verbose = true

	if _, err := want.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}

	got, err := config.Load("", "", "", "", false, false)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.LocalConfig || got.Verbose {
		t.Errorf("LocalConfig=%v Verbose=%v after Load(false,false) — json:\"-\" fields leaked through the file", got.LocalConfig, got.Verbose)
	}
	want.LocalConfig = false
	want.Verbose = false

	wv, gv := reflect.ValueOf(want), reflect.ValueOf(*got)
	typ := wv.Type()
	for i := 0; i < typ.NumField(); i++ {
		if typ.Field(i).PkgPath != "" {
			continue
		}
		if !reflect.DeepEqual(wv.Field(i).Interface(), gv.Field(i).Interface()) {
			t.Errorf("%s (json %q): saved %#v, loaded %#v",
				typ.Field(i).Name, typ.Field(i).Tag.Get("json"),
				wv.Field(i).Interface(), gv.Field(i).Interface())
		}
	}
}

// TestSave_OmitsRuntimeAndResolvedValues pins what a save writes on a host
// with no config file yet: the shipped default as its baseline, runtime-only
// fields kept out by json:"-", and no key rewritten to the value Load resolved
// for it. audit_db is the one to watch — the file says "", Load turns that
// into {log_dir}/audit.db, and writing the resolved path back would pin one
// host to a default a later release could no longer change.
func TestSave_OmitsRuntimeAndResolvedValues(t *testing.T) {
	isolateConfig(t)
	path := filepath.Join(t.TempDir(), "config.json")
	t.Setenv(config.EnvConfigFile, path)

	cfg, err := config.Load("", "", "", "", true, true)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if _, err := cfg.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read saved config: %v", err)
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(data, &keys); err != nil {
		t.Fatalf("unmarshal saved config: %v", err)
	}

	for _, k := range []string{"LocalConfig", "Verbose", "local_config", "verbose", "-"} {
		if _, ok := keys[k]; ok {
			t.Errorf("saved config contains runtime-only key %q", k)
		}
	}
	for k, want := range map[string]string{
		"audit_db":     `""`,
		"manifest_dir": `""`,
		"apt_codename": `"noble"`,
		"metadata_ttl": `"1h"`,
	} {
		if got := string(keys[k]); got != want {
			t.Errorf("saved config %q = %s, want %s — Save wrote a resolved value as though the operator had set it", k, got, want)
		}
	}
	for _, k := range []string{"bucket", "region", "build_root", "log_dir", "logwindow_height", "proxy_cache_enabled"} {
		if _, ok := keys[k]; !ok {
			t.Errorf("saved config is missing non-omitempty key %q", k)
		}
	}
	if _, ok := keys["_comment_allow_plaintext"]; !ok {
		t.Error("saved config dropped the shipped comment blocks")
	}
}

// discover_mode "learn" was accepted through the previous release, so an
// operator meets this error on a config file they did not touch. The message
// has to say where the capability went, not that a value is invalid: the test
// pins both halves of the redirection, and that "observe" still loads.
func TestDiscoverModeLearnIsRejected(t *testing.T) {
	for _, tc := range []struct {
		name, mode string
		wants      []string
	}{
		{name: "observe still loads", mode: "observe"},
		{name: "learn names its replacement", mode: "learn", wants: []string{"observe", "bodega pkg convert"}},
		{name: "typo still fails", mode: "obsrve", wants: []string{`invalid discover_mode "obsrve"`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateConfig(t)
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, []byte(`{"discover_mode": "`+tc.mode+`"}`), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			t.Setenv(config.EnvConfigFile, path)

			cfg, err := config.Load(t.TempDir(), "", "", "", false, false)
			if len(tc.wants) == 0 {
				if err != nil {
					t.Fatalf("Load: %v", err)
				}
				if cfg.DiscoverMode != tc.mode {
					t.Errorf("DiscoverMode = %q, want %q", cfg.DiscoverMode, tc.mode)
				}
				return
			}
			if err == nil {
				t.Fatalf("Load accepted discover_mode %q", tc.mode)
			}
			for _, want := range tc.wants {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("Load error = %v, want mention of %q", err, want)
				}
			}
		})
	}
}

// A typo in a re-vet key would read as the schedule off, the default rate or
// report, so Load refuses each rather than substituting.
func TestLoad_RevetKeys(t *testing.T) {
	for _, tc := range []struct{ body, want string }{
		{`{"revet_interval": "24h", "revet_rate": 0.5, "revet_on_block": "hide"}`, ""},
		{`{"revet_interval": "daily"}`, `invalid revet_interval "daily"`},
		{`{"revet_rate": -1}`, "invalid revet_rate"},
		{`{"revet_on_block": "hid"}`, `invalid revet_on_block "hid"`},
	} {
		t.Run(tc.body, func(t *testing.T) {
			isolateConfig(t)
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv(config.EnvConfigFile, path)
			cfg, err := config.Load(t.TempDir(), "", "", "", false, false)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("Load: %v", err)
				}
				if cfg.ResolveRevetInterval() != 24*time.Hour || cfg.ResolveRevetPause() != 2*time.Second || cfg.ResolveRevetOnBlock() != config.RevetHide {
					t.Errorf("resolved %v / %v / %s", cfg.ResolveRevetInterval(), cfg.ResolveRevetPause(), cfg.ResolveRevetOnBlock())
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Load error = %v, want %q", err, tc.want)
			}
		})
	}
	var unset *config.Config
	if unset.ResolveRevetInterval() != 0 || unset.ResolveRevetPause() != time.Second || unset.ResolveRevetOnBlock() != config.RevetReport {
		t.Error("unset re-vet keys do not resolve to off, 1/s and report")
	}
}

// The server parses both keys with no error path, so a typo would become no
// connect bound or no grace at all.
func TestLoad_UpstreamWaitKeys(t *testing.T) {
	for _, tc := range []struct{ body, connect, grace, want string }{
		{`{}`, "5s", "3s", ""},
		{`{"upstream_connect_timeout": "2s", "stale_grace": "500ms"}`, "2s", "500ms", ""},
		{`{"upstream_connect_timeout": "5"}`, "", "", `invalid upstream_connect_timeout "5"`},
		{`{"upstream_connect_timeout": "0s"}`, "", "", `invalid upstream_connect_timeout "0s"`},
		{`{"stale_grace": "-1s"}`, "", "", `invalid stale_grace "-1s"`},
		{`{"stale_grace": "soon"}`, "", "", `invalid stale_grace "soon"`},
		{`{"rpm_profile_build_timeout": "0s"}`, "", "", `invalid rpm_profile_build_timeout "0s"`},
		{`{"rpm_profile_build_timeout": "15"}`, "", "", `invalid rpm_profile_build_timeout "15"`},
		{`{"rpm_profile_cold_wait": "0s"}`, "", "", `invalid rpm_profile_cold_wait "0s"`},
		{`{"rpm_profile_cold_wait": "28s"}`, "5s", "3s", ""},
		{`{"rpm_profile_cold_wait": "29s"}`, "", "", `invalid rpm_profile_cold_wait "29s": the limit is 28s`},
		{`{"rpm_profile_cold_wait": "1m"}`, "", "", `invalid rpm_profile_cold_wait "1m": the limit is 28s`},
	} {
		t.Run(tc.body, func(t *testing.T) {
			isolateConfig(t)
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv(config.EnvConfigFile, path)
			cfg, err := config.Load(t.TempDir(), "", "", "", false, false)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("Load: %v", err)
				}
				if cfg.RpmProfileBuildTimeout != config.DefaultRpmProfileBuildTimeout {
					t.Errorf("rpm_profile_build_timeout resolved to %q, want %q", cfg.RpmProfileBuildTimeout, config.DefaultRpmProfileBuildTimeout)
				}
				if tc.body == `{}` && cfg.RpmProfileColdWait != config.DefaultRpmProfileColdWait {
					t.Errorf("rpm_profile_cold_wait resolved to %q, want %q", cfg.RpmProfileColdWait, config.DefaultRpmProfileColdWait)
				}
				if cfg.UpstreamConnectTimeout != tc.connect || cfg.StaleGrace != tc.grace {
					t.Errorf("resolved %q / %q, want %q / %q", cfg.UpstreamConnectTimeout, cfg.StaleGrace, tc.connect, tc.grace)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Load error = %v, want %q", err, tc.want)
			}
		})
	}
}

// TestLoad_TLSPair covers the half-configured pair. Load refuses it rather
// than handing the server a Config whose only distinguishable state is "no
// TLS", which is the same state as an operator who wanted none.
func TestLoad_TLSPair(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		err  string
	}{
		{name: "neither", body: `{}`},
		{name: "both", body: `{"tls_cert": "/c.pem", "tls_key": "/k.pem"}`},
		{name: "cert alone", body: `{"tls_cert": "/c.pem"}`, err: "tls_key is empty"},
		{name: "key alone", body: `{"tls_key": "/k.pem"}`, err: "tls_cert is empty"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateConfig(t)
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			t.Setenv(config.EnvConfigFile, path)

			_, err := config.Load(t.TempDir(), "", "", "", false, false)
			if tc.err == "" {
				if err != nil {
					t.Fatalf("Load: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("Load accepted half a certificate pair, want error mentioning %q", tc.err)
			}
			for _, want := range []string{tc.err, "allow_plaintext"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("Load error = %v, want mention of %q", err, want)
				}
			}
		})
	}
}

func TestLoad_AptSuites(t *testing.T) {
	cases := []struct {
		name string
		body string
		want []string
		err  string
	}{
		{name: "default", body: `{}`, want: []string{"noble"}},
		{
			name: "codename is prepended when apt_suites omits it",
			body: `{"apt_codename": "noble", "apt_suites": ["jammy"]}`,
			want: []string{"noble", "jammy"},
		},
		{
			name: "codename listed twice is served once",
			body: `{"apt_codename": "jammy", "apt_suites": ["jammy", "noble"]}`,
			want: []string{"jammy", "noble"},
		},
		{
			name: "slash in a suite name is rejected",
			body: `{"apt_suites": ["stable/updates"]}`,
			err:  "stable/updates",
		},
		{
			name: "slash in the default suite is rejected",
			body: `{"apt_codename": "a/b"}`,
			err:  "a/b",
		},
		{
			name: "empty suite name is rejected",
			body: `{"apt_suites": [""]}`,
			err:  "empty name",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			isolateConfig(t)
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			t.Setenv(config.EnvConfigFile, path)

			cfg, err := config.Load(t.TempDir(), "", "", "", false, false)
			if tc.err != "" {
				if err == nil {
					t.Fatalf("Load succeeded, want error mentioning %q", tc.err)
				}
				if !strings.Contains(err.Error(), tc.err) {
					t.Errorf("Load error = %v, want mention of %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if !reflect.DeepEqual(cfg.AptSuites, tc.want) {
				t.Errorf("AptSuites = %v, want %v", cfg.AptSuites, tc.want)
			}
			if !cfg.ServesAptSuite(cfg.AptCodename) {
				t.Errorf("ServesAptSuite(%q) = false — the default suite must always be served", cfg.AptCodename)
			}
			if cfg.ServesAptSuite("not-a-suite") {
				t.Error("ServesAptSuite(\"not-a-suite\") = true")
			}
		})
	}
}

// TestLoad_TimezoneAndAuditEvents covers the keys openAuditDB reads: they were
// absent from the on-disk struct, so the audit DB's timezone and event filter
// silently did nothing.
func TestLoad_TimezoneAndAuditEvents(t *testing.T) {
	isolateConfig(t)
	path := filepath.Join(t.TempDir(), "config.json")
	body := []byte(`{"timezone": "America/Los_Angeles", "audit_events": ["fetch", "mutate"]}`)
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	t.Setenv(config.EnvConfigFile, path)

	cfg, err := config.Load(t.TempDir(), "", "", "", false, false)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Timezone != "America/Los_Angeles" {
		t.Errorf("Timezone = %q, want America/Los_Angeles", cfg.Timezone)
	}
	if !reflect.DeepEqual(cfg.AuditEvents, []string{"fetch", "mutate"}) {
		t.Errorf("AuditEvents = %#v, want [fetch mutate]", cfg.AuditEvents)
	}
}

// TestLoad_LegacyShellHeight pins the alias that outlived fileConfig:
// shell_height is still read when logwindow_height is absent, and is never
// written back.
func TestLoad_LegacyShellHeight(t *testing.T) {
	isolateConfig(t)
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"shell_height": 27}`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	t.Setenv(config.EnvConfigFile, path)

	cfg, err := config.Load(t.TempDir(), "", "", "", false, false)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.LogWindowHeight != 27 {
		t.Errorf("LogWindowHeight = %d, want 27 (from legacy shell_height)", cfg.LogWindowHeight)
	}
	if _, err := cfg.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read saved config: %v", err)
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(data, &keys); err != nil {
		t.Fatalf("unmarshal saved config: %v", err)
	}
	if _, ok := keys["shell_height"]; ok {
		t.Error("saved config wrote shell_height; the legacy alias is read-only")
	}
	if got := string(keys["logwindow_height"]); got != "27" {
		t.Errorf("logwindow_height = %s, want 27 (legacy value promoted on save)", got)
	}
}

// audit_sink is refused at load rather than at the first write. Half of these
// cases are not the enum: a postgres with no DSN, a relative jsonl path and a
// sqlite carrying a DSN each produce a running server whose audit trail goes
// somewhere the operator did not intend, which is the failure the sink design
// exists to prevent.
func TestAuditSinkValidation(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		wants      []string
		wantSink   string
	}{
		{
			name:     "unset defaults to sqlite",
			body:     `{}`,
			wantSink: "sqlite",
		},
		{
			name:     "sqlite loads",
			body:     `{"audit_sink": "sqlite"}`,
			wantSink: "sqlite",
		},
		{
			name:     "syslog with no dsn is the local daemon",
			body:     `{"audit_sink": "syslog"}`,
			wantSink: "syslog",
		},
		{
			name:     "jsonl with an absolute path loads",
			body:     `{"audit_sink": "jsonl", "audit_sink_dsn": "/var/log/bodega/audit.jsonl"}`,
			wantSink: "jsonl",
		},
		{
			name:  "unknown sink names the four",
			body:  `{"audit_sink": "mysql"}`,
			wants: []string{`invalid audit_sink "mysql"`, "sqlite, postgres, syslog, jsonl"},
		},
		{
			name:  "postgres needs a dsn",
			body:  `{"audit_sink": "postgres"}`,
			wants: []string{"needs audit_sink_dsn", "postgres://"},
		},
		{
			name:  "jsonl needs a dsn",
			body:  `{"audit_sink": "jsonl"}`,
			wants: []string{"needs audit_sink_dsn", ".jsonl"},
		},
		{
			name:  "a relative jsonl path is refused",
			body:  `{"audit_sink": "jsonl", "audit_sink_dsn": "audit.jsonl"}`,
			wants: []string{"must be absolute", "working directory"},
		},
		{
			name:  "sqlite refuses a dsn rather than ignoring it",
			body:  `{"audit_sink": "sqlite", "audit_sink_dsn": "/tmp/x.jsonl"}`,
			wants: []string{"takes no audit_sink_dsn", "audit_db"},
		},
		{
			name:  "an unknown syslog network is refused",
			body:  `{"audit_sink": "syslog", "audit_sink_dsn": "smtp://logs.internal:514"}`,
			wants: []string{"unknown network", "tcp, udp, unix"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateConfig(t)
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			t.Setenv(config.EnvConfigFile, path)

			cfg, err := config.Load(t.TempDir(), "", "", "", false, false)
			if len(tc.wants) == 0 {
				if err != nil {
					t.Fatalf("Load: %v", err)
				}
				if cfg.AuditSink != tc.wantSink {
					t.Errorf("AuditSink = %q, want %q", cfg.AuditSink, tc.wantSink)
				}
				return
			}
			if err == nil {
				t.Fatalf("Load accepted %s", tc.body)
			}
			for _, want := range tc.wants {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("Load error = %v, want mention of %q", err, want)
				}
			}
		})
	}
}

// The default hangs off storage_path, not build_root. docs/bodega.service runs
// ProtectSystem=strict with ReadWritePaths naming storage_path and log_dir
// alone, and build_root defaults to /opt/bodega, which that unit makes
// read-only: the old default meant `bodega serve` refused to start on the
// deployment the shipped unit describes.
func TestResolveSpoolDirDefault(t *testing.T) {
	cases := []struct {
		name        string
		spoolDir    string
		storagePath string
		buildRoot   string
		want        string
	}{
		{
			name:     "spool_dir wins outright",
			spoolDir: "/srv/spool",
			// Both of the keys the default would otherwise consult, set to
			// something else, so a resolver that consults either fails here.
			storagePath: "/var/lib/elsewhere",
			buildRoot:   "/opt/elsewhere",
			want:        "/srv/spool",
		},
		{
			name:        "under storage_path",
			storagePath: "/srv/artifacts",
			want:        "/srv/artifacts/tmp",
		},
		{
			name:        "build_root does not win over storage_path",
			storagePath: "/srv/artifacts",
			buildRoot:   "/opt/bodega",
			want:        "/srv/artifacts/tmp",
		},
		{
			// An S3-only install leaves storage_path unset. It still lands
			// inside the shipped unit's ReadWritePaths rather than under
			// build_root, which is the regression #241 reported.
			name:      "unset storage_path falls to the default root, not build_root",
			buildRoot: "/opt/bodega",
			want:      config.DefaultStoragePath + "/tmp",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := &config.Config{
				SpoolDir:    tc.spoolDir,
				StoragePath: tc.storagePath,
				BuildRoot:   tc.buildRoot,
			}
			if got := c.ResolveSpoolDir(); got != tc.want {
				t.Errorf("ResolveSpoolDir() = %q, want %q", got, tc.want)
			}
		})
	}
}

// The override keys default to the requester plus one other identity for at
// most 30 days. A quorum of 1 is refused rather than honored, and a TTL Load
// cannot parse fails the load instead of reading as the default.
func TestOverrideKeys(t *testing.T) {
	isolateConfig(t)
	writeConfig(t, `{}`)
	cfg, err := config.Load("", "", "", "", false, false)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.ResolveOverrideQuorum() != 2 || cfg.ResolveOverrideMaxTTL() != 30*24*time.Hour {
		t.Errorf("defaults = quorum %d, ttl %s", cfg.ResolveOverrideQuorum(), cfg.ResolveOverrideMaxTTL())
	}

	writeConfig(t, `{"override_max_ttl": "72h", "override_quorum": 3}`)
	if cfg, err = config.Load("", "", "", "", false, false); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.ResolveOverrideQuorum() != 3 || cfg.ResolveOverrideMaxTTL() != 72*time.Hour {
		t.Errorf("set = quorum %d, ttl %s", cfg.ResolveOverrideQuorum(), cfg.ResolveOverrideMaxTTL())
	}

	for body, want := range map[string]string{
		`{"override_quorum": 1}`:      "invalid override_quorum 1",
		`{"override_quorum": -2}`:     "invalid override_quorum -2",
		`{"override_max_ttl": "30"}`:  `override_max_ttl: invalid duration "30"`,
		`{"override_max_ttl": "0d"}`:  `override_max_ttl: invalid duration "0d"`,
		`{"override_max_ttl": "-1h"}`: `override_max_ttl: invalid duration "-1h"`,
	} {
		writeConfig(t, body)
		if _, err := config.Load("", "", "", "", false, false); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: Load = %v, want %q", body, err, want)
		}
	}
}

// TestOverrideSingleOperatorKey holds override_single_operator to age alone:
// unset and [] are off, ["age"] is on, and any other entry fails the load
// naming the key, the value and that only age may be listed.
func TestOverrideSingleOperatorKey(t *testing.T) {
	isolateConfig(t)
	for body, on := range map[string]bool{
		`{}`:                                    false,
		`{"override_single_operator": []}`:      false,
		`{"override_single_operator": ["age"]}`: true,
	} {
		writeConfig(t, body)
		cfg, err := config.Load("", "", "", "", false, false)
		if err != nil {
			t.Fatalf("%s: Load: %v", body, err)
		}
		if got := cfg.SingleOperator("age"); got != on {
			t.Errorf("%s: SingleOperator(age) = %v, want %v", body, got, on)
		}
		if cfg.SingleOperator("osv") {
			t.Errorf("%s: SingleOperator(osv) = true", body)
		}
	}
	for _, value := range []string{"osv", "upstream_provenance", "name_similarity", "checksum_database", "integration:aikido", "allow-list", "Age", ""} {
		data, _ := json.Marshal(map[string]any{"override_single_operator": []string{"age", value}})
		writeConfig(t, string(data))
		_, err := config.Load("", "", "", "", false, false)
		if err == nil {
			t.Errorf("%q: Load accepted it", value)
			continue
		}
		for _, want := range []string{"override_single_operator", strconv.Quote(value), `only "age" may be listed`} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%q: Load = %v, want it to contain %s", value, err, want)
			}
		}
	}
	writeConfig(t, `{"override_single_operator": ["age"], "override_quorum": 1}`)
	if _, err := config.Load("", "", "", "", false, false); err == nil || !strings.Contains(err.Error(), "invalid override_quorum 1") {
		t.Errorf("quorum 1 with the key set: Load = %v, want the quorum refused", err)
	}
}

// TestNotifyBlock holds the notify block to what can send: an absolute http
// or https URL, an absolute secret file and known events, with an empty
// events list meaning all four. Load reads no secret file: the accepted path
// does not exist.
func TestNotifyBlock(t *testing.T) {
	isolateConfig(t)
	writeConfig(t, `{}`)
	if cfg, err := config.Load("", "", "", "", false, false); err != nil || cfg.Notify != nil {
		t.Fatalf("no block: %+v, %v; want notify off", cfg.Notify, err)
	}
	for body, events := range map[string]string{ //nolint:gosec // G101: a path to a key file, not a credential
		`{"notify": {"webhook_url": "https://hooks.example.com/bodega", "webhook_secret_file": "/nonexistent/notify.key"}}`:                "queue_open,queue_reopen,override_request,override_applied",
		`{"notify": {"webhook_url": "http://10.0.0.1:9000/", "webhook_secret_file": "/nonexistent/notify.key", "events": ["queue_open"]}}`: "queue_open",
	} {
		writeConfig(t, body)
		cfg, err := config.Load("", "", "", "", false, false)
		if err != nil {
			t.Fatalf("%s: Load: %v", body, err)
		}
		if got := strings.Join(cfg.Notify.NotifyEvents(), ","); got != events {
			t.Errorf("%s: events = %s, want %s", body, got, events)
		}
	}
	for body, want := range map[string]string{ //nolint:gosec // G101: a path to a key file, not a credential
		`{"notify": {"webhook_secret_file": "/etc/bodega/notify.key"}}`:                                               "notify.webhook_url",
		`{"notify": {"webhook_url": "hooks.example.com/bodega", "webhook_secret_file": "/etc/bodega/notify.key"}}`:    "notify.webhook_url",
		`{"notify": {"webhook_url": "ftp://hooks.example.com/", "webhook_secret_file": "/etc/bodega/notify.key"}}`:    "notify.webhook_url",
		`{"notify": {"webhook_url": "https://hooks.example.com/bodega"}}`:                                             "notify.webhook_secret_file",
		`{"notify": {"webhook_url": "https://hooks.example.com/bodega", "webhook_secret_file": "notify.key"}}`:        "notify.webhook_secret_file",
		`{"notify": {"webhook_url": "https://hooks.example.com/b", "webhook_secret_file": "/k", "events": ["warn"]}}`: `notify.events entry "warn"`,
	} {
		writeConfig(t, body)
		if _, err := config.Load("", "", "", "", false, false); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: Load = %v, want an error naming %s", body, err, want)
		}
	}
}

// TestLoadValidatesHelmKeyrings holds each helm_keyrings refusal to an error
// naming the key, the entry and the fix, and holds Load to reading no keyring
// file: the accepted path does not exist. A bad upstream_connect_timeout rides
// along to show the keyrings are checked before anything else.
func TestLoadValidatesHelmKeyrings(t *testing.T) {
	for _, tc := range []struct {
		name      string
		prefix    string
		path      string
		wantParts []string
	}{
		{"unparsable", "https://charts example.com/", "/k.gpg", []string{"does not parse as a URL"}},
		{"scheme", "ftp://charts.example.com/", "/k.gpg", []string{"https or http"}},
		{"no host", "https:///charts/", "/k.gpg", []string{"names no host"}},
		{"query", "https://charts.example.com/?x=1/", "/k.gpg", []string{"query or fragment"}},
		{"fragment", "https://charts.example.com/#a/", "/k.gpg", []string{"query or fragment"}},
		{"no trailing slash", "https://charts.example.com", "/k.gpg", []string{"must end in /", "charts.example.com.evil.net", `"https://charts.example.com/"`}},
		{"empty path", "https://charts.example.com/", "", []string{"not an absolute path"}},
		{"relative path", "https://charts.example.com/", "keys/k.gpg", []string{"not an absolute path", "keys/k.gpg"}},
		{"accepted", "https://charts.example.com/team/", filepath.Join(t.TempDir(), "absent.gpg"), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateConfig(t)
			body := map[string]any{"helm_keyrings": map[string]string{tc.prefix: tc.path}}
			if tc.wantParts != nil {
				body["upstream_connect_timeout"] = "not-a-duration"
			}
			data, _ := json.Marshal(body)
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv(config.EnvConfigFile, path)
			cfg, err := config.Load(t.TempDir(), "", "", "", false, false)
			if tc.wantParts == nil {
				if err != nil || cfg.HelmKeyrings[tc.prefix] != tc.path {
					t.Fatalf("Load refused a well-formed entry: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("Load accepted the entry")
			}
			for _, want := range append([]string{"helm_keyrings", tc.prefix}, tc.wantParts...) {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error does not name %q: %v", want, err)
				}
			}
		})
	}
}

func TestReviewHelmKeyringPrefixNeedsHostname(t *testing.T) {
	isolateConfig(t)
	const prefix = "https://:443/"
	data, _ := json.Marshal(map[string]any{"helm_keyrings": map[string]string{prefix: "/keyring.gpg"}})
	file := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(file, data, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(config.EnvConfigFile, file)
	_, err := config.Load(t.TempDir(), "", "", "", false, false)
	if err == nil || !strings.Contains(err.Error(), "names no host") {
		t.Fatalf("helm_keyrings[%q]: error = %v; want missing-host refusal", prefix, err)
	}
}

// freebsd_vuxml_url is the one source of the FreeBSD advisory database, and
// VuXML is not signed on that path, so a plain-http URL is refused at Load.
func TestLoadRefusesAVuXMLURLThatIsNotHTTPS(t *testing.T) {
	for _, raw := range []string{"http://vuxml.freebsd.org/freebsd/vuln.xml.xz", "vuln.xml.xz", "https://user:pw@mirror/vuln.xml"} {
		writeConfig(t, `{"freebsd_vuxml_url":"`+raw+`"}`)
		if _, err := config.Load(t.TempDir(), "", "", "", false, false); err == nil || !strings.Contains(err.Error(), "freebsd_vuxml_url") {
			t.Errorf("Load(freebsd_vuxml_url=%q) = %v, want a refusal naming the key", raw, err)
		}
	}
}

// F123 requirement 1: memory_limit takes an IEC size, a percentage from 1 to
// 100, or off; unset is 85%, and $BODEGA_MEMORY_LIMIT wins over the file.
func TestMemoryLimitResolves(t *testing.T) {
	for _, tc := range []struct {
		file, env string
		want      config.MemoryLimitSetting
	}{
		{"", "", config.MemoryLimitSetting{Percent: 85, Raw: "85%"}},
		{"1536MiB", "", config.MemoryLimitSetting{Bytes: 1536 << 20, Set: true, Raw: "1536MiB"}},
		{"3GiB", "", config.MemoryLimitSetting{Bytes: 3 << 30, Set: true, Raw: "3GiB"}},
		{"1%", "", config.MemoryLimitSetting{Percent: 1, Set: true, Raw: "1%"}},
		{"100%", "", config.MemoryLimitSetting{Percent: 100, Set: true, Raw: "100%"}},
		{"off", "", config.MemoryLimitSetting{Off: true, Set: true, Raw: "off"}},
		{"3GiB", "70%", config.MemoryLimitSetting{Percent: 70, Set: true, Raw: "70%"}},
		{"", "2GiB", config.MemoryLimitSetting{Bytes: 2 << 30, Set: true, Raw: "2GiB"}},
		{"70%", "off", config.MemoryLimitSetting{Off: true, Set: true, Raw: "off"}},
	} {
		isolateConfig(t)
		t.Setenv(config.EnvMemoryLimit, tc.env)
		if tc.file != "" {
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, []byte(`{"memory_limit": "`+tc.file+`"}`), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv(config.EnvConfigFile, path)
		}
		cfg, err := config.Load(t.TempDir(), "", "", "", false, false)
		if err != nil {
			t.Fatalf("file %q env %q: Load: %v", tc.file, tc.env, err)
		}
		got, err := cfg.ResolvedMemoryLimit()
		if err != nil || got != tc.want {
			t.Errorf("file %q env %q: resolved %+v, %v; want %+v", tc.file, tc.env, got, err, tc.want)
		}
	}
}

func TestMemoryLimitRefusesOtherValues(t *testing.T) {
	for _, v := range []string{"0", "0MiB", "-1GiB", "101%", "0%", "4GB", "4G", "1.5GiB", "512", "lots", "85 %"} {
		for _, via := range []string{"file", "env"} {
			isolateConfig(t)
			t.Setenv(config.EnvMemoryLimit, "")
			if via == "env" {
				t.Setenv(config.EnvMemoryLimit, v)
			} else {
				path := filepath.Join(t.TempDir(), "config.json")
				if err := os.WriteFile(path, []byte(`{"memory_limit": "`+v+`"}`), 0o600); err != nil {
					t.Fatal(err)
				}
				t.Setenv(config.EnvConfigFile, path)
			}
			_, err := config.Load(t.TempDir(), "", "", "", false, false)
			if err == nil {
				t.Errorf("memory_limit %q via %s loaded; want an error", v, via)
				continue
			}
			if !strings.Contains(err.Error(), "memory_limit") || !strings.Contains(err.Error(), `"`+v+`"`) {
				t.Errorf("memory_limit %q via %s: error %q does not name the key and the value", v, via, err)
			}
		}
	}
}
