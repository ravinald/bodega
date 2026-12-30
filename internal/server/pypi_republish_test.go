package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/policy"
)

// The upstream document these tests republish: one anchor with an absolute
// files-host href, the PEP 503 integrity fragment, and the PEP 658 metadata
// attribute pip 24 reads. Every part of it is what a real pypi simple index
// carries, and each one decides a different assertion below.
func upstreamSimpleIndex(fixtureURL string) string {
	return fmt.Sprintf(
		`<!DOCTYPE html><html><body><a href="%s%s#sha256=`+wheelSHA256()+`" data-dist-info-metadata="sha256=cafe" data-requires-python="&gt;=2.7">%s</a><br/></body></html>`,
		fixtureURL, testWheelRel, testWheel)
}

// TestProxiedPypiIndexRepublishesOntoBodega is issue #194. Served verbatim, the
// upstream index sends pip to files.pythonhosted.org: the client resolves
// through bodega and downloads around it, so nothing is cached, the allow-list
// never sees the artifact and no row records the bytes that got installed.
func TestProxiedPypiIndexRepublishesOntoBodega(t *testing.T) {
	s := proxyingServer(t)
	up := newRecordingUpstream(t)
	up.route("/simple/six/", upstreamSimpleIndex(up.ts.URL))
	s.cfg.PypiUpstream = up.ts.URL
	seedProxyPypi(t, s, "six", up.ts.URL)

	status, body := getStatusAndBody(t, s, "/pypi/simple/six/")
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %q)", status, body)
	}
	if want := `href="/pypi/wheels/` + testWheel + `#sha256=` + wheelSHA256() + `"`; !strings.Contains(body, want) {
		t.Errorf("body = %q, want an href %s: the link has to come back through bodega, fragment intact", body, want)
	}
	if strings.Contains(body, up.ts.URL) {
		t.Errorf("body = %q, still names the upstream %s: pip would fetch the wheel around bodega", body, up.ts.URL)
	}
	// pip reads the attribute as a promise that "<href>.metadata" is fetchable.
	// Only the upstream file host publishes that, so republishing it points pip
	// at a bodega path that 404s on every install.
	if strings.Contains(body, "metadata") {
		t.Errorf("body = %q, still advertises PEP 658 metadata bodega does not serve", body)
	}
	// Everything the rewrite has no business touching survives it.
	if !strings.Contains(body, `data-requires-python="&gt;=2.7"`) {
		t.Errorf("body = %q, dropped data-requires-python: pip uses it to skip a release", body)
	}
	if !strings.Contains(body, ">"+testWheel+"<") {
		t.Errorf("body = %q, dropped the anchor text", body)
	}
}

// The republished link has to be one the wheel route answers. Following it is
// the assertion: an href that reads correctly and 404s closes nothing.
func TestRepublishedIndexLinkResolvesThroughTheWheelRoute(t *testing.T) {
	s := proxyingServer(t)
	up := newRecordingUpstream(t)
	up.route("/simple/six/", upstreamSimpleIndex(up.ts.URL))
	up.route(testWheelRel, wheelBytes)
	s.cfg.PypiUpstream = up.ts.URL
	seedProxyPypi(t, s, "six", up.ts.URL)

	_, index := getStatusAndBody(t, s, "/pypi/simple/six/")
	m := pypiHrefPattern.FindStringSubmatch(index)
	if m == nil {
		t.Fatalf("republished index carries no href: %q", index)
	}
	href, _, _ := strings.Cut(m[1], "#")

	status, body := getStatusAndBody(t, s, href)
	if status != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200 (body %q); upstream saw %v", href, status, body, up.paths())
	}
	if body != wheelBytes {
		t.Errorf("body = %q, want the fixture's wheel bytes", body)
	}
	if !up.sawPath(testWheelRel) {
		t.Errorf("upstream saw %v, want a fetch of %s through the proxy", up.paths(), testWheelRel)
	}
	// The point of the whole item: the bytes a client installed are now in
	// bodega's own storage rather than only in pip's cache.
	if _, err := s.typeStore(manifest.TypePypi).Head(t.Context(), manifest.PypiWheelPrefix+testWheel); err != nil {
		t.Errorf("head cached wheel: %v", err)
	}
}

// TestPypiDeniedDistributionNeverReachesTheIndex is issue #196, and pins for
// pypi what TestObserveRecordsEveryDecisionAndStillEnforces pins for binary.
// The resolver for a wheel is itself a read of <pypi_upstream>/simple/{dist}/,
// so a verdict taken after it has already put the denied name on the wire. The
// reproduction in the issue shows `upstream saw [/simple/six/]`.
func TestPypiDeniedDistributionNeverReachesTheIndex(t *testing.T) {
	s := proxyingServer(t)
	up := newRecordingUpstream(t)
	up.route("/simple/six/", upstreamSimpleIndex(up.ts.URL))
	up.route(testWheelRel, wheelBytes)
	s.cfg.PypiUpstream = up.ts.URL
	seedProxyPypi(t, s, "six", up.ts.URL)

	// Rules exist for pypi and none of them names six, which is what makes the
	// candidate a violation rather than an unchecked one.
	if err := s.auditDB.InsertPolicy(t.Context(), audit.PolicyInfo{
		ID:           "pypi-allow-elsewhere",
		RegistryType: manifest.TypePypi,
		RuleKind:     policy.KindPackage,
		Pattern:      "flask",
	}); err != nil {
		t.Fatalf("insert policy: %v", err)
	}
	s.policy.Invalidate()

	status, body := getStatusAndBody(t, s, "/pypi/wheels/"+testWheel)
	if status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (body %q)", status, body)
	}
	if got := up.paths(); len(got) != 0 {
		t.Errorf("upstream saw %v, want nothing at all: a denied distribution's name must not reach the index host", got)
	}
	waitForBinaryRows(t, s, audit.DecisionDenied, 1)
}

// The records the pre-B14 ordering kept. The index read is an upstream contact
// and gets a row; a wheel the index does not list 404s from inside the resolver
// and, before this, left discovery with no trace that anything was asked for.
func TestPypiIndexReadIsRecorded(t *testing.T) {
	for _, tc := range []struct {
		name, path string
		wantStatus int
	}{
		{"listed", "/pypi/wheels/" + testWheel, http.StatusOK},
		{"not listed", "/pypi/wheels/six-9.9.9-py2.py3-none-any.whl", http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := proxyingServer(t)
			up := newRecordingUpstream(t)
			up.route("/simple/six/", upstreamSimpleIndex(up.ts.URL))
			up.route(testWheelRel, wheelBytes)
			s.cfg.PypiUpstream = up.ts.URL
			seedProxyPypi(t, s, "six", up.ts.URL)

			if status, body := getStatusAndBody(t, s, tc.path); status != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body %q)", status, tc.wantStatus, body)
			}
			// No rules configured, so the verdict on a permitted fetch is
			// no_policy — the column says what the allow-list knows, and the
			// row's presence is the assertion.
			rows := waitForBinaryRows(t, s, audit.DecisionNoPolicy, 1)
			if rows[0].PkgName != "six" {
				t.Errorf("pkg_name = %q, want six (%+v)", rows[0].PkgName, rows[0])
			}
		})
	}
}

// A proxy-mode distribution republishes the upstream index for as long as it
// stays proxy mode. Gated on an empty cache, the first wheel this item causes
// to be stored flips the distribution onto bodega's own listing, which carries
// only what has been fetched — so `six==1.16.0` installs, and every other
// version of six upstream stops existing for that client.
func TestRepublishedIndexSurvivesTheFirstCachedWheel(t *testing.T) {
	const (
		olderWheel = "six-1.15.0-py2.py3-none-any.whl"
		olderRel   = "/files/aa/bb/cc/" + olderWheel
	)
	s := proxyingServer(t)
	up := newRecordingUpstream(t)
	up.route("/simple/six/", fmt.Sprintf(
		`<!DOCTYPE html><html><body><a href="%s%s#sha256=`+wheelSHA256()+`">%s</a><br/><a href="%s%s#sha256=`+wheelSHA256()+`">%s</a><br/></body></html>`,
		up.ts.URL, testWheelRel, testWheel, up.ts.URL, olderRel, olderWheel))
	up.route(testWheelRel, wheelBytes)
	up.route(olderRel, wheelBytes)
	s.cfg.PypiUpstream = up.ts.URL
	seedProxyPypi(t, s, "six", up.ts.URL)

	if status, body := getStatusAndBody(t, s, "/pypi/wheels/"+testWheel); status != http.StatusOK {
		t.Fatalf("caching fetch = %d, want 200 (body %q)", status, body)
	}
	if _, err := s.typeStore(manifest.TypePypi).Head(t.Context(), manifest.PypiWheelPrefix+testWheel); err != nil {
		t.Fatalf("the first wheel did not cache, so this test proves nothing: %v", err)
	}

	status, body := getStatusAndBody(t, s, "/pypi/simple/six/")
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %q)", status, body)
	}
	for _, want := range []string{
		`href="/pypi/wheels/` + testWheel + `#sha256=` + wheelSHA256() + `"`,
		`href="/pypi/wheels/` + olderWheel + `#sha256=` + wheelSHA256() + `"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("body = %q, want %s: a cached wheel must not shrink the index to what the cache holds", body, want)
		}
	}

	// Republishing upstream does not send the cached wheel back to the network:
	// /pypi/wheels/ answers from storage before it resolves anything.
	before := len(up.paths())
	if status, got := getStatusAndBody(t, s, "/pypi/wheels/"+testWheel); status != http.StatusOK || got != wheelBytes {
		t.Fatalf("second fetch = %d %q, want 200 and the wheel bytes", status, got)
	}
	if after := up.paths(); len(after) != before {
		t.Errorf("upstream saw %v, want nothing after %d: the cached wheel must serve from storage", after[before:], before)
	}
}

// Issue #463: a distribution no entry names proxies as a version-less proxy
// entry would, but only once an operator set pypi's admission mode, and then
// for a name that mode admits. With no mode set pypi is open by the allow-list's
// reading and still catalog-only, which is why the default with a rule naming
// six is a case: deciding on the mode in effect would open it.
func TestPypiUncatalogedDistributionFollowsTheSetMode(t *testing.T) {
	for _, tc := range []struct {
		name     string
		mode     string // "" sets none
		rule     string // "" adds none
		open     bool
		decision string
	}{
		{name: "default", open: false},
		{name: "default with a rule naming it", rule: "six", open: false},
		{name: "listed without a rule naming it", mode: audit.ModeListed, rule: "flask", open: false},
		{name: "listed with a rule naming it", mode: audit.ModeListed, rule: "six", open: true, decision: audit.DecisionAllowed},
		{name: "open", mode: audit.ModeOpen, open: true, decision: audit.DecisionNoPolicy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := proxyingServer(t)
			up := newRecordingUpstream(t)
			up.route("/simple/six/", upstreamSimpleIndex(up.ts.URL))
			up.route(testWheelRel, wheelBytes)
			s.cfg.PypiUpstream = up.ts.URL
			if tc.mode != "" {
				if err := s.auditDB.SetAdmissionMode(t.Context(), audit.AdmissionMode{Ecosystem: manifest.TypePypi, Mode: tc.mode}); err != nil {
					t.Fatal(err)
				}
			}
			if tc.rule != "" {
				if err := s.auditDB.InsertPolicy(t.Context(), audit.PolicyInfo{
					ID: "pypi-allow-" + tc.rule, RegistryType: manifest.TypePypi, RuleKind: policy.KindPackage, Pattern: tc.rule,
				}); err != nil {
					t.Fatal(err)
				}
			}
			s.policy.Invalidate()

			indexStatus, index := getStatusAndBody(t, s, "/pypi/simple/six/")
			wheelStatus, wheel := getStatusAndBody(t, s, "/pypi/wheels/"+testWheel)
			if !tc.open {
				if indexStatus != http.StatusNotFound || wheelStatus != http.StatusNotFound {
					t.Fatalf("index = %d, wheel = %d, want 404 for both: pypi stays catalog-only here", indexStatus, wheelStatus)
				}
				if !strings.Contains(index, "bodega pkg create pypi six") {
					t.Errorf("index body = %q, want the catalog command", index)
				}
				if got := up.paths(); len(got) != 0 {
					t.Errorf("upstream saw %v, want nothing", got)
				}
				return
			}
			if indexStatus != http.StatusOK {
				t.Fatalf("index = %d, want 200 (body %q)", indexStatus, index)
			}
			if want := `href="/pypi/wheels/` + testWheel + `#sha256=` + wheelSHA256() + `"`; !strings.Contains(index, want) {
				t.Errorf("index = %q, want the republished href %s", index, want)
			}
			if wheelStatus != http.StatusOK || wheel != wheelBytes {
				t.Fatalf("wheel = %d %q, want 200 and the fixture's bytes; upstream saw %v", wheelStatus, wheel, up.paths())
			}
			waitForBinaryRows(t, s, tc.decision, 1)
		})
	}
}

// Ravi on #463: a wheel fill reads the simple page the index route cached
// rather than fetching it again, so an install costs one index fetch per
// distribution. The JSON case serves only JSON, the form pip and uv ask for,
// so the fill can resolve the file only from the cached page.
func TestPypiWheelFillReadsTheCachedIndex(t *testing.T) {
	jsonPage := func(fixtureURL string) string {
		return `{"meta":{"api-version":"1.1"},"name":"six","files":[{"filename":"` + testWheel + `","url":"` +
			fixtureURL + testWheelRel + `","hashes":{"sha256":"` + wheelSHA256() + `"}}]}`
	}
	for _, tc := range []struct {
		name   string
		accept string
		page   func(string) string
	}{
		{"html", "text/html", upstreamSimpleIndex},
		{"json", pypiSimpleJSON, jsonPage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := proxyingServer(t)
			up := newRecordingUpstream(t)
			up.route("/simple/six/", tc.page(up.ts.URL))
			up.route(testWheelRel, wheelBytes)
			s.cfg.PypiUpstream = up.ts.URL
			seedProxyPypi(t, s, "six", up.ts.URL)

			if rec := getPath(s, "/pypi/simple/six/", "Accept", tc.accept); rec.Code != http.StatusOK {
				t.Fatalf("index = %d, want 200 (body %q)", rec.Code, rec.Body.String())
			}
			if rec := getPath(s, "/pypi/wheels/"+testWheel); rec.Code != http.StatusOK || rec.Body.String() != wheelBytes {
				t.Fatalf("wheel = %d %q, want 200 and the fixture's bytes; upstream saw %v", rec.Code, rec.Body.String(), up.paths())
			}
			if n := up.hits("/simple/six/"); n != 1 {
				t.Errorf("upstream served the simple index %d times, want 1: the fill must read the cached page (saw %v)", n, up.paths())
			}
		})
	}
}

// failingReads is a manifest backend whose every read fails.
type failingReads struct{ manifest.Backend }

func (failingReads) Read(context.Context, string) ([]byte, error) {
	return nil, errors.New("503 SlowDown")
}

// A catalog read that fails says nothing about whether an entry names the
// distribution, so open mode must not fetch it: the entry may hide it, or
// hold a private package of the same name.
func TestPypiOpenModeFetchesNothingOnAFailedCatalogRead(t *testing.T) {
	s := proxyingServer(t)
	up := newRecordingUpstream(t)
	up.route("/simple/six/", upstreamSimpleIndex(up.ts.URL))
	up.route(testWheelRel, wheelBytes)
	s.cfg.PypiUpstream = up.ts.URL
	if err := s.auditDB.SetAdmissionMode(t.Context(), audit.AdmissionMode{Ecosystem: manifest.TypePypi, Mode: audit.ModeOpen}); err != nil {
		t.Fatal(err)
	}
	s.policy.Invalidate()
	s.store = manifest.NewStore(failingReads{Backend: &manifest.LocalBackend{Dir: t.TempDir()}})
	for _, p := range []string{"/pypi/simple/six/", "/pypi/wheels/" + testWheel} {
		if status, body := getStatusAndBody(t, s, p); status != http.StatusBadGateway {
			t.Errorf("GET %s = %d %.80q, want 502", p, status, body)
		}
	}
	if got := up.paths(); len(got) != 0 {
		t.Errorf("upstream saw %v, want nothing", got)
	}
}

// Ravi on #564: an uncataloged distribution fetches only with
// proxy_cache_enabled on, as npm's uncataloged path does, so an install that
// keeps upstream fetching off and set pypi's mode earlier fetches nothing on
// upgrade. The 404 names the setting. A cataloged proxy entry still fetches.
func TestPypiOpenModeFetchesNothingWithTheCacheOff(t *testing.T) {
	s := proxyingServer(t)
	s.cache.Enabled = false
	up := newRecordingUpstream(t)
	up.route("/simple/six/", upstreamSimpleIndex(up.ts.URL))
	up.route(testWheelRel, wheelBytes)
	s.cfg.PypiUpstream = up.ts.URL
	if err := s.auditDB.SetAdmissionMode(t.Context(), audit.AdmissionMode{Ecosystem: manifest.TypePypi, Mode: audit.ModeOpen}); err != nil {
		t.Fatal(err)
	}
	s.policy.Invalidate()

	status, body := getStatusAndBody(t, s, "/pypi/simple/six/")
	if status != http.StatusNotFound || !strings.Contains(body, "proxy_cache_enabled is on") {
		t.Errorf("index = %d %q, want 404 naming proxy_cache_enabled", status, body)
	}
	if status, body := getStatusAndBody(t, s, "/pypi/wheels/"+testWheel); status != http.StatusNotFound {
		t.Errorf("wheel = %d %q, want 404", status, body)
	}
	if got := up.paths(); len(got) != 0 {
		t.Fatalf("upstream saw %v, want nothing with proxy_cache_enabled off", got)
	}

	seedProxyPypi(t, s, "six", up.ts.URL)
	if status, body := getStatusAndBody(t, s, "/pypi/wheels/"+testWheel); status != http.StatusOK || body != wheelBytes {
		t.Errorf("cataloged proxy entry wheel = %d %q, want 200: a proxy entry fetches whatever proxy_cache_enabled says", status, body)
	}
}
