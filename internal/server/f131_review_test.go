package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/distribution/reference"
	dockerclient "github.com/docker/distribution/registry/client"
	dockerauth "github.com/docker/distribution/registry/client/auth"
	"github.com/docker/distribution/registry/client/auth/challenge"
	"github.com/docker/distribution/registry/client/transport"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/storage"
)

type f131DockerCredentials struct {
	username string
	password string
}

func (c f131DockerCredentials) Basic(*url.URL) (string, string)        { return c.username, c.password }
func (f131DockerCredentials) RefreshToken(*url.URL, string) string     { return "" }
func (f131DockerCredentials) SetRefreshToken(*url.URL, string, string) {}

func TestF131ReviewDockerChallenge(t *testing.T) {
	e := newPushEnv(t)
	ts := httptest.NewServer(e.s.Handler())
	t.Cleanup(ts.Close)
	ctx := t.Context()
	ping, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/v2/", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := ts.Client().Do(ping)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	manager := challenge.NewSimpleManager()
	if err := manager.AddResponse(resp); err != nil {
		t.Fatal(err)
	}
	creds := f131DockerCredentials{username: "ci", password: ociPushToken}
	authorizer := dockerauth.NewAuthorizer(manager,
		dockerauth.NewTokenHandlerWithOptions(dockerauth.TokenHandlerOptions{
			Transport: ts.Client().Transport, Credentials: creds, ClientID: "docker",
			Scopes: []dockerauth.Scope{dockerauth.RepositoryScope{Repository: ociLocal + "/team/docker", Actions: []string{"push", "pull"}}},
		}), dockerauth.NewBasicHandler(creds))
	name, err := reference.WithName(ociLocal + "/team/docker")
	if err != nil {
		t.Fatal(err)
	}
	repo, err := dockerclient.NewRepository(name, ts.URL, transport.NewTransport(ts.Client().Transport, authorizer))
	if err != nil {
		t.Fatal(err)
	}
	upload, err := repo.Blobs(ctx).Create(ctx)
	if err != nil {
		t.Fatalf("Docker upload after /v2/ ping %d, challenge %q: %v", resp.StatusCode, resp.Header.Get("WWW-Authenticate"), err)
	}
	if err := upload.Cancel(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestF131ReviewLocalReadRules(t *testing.T) {
	t.Run("profile pin", func(t *testing.T) {
		e := newPushEnv(t)
		e.pushImage(t, "team/app", "1.0", []byte("permitted"))
		other, _ := e.pushImage(t, "team/app", "2.0", []byte("outside pin"))
		pf := bindProfile(t, e.s, "prod", "prod01",
			[]audit.ProfileTypeRule{closedRule(manifest.TypeOCI, audit.VersionFloating, audit.ExpansionBlock)},
			[]audit.ProfileEntry{{Type: manifest.TypeOCI, Name: ociLocal + "/team/app", Constraint: manifest.ConstraintExact, Version: "1.0"}})
		if rec := pf.oci(localPath("team/app", "manifests/1.0")); rec.Code != http.StatusOK {
			t.Fatalf("permitted tag: %d %s", rec.Code, rec.Body)
		}
		for _, ref := range []string{"2.0", other} {
			rec := pf.oci(localPath("team/app", "manifests/"+ref))
			if rec.Code != http.StatusForbidden {
				t.Errorf("profile pinned to 1.0 GET %s = %d; want 403", ref, rec.Code)
			}
		}
	})
	t.Run("hidden version", func(t *testing.T) {
		e := newPushEnv(t)
		e.pushImage(t, "team/app", "1.0", []byte("visible"))
		e.pushImage(t, "team/app", "2.0", []byte("withdrawn"))
		addVersion(t, e.s, manifest.TypeOCI, ociLocal+"/team/app", manifest.VersionEntry{Version: "1.0", Mode: manifest.ModeHosted})
		addVersion(t, e.s, manifest.TypeOCI, ociLocal+"/team/app", manifest.VersionEntry{Version: "2.0", Mode: manifest.ModeHosted, Hidden: true})
		rec := e.do(http.MethodGet, localPath("team/app", "manifests/2.0"), nil)
		if rec.Code != http.StatusNotFound {
			t.Errorf("hidden version GET 2.0 = %d; want 404", rec.Code)
		}
	})
	t.Run("helm profile", func(t *testing.T) {
		e := newPushEnv(t)
		chart := e.f.hub.publishChart("charts/demo", "1.0.0")
		e.pushBlob(t, "charts/demo", chart.config)
		e.pushBlob(t, "charts/demo", chart.layer)
		e.pushManifest(t, "charts/demo", "1.0.0", mediaOCIManifest, chart.manifest)
		pf := bindProfile(t, e.s, "charts", "web01",
			[]audit.ProfileTypeRule{closedRule(manifest.TypeHelm, audit.VersionFloating, audit.ExpansionBlock)},
			[]audit.ProfileEntry{{Type: manifest.TypeHelm, Name: ociLocal + "/charts/allowed"}})
		for _, tail := range []string{"manifests/1.0.0", "blobs/" + chart.layerD} {
			rec := pf.oci(localPath("charts/demo", tail))
			if rec.Code != http.StatusForbidden {
				t.Errorf("helm profile excludes charts/demo GET %s = %d; want 403", tail, rec.Code)
			}
		}
	})
}

func TestF131ReviewGCPrunesReferrerMembership(t *testing.T) {
	e := newPushEnv(t)
	subject, _ := e.pushImage(t, "team/app", "1.0", []byte("subject"))
	payload := []byte("signature")
	e.pushBlob(t, "team/app", payload)
	body := pushedManifestDoc(mediaOCIManifest, "application/vnd.example.sig", ociDescriptor{MediaType: mediaOCIEmpty, Digest: ociEmptyDigest, Size: 2},
		[]ociDescriptor{desc("application/octet-stream", payload)}, &ociDescriptor{MediaType: mediaOCIManifest, Digest: subject})
	referrer := e.pushManifest(t, "team/app", ociDigest(body), mediaOCIManifest, body)
	if rec := e.do(http.MethodDelete, localPath("team/app", "manifests/"+subject), nil); rec.Code != http.StatusAccepted {
		t.Fatalf("delete subject: %d %s", rec.Code, rec.Body)
	}
	rep, err := CollectOCI(t.Context(), OCIGCOptions{Stores: e.s.stores, Packages: e.s.store, Grace: 24 * time.Hour, Apply: true, Now: func() time.Time { return time.Now().Add(48 * time.Hour) }})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Manifests != 1 {
		t.Fatalf("gc removed %d manifests, want orphaned referrer", rep.Manifests)
	}
	if rec := e.do(http.MethodGet, localPath("team/app", "manifests/"+referrer), nil); rec.Code != http.StatusNotFound {
		t.Fatalf("referrer still stored: %d", rec.Code)
	}
	rec := e.do(http.MethodGet, localPath("team/app", "referrers/"+subject), nil)
	var idx ociReferrersIndex
	if err := json.Unmarshal(rec.Body.Bytes(), &idx); err != nil {
		t.Fatal(err)
	}
	if len(idx.Manifests) != 0 {
		t.Fatalf("gc deleted referrer but discovery still returns it: %s", rec.Body)
	}
}

type f131RewriteAfterHead struct {
	storage.ObjectStore
	key       string
	reads     int
	atRecheck func()
}

func (s *f131RewriteAfterHead) Head(ctx context.Context, key string) (*storage.ObjectInfo, error) {
	info, err := s.ObjectStore.Head(ctx, key)
	if key == s.key {
		s.reads++
		if s.reads == 2 && s.atRecheck != nil {
			s.atRecheck()
		}
	}
	return info, err
}

func TestF131ReviewGCProtectsWritesAfterStart(t *testing.T) {
	e := newPushEnv(t)
	root := t.TempDir()
	store := &f131RewriteAfterHead{ObjectStore: storage.NewLocal(root)}
	e.s.stores = storage.NewSingle(store)
	payload := []byte("a repeated upload after an abandoned push")
	digest := e.pushBlob(t, "team/app", payload)
	store.key = manifest.OCIBlobKey(digest)
	old := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(filepath.Join(root, store.key), old, old); err != nil {
		t.Fatal(err)
	}
	trigger := make(chan struct{})
	done := make(chan int, 1)
	var once sync.Once
	startWrite := func() { once.Do(func() { close(trigger) }) }
	go func() {
		<-trigger
		rec := e.do(http.MethodPost, localPath("team/app", "blobs/uploads/?digest="+digest), bytes.NewReader(payload))
		done <- rec.Code
	}()
	status := 0
	store.atRecheck = func() {
		startWrite()
		select {
		case status = <-done:
		case <-time.After(time.Second):
		}
	}
	rep, err := CollectOCI(t.Context(), OCIGCOptions{Stores: e.s.stores, Packages: e.s.store, Grace: 24 * time.Hour, Apply: true})
	startWrite()
	if status == 0 {
		select {
		case status = <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("re-upload did not finish after gc returned")
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusCreated {
		t.Fatalf("re-upload returned %d, want 201", status)
	}
	if !e.blobStored(t, digest) {
		t.Fatalf("gc removed blob whose re-upload returned 201 after gc started: deleted=%d", rep.Blobs)
	}
}
