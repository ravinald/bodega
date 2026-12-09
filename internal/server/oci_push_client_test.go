package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/crane"
	"github.com/google/go-containerregistry/pkg/v1/random"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2"
	"oras.land/oras-go/v2/content"
	"oras.land/oras-go/v2/content/memory"
	"oras.land/oras-go/v2/registry/remote"
	"oras.land/oras-go/v2/registry/remote/auth"
	"oras.land/oras-go/v2/registry/remote/retry"
)

// The push protocol, checked against the clients themselves as libraries
// pinned in go.mod: crane for images, oras for artifacts of any type. Both
// reach the server over HTTP with the token as a Basic password, which is
// what `crane auth login` and `oras login` store.

func pushTestServer(t *testing.T) (*pushEnv, string) {
	t.Helper()
	e := newPushEnv(t)
	ts := httptest.NewServer(e.s.Handler())
	t.Cleanup(ts.Close)
	return e, strings.TrimPrefix(ts.URL, "http://")
}

func TestOCIPushCraneRoundTrip(t *testing.T) {
	_, host := pushTestServer(t)
	img, err := random.Image(4096, 3)
	if err != nil {
		t.Fatal(err)
	}
	ref := host + "/" + ociLocal + "/team/crane:1.0"
	opts := []crane.Option{crane.Insecure, crane.WithAuth(&authn.Basic{Username: "ci", Password: ociPushToken}), crane.WithContext(t.Context())}
	if err := crane.Push(img, ref, opts...); err != nil {
		t.Fatalf("crane push: %v", err)
	}
	pushed, _ := img.Digest()
	got, err := crane.Pull(ref, opts...)
	if err != nil {
		t.Fatalf("crane pull: %v", err)
	}
	if d, _ := got.Digest(); d != pushed {
		t.Fatalf("pulled %s, pushed %s", d, pushed)
	}
	wantLayers, _ := img.Layers()
	gotLayers, err := got.Layers()
	if err != nil || len(gotLayers) != len(wantLayers) {
		t.Fatalf("layers %d (%v), want %d", len(gotLayers), err, len(wantLayers))
	}
	for i := range wantLayers {
		w, _ := wantLayers[i].Compressed()
		g, err := gotLayers[i].Compressed()
		if err != nil {
			t.Fatal(err)
		}
		wb, _ := io.ReadAll(w)
		gb, _ := io.ReadAll(g)
		if !bytes.Equal(wb, gb) {
			t.Errorf("layer %d differs", i)
		}
	}
	tags, err := crane.ListTags(host+"/"+ociLocal+"/team/crane", opts...)
	if err != nil || len(tags) != 1 || tags[0] != "1.0" {
		t.Errorf("crane ls = %v %v, want [1.0]", tags, err)
	}
	// Without a credential crane is challenged and fails rather than pushing.
	if err := crane.Push(img, host+"/"+ociLocal+"/team/crane:anon", crane.Insecure, crane.WithContext(t.Context())); err == nil {
		t.Error("crane pushed without a credential")
	}
}

func TestOCIPushOrasRoundTrip(t *testing.T) {
	_, host := pushTestServer(t)
	ctx := t.Context()
	repo, err := remote.NewRepository(host + "/" + ociLocal + "/team/bundle")
	if err != nil {
		t.Fatal(err)
	}
	repo.PlainHTTP = true
	repo.Client = &auth.Client{
		Client:     retry.DefaultClient,
		Cache:      auth.NewCache(),
		Credential: auth.StaticCredential(host, auth.Credential{Username: "ci", Password: ociPushToken}),
	}

	src := memory.New()
	file := []byte("weights.bin: opaque bytes oras pushes as a layer\n")
	fileDesc, err := oras.PushBytes(ctx, src, "application/octet-stream", file)
	if err != nil {
		t.Fatal(err)
	}
	const artifactType = "application/vnd.example.bundle.v1"
	manDesc, err := oras.PackManifest(ctx, src, oras.PackManifestVersion1_1, artifactType,
		oras.PackManifestOptions{Layers: []ocispec.Descriptor{fileDesc}})
	if err != nil {
		t.Fatal(err)
	}
	if err := src.Tag(ctx, manDesc, "1.0"); err != nil {
		t.Fatal(err)
	}
	if _, err := oras.Copy(ctx, src, "1.0", repo, "1.0", oras.DefaultCopyOptions); err != nil {
		t.Fatalf("oras push: %v", err)
	}

	dst := memory.New()
	got, err := oras.Copy(ctx, repo, "1.0", dst, "1.0", oras.DefaultCopyOptions)
	if err != nil {
		t.Fatalf("oras pull: %v", err)
	}
	if got.Digest != manDesc.Digest {
		t.Fatalf("pulled %s, pushed %s", got.Digest, manDesc.Digest)
	}
	raw, err := content.FetchAll(ctx, dst, got)
	if err != nil {
		t.Fatal(err)
	}
	var m ocispec.Manifest
	if err := json.Unmarshal(raw, &m); err != nil || m.ArtifactType != artifactType {
		t.Fatalf("pulled manifest artifactType %q (%v), want %q", m.ArtifactType, err, artifactType)
	}
	b, err := content.FetchAll(ctx, dst, fileDesc)
	if err != nil || !bytes.Equal(b, file) {
		t.Fatalf("file read back %q (%v)", b, err)
	}
}
