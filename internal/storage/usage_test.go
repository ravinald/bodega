package storage

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"

	bos3 "github.com/ravinald/bodega/internal/s3"
)

var usageFixture = map[string]string{
	"packages/apt/pool/main/h/hello/hello_2.10_amd64.deb": "0123456789",
	"packages/apt/pool/main/c/curl/curl_8.5_amd64.deb":    "abc",
	"pypi/wheels/requests-2.32.3-py3-none-any.whl":        "wheel",
	"npm/left-pad/-/left-pad-1.3.0.tgz":                   "x",
}

func seedUsage(t *testing.T, s ObjectStore) {
	t.Helper()
	for k, v := range usageFixture {
		if err := s.Put(t.Context(), k, []byte(v)); err != nil {
			t.Fatalf("Put %s: %v", k, err)
		}
	}
}

func checkUsage(t *testing.T, ur UsageReader) {
	t.Helper()
	for prefix, want := range map[string]Usage{
		"packages/apt/":             {Objects: 2, Bytes: 13},
		"packages/apt/pool/m":       {Objects: 2, Bytes: 13},
		"pypi/wheels/":              {Objects: 1, Bytes: 5},
		"rpm/":                      {},
		"packages/apt/pool/main/h/": {Objects: 1, Bytes: 10},
	} {
		got, err := ur.Usage(t.Context(), prefix)
		if err != nil {
			t.Fatalf("Usage(%q): %v", prefix, err)
		}
		if got != want {
			t.Errorf("Usage(%q) = %+v, want %+v", prefix, got, want)
		}
	}
}

func TestLocalUsage(t *testing.T) {
	root := t.TempDir()
	l := NewLocal(root)
	seedUsage(t, l)
	// A staging file is debris, not an object: List skips it and so must Usage.
	if err := os.WriteFile(filepath.Join(root, "packages", "apt", tmpPrefix+"partial"), []byte("debris-debris"), 0o600); err != nil {
		t.Fatal(err)
	}
	checkUsage(t, l)

	// The prefixed wrapper asks under its own prefix and nowhere else.
	wrapped := withPrefix(NewLocal(t.TempDir()), "tenant-a")
	seedUsage(t, wrapped)
	ur, ok := wrapped.(UsageReader)
	if !ok {
		t.Fatal("the prefixed wrapper does not implement UsageReader")
	}
	checkUsage(t, ur)
}

func TestMemoryUsage(t *testing.T) {
	m := NewMemory()
	seedUsage(t, m)
	checkUsage(t, m)
}

// The S3 backend counts from ListObjectsV2's own sizes, across pages, through
// the SDK against a server answering as S3 does.
func TestS3Usage(t *testing.T) {
	var listed []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("list-type") != "2" {
			http.Error(w, "unexpected request "+r.Method+" "+r.URL.String(), http.StatusBadRequest)
			return
		}
		raw := r.URL.Query().Get("prefix")
		listed = append(listed, raw)
		prefix := html.EscapeString(raw)
		w.Header().Set("Content-Type", "application/xml")
		// Two pages, so a sum over the first alone is caught.
		if r.URL.Query().Get("continuation-token") == "" {
			fmt.Fprintf(w, `<ListBucketResult><Name>b</Name><Prefix>%s</Prefix><IsTruncated>true</IsTruncated><NextContinuationToken>p2</NextContinuationToken>
<Contents><Key>%sa</Key><Size>100</Size></Contents><Contents><Key>%sb</Key><Size>20</Size></Contents></ListBucketResult>`, prefix, prefix, prefix)
			return
		}
		fmt.Fprintf(w, `<ListBucketResult><Name>b</Name><Prefix>%s</Prefix><IsTruncated>false</IsTruncated>
<Contents><Key>%sc</Key><Size>3</Size></Contents></ListBucketResult>`, prefix, prefix)
	}))
	defer srv.Close()
	client := bos3.NewClientFromConfig(aws.Config{Region: "us-east-1", Credentials: aws.AnonymousCredentials{}}, "b", "us-east-1",
		func(o *awss3.Options) { o.BaseEndpoint = aws.String(srv.URL); o.UsePathStyle = true })
	got, err := NewS3(client).Usage(context.Background(), "packages/apt/")
	if err != nil {
		t.Fatalf("Usage: %v", err)
	}
	if got != (Usage{Objects: 3, Bytes: 123}) {
		t.Errorf("Usage = %+v, want 3 objects, 123 bytes", got)
	}
	if strings.Join(listed, ",") != "packages/apt/,packages/apt/" {
		t.Errorf("listed prefixes %v", listed)
	}
}

// noUsage is a backend that cannot measure itself.
type noUsage struct{ ObjectStore }

func TestUsageByTypeSumsDistinctBackendsAndNeverGuesses(t *testing.T) {
	m := NewMemory()
	seedUsage(t, m)
	prefixes := map[string][]string{"apt": {"packages/apt/"}, "pypi": {"pypi/wheels/"}, "rpm": {"rpm/"}}

	rep := UsageByType(t.Context(), NewSingle(m), prefixes)
	got := map[string]int64{}
	for _, tu := range rep.ByType {
		if tu.Bytes == nil {
			t.Fatalf("%s is unknown on a backend that measures itself", tu.Type)
		}
		got[tu.Type] = *tu.Bytes
	}
	if got["apt"] != 13 || got["pypi"] != 5 || got["rpm"] != 0 || *rep.Total.Bytes != 18 || *rep.Total.Objects != 3 {
		t.Errorf("by type = %v, total = %d", got, *rep.Total.Bytes)
	}

	rep = UsageByType(t.Context(), NewSingle(noUsage{m}), prefixes)
	for _, tu := range rep.ByType {
		if tu.Bytes != nil || tu.Objects != nil {
			t.Errorf("%s reads %d bytes from a backend that cannot measure, want unknown", tu.Type, *tu.Bytes)
		}
	}
	if rep.Total.Bytes != nil || len(rep.Unmeasured) != 1 {
		t.Errorf("total = %v, unmeasured = %+v; want unknown and the backend named", rep.Total.Bytes, rep.Unmeasured)
	}
}
