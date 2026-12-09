package main

import (
	"os"
	"strings"
	"testing"
)

// OCI push is documented where an operator and a client author read it: the
// push section and the gc command in docs/usage.md, a Pushing section for
// docker and podman in docs/clients.md, and the README's OCI row.
func TestOCIPushDocumented(t *testing.T) {
	usage := readDoc(t, "usage.md")
	push := docSection(t, usage, "### OCI push")
	for _, want := range []string{
		"oci_local_registry", "oci_max_blob_bytes", "oci_upload_ttl",
		"write:oci", "docker login", "podman login", "helm registry login", "oras",
		"insecure-registries", "bodega gc oci", "make oci-conformance",
		"74 passed, 0 failed, 5 skipped",
	} {
		if !strings.Contains(push, want) {
			t.Errorf("### OCI push does not mention %q", want)
		}
	}
	gc := docSection(t, usage, "### `bodega gc oci [--apply] [--grace DURATION] [--json]`")
	for _, want := range []string{"--apply", "--grace", "24h", "--json"} {
		if !strings.Contains(gc, want) {
			t.Errorf("bodega gc oci section does not mention %q", want)
		}
	}
	if strings.Contains(usage, "**Gaps.** Pull only") {
		t.Error("the OCI Gaps paragraph still says pull only")
	}

	clients := readDoc(t, "clients.md")
	for _, want := range []string{"docker push", "docker login", "podman push", "podman login"} {
		if !strings.Contains(clients, want) {
			t.Errorf("clients.md does not mention %q", want)
		}
	}

	raw, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	row := tableRow(string(raw), "oci")
	if row == "" || strings.Contains(strings.ToLower(row), "pull only") || !strings.Contains(row, "push") {
		t.Errorf("README oci row = %q, want it to name push", row)
	}
}
