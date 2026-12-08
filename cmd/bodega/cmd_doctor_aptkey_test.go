package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ravinald/bodega/internal/host"
)

const lxcDropIn = "/run/systemd/system/service.d/zzz-lxc-service.conf"

// aptKeyTree writes an apt-signing.key under a directory every uid can walk
// into, owned by this test's uid, and returns its path.
func aptKeyTree(t *testing.T, mode os.FileMode) string {
	t.Helper()
	dir := pepperTree(t, 0o644, 0o640)
	path := filepath.Join(dir, "apt-signing.key")
	if err := os.WriteFile(path, []byte("x\n"), mode); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	return path
}

// The reproduction: an unprivileged Incus guest, docs/bodega.service as
// shipped, the key root:root 0600 as `apt key generate` leaves it. Incus's
// drop-in empties LoadCredential=, so the server falls back to the file it
// cannot open and serves its suites unsigned. doctor said nothing.
func TestDoctorFailsOnAnAptKeyTheServiceCannotLoad(t *testing.T) {
	path := aptKeyTree(t, 0o600) // owned by this test's uid, which is not serviceAccount's
	f := aptKeyFinding(path, []string{path}, aptKeyDelivery{clearedBy: lxcDropIn}, serviceAccount, nil)

	if f.Status != host.StatusFail {
		t.Fatalf("a key the service account cannot read, with LoadCredential= cleared, reported %s: %s", f.Status, f.Detail)
	}
	for _, want := range []string{path, lxcDropIn, "unsigned"} {
		if !strings.Contains(f.Detail, want) {
			t.Errorf("detail %q does not name %q", f.Detail, want)
		}
	}
	if !strings.Contains(f.Remediation, "chown bodega:bodega "+path) || !strings.Contains(f.Remediation, "chmod 0600 "+path) {
		t.Errorf("remediation %q does not carry the chown and chmod to run", f.Remediation)
	}
}

// The same root-owned file is correct where systemd delivers it: systemd reads
// the source as root and hands the service a copy in its credential directory.
func TestDoctorAcceptsAnAptKeySystemdDelivers(t *testing.T) {
	path := aptKeyTree(t, 0o600)
	if f := aptKeyFinding(path, []string{path}, aptKeyDelivery{delivered: true}, serviceAccount, nil); f.Status != host.StatusOK {
		t.Fatalf("a key delivered through LoadCredential= reported %s: %s", f.Status, f.Detail)
	}
}

// Without the credential, the documented fix (the service account owns the key,
// 0600, as on FreeBSD) has to read as fixed: a row that only ever fails is noise.
func TestDoctorAcceptsAnAptKeyTheServiceAccountOwns(t *testing.T) {
	path := aptKeyTree(t, 0o600)
	id := serviceAccount
	id.UID = os.Getuid()
	f := aptKeyFinding(path, []string{path}, aptKeyDelivery{clearedBy: lxcDropIn}, id, nil)
	if f.Status != host.StatusOK {
		t.Fatalf("a 0600 key owned by the service account reported %s: %s", f.Status, f.Detail)
	}
	if !strings.Contains(f.Detail, lxcDropIn) {
		t.Errorf("detail %q does not say LoadCredential= is cleared, which the operator still needs to know", f.Detail)
	}
}

// Readable is not loadable: outside the credential directory aptsign.LoadPath
// refuses a key with any group bit, so a 0640 key the service account owns is
// still an unsigned repository. A check built on readability alone passes it.
func TestDoctorFailsOnAGroupReadableAptKey(t *testing.T) {
	path := aptKeyTree(t, 0o640)
	id := serviceAccount
	id.UID = os.Getuid()
	f := aptKeyFinding(path, []string{path}, aptKeyDelivery{}, id, nil)
	if f.Status != host.StatusFail {
		t.Fatalf("a 0640 key outside the credential directory reported %s: %s", f.Status, f.Detail)
	}
	if !strings.Contains(f.Detail, "0640") {
		t.Errorf("detail %q does not name the mode", f.Detail)
	}
}

// No key and no credential is a warning, not N/A: the server is up and every
// generated suite it serves is one apt refuses.
func TestDoctorWarnsWhenNoAptKeyExists(t *testing.T) {
	f := aptKeyFinding("", []string{"/etc/bodega/apt-signing.key"}, aptKeyDelivery{}, serviceAccount, nil)
	if f.Status != host.StatusWarn || !strings.Contains(f.Remediation, "apt key generate") {
		t.Fatalf("no key reported %s: %s / %s", f.Status, f.Detail, f.Remediation)
	}
}

// systemd's word decides delivery, not the unit file: the unit names the
// credential in both cases below, and only the merged result says whether a
// drop-in emptied it.
func TestReadAptKeyDeliveryAsksSystemd(t *testing.T) {
	dir := t.TempDir()
	unitDropIn := filepath.Join(dir, "10-bodega.conf")
	lxc := filepath.Join(dir, "zzz-lxc-service.conf")
	if err := os.WriteFile(unitDropIn, []byte("[Service]\nLoadCredential=apt-signing.key:/etc/bodega/apt-signing.key\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lxc, []byte("[Service]\nProtectProc=default\nLoadCredential=\nImportCredential=\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	prev := systemctlShow
	t.Cleanup(func() { systemctlShow = prev })

	systemctlShow = func(...string) (map[string]string, error) {
		return map[string]string{"LoadCredential": "", "DropInPaths": unitDropIn + " " + lxc}, nil
	}
	if d := readAptKeyDelivery(); d.delivered || d.clearedBy != lxc {
		t.Errorf("an emptied LoadCredential= read as %+v, want not delivered and cleared by %s", d, lxc)
	}

	systemctlShow = func(...string) (map[string]string, error) {
		//nolint:gosec // G101: a systemd LoadCredential= value naming a key path, no secret
		return map[string]string{"LoadCredential": "other.key:/x apt-signing.key:/etc/bodega/apt-signing.key", "DropInPaths": unitDropIn}, nil
	}
	if d := readAptKeyDelivery(); !d.delivered {
		t.Errorf("a LoadCredential= naming apt-signing.key second read as %+v, want delivered", d)
	}
}
