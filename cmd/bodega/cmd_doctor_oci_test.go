package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/ravinald/bodega/internal/clientconf"
	"github.com/ravinald/bodega/internal/manifest"
)

// ociPlanServer answers /client/plan with the oci records a server renders
// for base, each path rooted under the caller's home, and serves each file
// at the URL its record names.
func ociPlanServer(t *testing.T, base string) *httptest.Server {
	t.Helper()
	files := clientconf.OCIClient(base, map[string]string{"docker.io": "https://registry-1.docker.io", "ghcr.io": "https://ghcr.io"})
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("GET /client/plan", func(w http.ResponseWriter, r *http.Request) {
		var plan clientconf.Plan
		for _, f := range files {
			sum := sha256.Sum256([]byte(f.Content))
			plan.Records = append(plan.Records, clientconf.PlanRecord{
				Identity: "docker-host", Match: "cidr:192.0.2.1/32", System: manifest.TypeOCI, Action: clientconf.PlanInstall,
				Path: "~" + f.Path(clientconf.OSLinux), URL: srv.URL + "/client/oci?file=" + f.Key,
				SHA256: hex.EncodeToString(sum[:]), Reason: strings.Join(f.Notes, ". "),
			})
		}
		_ = json.NewEncoder(w).Encode(plan)
	})
	mux.HandleFunc("GET /client/oci", func(w http.ResponseWriter, r *http.Request) {
		for _, f := range files {
			if f.Key == r.URL.Query().Get("file") {
				_, _ = io.WriteString(w, f.Content)
			}
		}
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// stubRuntimes puts exactly the named commands on doctor's PATH, owned by
// no package, so the host's own dpkg database never decides a test.
func stubRuntimes(t *testing.T, bins ...string) {
	t.Helper()
	prevPkg := doctorPackageRoot
	doctorPackageRoot = t.TempDir()
	t.Cleanup(func() { doctorPackageRoot = prevPkg })
	prev := doctorLookPath
	doctorLookPath = func(name string) (string, error) {
		for _, b := range bins {
			if b == name {
				return "/usr/bin/" + name, nil
			}
		}
		return "", errors.New("not found")
	}
	t.Cleanup(func() { doctorLookPath = prev })
}

// F99 R1, R3: a Docker host with containerd and no podman gets daemon.json
// merged into its own, the containerd files, no drop-in, and the restarts
// printed; a second apply changes nothing.
func TestDoctorConfigureOCIKeepsPresentRuntimes(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	stubRuntimes(t, "dockerd", "containerd")
	srv := ociPlanServer(t, "http://bodega.internal:8080")
	daemon := filepath.Join(home, "etc/docker/daemon.json")
	if err := os.MkdirAll(filepath.Dir(daemon), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(daemon, []byte(`{"log-driver":"journald"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	out, err := runDoctor(t, "--configure", "oci", "--url", srv.URL, "--allow-plaintext")
	if err != nil || !strings.Contains(out, "covers Docker Hub only") || !strings.Contains(out, "insecure-registries gains bodega.internal:8080") {
		t.Fatalf("dry run = %v:\n%s", err, out)
	}
	if strings.Contains(out, "podman and buildah") || strings.Contains(out, "systemctl restart") {
		t.Errorf("the dry run named podman's file or a restart:\n%s", out)
	}

	out, err = runDoctor(t, "--configure", "oci", "--url", srv.URL, "--allow-plaintext", "--apply")
	if err != nil {
		t.Fatalf("--apply = %v:\n%s", err, out)
	}
	for _, want := range []string{"systemctl restart docker", "systemctl restart containerd"} {
		if !strings.Contains(out, want) {
			t.Errorf("--apply did not print %q:\n%s", want, out)
		}
	}
	got, _ := os.ReadFile(daemon)
	if !strings.Contains(string(got), `"log-driver": "journald"`) || !strings.Contains(string(got), `"http://bodega.internal:8080/"`) {
		t.Errorf("daemon.json after --apply = %s", got)
	}
	for _, p := range []string{"etc/containerd/certs.d/docker.io/hosts.toml", "etc/containerd/certs.d/ghcr.io/hosts.toml", "etc/containerd/config.toml"} {
		if _, err := os.Stat(filepath.Join(home, p)); err != nil {
			t.Errorf("%s was not written: %v", p, err)
		}
	}
	if _, err := os.Stat(filepath.Join(home, clientconf.RegistriesConfDropIn)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the registries.conf drop-in was written on a host with no podman: %v", err)
	}

	out, err = runDoctor(t, "--configure", "oci", "--url", srv.URL, "--allow-plaintext", "--apply")
	if err != nil || !strings.Contains(out, "Nothing to change") || strings.Contains(out, "systemctl restart") {
		t.Errorf("second --apply = %v:\n%s", err, out)
	}
}

// F99 R1: oci named on a host with no runtime is refused, naming what doctor
// looked for.
func TestDoctorConfigureOCIRefusesWithNoRuntime(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	stubRuntimes(t)
	srv := ociPlanServer(t, "https://bodega.internal")
	_, err := runDoctor(t, "--configure", "oci", "--url", srv.URL, "--allow-plaintext")
	if err == nil || !strings.Contains(err.Error(), "dockerd, containerd, podman, buildah, crio") {
		t.Errorf("--configure oci with no runtime = %v, want a refusal naming the commands", err)
	}
}

// F99 R4: bare doctor names a Docker with no mirror, and the command that
// configures it; a runtime that is not installed gets no row.
func TestDoctorReportsDockerWithNoMirror(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc/docker"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, clientconf.DockerDaemonPath), []byte(`{"log-driver":"journald"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	stubRuntimes(t, "dockerd")
	prevRoot, prevExit := doctorOCIRoot, doctorExit
	doctorOCIRoot, doctorExit = root, func(int) {}
	t.Cleanup(func() { doctorOCIRoot, doctorExit = prevRoot, prevExit })

	out, err := runDoctor(t, "--url", "https://bodega.internal")
	if err != nil {
		t.Fatalf("doctor = %v:\n%s", err, out)
	}
	var row string
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "oci-docker") {
			row = line
		}
	}
	if !strings.Contains(row, "WARN") || !strings.Contains(row, "sets no registry-mirrors") {
		t.Errorf("oci-docker row = %q:\n%s", row, out)
	}
	if !strings.Contains(out, "bodega doctor --configure oci --apply") {
		t.Errorf("the remediation does not name --configure oci:\n%s", out)
	}
	if strings.Contains(out, "oci-containerd") || strings.Contains(out, "oci-podman") {
		t.Errorf("a runtime not on PATH got a row:\n%s", out)
	}
}

// B200 R4: --configure oci --apply on a dockerd keeping the containerd image
// store writes a hosts.toml per oci_upstreams registry under
// /etc/docker/certs.d, ContainerdHosts' rendering, beside registry-mirrors;
// on overlay2 it writes none for Docker.
func TestDoctorConfigureOCIWritesDockerHostsByImageStore(t *testing.T) {
	for _, c := range []struct {
		name  string
		prior bool
		want  bool
	}{
		{name: "containerd store", want: true},
		{name: "overlay2", prior: true, want: false},
	} {
		t.Run(c.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			stubRuntimes(t, "dockerd")
			srv := ociPlanServer(t, "http://bodega.internal:8080")
			files := map[string]string{"etc/docker/daemon.json": `{"log-driver":"journald"}`}
			if c.prior {
				files["var/lib/docker/overlay2/l/ABC"] = "x"
			}
			for p, body := range files {
				full := filepath.Join(home, p)
				if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			out, err := runDoctor(t, "--configure", "oci", "--url", srv.URL, "--allow-plaintext", "--apply")
			if err != nil {
				t.Fatalf("--apply = %v:\n%s", err, out)
			}
			if got, _ := os.ReadFile(filepath.Join(home, "etc/docker/daemon.json")); !strings.Contains(string(got), `"http://bodega.internal:8080/"`) {
				t.Errorf("daemon.json after --apply = %s", got)
			}
			for _, reg := range []string{"docker.io", "ghcr.io"} {
				p := filepath.Join(home, "etc/docker/certs.d", reg, "hosts.toml")
				got, err := os.ReadFile(p)
				switch {
				case c.want && string(got) != clientconf.ContainerdHosts("http://bodega.internal:8080", reg, map[string]string{"docker.io": "https://registry-1.docker.io", "ghcr.io": "https://ghcr.io"}[reg]).Content:
					t.Errorf("%s = %q, %v; want ContainerdHosts' file", p, got, err)
				case !c.want && !errors.Is(err, os.ErrNotExist):
					t.Errorf("%s written on an overlay2 dockerd: %v", p, err)
				}
			}
			if _, err := os.Stat(filepath.Join(home, "etc/containerd/certs.d")); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("containerd's files were written with no containerd on PATH: %v", err)
			}
			out, err = runDoctor(t, "--configure", "oci", "--url", srv.URL, "--allow-plaintext", "--apply")
			if err != nil || !strings.Contains(out, "Nothing to change") {
				t.Errorf("second --apply = %v:\n%s", err, out)
			}
		})
	}
}

// B200 R4: --ca-file gives Docker's hosts.toml the ca line it gives
// containerd's, under bodega's host table.
func TestDoctorConfigureOCICAReachesDockerHosts(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	stubRuntimes(t, "dockerd")
	srv, caPEM, _ := caPlanServer(t)
	caFile := filepath.Join(t.TempDir(), "internal-ca.pem")
	daemon := filepath.Join(home, "etc/docker/daemon.json")
	for path, content := range map[string]string{caFile: string(caPEM), daemon: `{"log-driver":"journald"}`} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	userCA := filepath.Join(home, ".config/bodega/ca.pem")
	out, err := runDoctor(t, "--configure", "oci", "--ca-file", caFile, "--url", srv.URL, "--apply")
	if err != nil {
		t.Fatalf("--apply = %v:\n%s", err, out)
	}
	got, _ := os.ReadFile(filepath.Join(home, "etc/docker/certs.d/docker.io/hosts.toml"))
	if !strings.Contains(string(got), "[host."+strconv.Quote(srv.URL)+"]") || !strings.Contains(string(got), `  ca = "`+userCA+`"`) {
		t.Errorf("Docker's docker.io hosts.toml after --apply = %q, want bodega's host with ca = %s", got, userCA)
	}
}

func TestB200ReviewDoctorUsesServerRegistries(t *testing.T) {
	for _, tc := range []struct {
		name        string
		snapshotter bool
		registries  []string
		want        string
		status      string
	}{
		{"subset", true, []string{"docker.io", "ghcr.io"}, "ghcr.io routed through bodega", "OK"},
		{"custom missing", true, []string{"docker.io", "ghcr.io", "quay.io", "registry.k8s.io"}, "registry.k8s.io", "WARN"},
		{"overlay2 custom", false, []string{"docker.io", "registry.k8s.io"}, "registry.k8s.io", "OK"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("HOME", root)
			stubRuntimes(t, "dockerd")
			var srv *httptest.Server
			srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/client/plan" {
					http.NotFound(w, r)
					return
				}
				upstreams := map[string]string{}
				for _, reg := range tc.registries {
					upstreams[reg] = "https://" + reg
				}
				var plan clientconf.Plan
				for _, f := range clientconf.OCIClient(srv.URL, upstreams) {
					sum := sha256.Sum256([]byte(f.Content))
					plan.Records = append(plan.Records, clientconf.PlanRecord{System: manifest.TypeOCI, Action: clientconf.PlanInstall, Path: f.Path(clientconf.OSLinux), URL: srv.URL + "/client/oci?file=" + f.Key, SHA256: hex.EncodeToString(sum[:])})
				}
				_ = json.NewEncoder(w).Encode(plan)
			}))
			t.Cleanup(srv.Close)
			write := func(p, body string) {
				p = filepath.Join(root, p)
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			write("etc/docker/daemon.json", `{"registry-mirrors":["`+srv.URL+`/"],"features":{"containerd-snapshotter":`+strconv.FormatBool(tc.snapshotter)+`}}`)
			for _, reg := range tc.registries {
				if reg != "registry.k8s.io" {
					write("etc/docker/certs.d/"+reg+"/hosts.toml", clientconf.ContainerdHosts(srv.URL, reg, "https://"+reg).Content)
				}
			}
			oldRoot, oldExit := doctorOCIRoot, doctorExit
			doctorOCIRoot, doctorExit = root, func(int) {}
			t.Cleanup(func() { doctorOCIRoot, doctorExit = oldRoot, oldExit })
			out, err := runDoctor(t, "--url", srv.URL, "--allow-plaintext")
			if err != nil {
				t.Fatal(err)
			}
			var row string
			for _, line := range strings.Split(out, "\n") {
				if strings.HasPrefix(line, "oci-docker ") {
					row = line
					break
				}
			}
			if !strings.Contains(row, tc.want) || !strings.Contains(row, tc.status) {
				t.Fatalf("want %s naming %q; got %s", tc.status, tc.want, row)
			}
			for _, absent := range []string{"ghcr.io", "quay.io"} {
				served := false
				for _, reg := range tc.registries {
					if reg == absent {
						served = true
					}
				}
				if !served && strings.Contains(row, absent) {
					t.Errorf("server does not serve %s; got %s", absent, row)
				}
			}
		})
	}
}

func TestB200ReviewDockerCAInstallRejectsSkipVerify(t *testing.T) {
	for _, rt := range []string{"docker", "containerd"} {
		t.Run(rt, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			bin := rt
			if rt == "docker" {
				bin = "dockerd"
			}
			stubRuntimes(t, bin)
			srv, caPEM, _ := caPlanServer(t)
			caFile := filepath.Join(t.TempDir(), "internal-ca.pem")
			daemon := filepath.Join(home, "etc/docker/daemon.json")
			hosts := filepath.Join(home, "etc", rt, "certs.d/docker.io/hosts.toml")
			original := clientconf.ContainerdHosts(srv.URL, "docker.io", "https://registry-1.docker.io").Content + "  skip_verify = true\n"
			for path, content := range map[string]string{caFile: string(caPEM), daemon: `{"features":{"containerd-snapshotter":true}}`, hosts: original} {
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			_, err := runDoctor(t, "--configure", "oci", "--ca-file", caFile, "--url", srv.URL, "--apply")
			if err == nil || !strings.Contains(err.Error(), "skip_verify") {
				got, _ := os.ReadFile(hosts)
				t.Fatalf("want refusal naming skip_verify before writing; got err=%v, hosts=%s", err, got)
			}
			if got, _ := os.ReadFile(hosts); string(got) != original {
				t.Fatalf("refusal wrote hosts.toml: %s", got)
			}
		})
	}
}

func TestB200ReviewDockerCAInstallUsesEffectiveTLS(t *testing.T) {
	for _, snapshotter := range []bool{true, false} {
		t.Run(strconv.FormatBool(snapshotter), func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			stubRuntimes(t, "dockerd")
			srv, caPEM, _ := caPlanServer(t)
			caFile := filepath.Join(t.TempDir(), "internal-ca.pem")
			daemon := filepath.Join(home, "etc/docker/daemon.json")
			body := `{"features":{"containerd-snapshotter":` + strconv.FormatBool(snapshotter) + `},"insecure-registries":["` + strings.TrimPrefix(srv.URL, "https://") + `"]}`
			for path, content := range map[string]string{caFile: string(caPEM), daemon: body} {
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			out, err := runDoctor(t, "--configure", "oci", "--ca-file", caFile, "--url", srv.URL, "--apply")
			if snapshotter {
				if err != nil {
					t.Fatalf("explicit hosts.toml TLS overrides legacy insecure-registries; install refused: %v\n%s", err, out)
				}
				got, err := os.ReadFile(filepath.Join(home, "etc/docker/certs.d/docker.io/hosts.toml"))
				if err != nil || !strings.Contains(string(got), "  ca = ") || strings.Contains(string(got), "skip_verify = true") {
					t.Fatalf("want verifying hosts.toml with its CA; got %q, %v", got, err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "insecure-registries") {
				t.Fatalf("overlay2 must retain its legacy TLS refusal: %v\n%s", err, out)
			}
		})
	}
}

func TestB200ReviewDockerCAInstallReachesSelectedDirectory(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	stubRuntimes(t, "dockerd")
	srv, caPEM, _ := caPlanServer(t)
	reg := "registry.example:5000"
	files := clientconf.OCIClient(srv.URL, map[string]string{"docker.io": "https://registry-1.docker.io", reg: "https://" + reg})
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/client/plan" {
			var plan clientconf.Plan
			for _, f := range files {
				sum := sha256.Sum256([]byte(f.Content))
				plan.Records = append(plan.Records, clientconf.PlanRecord{System: manifest.TypeOCI, Action: clientconf.PlanInstall, Path: "~" + f.Path(clientconf.OSLinux), URL: srv.URL + "/client/oci?file=" + f.Key, SHA256: hex.EncodeToString(sum[:])})
			}
			_ = json.NewEncoder(w).Encode(plan)
			return
		}
		for _, f := range files {
			if f.Key == r.URL.Query().Get("file") {
				_, _ = io.WriteString(w, f.Content)
				return
			}
		}
		http.NotFound(w, r)
	})
	caFile := filepath.Join(home, "input-ca.pem")
	selected := filepath.Join(home, "etc/docker/certs.d/registry.example_5000_/hosts.toml")
	original := clientconf.ContainerdHosts("https://elsewhere.example", reg, "https://"+reg).Content
	for path, body := range map[string]string{
		caFile: string(caPEM),
		filepath.Join(home, "etc/docker/daemon.json"): `{"features":{"containerd-snapshotter":true}}`,
		selected: original,
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	out, err := runDoctor(t, "--configure", "oci", "--ca-file", caFile, "--url", srv.URL, "--apply")
	if err != nil {
		return
	}
	got, readErr := os.ReadFile(selected)
	if readErr != nil || !strings.Contains(string(got), srv.URL) || !strings.Contains(string(got), "  ca = ") || strings.Contains(string(got), "elsewhere.example") {
		t.Fatalf("install claimed success while the hosts.toml Docker selects still bypasses bodega: %q, %v\n%s", got, readErr, out)
	}
}

// B200 R4: a Docker hosts.toml that a "_port_" directory outranks is refused
// before anything is written, with or without --ca-file, naming the
// directory dockerd reads instead.
func TestDockerHostsRefusedWhereShadowed(t *testing.T) {
	for _, withCA := range []bool{false, true} {
		t.Run(strconv.FormatBool(withCA), func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			stubRuntimes(t, "dockerd")
			srv, caPEM, _ := caPlanServer(t)
			if !withCA {
				srv = httptest.NewServer(nil)
				t.Cleanup(srv.Close)
			}
			reg := "registry.example:5000"
			files := clientconf.OCIClient(srv.URL, map[string]string{"docker.io": "https://registry-1.docker.io", reg: "https://" + reg})
			srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/client/plan" {
					var plan clientconf.Plan
					for _, f := range files {
						sum := sha256.Sum256([]byte(f.Content))
						plan.Records = append(plan.Records, clientconf.PlanRecord{System: manifest.TypeOCI, Action: clientconf.PlanInstall, Path: "~" + f.Path(clientconf.OSLinux), URL: srv.URL + "/client/oci?file=" + f.Key, SHA256: hex.EncodeToString(sum[:])})
					}
					_ = json.NewEncoder(w).Encode(plan)
					return
				}
				for _, f := range files {
					if f.Key == r.URL.Query().Get("file") {
						_, _ = io.WriteString(w, f.Content)
						return
					}
				}
				http.NotFound(w, r)
			})
			caFile := filepath.Join(home, "input-ca.pem")
			selected := filepath.Join(home, "etc/docker/certs.d/registry.example_5000_/hosts.toml")
			for path, body := range map[string]string{
				caFile: string(caPEM),
				filepath.Join(home, "etc/docker/daemon.json"): `{"features":{"containerd-snapshotter":true}}`,
				selected: clientconf.ContainerdHosts("https://elsewhere.example", reg, "https://"+reg).Content,
			} {
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			args := []string{"--configure", "oci", "--url", srv.URL, "--apply"}
			if withCA {
				args = append(args, "--ca-file", caFile)
			} else {
				args = append(args, "--allow-plaintext")
			}
			out, err := runDoctor(t, args...)
			if err == nil || !strings.Contains(err.Error(), "registry.example_5000_") || !strings.Contains(err.Error(), "Nothing was written") {
				t.Fatalf("want a refusal naming the directory dockerd reads; got %v\n%s", err, out)
			}
			if _, err := os.Stat(filepath.Join(home, "etc/docker/certs.d", reg, "hosts.toml")); !os.IsNotExist(err) {
				t.Fatalf("the shadowed hosts.toml was written: %v", err)
			}
		})
	}
}

// B200 R6: the usage page says which image store covers which registries
// for Docker Engine, in the doctor section and in the OCI recipe.
func TestUsageDocDescribesDockerImageStores(t *testing.T) {
	data, err := os.ReadFile("../../docs/usage.md")
	if err != nil {
		t.Fatal(err)
	}
	usage := string(data)
	for _, want := range []string{
		"Docker Engine on the containerd image store, the default on a fresh Docker 29 install, covers every registry",
		"On the overlay2 image store `registry-mirrors` covers Docker Hub only",
		"hides every image and container `dockerd` already holds until each is pulled and recreated, so doctor never sets it",
		"every other registry only on the containerd image store, where `dockerd` reads `/etc/docker/certs.d/<registry>/hosts.toml`",
		"here `/etc/docker/certs.d/ghcr.io/hosts.toml`, which sends `docker pull ghcr.io/<image>` through bodega",
	} {
		if !strings.Contains(usage, want) {
			t.Errorf("docs/usage.md lacks %q", want)
		}
	}
	for _, stale := range []string{"Docker Engine's `registry-mirrors` covers Docker Hub only", "Docker Engine mirrors Docker Hub and nothing else"} {
		if strings.Contains(usage, stale) {
			t.Errorf("docs/usage.md still says %q", stale)
		}
	}
}

func TestReviewF124DockerSwitchInstallsMirrorsBeforePull(t *testing.T) {
	doc, err := os.ReadFile(filepath.Join("..", "..", "docs", "clients.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, section, ok := strings.Cut(string(doc), "## Docker Engine\n")
	if !ok {
		t.Fatal("Docker Engine section missing")
	}
	section, _, _ = strings.Cut(section, "\n## containerd\n")
	home := t.TempDir()
	t.Setenv("HOME", home)
	stubRuntimes(t, "dockerd")
	srv := ociPlanServer(t, "https://bodega.example")
	daemon := filepath.Join(home, "etc/docker/daemon.json")
	if err := os.MkdirAll(filepath.Dir(daemon), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(daemon, []byte(`{"features":{"containerd-snapshotter":false}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	switched, configured, checked := false, false, false
	for _, line := range strings.Split(section, "\n") {
		if strings.Contains(line, `"containerd-snapshotter": true`) {
			data, err := os.ReadFile(daemon)
			if err != nil {
				t.Fatal(err)
			}
			var state map[string]any
			if err := json.Unmarshal(data, &state); err != nil {
				t.Fatal(err)
			}
			state["features"] = map[string]bool{"containerd-snapshotter": true}
			data, err = json.Marshal(state)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(daemon, data, 0o644); err != nil {
				t.Fatal(err)
			}
			switched = true
		}
		if strings.HasPrefix(line, "sudo bodega doctor --configure oci ") {
			out, err := runDoctor(t, "--configure", "oci", "--url", srv.URL, "--allow-plaintext", "--apply")
			if err != nil {
				t.Fatalf("documented doctor command: %v\n%s", err, out)
			}
			configured = true
		}
		if strings.HasPrefix(line, "docker compose pull") {
			if !switched || !configured {
				t.Fatal("fixture did not follow the configure and store-switch steps")
			}
			p := filepath.Join(home, "etc/docker/certs.d/ghcr.io/hosts.toml")
			got, err := os.ReadFile(p)
			want := clientconf.ContainerdHosts("https://bodega.example", "ghcr.io", "https://ghcr.io").Content
			if err != nil || string(got) != want {
				t.Fatalf("at the documented compose pull, ghcr.io has no bodega mirror: hosts.toml=%q, err=%v; run doctor after enabling the containerd store and before pulling", got, err)
			}
			checked = true
			break
		}
	}
	if !checked {
		t.Fatal("no documented compose pull checked")
	}
}

func TestReviewF124ContainerdCustomPathTrapMatchesDoctor(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	stubRuntimes(t, "containerd")
	srv := ociPlanServer(t, "https://bodega.example")
	custom := filepath.Join(home, "etc/containerd/custom-certs.d")
	config := filepath.Join(home, "etc/containerd/config.toml")
	if err := os.MkdirAll(filepath.Dir(config), 0o755); err != nil {
		t.Fatal(err)
	}
	content := "version = 2\n[plugins.\"io.containerd.grpc.v1.cri\".registry]\nconfig_path = " + strconv.Quote(custom) + "\n"
	if err := os.WriteFile(config, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := runDoctor(t, "--configure", "oci", "--url", srv.URL, "--allow-plaintext", "--apply")
	if err != nil {
		t.Fatalf("doctor: %v\n%s", err, out)
	}
	got, err := os.ReadFile(config)
	if err != nil {
		t.Fatal(err)
	}
	registry, err := clientconf.ReadContainerdConfig(got)
	if err != nil {
		t.Fatal(err)
	}
	if registry.ConfigPath != custom {
		t.Fatalf("doctor changed the operator's config_path to %q", registry.ConfigPath)
	}
	_, customErr := os.Stat(filepath.Join(custom, "ghcr.io/hosts.toml"))
	_, defaultErr := os.Stat(filepath.Join(home, "etc/containerd/certs.d/ghcr.io/hosts.toml"))
	doc, err := os.ReadFile(filepath.Join("..", "..", "docs", "clients.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, section, ok := strings.Cut(string(doc), "## containerd\n")
	if !ok {
		t.Fatal("containerd section missing")
	}
	section, _, _ = strings.Cut(section, "\n## podman\n")
	if strings.Contains(section, "hosts files go where it points") && customErr != nil {
		t.Fatalf("page promises files at the preserved config_path, but doctor writes the default: custom hosts.toml=%v; default hosts.toml=%v; document the bypass and the manual remedy", customErr, defaultErr)
	}
}

// writeRuntimePackages records each package in a dpkg database under root as
// installed at its version and owning the binary it names, and creates that
// binary there.
func writeRuntimePackages(t *testing.T, root string, pkgs map[string][2]string) {
	t.Helper()
	var status strings.Builder
	for pkg, v := range pkgs {
		status.WriteString("Package: " + pkg + "\nStatus: install ok installed\nVersion: " + v[0] + "\n\n")
		for p, body := range map[string]string{"var/lib/dpkg/info/" + pkg + ".list": "/.\n/usr/bin\n" + v[1] + "\n", strings.TrimPrefix(v[1], "/"): "#!/bin/sh\n"} {
			p = filepath.Join(root, p)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := os.WriteFile(filepath.Join(root, clientconf.DpkgStatusPath), []byte(status.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

// b216Files is the hosts.toml B200 wrote for registry, and the one this
// item's doctor writes for a client that parses referrers.
func b216Files(t *testing.T, base, registry, upstream string) (b200, granted string) {
	t.Helper()
	f := clientconf.ContainerdHosts(base, registry, upstream)
	sum := sha256.Sum256([]byte(f.Content))
	_, body := clientconf.GrantReferrers(clientconf.PlanRecord{System: manifest.TypeOCI, Path: f.Path(clientconf.OSLinux), SHA256: hex.EncodeToString(sum[:])}, []byte(f.Content))
	if string(body) == f.Content || !strings.Contains(string(body), `"referrers"`) {
		t.Fatalf("GrantReferrers left the file as it was: %q", body)
	}
	return f.Content, string(body)
}

// B216 R3, R5d: the oci-docker and oci-containerd rows warn, naming the
// file, where bodega pulls and resolves without referrers on a client that
// sends referrers requests; the file this item writes is quiet; a client
// whose release refuses the capability is quiet with B200's file; where the
// package database says nothing the row notes that referrers go to the
// registry.
func TestB216DoctorRowsWarnForB200File(t *testing.T) {
	srv := ociPlanServer(t, "https://bodega.internal")
	base := srv.URL
	upstreams := map[string]string{"docker.io": "https://registry-1.docker.io", "ghcr.io": "https://ghcr.io"}
	referrers := map[string][2]string{"docker.io": {"29.1.3-0ubuntu4.1", "/usr/bin/dockerd"}, "containerd": {"2.2.2-0ubuntu1.2", "/usr/bin/containerd"}}
	for _, tc := range []struct {
		name    string
		pkgs    map[string][2]string
		granted bool
		status  string
		warns   bool
		notes   bool
	}{
		{"B200 file on referrers clients", referrers, false, "WARN", true, false},
		{"new file on referrers clients", referrers, true, "OK", false, false},
		{"B200 file on refusing clients", map[string][2]string{"docker-ce": {"5:29.0.4-1~ubuntu.24.04~noble", "/usr/bin/dockerd"}, "containerd.io": {"2.1.5-1~ubuntu.24.04~noble", "/usr/bin/containerd"}}, false, "OK", false, false},
		{"B200 file, no package database", nil, false, "OK", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("HOME", root)
			stubRuntimes(t, "dockerd", "containerd")
			if tc.pkgs != nil {
				writeRuntimePackages(t, root, tc.pkgs)
				doctorPackageRoot = root
			}
			files := map[string]string{
				"etc/docker/daemon.json":     `{"features":{"containerd-snapshotter":true}}`,
				"etc/containerd/config.toml": clientconf.ContainerdConfig(base).Content,
			}
			for reg, upstream := range upstreams {
				b200, granted := b216Files(t, base, reg, upstream)
				if tc.granted {
					b200 = granted
				}
				files["etc/docker/certs.d/"+reg+"/hosts.toml"] = b200
				files["etc/containerd/certs.d/"+reg+"/hosts.toml"] = b200
			}
			for p, body := range files {
				p = filepath.Join(root, p)
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			prevRoot, prevExit := doctorOCIRoot, doctorExit
			doctorOCIRoot, doctorExit = root, func(int) {}
			t.Cleanup(func() { doctorOCIRoot, doctorExit = prevRoot, prevExit })
			out, _ := runDoctor(t, "--url", base, "--allow-plaintext")
			for rt, file := range map[string]string{"oci-docker ": "etc/docker/certs.d/docker.io/hosts.toml", "oci-containerd ": "etc/containerd/certs.d/docker.io/hosts.toml"} {
				row := ""
				for _, line := range strings.Split(out, "\n") {
					if strings.HasPrefix(line, rt) {
						row = line
					}
				}
				warned := strings.Contains(row, "bodega holds pull and resolve but not referrers in ") && strings.Contains(row, filepath.Join(root, file)) &&
					strings.Contains(row, "one request per image goes to the registry") && strings.Contains(row, "bodega doctor --configure oci --apply")
				noted := strings.Contains(row, "doctor cannot tell whether") && strings.Contains(row, "one referrers request per image goes to the registry")
				if !strings.Contains(row, tc.status) || warned != tc.warns || noted != tc.notes {
					t.Errorf("%s row = %q; want %s, warning %v, note %v", rt, row, tc.status, tc.warns, tc.notes)
				}
			}
		})
	}
}

// B216 R4: --configure oci on a host holding B200's files plans the rewrite
// of both as a diff and --apply writes it; a client whose release refuses
// the capability keeps B200's file.
func TestB216ConfigureRewritesB200File(t *testing.T) {
	const base = "http://bodega.internal:8080"
	for _, tc := range []struct {
		name      string
		pkgs      map[string][2]string
		referrers bool
	}{
		{"referrers clients", map[string][2]string{"docker.io": {"29.1.3-0ubuntu4.1", "/usr/bin/dockerd"}, "containerd": {"2.2.2-0ubuntu1.2", "/usr/bin/containerd"}}, true},
		{"refusing clients", map[string][2]string{"docker.io": {"28.2.2-0ubuntu1~24.04.1", "/usr/bin/dockerd"}, "containerd": {"1.7.28-0ubuntu1~24.04.1", "/usr/bin/containerd"}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			stubRuntimes(t, "dockerd", "containerd")
			writeRuntimePackages(t, home, tc.pkgs)
			doctorPackageRoot = home
			srv := ociPlanServer(t, base)
			hosts := []string{"etc/docker/certs.d/docker.io/hosts.toml", "etc/containerd/certs.d/docker.io/hosts.toml"}
			b200, granted := b216Files(t, base, "docker.io", "https://registry-1.docker.io")
			files := map[string]string{"etc/docker/daemon.json": `{"features":{"containerd-snapshotter":true}}`}
			for _, p := range hosts {
				files[p] = b200
			}
			for p, body := range files {
				p = filepath.Join(home, p)
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			out, err := runDoctor(t, "--configure", "oci", "--url", srv.URL, "--allow-plaintext")
			if err != nil {
				t.Fatalf("dry run = %v:\n%s", err, out)
			}
			for _, p := range hosts {
				target := filepath.Join(home, p)
				planned := strings.Contains(out, "-  capabilities = [\"pull\", \"resolve\"]\n+  capabilities = [\"pull\", \"resolve\", \"referrers\"]") && !strings.Contains(out, "unchanged  oci        "+target)
				if planned != tc.referrers {
					t.Errorf("dry run plans %s's rewrite = %v, want %v:\n%s", target, planned, tc.referrers, out)
				}
				if got, _ := os.ReadFile(target); string(got) != b200 {
					t.Errorf("the dry run wrote %s: %q", target, got)
				}
			}
			if out, err = runDoctor(t, "--configure", "oci", "--url", srv.URL, "--allow-plaintext", "--apply"); err != nil {
				t.Fatalf("--apply = %v:\n%s", err, out)
			}
			want := b200
			if tc.referrers {
				want = granted
			}
			for _, p := range hosts {
				if got, _ := os.ReadFile(filepath.Join(home, p)); string(got) != want {
					t.Errorf("%s after --apply = %q, want %q", p, got, want)
				}
			}
			for _, p := range []string{"etc/docker/certs.d/ghcr.io/hosts.toml", "etc/containerd/certs.d/ghcr.io/hosts.toml"} {
				got, _ := os.ReadFile(filepath.Join(home, p))
				if strings.Contains(string(got), `"referrers"`) != tc.referrers || strings.Contains(string(got), "push") {
					t.Errorf("%s after --apply = %q; referrers want %v, never push", p, got, tc.referrers)
				}
			}
			if out, err = runDoctor(t, "--configure", "oci", "--url", srv.URL, "--allow-plaintext", "--apply"); err != nil || !strings.Contains(out, "Nothing to change") {
				t.Errorf("second --apply = %v:\n%s", err, out)
			}
		})
	}
}

func TestB216ReviewWarnsForNonHubReferrers(t *testing.T) {
	for _, known := range []bool{true, false} {
		name := "unknown client"
		if known {
			name = "referrers client"
		}
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("HOME", root)
			stubRuntimes(t, "dockerd", "containerd")
			writeRuntimePackages(t, root, map[string][2]string{
				"docker.io":  {"29.1.3-0ubuntu4.1", "/usr/bin/dockerd"},
				"containerd": {"2.2.2-0ubuntu1.2", "/usr/bin/containerd"},
			})
			if known {
				doctorPackageRoot = root
			}
			srv := ociPlanServer(t, "https://bodega.internal")
			base := srv.URL
			files := map[string]string{
				"etc/docker/daemon.json":     `{"features":{"containerd-snapshotter":true}}`,
				"etc/containerd/config.toml": clientconf.ContainerdConfig(base).Content,
			}
			for reg, upstream := range map[string]string{"docker.io": "https://registry-1.docker.io", "ghcr.io": "https://ghcr.io"} {
				old, current := b216Files(t, base, reg, upstream)
				body := old
				if reg == "docker.io" {
					body = current
				}
				files["etc/docker/certs.d/"+reg+"/hosts.toml"] = body
				files["etc/containerd/certs.d/"+reg+"/hosts.toml"] = body
			}
			for p, body := range files {
				p = filepath.Join(root, p)
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			prevRoot, prevExit := doctorOCIRoot, doctorExit
			doctorOCIRoot, doctorExit = root, func(int) {}
			t.Cleanup(func() { doctorOCIRoot, doctorExit = prevRoot, prevExit })
			out, _ := runDoctor(t, "--url", base, "--allow-plaintext")
			for rt, file := range map[string]string{
				"oci-docker ":     "etc/docker/certs.d/ghcr.io/hosts.toml",
				"oci-containerd ": "etc/containerd/certs.d/ghcr.io/hosts.toml",
			} {
				row := ""
				for _, line := range strings.Split(out, "\n") {
					if strings.HasPrefix(line, rt) {
						row = line
					}
				}
				reported := strings.Contains(row, filepath.Join(root, file))
				if known {
					reported = reported && strings.Contains(row, "WARN") &&
						strings.Contains(row, "one request per image goes to the registry") &&
						strings.Contains(row, "bodega doctor --configure oci --apply")
				} else {
					reported = reported && strings.Contains(row, "doctor cannot tell whether") &&
						strings.Contains(row, "one referrers request per image goes to the registry")
				}
				if !reported {
					t.Errorf("%s must report GHCR's missing referrers after Docker Hub is repaired; got %s", rt, row)
				}
			}
		})
	}
}

func TestB216UsageDocumentsReferrers(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "usage.md"))
	if err != nil {
		t.Fatal(err)
	}
	doc := string(data)
	for _, file := range []string{"/etc/docker/certs.d/<registry>/hosts.toml", "/etc/containerd/certs.d/<registry>/hosts.toml"} {
		row := ""
		for _, line := range strings.Split(doc, "\n") {
			if strings.HasPrefix(line, "|") && strings.Contains(line, file) {
				row = line
				break
			}
		}
		for _, cap := range []string{"pull", "resolve", "referrers"} {
			if !strings.Contains(row, cap) {
				t.Errorf("%s table row omits %s: %s", file, cap, row)
			}
		}
	}
	for _, want := range []string{"29.1.0", "2.2.0", "dpkg", "configured before this change", "bodega doctor --configure oci --apply` once"} {
		if !strings.Contains(doc, want) {
			t.Errorf("usage.md omits %q", want)
		}
	}
}

func TestB216ReviewContainerdOnlyNonHubReferrers(t *testing.T) {
	for _, known := range []bool{true, false} {
		name := "unknown client"
		if known {
			name = "referrers client"
		}
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("HOME", root)
			stubRuntimes(t, "containerd")
			writeRuntimePackages(t, root, map[string][2]string{
				"docker.io":  {"29.1.3-0ubuntu4.1", "/usr/bin/dockerd"},
				"containerd": {"2.2.2-0ubuntu1.2", "/usr/bin/containerd"},
			})
			if known {
				doctorPackageRoot = root
			}
			srv := ociPlanServer(t, "https://bodega.internal")
			base := srv.URL
			files := map[string]string{
				"etc/docker/daemon.json":     `{"features":{"containerd-snapshotter":true}}`,
				"etc/containerd/config.toml": clientconf.ContainerdConfig(base).Content,
			}
			for reg, upstream := range map[string]string{"docker.io": "https://registry-1.docker.io", "ghcr.io": "https://ghcr.io"} {
				old, current := b216Files(t, base, reg, upstream)
				body := old
				if reg == "docker.io" {
					body = current
				}
				files["etc/docker/certs.d/"+reg+"/hosts.toml"] = body
				files["etc/containerd/certs.d/"+reg+"/hosts.toml"] = body
			}
			for p, body := range files {
				p = filepath.Join(root, p)
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			prevRoot, prevExit := doctorOCIRoot, doctorExit
			doctorOCIRoot, doctorExit = root, func(int) {}
			t.Cleanup(func() { doctorOCIRoot, doctorExit = prevRoot, prevExit })
			out, _ := runDoctor(t, "--url", base, "--allow-plaintext")
			for rt, file := range map[string]string{
				"oci-containerd ": "etc/containerd/certs.d/ghcr.io/hosts.toml",
			} {
				row := ""
				for _, line := range strings.Split(out, "\n") {
					if strings.HasPrefix(line, rt) {
						row = line
					}
				}
				reported := strings.Contains(row, filepath.Join(root, file))
				if known {
					reported = reported && strings.Contains(row, "WARN") &&
						strings.Contains(row, "one request per image goes to the registry") &&
						strings.Contains(row, "bodega doctor --configure oci --apply")
				} else {
					reported = reported && strings.Contains(row, "doctor cannot tell whether") &&
						strings.Contains(row, "one referrers request per image goes to the registry")
				}
				if !reported {
					t.Errorf("%s must report GHCR's missing referrers after Docker Hub is repaired; got %s", rt, row)
				}
			}
		})
	}
}

// A Mac with no docker CLI keeps no Docker Desktop record and names the CLI
// it looked for; one with it is told to restart Docker Desktop, not dockerd.
func TestDoctorDarwinDockerDesktopRestartAndAbsence(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	file := clientconf.DockerDesktopDaemon("https://bodega.internal")
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("GET /client/plan", func(w http.ResponseWriter, r *http.Request) {
		sum := sha256.Sum256([]byte(file.Content))
		_ = json.NewEncoder(w).Encode(clientconf.Plan{Records: []clientconf.PlanRecord{
			{System: manifest.TypeOCI, Action: clientconf.PlanInstall, Path: file.Path(clientconf.OSDarwin),
				URL: srv.URL + "/client/oci?os=darwin", SHA256: hex.EncodeToString(sum[:])},
		}})
	})
	mux.HandleFunc("GET /client/oci", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, file.Content)
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	stubRuntimes(t, "dockerd")
	if out, err := runDoctor(t, "--configure", "oci", "--url", srv.URL, "--allow-plaintext"); err == nil || !strings.Contains(err.Error(), "looked for docker)") {
		t.Fatalf("no docker CLI = %v, want the refusal naming docker alone:\n%s", err, out)
	}
	stubRuntimes(t, "docker")
	out, err := runDoctor(t, "--configure", "oci", "--url", srv.URL, "--allow-plaintext", "--apply")
	if err != nil || !strings.Contains(out, "docker desktop restart") || strings.Contains(out, "systemctl") {
		t.Fatalf("--apply = %v, want Docker Desktop's restart and no systemctl:\n%s", err, out)
	}
}

func TestReviewB227DoctorConsumesDarwinDockerPlan(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	stubRuntimes(t, "docker")
	prev := doctorPlanGOOS
	doctorPlanGOOS = clientconf.OSDarwin
	t.Cleanup(func() { doctorPlanGOOS = prev })
	daemon := filepath.Join(home, ".docker", "daemon.json")
	if err := os.MkdirAll(filepath.Dir(daemon), 0o755); err != nil {
		t.Fatal(err)
	}
	original := `{"debug":true}`
	if err := os.WriteFile(daemon, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	file := clientconf.OCI("https://bodega.internal")[0]
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("GET /client/plan", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("os") != clientconf.OSDarwin {
			http.Error(w, "expected os=darwin", http.StatusBadRequest)
			return
		}
		sum := sha256.Sum256([]byte(file.Content))
		_ = json.NewEncoder(w).Encode(clientconf.Plan{Records: []clientconf.PlanRecord{
			{System: manifest.TypeOCI, Action: clientconf.PlanInstall, Path: file.Path(clientconf.OSDarwin),
				URL: srv.URL + "/client/oci?os=darwin", SHA256: hex.EncodeToString(sum[:])},
		}})
	})
	mux.HandleFunc("GET /client/oci", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, file.Content)
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	out, err := runDoctor(t, "--configure", "oci", "--url", srv.URL, "--allow-plaintext")
	if err != nil || !strings.Contains(out, daemon) || !strings.Contains(out, "registry-mirrors") {
		t.Fatalf("doctor --configure oci with Docker Desktop's darwin file = %v:\n%s", err, out)
	}
	if got, err := os.ReadFile(daemon); err != nil || string(got) != original {
		t.Fatalf("dry run changed daemon.json: %s, %v", got, err)
	}
	out, err = runDoctor(t, "--configure", "oci", "--url", srv.URL, "--allow-plaintext", "--apply")
	if err != nil {
		t.Fatalf("--apply = %v:\n%s", err, out)
	}
	got, err := os.ReadFile(daemon)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(got, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["debug"] != true || !strings.Contains(string(got), "https://bodega.internal/") {
		t.Errorf("daemon.json must keep existing settings and add the mirror: %s", got)
	}
}
