package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ravinald/bodega/internal/clientconf"
	"github.com/ravinald/bodega/internal/host"
)

// aptSandboxUser is the account apt's download methods drop to before they
// open a connection (APT::Sandbox::User). A firewall that filters egress by
// uid can let root reach bodega and not this account, and apt then fails or
// falls back to any distro source left enabled.
const aptSandboxUser = "_apt"

// aptSandboxHost is what the apt-sandbox-reach row reads. A struct so a test
// can point it at a fixture root and stand in for the environment, the
// account lookup, the effective uid and the fetch.
type aptSandboxHost struct {
	goos string
	// root prefixes every apt sources and configuration file read.
	root   string
	getenv func(string) string
	euid   func() int
	// lookupUser fails with user.UnknownUserError for an absent account.
	lookupUser func(name string) error
	// fetch GETs req.URL as user, the way apt's configuration says apt does.
	fetch func(req aptFetch, user string) error
}

var aptSandbox = &aptSandboxHost{
	goos:       runtime.GOOS,
	root:       "/",
	getenv:     os.Getenv,
	euid:       os.Geteuid,
	lookupUser: func(name string) error { _, err := user.Lookup(name); return err },
	fetch:      aptSandboxFetch,
}

// aptFetch is the GET the apt-sandbox-reach row makes as root and as
// aptSandboxUser: the URL, and the proxy and CA file apt's configuration
// gives apt for it, read by the root parent so both fetches go the way apt
// would. The child reads it on stdin, not argv, since a proxy can carry a
// password.
type aptFetch struct {
	URL string `json:"url"`
	// Proxy is "" for a direct connection.
	Proxy string `json:"proxy,omitempty"`
	// CAInfo is the file apt verifies the server with in place of the system
	// store, "" for the system store.
	CAInfo string `json:"cainfo,omitempty"`
}

// aptSandboxFetchArg is the only argument of the bodega child that makes one
// aptFetch. main runs it before anything reads a configuration file or a
// home directory, which aptSandboxUser has neither of.
const aptSandboxFetchArg = "__apt-sandbox-fetch"

// aptSandboxFetchTimeout bounds the child's GET under localToolTimeout, so an
// unanswered connect is reported as the child's error, not the bound's.
const aptSandboxFetchTimeout = localToolTimeout - 2*time.Second

// errAptSandboxUnstarted is the child failing to start as the user, which
// says nothing about whether that user reaches bodega.
var errAptSandboxUnstarted = errors.New("could not start bodega")

// aptSandboxFetch runs this binary as the aptSandboxFetchArg child, as as:
// unchanged for root, and otherwise with that user's uid, its gid and no
// other group, the credential apt's DropPrivileges sets before a download.
// So the GET leaves the host as the uid a firewall's owner match sees for
// apt, from a binary bodega shipped, not one found on the host.
func aptSandboxFetch(req aptFetch, as string) error {
	self, err := os.Executable()
	if err != nil {
		return fmt.Errorf("%w: %w", errAptSandboxUnstarted, err)
	}
	body, err := json.Marshal(req)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(backgroundCtx(), localToolTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, self, aptSandboxFetchArg)
	cmd.Stdin = bytes.NewReader(body)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if as != "root" {
		u, err := user.Lookup(as)
		if err != nil {
			return fmt.Errorf("%w as %s: %w", errAptSandboxUnstarted, as, err)
		}
		uid, err := strconv.ParseUint(u.Uid, 10, 32)
		if err != nil {
			return fmt.Errorf("%w as %s: uid %q: %w", errAptSandboxUnstarted, as, u.Uid, err)
		}
		gid, err := strconv.ParseUint(u.Gid, 10, 32)
		if err != nil {
			return fmt.Errorf("%w as %s: gid %q: %w", errAptSandboxUnstarted, as, u.Gid, err)
		}
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: []uint32{uint32(gid)}}}
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("%w %s as %s: %w", errAptSandboxUnstarted, self, as, err)
	}
	err = cmd.Wait()
	switch {
	case err == nil:
		return nil
	case ctx.Err() != nil:
		return fmt.Errorf("no answer within %s", localToolTimeout)
	case strings.TrimSpace(out.String()) != "":
		return errors.New(strings.TrimSpace(out.String()))
	}
	return err
}

// aptSandboxFetchMain is the aptSandboxFetchArg child: it reads an aptFetch
// on stdin, GETs its URL, and exits 0 on a 200, or 1 with the reason on
// stderr.
func aptSandboxFetchMain(stdin io.Reader, stderr io.Writer) int {
	if err := aptSandboxGet(stdin); err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func aptSandboxGet(stdin io.Reader) error {
	var req aptFetch
	if err := json.NewDecoder(stdin).Decode(&req); err != nil {
		return fmt.Errorf("read the fetch on stdin: %w", err)
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	if req.Proxy != "" {
		p, err := url.Parse(req.Proxy)
		if err != nil || p.Host == "" {
			return fmt.Errorf("apt's proxy %q is not a URL with a host", req.Proxy)
		}
		tr.Proxy = http.ProxyURL(p)
	}
	if req.CAInfo != "" {
		pem, err := os.ReadFile(req.CAInfo)
		if err != nil {
			return err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return fmt.Errorf("%s holds no PEM certificate", req.CAInfo)
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	client := &http.Client{Transport: tr, Timeout: aptSandboxFetchTimeout}
	resp, err := client.Get(req.URL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s answered %s", req.URL, resp.Status)
	}
	return nil
}

// aptSandboxRequest is the GET of healthz apt's configuration says apt
// makes: through the proxy apt picks for it, and for https verified with
// the CAInfo apt reads in place of the system store.
func (h *aptSandboxHost) aptSandboxRequest(healthz string) (aptFetch, error) {
	req := aptFetch{URL: healthz}
	conf, err := clientconf.LoadAptConfig(h.root, h.getenv)
	if err != nil {
		return req, fmt.Errorf("apt does not load its configuration (%w)", err)
	}
	u, err := url.Parse(healthz)
	if err != nil {
		return req, err
	}
	if req.Proxy, err = conf.Proxy(u, h.getenv); err != nil {
		return req, err
	}
	if u.Scheme == "https" {
		if _, v := conf.HTTPSOption(u.Hostname(), "cainfo"); v.Value != "" {
			req.CAInfo = filepath.Join(h.root, v.Value)
		}
	}
	return req, nil
}

// healthzURL is bodega's /healthz for a host whose apt reads from bodega,
// and "" for one whose apt does not. With base set, a source must name its
// host and port under {base}/apt; without one, the server is the one
// bodega.sources or bodega.list names, which is how a client configured from its plan
// knows bodega.
func (h *aptSandboxHost) healthzURL(base string) string {
	entries, err := clientconf.LoadAptSources(h.root)
	if err != nil {
		return ""
	}
	if base != "" {
		b, err := url.Parse(base)
		if err != nil || b.Host == "" {
			return ""
		}
		for _, e := range entries {
			for _, uri := range e.URIs {
				if _, ok := aptURIUnder(b, uri); ok {
					return strings.TrimRight(base, "/") + "/healthz"
				}
			}
		}
		return ""
	}
	for _, e := range entries {
		if e.File != filepath.Join(h.root, clientconf.AptSourcesPath) && e.File != filepath.Join(h.root, clientconf.AptSourcesListPath) {
			continue
		}
		for _, uri := range e.URIs {
			u, err := url.Parse(uri)
			if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
				continue
			}
			p := strings.TrimRight(u.Path, "/")
			if i := strings.LastIndex(p+"/", "/apt/"); i >= 0 {
				u.Path, u.RawPath, u.RawQuery, u.Fragment = p[:i]+"/healthz", "", "", ""
				return u.String()
			}
		}
	}
	return ""
}

// finding reports whether the account apt downloads as reaches bodega when
// root does. A host whose apt reads nothing from bodega, and one with no
// sandbox account, get no row at all.
func (h *aptSandboxHost) finding(base string) (host.Finding, bool) {
	f := host.Finding{Check: "apt-sandbox-reach"}
	if h.goos != "linux" {
		return f, false
	}
	healthz := h.healthzURL(base)
	if healthz == "" {
		return f, false
	}
	if err := h.lookupUser(aptSandboxUser); err != nil {
		var unknown user.UnknownUserError
		if errors.As(err, &unknown) {
			return f, false
		}
		f.Status = host.StatusSkip
		f.Detail = "could not look up the " + aptSandboxUser + " user apt downloads as: " + err.Error()
		f.Remediation = "run `getent passwd " + aptSandboxUser + "` to see why the lookup fails, then re-run `bodega doctor`"
		return f, true
	}
	if h.euid() != 0 {
		f.Status = host.StatusSkip
		f.Detail = "apt downloads from bodega as the " + aptSandboxUser + " user, and only root can fetch " + healthz + " as that user, so whether " + aptSandboxUser + " reaches bodega is unchecked"
		f.Remediation = "re-run as root: sudo bodega doctor"
		return f, true
	}
	req, err := h.aptSandboxRequest(healthz)
	if err != nil {
		f.Status = host.StatusSkip
		f.Detail = "doctor cannot tell how apt would fetch " + healthz + " (" + err.Error() + "), so whether the " + aptSandboxUser + " user apt downloads as reaches bodega is unchecked"
		f.Remediation = "run `apt-config dump` to see the configuration apt reads, then re-run `bodega doctor`"
		return f, true
	}
	// When root's fetch fails the row is SKIPPED whatever _apt gets, so
	// fetching as _apt would only add up to its timeout to doctor.
	rootErr := h.fetch(req, "root")
	var sandboxErr error
	if rootErr == nil {
		sandboxErr = h.fetch(req, aptSandboxUser)
	}
	switch {
	case errors.Is(rootErr, errAptSandboxUnstarted), errors.Is(sandboxErr, errAptSandboxUnstarted):
		f.Status = host.StatusSkip
		f.Detail = "doctor could not run itself to fetch " + healthz + ", so whether the " + aptSandboxUser + " user apt downloads as reaches bodega is unchecked: " + errors.Join(rootErr, sandboxErr).Error()
		f.Remediation = "install bodega where the " + aptSandboxUser + " user can execute it, such as /usr/local/bin, then re-run `bodega doctor`"
	case rootErr != nil:
		f.Status = host.StatusSkip
		f.Detail = "root does not reach " + healthz + " either (" + rootErr.Error() + "), so whether the " + aptSandboxUser + " user apt downloads as reaches it apart from root is unchecked"
		f.Remediation = "check that --url (or bodega.sources) names a running bodega server this host can reach, then re-run `bodega doctor`"
	case sandboxErr != nil:
		f.Status = host.StatusFail
		f.Detail = "root reaches " + healthz + " and the " + aptSandboxUser + " user apt downloads as does not (" + sandboxErr.Error() + "), so apt fails to fetch from bodega or falls back to a distro source left enabled"
		f.Remediation = "allow the " + aptSandboxUser + " user egress to bodega wherever egress is filtered by uid (nftables meta skuid, iptables -m owner), as root is allowed"
	default:
		f.Status = host.StatusOK
		f.Detail = "the " + aptSandboxUser + " user apt downloads as reaches " + healthz
	}
	return f, true
}
