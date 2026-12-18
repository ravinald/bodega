package main

import (
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/yuin/goldmark/ast"
)

// The docs link a command, a configuration key or a concept where a page
// refers to it without explaining it: the first mention in each ## section,
// and every mention inside a numbered step. The links are written in the
// Markdown source, so a reader on GitHub at a release tag follows them too.

var linkedPages = []string{
	"README.md",
	"docs/clients.md",
	"docs/runbook.md",
	"docs/quickstart.md",
	"docs/threat-model.md",
	"docs/design.md",
	"docs/slsa.md",
	"docs/sizing.md",
	"docs/quarantine/README.md",
	"docs/usage.md",
}

// linkedKeys maps a configuration key to the usage.md heading that covers it.
// A key with no section of its own (most of them) is left unlinked rather than
// pointed at the whole Configuration page.
var linkedKeys = map[string]string{
	"admin_permit_cidr":  "bodega-acl-admindenyproxies-addremovelist-cidr",
	"deny_list":          "bodega-acl-admindenyproxies-addremovelist-cidr",
	"trusted_proxies":    "a-forwarded-address-needs-trusted_proxies-answered",
	"public_url":         "public_url",
	"oci_local_registry": "oci-push",
	"tls_cert":           "tls",
	"tls_key":            "tls",
	"allow_plaintext":    "serving-without-tls",
}

// linkedConcepts are the nouns usage.md's Concepts section defines. Their first
// mention on a page other than usage.md links to the definition.
var linkedConcepts = []struct {
	anchor string
	re     *regexp.Regexp
}{
	{"token", regexp.MustCompile(`(?i)\btokens?\b`)},
	// "scope" alone is as often "out of scope"; the token sense is plural or qualified.
	{"scope", regexp.MustCompile(`(?i)\b(?:(?:read|write|admin|approve|superadmin|inventory|publish|token) scopes?|scopes)\b`)},
	{"identity-binding", regexp.MustCompile(`(?i)\bidentity bindings?\b`)},
	{"client-plan", regexp.MustCompile(`(?i)\bclient plans?\b`)},
	{"pepper", regexp.MustCompile(`(?i)\bpepper\b`)},
	{"namespace-mode", regexp.MustCompile(`(?i)\bnamespace modes?\b`)},
}

type usageIndex struct {
	commands map[string]string // "bodega token generate" > heading id
	section  map[string]string // heading id > the ## heading it sits under
}

var commandWord = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)

// commandNames reads the commands a usage.md heading documents, such as
// "bodega pkg list TYPE / bodega pkg show TYPE NAME": each name runs from
// "bodega" to the first placeholder, flag or alternative.
func commandNames(heading string) []string {
	var names []string
	for _, part := range regexp.MustCompile(`\s*[/,]\s+`).Split(heading, -1) {
		f := strings.Fields(part)
		if len(f) < 2 || f[0] != "bodega" {
			continue
		}
		name := "bodega"
		for _, w := range f[1:] {
			if !commandWord.MatchString(w) {
				break
			}
			name += " " + w
		}
		if name != "bodega" {
			names = append(names, name)
		}
	}
	return names
}

func readRepo(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(path.Join("..", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func loadUsageIndex(t testing.TB) usageIndex {
	t.Helper()
	src := readRepo(t, "docs/usage.md")
	idx := usageIndex{commands: map[string]string{}, section: map[string]string{}}
	section := ""
	_ = ast.Walk(parse(src), func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		h, ok := n.(*ast.Heading)
		if !ok || !entering {
			return ast.WalkContinue, nil
		}
		text := string(h.Text(src)) //nolint:staticcheck // the heading's plain text is what names the command
		if h.Level == 2 {
			section = text
		}
		idx.section[headingID(h)] = section
		if h.Level == 3 && section == "Commands" {
			for _, name := range commandNames(text) {
				idx.commands[name] = headingID(h)
			}
		}
		return ast.WalkContinue, nil
	})
	return idx
}

// commandFor resolves an inline mention such as `bodega acl admin add 10.0.0.5/32`
// to the longest documented command it starts with.
func (u usageIndex) commandFor(code string) string {
	f := strings.Fields(strings.TrimPrefix(code, "sudo "))
	if len(f) < 2 || f[0] != "bodega" {
		return ""
	}
	best := ""
	name := "bodega"
	for _, w := range f[1:] {
		name += " " + w
		if id, ok := u.commands[name]; ok {
			best = id
		}
	}
	return best
}

type mention struct {
	kind    string // command, key or concept
	label   string
	anchor  string // fragment in usage.md
	section string // the ## heading the mention sits under, "" before the first
	start   int    // byte range of the mention in the source, backticks included
	stop    int
	line    int
	linked  bool
	inStep  bool
}

func ancestors(n ast.Node) (linked, heading, step, code bool) {
	for p := n.Parent(); p != nil; p = p.Parent() {
		switch p := p.(type) {
		case *ast.Link, *ast.AutoLink:
			linked = true
		case *ast.Heading:
			heading = true
		case *ast.CodeSpan:
			code = true
		case *ast.ListItem:
			if l, ok := p.Parent().(*ast.List); ok && l.IsOrdered() {
				step = true
			}
		}
	}
	return
}

func spanRange(n ast.Node, src []byte) (int, int, string) {
	start, stop := -1, -1
	var b strings.Builder
	for c := n.FirstChild(); c != nil; c = c.NextSibling() {
		if txt, ok := c.(*ast.Text); ok {
			if start < 0 {
				start = txt.Segment.Start
			}
			stop = txt.Segment.Stop
			b.Write(txt.Segment.Value(src))
		}
	}
	if start < 0 {
		return -1, -1, ""
	}
	for start > 0 && src[start-1] == '`' {
		start--
	}
	for stop < len(src) && src[stop] == '`' {
		stop++
	}
	return start, stop, b.String()
}

// pageMentions lists every command, key and concept mention a page makes in
// prose, tables and lists. Code blocks are not inline nodes, so they never
// appear here.
func pageMentions(t testing.TB, name string, idx usageIndex) []mention {
	t.Helper()
	src := readRepo(t, name)
	var out []mention
	section := ""
	lineOf := func(off int) int { return strings.Count(string(src[:off]), "\n") + 1 }
	conceptSeen := map[string]bool{}
	_ = ast.Walk(parse(src), func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		switch n := n.(type) {
		case *ast.Heading:
			if n.Level == 2 {
				section = string(n.Text(src)) //nolint:staticcheck // plain text names the section
			}
		case *ast.CodeSpan:
			linked, heading, step, _ := ancestors(n)
			if heading {
				return ast.WalkSkipChildren, nil
			}
			start, stop, code := spanRange(n, src)
			if start < 0 {
				return ast.WalkSkipChildren, nil
			}
			m := mention{label: code, section: section, start: start, stop: stop, line: lineOf(start), linked: linked, inStep: step}
			if id := idx.commandFor(code); id != "" {
				m.kind, m.anchor = "command", id
			} else if id, ok := linkedKeys[code]; ok {
				m.kind, m.anchor = "key", id
			} else {
				return ast.WalkSkipChildren, nil
			}
			out = append(out, m)
			return ast.WalkSkipChildren, nil
		case *ast.Text:
			if name == "docs/usage.md" {
				return ast.WalkContinue, nil
			}
			linked, heading, _, code := ancestors(n)
			if heading || code {
				return ast.WalkContinue, nil
			}
			seg := n.Segment.Value(src)
			for _, c := range linkedConcepts {
				if conceptSeen[c.anchor] {
					continue
				}
				if loc := c.re.FindIndex(seg); loc != nil {
					conceptSeen[c.anchor] = true
					start := n.Segment.Start + loc[0]
					out = append(out, mention{
						kind: "concept", label: string(seg[loc[0]:loc[1]]), anchor: c.anchor, section: section,
						start: start, stop: n.Segment.Start + loc[1], line: lineOf(start), linked: linked,
					})
				}
			}
		}
		return ast.WalkContinue, nil
	})
	sort.SliceStable(out, func(i, j int) bool { return out[i].start < out[j].start })
	return out
}

// unlinked returns the mentions the linking rule says should be links and are not.
func unlinked(name string, ms []mention, idx usageIndex) []mention {
	var bad []mention
	first := map[string]bool{}
	for _, m := range ms {
		if name == "docs/usage.md" && idx.section[m.anchor] == m.section {
			continue // the section that documents it
		}
		key := m.section + "\x00" + m.anchor
		if m.kind == "concept" {
			key = m.anchor
		}
		isFirst := !first[key]
		first[key] = true
		if m.linked {
			continue
		}
		if isFirst || (m.inStep && m.kind != "concept") {
			bad = append(bad, m)
		}
	}
	return bad
}

// usageLink is the relative link from a page to a usage.md fragment.
func usageLink(page, anchor string) string {
	if page == "docs/usage.md" {
		return "#" + anchor
	}
	rel := strings.Repeat("../", strings.Count(page, "/")) + "docs/usage.md"
	if strings.HasPrefix(page, "docs/") {
		rel = strings.Repeat("../", strings.Count(page, "/")-1) + "usage.md"
	}
	return rel + "#" + anchor
}

func TestDocsLinkFirstMentions(t *testing.T) {
	idx := loadUsageIndex(t)
	if len(idx.commands) < 70 {
		t.Fatalf("read %d commands from usage.md's Commands section, want every ### `bodega ...` heading", len(idx.commands))
	}
	for _, id := range linkedKeys {
		if _, ok := idx.section[id]; !ok {
			t.Errorf("linkedKeys names #%s, which is no usage.md heading", id)
		}
	}
	for _, c := range linkedConcepts {
		if idx.section[c.anchor] != "Concepts" {
			t.Errorf("concept #%s is not a heading under usage.md's Concepts section", c.anchor)
		}
	}
	for _, name := range linkedPages {
		for _, m := range unlinked(name, pageMentions(t, name, idx), idx) {
			why := "first mention in its section"
			if m.inStep {
				why = "mention inside a numbered step"
			}
			t.Errorf("%s:%d: %s %q is the %s and is not linked; link it to %s", name, m.line, m.kind, m.label, why, usageLink(name, m.anchor))
		}
	}
}

// The README's command table names each command bare, as `acl`, so the general
// rule cannot resolve it; each row links the command's section.
func TestReadmeCommandTableLinksEachCommand(t *testing.T) {
	idx := loadUsageIndex(t)
	src := string(readRepo(t, "README.md"))
	i := strings.Index(src, "\n## Commands\n")
	if i < 0 {
		t.Fatal("README.md has no Commands section")
	}
	table := src[i:]
	if j := strings.Index(table[1:], "\n## "); j >= 0 {
		table = table[:j+1]
	}
	row := regexp.MustCompile("(?m)^\\| (\\S.*?) +\\|")
	rows := 0
	for _, m := range row.FindAllStringSubmatch(table, -1) {
		cell := m[1]
		if cell == "Command" || strings.HasPrefix(cell, "---") {
			continue
		}
		rows++
		link := regexp.MustCompile("^\\[`([a-z]+)`\\]\\(docs/usage\\.md#([^)]+)\\)$").FindStringSubmatch(cell)
		if link == nil {
			t.Errorf("README command row %q is not a link to its usage.md section", cell)
			continue
		}
		if idx.section[link[2]] != "Commands" {
			t.Errorf("README row %s links #%s, which is no command section", link[1], link[2])
		}
		if !strings.HasPrefix(link[2], "bodega-"+link[1]+"-") && link[2] != "bodega-"+link[1] {
			t.Errorf("README row %s links #%s, another command's section", link[1], link[2])
		}
	}
	if rows < 25 {
		t.Errorf("read %d rows from the README command table, want every command", rows)
	}
}

// mdSection returns a heading's body, up to the next heading of its level or above.
func mdSection(t *testing.T, doc, heading string) string {
	t.Helper()
	i := strings.Index(doc, "\n"+heading+"\n")
	if i < 0 {
		t.Fatalf("no %q heading", heading)
	}
	rest := doc[i+1+len(heading):]
	level := heading[:strings.IndexByte(heading, ' ')]
	re := regexp.MustCompile(`(?m)^#{1,` + strconv.Itoa(len(level)) + `} `)
	inFence := false
	off := 0
	for _, line := range strings.SplitAfter(rest, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			inFence = !inFence
		}
		if !inFence && re.MatchString(line) {
			return rest[:off]
		}
		off += len(line)
	}
	return rest
}

var mdLink = regexp.MustCompile(`\[([^\]]+)\]\(([^)\s]+)\)`)

// wantLink fails unless body links text (a substring of the link text) to dest.
func wantLink(t *testing.T, where, body, text, dest string) {
	t.Helper()
	for _, m := range mdLink.FindAllStringSubmatch(body, -1) {
		if strings.Contains(m[1], text) && m[2] == dest {
			return
		}
	}
	t.Errorf("%s does not link %q to %s", where, text, dest)
}

const (
	aclAnchor      = "bodega-acl-admindenyproxies-addremovelist-cidr"
	identityAnchor = "bodega-identity-bindunbindlist"
	generateAnchor = "bodega-token-generate-label-expiry-durationdatenever-comment---scope-scope"
	doctorAnchor   = "bodega-doctor---write-credentials---token-token---url-url---configure-systems---apply---suite-codename---abi-abi---release-n---archive-archive---ca-file-pem---quiet-ubuntu-pro---quiet-os-callers---composer-lock-path---restore-ubuntu-pro---restore-os-callers---restore-apt-sources---ntp-server-host---write-apt-sources---write-pkg-repo---allow-plaintext"
	proxiesAnchor  = "a-forwarded-address-needs-trusted_proxies-answered"
)

func TestRunbookLinksPrivateCAAndRunnerAddress(t *testing.T) {
	doc := string(readRepo(t, "docs/runbook.md"))
	for _, line := range strings.Split(doc, "\n") {
		if strings.Contains(line, "](clients.md)") && strings.Contains(line, "private-CA") {
			t.Errorf("runbook sends private-CA support to the client guide, which does not cover it: %q", line)
		}
		if strings.Contains(line, "allow the runner's address in `admin_permit_cidr`") {
			t.Errorf("runbook still tells the reader to edit admin_permit_cidr, which is inert after first start: %q", line)
		}
	}
	wantLink(t, "runbook", doc, "TLS", "usage.md#tls")
	wantLink(t, "runbook", doc, "`bodega acl admin add`", "usage.md#"+aclAnchor)
	wantLink(t, "runbook", doc, "write scope", "usage.md#who-can-publish")
}

func TestClientsPrerequisitesSpellOutTheTokenRoute(t *testing.T) {
	clients := string(readRepo(t, "docs/clients.md"))
	pre := mdSection(t, clients, "## Prerequisites")
	if strings.Index(clients, "\n## Prerequisites\n") > strings.Index(clients, "\n## apt\n") {
		t.Error("the prerequisites come after the first client's steps")
	}
	if strings.Contains(clients, "Bind its address or token on the server first") {
		t.Error("the old one-line binding instruction is still on the page")
	}
	wantLink(t, "clients prerequisites", pre, "`bodega identity bind cidr", "usage.md#"+identityAnchor)
	wantLink(t, "clients prerequisites", pre, "`trusted_proxies`", "usage.md#"+proxiesAnchor)
	wantLink(t, "clients prerequisites", pre, "Naming the host in the audit trail", "usage.md#naming-the-host-in-the-audit-trail")
	steps := []struct{ text, dest string }{
		{"`bodega token generate`", "usage.md#" + generateAnchor},
		{"`bodega identity bind token`", "usage.md#" + identityAnchor},
		{"`bodega doctor --write-credentials`", "usage.md#" + doctorAnchor},
	}
	last := -1
	for i, s := range steps {
		wantLink(t, "clients prerequisites", pre, s.text, s.dest)
		at := strings.Index(pre, strconv.Itoa(i+1)+". ")
		if at < 0 || !strings.Contains(pre[at:], s.text) || at < last {
			t.Errorf("token step %d is not a numbered step naming %s in order", i+1, s.text)
		}
		last = at
	}
	if !strings.Contains(pre, "`BODEGA_TOKEN`") {
		t.Error("the prerequisites do not say the setup script reads BODEGA_TOKEN")
	}

	quick := mdSection(t, string(readRepo(t, "docs/quickstart.md")), "### Configure a client with the setup script")
	for _, s := range append(steps, struct{ text, dest string }{"`trusted_proxies`", "usage.md#" + proxiesAnchor}) {
		wantLink(t, "quickstart setup-script section", quick, s.text, s.dest)
	}
	wantLink(t, "quickstart setup-script section", quick, "Naming the host in the audit trail", "usage.md#naming-the-host-in-the-audit-trail")
	if !strings.Contains(quick, "`BODEGA_TOKEN`") {
		t.Error("the quickstart's binding list does not name BODEGA_TOKEN")
	}
}

func TestClientsTokenLinesNameTheirToken(t *testing.T) {
	npm := mdSection(t, string(readRepo(t, "docs/clients.md")), "## npm")
	var adds, publish string
	for _, line := range strings.Split(npm, "\n") {
		if strings.Contains(line, ":_authToken=` line") {
			adds = line
		}
		if strings.HasPrefix(line, "doctor never writes") || strings.HasPrefix(line, "The line `--write-credentials` adds") {
			publish += line + "\n"
		}
	}
	if !strings.Contains(adds, "read credential") {
		t.Errorf("the line about what --write-credentials adds does not say it is the read credential: %q", adds)
	}
	if !strings.Contains(publish, "publish token") || !strings.Contains(publish, "read credential") || !strings.Contains(publish, "`write`") {
		t.Errorf("the publishing line does not separate the publish token doctor never writes from the read credential it does: %q", publish)
	}
}

func TestUsageConceptsDefineEachNoun(t *testing.T) {
	usage := string(readRepo(t, "docs/usage.md"))
	at, cmds := strings.Index(usage, "\n## Concepts\n"), strings.Index(usage, "\n## Commands\n")
	if at < 0 || at > cmds {
		t.Fatal("usage.md has no ## Concepts section ahead of ## Commands")
	}
	if !strings.Contains(mdSection(t, usage, "## Table of Contents"), "- [Concepts](#concepts)") {
		t.Error("the table of contents does not list Concepts")
	}
	listed := false
	for _, c := range contents {
		listed = listed || (c.src == "docs/usage.md" && c.section == "Concepts")
	}
	if !listed {
		t.Error("the site's contents do not list the Concepts page, so no link to it resolves")
	}
	concepts := mdSection(t, usage, "## Concepts")
	for _, h := range []string{"Token", "Scope", "Identity binding", "Client plan", "Pepper", "`public_url`", "Namespace mode"} {
		body := mdSection(t, concepts, "### "+h)
		sentences := 0
		for _, line := range strings.Split(strings.TrimSpace(body), "\n") {
			if strings.TrimSpace(line) != "" {
				sentences++
			}
		}
		if sentences < 2 || sentences > 4 {
			t.Errorf("### %s has %d sentences, want 2 to 4", h, sentences)
		}
		if !regexp.MustCompile(`\]\(#[a-z]`).MatchString(body) {
			t.Errorf("### %s links no section that covers it in full", h)
		}
	}
	modes := mdSection(t, concepts, "### Namespace mode")
	for _, m := range []string{"`open`", "`catalog`", "`listed`"} {
		if !strings.Contains(modes, m) {
			t.Errorf("### Namespace mode does not define %s", m)
		}
	}
}

func TestRolloutStepsLinkPolicyCommands(t *testing.T) {
	idx := loadUsageIndex(t)
	src := string(readRepo(t, "docs/usage.md"))
	start := strings.Index(src, "\n### Rolling out enforcement\n")
	end := start + len(mdSection(t, src, "### Rolling out enforcement"))
	policy := 0
	for _, m := range pageMentions(t, "docs/usage.md", idx) {
		if m.start < start || m.start > end || !m.inStep || !strings.HasPrefix(m.label, "bodega policy") {
			continue
		}
		policy++
		if !m.linked {
			t.Errorf("usage.md:%d: step mention %q is not linked to its command section", m.line, m.label)
		}
	}
	if policy < 5 {
		t.Errorf("found %d bodega policy mentions in the rollout steps, want every one", policy)
	}
	body := src[start:end]
	step3 := body[strings.Index(body, "3. **Import a baseline.**"):strings.Index(body, "4. **")]
	if !strings.Contains(step3, "installed.txt") || !strings.Contains(step3, "npm ls --global --json --depth=0") {
		t.Error("step 3 does not say how to produce installed.txt")
	}
	wantLink(t, "rollout step 3", step3, "capture table", "#bodega-pkg-convert-type-file-")
}

func TestQuickstartPersistentServiceStepsLink(t *testing.T) {
	steps := mdSection(t, string(readRepo(t, "docs/quickstart.md")), "## Move to a persistent service")
	wantLink(t, "quickstart persistent-service steps", steps, "CA bundle", "usage.md#tls")
	wantLink(t, "quickstart persistent-service steps", steps, "repository signing", "usage.md#signing-the-apt-repository")
	wantLink(t, "quickstart persistent-service steps", steps, "`bodega doctor`", "usage.md#"+doctorAnchor)
	wantLink(t, "quickstart persistent-service steps", steps, "write scope and permitted source address", "usage.md#who-can-publish")
	wantLink(t, "quickstart persistent-service steps", steps, "`oci_local_registry`", "usage.md#oci-push")
}

// A link to a missing page or fragment fails the build's own check.
func TestDocLinksResolveOnTheSite(t *testing.T) {
	out := buildSite(t)
	page := readPage(t, out, "docs/usage/concepts.html")
	if !strings.Contains(page, `id="identity-binding"`) {
		t.Error("the Concepts page has no identity-binding heading")
	}
	clients := readPage(t, out, "docs/clients.html")
	if !strings.Contains(clients, `href="/docs/usage/concepts.html#identity-binding"`) {
		t.Error("the client guide's identity binding link does not reach the Concepts page")
	}
}
