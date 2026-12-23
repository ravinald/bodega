package main

import (
	goast "go/ast"
	"go/parser"
	"go/token"
	"os"
	"path"
	"path/filepath"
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
	"docs/limits.md",
	"docs/quarantine/README.md",
	"docs/usage.md",
}

// keyAnchors maps a configuration key to the usage.md heading that explains
// it. Every other key in the config file links to the Configuration section,
// or to any heading under it, which lists them all.
var keyAnchors = map[string]string{
	"admin_permit_cidr":  "bodega-acl",
	"deny_list":          "bodega-acl",
	"trusted_proxies":    "a-forwarded-address-needs-trusted_proxies-answered",
	"public_url":         "public_url",
	"oci_local_registry": "oci-push",
	"tls_cert":           "tls",
	"tls_key":            "tls",
	"allow_plaintext":    "serving-without-tls",
}

const configAnchor = "configuration"

// configKeys reads the keys of bodega's config file from the json tags of the
// Config struct, so a key added there is held to the linking rule without a
// list here to update. Every key is read, underscored or not; namesConfigKey
// decides whether a plain-word key such as `token` is the key where it appears.
func configKeys(t testing.TB) map[string]string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path.Join("..", "internal/config/config.go"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]string{}
	tag := regexp.MustCompile(`json:"([a-z0-9_]+)`)
	goast.Inspect(f, func(n goast.Node) bool {
		ts, ok := n.(*goast.TypeSpec)
		if !ok || ts.Name.Name != "Config" {
			return true
		}
		for _, field := range ts.Type.(*goast.StructType).Fields.List {
			if field.Tag == nil {
				continue
			}
			if m := tag.FindStringSubmatch(field.Tag.Value); m != nil {
				keys[m[1]] = configAnchor
			}
		}
		return false
	})
	for k, id := range keyAnchors {
		keys[k] = id
	}
	return keys
}

// linkedConcepts are the nouns usage.md's Concepts section defines. On a page
// other than usage.md they follow the same rule as a command: the first mention
// in each section and every mention in a step link to the definition. A match
// whose first group is set names someone else's thing of the same name, such as
// a GitHub token, and is not the concept.
var linkedConcepts = []struct {
	anchor string
	re     *regexp.Regexp
}{
	{"token", regexp.MustCompile(`(?i)\b(?:(github|oidc|id|access|refresh|account's api|stolen api) )?tokens?\b`)},
	// "scope" alone is as often "out of scope" or an npm scope; after those
	// words it is not the token's.
	{"scope", regexp.MustCompile(`(?i)\b(?:(?:read|write|admin|approve|superadmin|inventory|publish|token) scopes?|scopes|(out of |of |that |the |shipped |npm )?scope)\b`)},
	{"identity-binding", regexp.MustCompile(`(?i)\bidentity bindings?\b`)},
	// "plan" alone is also a verb ("plan around refused packages"); the noun takes an article.
	{"client-plan", regexp.MustCompile(`(?i)\b(?:client|the|a|its|that|this|each) plans?\b`)},
	{"pepper", regexp.MustCompile(`(?i)\bpepper\b`)},
	{"namespace-mode", regexp.MustCompile(`(?i)\bnamespace modes?\b`)},
}

type usageIndex struct {
	commands map[string]string // "bodega token generate" > heading id
	section  map[string]string // heading id > the ## heading it sits under
	keys     map[string]string // "storage_path" > heading id
	body     map[string]string // heading id > its text, up to the next heading
	defines  map[string]bool   // ## heading + key > a table row there defines the key
	within   map[string]string // heading id under Commands > the command heading it sits in
}

var (
	commandWord  = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	commandAlts  = regexp.MustCompile(`^<([a-z][a-z0-9-]*(?:\|[a-z][a-z0-9-]*)+)>$`)
	headingParts = regexp.MustCompile(`\s*[/,]\s+`)
)

// commandNames reads the commands a usage.md heading documents, such as
// "bodega pkg list TYPE / bodega pkg show TYPE NAME": each name runs from
// "bodega" to the first placeholder or flag. A list of alternatives such as
// "<sync|set|list>" names one subcommand each, so "bodega policy osv set" and
// "bodega policy osv sync" are two commands sharing one heading.
func commandNames(heading string) []string {
	var names []string
	for _, part := range headingParts.Split(heading, -1) {
		f := strings.Fields(part)
		if len(f) < 2 || f[0] != "bodega" {
			continue
		}
		stems := []string{"bodega"}
		for _, w := range f[1:] {
			var words []string
			if commandWord.MatchString(w) {
				words = []string{w}
			} else if m := commandAlts.FindStringSubmatch(w); m != nil {
				words = strings.Split(m[1], "|")
				for _, stem := range stems {
					if stem != "bodega" {
						names = append(names, stem)
					}
				}
			} else {
				break
			}
			var next []string
			for _, stem := range stems {
				for _, w := range words {
					next = append(next, stem+" "+w)
				}
			}
			stems = next
		}
		for _, stem := range stems {
			if stem != "bodega" {
				names = append(names, stem)
			}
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
	idx := usageIndex{commands: map[string]string{}, section: map[string]string{}, keys: configKeys(t), body: map[string]string{}, within: map[string]string{}}
	section, command := "", ""
	prev, prevAt := "", 0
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
		if h.Lines().Len() > 0 {
			at := h.Lines().At(0).Start
			idx.body[prev] = string(src[prevAt:at])
			prev, prevAt = headingID(h), at
		}
		if h.Level <= 3 {
			command = ""
		}
		if h.Level == 3 && section == "Commands" {
			command = headingID(h)
		}
		if command != "" {
			idx.within[headingID(h)] = command
		}
		if h.Level == 3 && section == "Commands" {
			for _, line := range append([]string{text}, synopsis(h, src)...) {
				for _, name := range commandNames(line) {
					idx.commands[name] = headingID(h)
				}
			}
		}
		return ast.WalkContinue, nil
	})
	idx.body[prev] = string(src[prevAt:])
	idx.defines = keyDefinitions(string(src))
	return idx
}

// synopsis returns the lines of the fenced block directly under a command
// heading. The heading names the command alone, so the subcommands a list of
// alternatives such as "<sync|set|list>" spells are read from here.
func synopsis(h *ast.Heading, src []byte) []string {
	block, ok := h.NextSibling().(*ast.FencedCodeBlock)
	if !ok {
		return nil
	}
	var lines []string
	for i := 0; i < block.Lines().Len(); i++ {
		seg := block.Lines().At(i)
		lines = append(lines, strings.TrimRight(string(seg.Value(src)), "\n"))
	}
	return lines
}

var keyRow = regexp.MustCompile("^\\|\\s*`([a-z0-9_]+)`\\s*\\|")

var keyHeader = regexp.MustCompile(`^\|\s*Key\s*\|`)

// keyDefinitions finds the usage.md sections with a table whose rows open on a
// key, such as the Upstream hosts table: that section explains the key, so its
// mentions there need no link elsewhere, and the row itself stays a bare key.
// A plain-word row defines the key only in a table headed Key: the identity
// kinds table opens a row on `token` too, and that row is a binding kind, not
// the client credential setting.
func keyDefinitions(src string) map[string]bool {
	defines := map[string]bool{}
	section, header, fence := "", "", false
	for _, line := range strings.Split(src, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			fence = !fence
		}
		if fence {
			continue
		}
		if strings.HasPrefix(line, "## ") {
			section = strings.TrimPrefix(line, "## ")
		}
		if !strings.HasPrefix(line, "|") {
			header = ""
			continue
		}
		if header == "" {
			header = line
		}
		if m := keyRow.FindStringSubmatch(line); m != nil && (strings.Contains(m[1], "_") || keyHeader.MatchString(header)) {
			defines[section+"\x00"+m[1]] = true
		}
	}
	return defines
}

// commandFor resolves an inline mention such as `bodega acl admin add 10.0.0.5/32`
// to the longest documented command it starts with, and that command's heading.
// Several commands share one heading, so the name, not the heading, is what a
// first mention is counted by.
func (u usageIndex) commandFor(code string) (string, string) {
	f := strings.Fields(strings.TrimPrefix(code, "sudo "))
	if len(f) < 2 || f[0] != "bodega" {
		return "", ""
	}
	best, bestID := "", ""
	name := "bodega"
	for _, w := range f[1:] {
		name += " " + w
		if id, ok := u.commands[name]; ok {
			best, bestID = name, id
		}
	}
	return best, bestID
}

type mention struct {
	kind    string // command, key or concept
	name    string // the command, key or concept named, whatever the label adds
	label   string
	anchor  string // fragment in usage.md
	dest    string // where the enclosing link points, "" when there is none
	section string // the ## heading the mention sits under, "" before the first
	start   int    // byte range of the mention in the source, backticks included
	stop    int
	line    int
	linked  bool
	inStep  bool
}

func ancestors(n ast.Node, src []byte) (linked bool, dest string, heading, step, code bool) {
	for p := n.Parent(); p != nil; p = p.Parent() {
		switch p := p.(type) {
		case *ast.Link:
			linked, dest = true, string(p.Destination)
		case *ast.AutoLink:
			linked, dest = true, string(p.URL(src))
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

var (
	keyFollows  = regexp.MustCompile(`^\s+(?:keys?|config)\b`)
	saysConfig  = regexp.MustCompile(`(?i)\bconfig`)
	saysBackend = regexp.MustCompile(`(?i)\bbackends?\b`)
	saysDriver  = regexp.MustCompile(`(?i)\b(?:s3|gcs)\b`)
	inlineCode  = regexp.MustCompile("`([^`]+)`")
)

// namesConfigKey reports whether the code span at src[start:stop] names the
// config key it spells. An underscored name is nothing else. A plain word such
// as `token`, `checksums` or `endpoint` is also a JSON field, a plan field, a
// table or a command, so it is the key only where its context says so: under
// the Configuration heading, followed by "key" or "config", on a line (a table
// row with its header) that says config or names an s3 or gcs backend, whose
// keys are config keys, or listed beside an underscored key. "Backend" alone is
// not enough: design.md names the checksums table beside per-backend storage.
// Published pages keep one sentence per line, so the line is the sentence.
func namesConfigKey(src []byte, start, stop int, section string, keys map[string]string) bool {
	code := strings.Trim(string(src[start:stop]), "`")
	if strings.Contains(code, "_") || section == "Configuration" {
		return true
	}
	if keyFollows.Match(src[stop:]) {
		return true
	}
	lines := strings.Split(string(src), "\n")
	at := strings.Count(string(src[:start]), "\n")
	ctx := lines[at]
	if strings.HasPrefix(ctx, "|") {
		head := at
		for head > 0 && strings.HasPrefix(lines[head-1], "|") {
			head--
		}
		ctx = lines[head] + "\n" + ctx
	}
	if saysConfig.MatchString(ctx) || saysBackend.MatchString(ctx) && saysDriver.MatchString(ctx) {
		return true
	}
	for _, m := range inlineCode.FindAllStringSubmatch(ctx, -1) {
		if _, ok := keys[m[1]]; ok && strings.Contains(m[1], "_") {
			return true
		}
	}
	return false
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
			linked, dest, heading, step, _ := ancestors(n, src)
			if heading {
				return ast.WalkSkipChildren, nil
			}
			start, stop, code := spanRange(n, src)
			if start < 0 {
				return ast.WalkSkipChildren, nil
			}
			m := mention{label: code, section: section, start: start, stop: stop, line: lineOf(start), linked: linked, dest: dest, inStep: step}
			if cmd, id := idx.commandFor(code); id != "" {
				m.kind, m.name, m.anchor = "command", cmd, id
			} else if id, ok := idx.keys[code]; ok && namesConfigKey(src, start, stop, section, idx.keys) {
				m.kind, m.name, m.anchor = "key", code, id
			} else {
				return ast.WalkSkipChildren, nil
			}
			out = append(out, m)
			return ast.WalkSkipChildren, nil
		case *ast.Text:
			if name == "docs/usage.md" {
				return ast.WalkContinue, nil
			}
			linked, dest, heading, step, code := ancestors(n, src)
			if heading || code {
				return ast.WalkContinue, nil
			}
			seg := n.Segment.Value(src)
			for _, c := range linkedConcepts {
				for _, loc := range c.re.FindAllSubmatchIndex(seg, -1) {
					if len(loc) > 2 && loc[2] >= 0 {
						continue
					}
					start := n.Segment.Start + loc[0]
					out = append(out, mention{
						kind: "concept", name: c.anchor, label: string(seg[loc[0]:loc[1]]), anchor: c.anchor, section: section,
						start: start, stop: n.Segment.Start + loc[1], line: lineOf(start), linked: linked, dest: dest, inStep: step,
					})
				}
			}
		}
		return ast.WalkContinue, nil
	})
	sort.SliceStable(out, func(i, j int) bool { return out[i].start < out[j].start })
	return out
}

// unlinked returns the mentions the linking rule says should be links and are
// not, or are links to somewhere other than the usage.md section covering them.
func unlinked(name string, ms []mention, idx usageIndex) []mention {
	var bad []mention
	first := map[string]bool{}
	for _, m := range ms {
		if name == "docs/usage.md" && (idx.section[m.anchor] == m.section || m.kind == "key" && idx.defines[m.section+"\x00"+m.name]) {
			continue // the section that documents it
		}
		key := m.section + "\x00" + m.kind + "\x00" + m.name
		isFirst := !first[key]
		first[key] = true
		if (isFirst || m.inStep) && !reaches(name, m, idx) {
			bad = append(bad, m)
		}
	}
	return bad
}

// reaches reports whether a mention's link lands on the section covering it.
func reaches(page string, m mention, idx usageIndex) bool {
	if !m.linked {
		return false
	}
	file, frag, ok := strings.Cut(m.dest, "#")
	if !ok {
		return false
	}
	if m.kind == "concept" && file == "" && page != "docs/usage.md" {
		return true // a section of this page discusses it
	}
	if page == "docs/usage.md" {
		if file != "" {
			return false
		}
	} else if path.Base(file) != "usage.md" {
		return false
	}
	if frag == m.anchor {
		return true
	}
	switch m.kind {
	case "key":
		// The Configuration section lists every key; a heading that names the
		// key explains it more closely than the list does.
		return idx.section[frag] == "Configuration" || strings.Contains(idx.body[frag], "`"+m.name+"`")
	case "concept":
		for _, alt := range conceptAlternates[m.name] {
			if frag == alt {
				return true
			}
		}
	}
	return false
}

// conceptAlternates are sections that explain one sense of a concept in full,
// so a mention in that sense may link there instead of to the definition.
var conceptAlternates = map[string][]string{
	"scope": {"who-can-publish"}, // write scope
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
		t.Fatalf("read %d commands from usage.md's Commands section, want every ### bodega heading", len(idx.commands))
	}
	if len(idx.keys) < 60 {
		t.Fatalf("read %d keys from the Config struct, want every json tag", len(idx.keys))
	}
	for k, id := range idx.keys {
		if _, ok := idx.section[id]; !ok {
			t.Errorf("key %s links #%s, which is no usage.md heading", k, id)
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
			if m.linked {
				why += ", linked to " + m.dest + ","
			}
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
	row := regexp.MustCompile(`(?m)^\| (\S.*?) +\|`)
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
	aclAnchor      = "bodega-acl"
	identityAnchor = "bodega-identity"
	generateAnchor = "bodega-token-generate"
	doctorAnchor   = "bodega-doctor"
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
	wantLink(t, "rollout step 3", step3, "capture table", "#bodega-pkg-convert")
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

func TestFirstConceptReferencesReachDefinitions(t *testing.T) {
	runbook := mdSection(t, string(readRepo(t, "docs/runbook.md")), "## Before you put clients on it")
	wantLink(t, "runbook first scopes reference", runbook, "scopes", "usage.md#scope")
	clients := strings.SplitN(string(readRepo(t, "docs/clients.md")), "\n## ", 2)[0]
	wantLink(t, "clients first plan reference", clients, "plan", "usage.md#client-plan")
}

func TestDistinctReferencesSharingASectionAreLinked(t *testing.T) {
	quick := mdSection(t, string(readRepo(t, "docs/quickstart.md")), "## What a fresh install enforces")
	wantLink(t, "quickstart first osv set command", quick, "`bodega policy osv set npm warn`", "usage.md#bodega-policy-osv")
	design := mdSection(t, string(readRepo(t, "docs/design.md")), "## Serve modes")
	wantLink(t, "design first tls_key reference", design, "`tls_key`", "usage.md#tls")
	commands := mdSection(t, string(readRepo(t, "docs/usage.md")), "## Commands")
	wantLink(t, "commands first tls_key reference", commands, "`tls_key`", "#tls")
}

func TestStoragePrerequisitesLinkTheirConfigurationKeys(t *testing.T) {
	runbook := mdSection(t, string(readRepo(t, "docs/runbook.md")), "## Choose storage and install the service")
	for _, key := range []string{"storage_path", "log_dir", "manifest_dir"} {
		linked := false
		for _, m := range mdLink.FindAllStringSubmatch(runbook, -1) {
			if strings.Contains(m[1], "`"+key+"`") && strings.HasPrefix(m[2], "usage.md#") {
				linked = true
			}
		}
		if !linked {
			t.Errorf("runbook's first %s reference has no link to its configuration reference", key)
		}
	}
}

func TestConceptLinksRepeatInSectionsAndSteps(t *testing.T) {
	failedInstall := mdSection(t, string(readRepo(t, "docs/runbook.md")), "## Investigate a failed install")
	wantLink(t, "failed-install section first token", failedInstall, "Token", "usage.md#token")
	wantLink(t, "failed-install section first scope", failedInstall, "scope", "usage.md#scope")
	prerequisites := mdSection(t, string(readRepo(t, "docs/clients.md")), "## Prerequisites")
	step := ""
	for _, line := range strings.Split(prerequisites, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "1. ") {
			step = line
			break
		}
	}
	wantLink(t, "token-minting step's token concept", step, "token", "usage.md#token")
}

func TestAuditTrailLinksTimezoneConfiguration(t *testing.T) {
	trail := mdSection(t, string(readRepo(t, "docs/usage.md")), "## Audit Trail")
	wantLink(t, "audit trail first timezone configuration key", trail, "`timezone`", "#configuration")
}

// A plain-word config key is the key only where its context says so; the same
// word as a JSON field, a plan field or a redaction suffix is not.
func TestNamesConfigKeyByContext(t *testing.T) {
	keys := map[string]string{"token": configAnchor, "endpoint": configAnchor, "checksums": configAnchor, "timezone": configAnchor, "audit_events": configAnchor, "storage_path": configAnchor}
	for _, c := range []struct {
		page, section, span string
		want                bool
	}{
		{"`audit_events` and `timezone` apply to both handles.\n", "Audit Trail", "`timezone`", true},
		{"It wins over `token` in the config file.\n", "Tokens", "`token`", true},
		{"It carries a `timezone` key.\n", "Serving", "`timezone`", true},
		{"| Variable | Config key |\n| --- | --- |\n| `X` | `endpoint` |\n", "Tests", "`endpoint`", true},
		{"The `timezone` default is UTC.\n", "Configuration", "`timezone`", true},
		{"Bodies redact `token`, `access_token` and `secret` by JSON key.\n", "Audit Trail", "`token`", false},
		{"The plan carries `mode`, `endpoint` and `interval`.\n", "Osquery", "`endpoint`", false},
		{"| Kind | Key |\n| --- | --- |\n| `token` | an id |\n", "Design", "`token`", false},
		{"An `s3` backend whose `endpoint` is Cloud Storage.\n", "Commands", "`endpoint`", true},
		{"`checksums` is keyed by object key, as per-backend storage would be.\n", "Design", "`checksums`", false},
	} {
		start := strings.Index(c.page, c.span)
		if got := namesConfigKey([]byte(c.page), start, start+len(c.span), c.section, keys); got != c.want {
			t.Errorf("%q in %q: namesConfigKey = %v, want %v", c.span, c.page, got, c.want)
		}
	}
}

func TestPlainConfigKeysLinkAtFirstCommandReference(t *testing.T) {
	usage := string(readRepo(t, "docs/usage.md"))
	remote := mdSection(t, usage, "#### Importing to a remote server")
	wantLink(t, "remote import first token config key", remote, "`token`", "#configuration")
	move := mdSection(t, usage, "### bodega pkg move")
	wantLink(t, "package move first endpoint config key", move, "`endpoint`", "#configuration")
}

func TestKeyDefinitionsNeedAKeyHeaderForPlainWords(t *testing.T) {
	src := "## Commands\n\n| Kind | Key |\n| --- | --- |\n| `token` | an id |\n| `audit_sink` | x |\n\n## Configuration\n\n| Key | Default |\n| --- | --- |\n| `token` | none |\n"
	defs := keyDefinitions(src)
	for k, want := range map[string]bool{"Commands\x00token": false, "Commands\x00audit_sink": true, "Configuration\x00token": true} {
		if defs[k] != want {
			t.Errorf("keyDefinitions[%q] = %v, want %v", strings.ReplaceAll(k, "\x00", " / "), defs[k], want)
		}
	}
}

// commandHeadings returns usage.md's command headings: every ### under
// Commands, and every #### under bodega discover, whose text names bodega.
func commandHeadings(t testing.TB) ([]*ast.Heading, []byte) {
	t.Helper()
	src := readRepo(t, "docs/usage.md")
	var out []*ast.Heading
	section, parent := "", ""
	_ = ast.Walk(parse(src), func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		h, ok := n.(*ast.Heading)
		if !ok || !entering {
			return ast.WalkContinue, nil
		}
		text := string(h.Text(src)) //nolint:staticcheck // plain text names the command
		switch h.Level {
		case 2:
			section = text
		case 3:
			parent = text
		}
		if section == "Commands" && strings.HasPrefix(text, "bodega") && (h.Level == 3 || h.Level == 4 && parent == "bodega discover") {
			out = append(out, h)
		}
		return ast.WalkContinue, nil
	})
	return out, src
}

var bareCommand = regexp.MustCompile(`^bodega(?: --[a-z0-9-]+)?(?: [a-z][a-z0-9-]*)*$`)

// The anchor GitHub gives a command heading is its text, so a heading that
// carries the synopsis moves its anchor every time a flag is added.
func TestCommandHeadingsNameTheCommandAlone(t *testing.T) {
	headings, src := commandHeadings(t)
	if len(headings) < 80 {
		t.Fatalf("read %d command headings from usage.md, want every one", len(headings))
	}
	seen := map[string]bool{}
	for _, h := range headings {
		text := string(h.Text(src)) //nolint:staticcheck // plain text names the command
		if seen[text] {
			t.Errorf("two command headings read %q", text)
		}
		seen[text] = true
		if _, ok := h.FirstChild().(*ast.CodeSpan); ok {
			t.Errorf("heading %q is a code span; write the command as plain text", text)
		}
		names := headingParts.Split(text, -1)
		for _, name := range names {
			if !bareCommand.MatchString(name) {
				t.Errorf("heading %q carries more than the command: %q", text, name)
			}
		}
		for _, line := range synopsis(h, src) {
			ok := false
			for _, name := range names {
				ok = ok || line == name || strings.HasPrefix(line, name+" ")
			}
			if !ok {
				t.Errorf("the synopsis under %q has a line naming another command: %q", text, line)
			}
		}
	}
	for _, h := range headings {
		if string(h.Text(src)) == "bodega doctor" { //nolint:staticcheck // plain text names the command
			if s := synopsis(h, src); len(s) != 1 || !strings.Contains(s[0], "--write-credentials") {
				t.Errorf("bodega doctor's synopsis did not move under its heading: %q", s)
			}
		}
	}
}

// Every key the Configuration section names has a heading of its own, so
// usage.md#{key} lands on it.
func TestConfigKeysHaveHeadings(t *testing.T) {
	src := readRepo(t, "docs/usage.md")
	keys := configKeys(t)
	named, headed := map[string]bool{}, map[string]string{}
	section := ""
	_ = ast.Walk(parse(src), func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		switch n := n.(type) {
		case *ast.Heading:
			if n.Level == 2 {
				section = string(n.Text(src)) //nolint:staticcheck // plain text names the section
			}
			if c, ok := n.FirstChild().(*ast.CodeSpan); ok && c.NextSibling() == nil {
				headed[string(c.Text(src))] = headingID(n) //nolint:staticcheck // a code span's text is the key
			}
			return ast.WalkSkipChildren, nil
		case *ast.CodeSpan:
			if _, ok := keys[string(n.Text(src))]; ok && section == "Configuration" { //nolint:staticcheck // a code span's text is the key
				named[string(n.Text(src))] = true //nolint:staticcheck // a code span's text is the key
			}
		}
		return ast.WalkContinue, nil
	})
	if len(named) < 60 {
		t.Fatalf("read %d keys from the Configuration section, want every one it names", len(named))
	}
	for k := range named {
		id, ok := headed[k]
		if !ok {
			t.Errorf("config key %s has no `%s` heading in usage.md", k, k)
			continue
		}
		if id != k && !regexp.MustCompile(`^`+regexp.QuoteMeta(k)+`-[0-9]+$`).MatchString(id) {
			t.Errorf("config key %s's heading has anchor #%s", k, id)
		}
	}
	for _, k := range []string{"public_url", "storage_path", "apt_archives", "max_publish_bytes", "web_origins", "gomod_root"} {
		if headed[k] != k {
			t.Errorf("usage.md#%s does not land on the %s heading", k, k)
		}
	}
}

var commandFragment = regexp.MustCompile(`(?:usage\.md|usage/(?:[a-z0-9-]+\.html)?|^|\()#(bodega-[A-Za-z0-9_-]*)`)

// A link to a command section names the bare command's anchor, and the anchor
// is a command heading in usage.md.
func TestCommandLinksUseTheBareAnchor(t *testing.T) {
	headings, src := commandHeadings(t)
	anchors := map[string]bool{}
	for _, h := range headings {
		anchors[headingID(h)] = slug(string(h.Text(src))) == headingID(h) //nolint:staticcheck // plain text names the command
	}
	files := []string{"README.md", "api/openapi.yaml", "site/README.md"}
	for _, pattern := range []string{"docs/*.md", "docs/*/*.md", "site/pages/*.html"} {
		m, err := filepath.Glob(path.Join("..", pattern))
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range m {
			files = append(files, strings.TrimPrefix(f, "../"))
		}
	}
	links := 0
	for _, f := range files {
		for i, line := range strings.Split(string(readRepo(t, f)), "\n") {
			for _, m := range commandFragment.FindAllStringSubmatch(line, -1) {
				links++
				if bare, ok := anchors[m[1]]; !ok || !bare {
					t.Errorf("%s:%d links #%s, which is no bare command heading in usage.md", f, i+1, m[1])
				}
			}
		}
	}
	if links < 300 {
		t.Errorf("read %d command links, want every one", links)
	}
}

// The table of contents lists usage.md's ## sections in order, each by its anchor.
func TestUsageContentsMatchesSections(t *testing.T) {
	src := string(readRepo(t, "docs/usage.md"))
	toc := mdSection(t, src, "## Table of Contents")
	entry := regexp.MustCompile(`(?m)^- \[([^\]]+)\]\(#([^)]+)\)$`)
	var listed []string
	for _, m := range entry.FindAllStringSubmatch(toc, -1) {
		listed = append(listed, m[1]+"\x00"+m[2])
	}
	var sections []string
	_ = ast.Walk(parse([]byte(src)), func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if h, ok := n.(*ast.Heading); ok && entering && h.Level == 2 {
			if text := string(h.Text([]byte(src))); text != "Table of Contents" { //nolint:staticcheck // plain text names the section
				sections = append(sections, text+"\x00"+headingID(h))
			}
		}
		return ast.WalkContinue, nil
	})
	if strings.Join(listed, "\n") != strings.Join(sections, "\n") {
		t.Errorf("usage.md's table of contents lists\n%q\nwant\n%q", listed, sections)
	}
}

// site/README.md tells the author of a new command section how to write its
// heading, and names each check that holds it, so a renamed check leaves no
// stale pointer behind.
func TestSiteReadmeDocumentsHeadingConvention(t *testing.T) {
	section := mdSection(t, string(readRepo(t, "site/README.md")), "## Command and key headings")
	for _, want := range []string{"### bodega token generate", "```text", "usage.md#bodega-token-generate", "#### `storage_path`", "usage.md#storage_path", "{#id}"} {
		if !strings.Contains(section, want) {
			t.Errorf("site/README.md's heading convention does not show %q", want)
		}
	}
	defined := map[string]bool{}
	files, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range files {
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			if fn, ok := d.(*goast.FuncDecl); ok {
				defined[fn.Name.Name] = true
			}
		}
	}
	named := regexp.MustCompile("`(Test[A-Za-z]+)`").FindAllStringSubmatch(section, -1)
	for _, check := range []string{"TestCommandHeadingsNameTheCommandAlone", "TestConfigKeysHaveHeadings", "TestCommandLinksUseTheBareAnchor", "TestUsageContentsMatchesSections", "TestRenderedPagesLinkFirstCommandMention"} {
		if !strings.Contains(section, "`"+check+"`") {
			t.Errorf("site/README.md does not name the check %s", check)
		}
	}
	for _, m := range named {
		if !defined[m[1]] {
			t.Errorf("site/README.md names %s, which no test in site/ defines", m[1])
		}
	}
}
