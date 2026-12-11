package tui

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/inventory"
	"github.com/ravinald/bodega/internal/manifest"
)

// TreeNode represents one row in the Sources pane tree.
type TreeNode struct {
	// Label is the display text (type header or "name@version").
	Label string
	// EntryType is "apt", "git", "pypi", or "binary". Empty for no specific entry.
	EntryType string
	// Name is the entry name; empty for type-group nodes.
	Name string
	// Version identifies a specific VersionEntry on leaf (per-version) nodes.
	// Matches either VersionEntry.Version or VersionEntry.Ref — whichever
	// the manifest uses to key that version. Empty on package headers and
	// type-group nodes. Consumed by the edit flow to scope JSON via
	// manifest.PackageManifest.ScopeToVersion.
	Version string
	// IsGroup is true for type-level headers.
	IsGroup bool
	// Expanded controls whether child nodes are shown (group nodes only).
	Expanded bool
	// Stored indicates whether the primary artifact is present on the backend
	// the entry records — which is the local filesystem on a local install.
	Stored bool
	// Backend names that backend, resolved through
	// inventory.EffectiveBackend. Empty means no status row covers this node
	// yet, which is not the same claim as storage.DefaultName.
	Backend string
	// Hidden mirrors the manifest entry's Hidden flag.
	Hidden bool
	// Frozen mirrors the manifest entry's Frozen flag.
	Frozen bool
	// Marked is true when the user has selected this entry for a batch operation.
	Marked bool
	// Release is the apt release this node is filed under: set on a release
	// node and on every package and version below it, empty everywhere else.
	// A release node is the one with Release set and Name empty.
	Release string
	// BaseApp is true for pypi nodes that represent a base_requirements entry
	// (i.e. a git repo whose requirements.txt drives the wheel build).
	BaseApp bool
	// Children holds the entry nodes that belong to this group.
	Children []TreeNode
}

// sourcesModel is the bubbletea model for the top-left Sources pane.
type sourcesModel struct {
	// flatList is the flattened, visible set of rows for keyboard navigation.
	flatList     []flatRow
	cursor       int
	scrollOffset int // first visible row index
	width        int
	height       int
	focused      bool
	// tree holds the root nodes every flatList row points into. Kept apart
	// from flatList so a root a filter hides is still there when the filter
	// clears.
	tree []TreeNode
	// aptDefault is the server's default apt suite, the release of an apt
	// version that names neither suites nor capture_suite.
	aptDefault string
	// aptSuites are the suites the server serves, as config.AptReleaseSuites
	// lists them, which only their own mirrored Release speaks for.
	aptSuites []string
	// auditDB holds the mirrored Releases' versions the release level shows,
	// the record the server's package routes read. Nil shows names alone.
	auditDB *audit.DB
	// filter is the active search string.
	filter string
	// savedExpanded stores the expand/collapse state of all groups before filtering.
	// Restored when the filter is cleared.
	savedExpanded map[string]bool
}

// flatRow pairs a display string with the underlying node it represents.
type flatRow struct {
	node  *TreeNode
	depth int // 0 = type group, 1 = entry
}

// BuildTree constructs the root-level tree nodes from the manifest store and
// the per-entry statuses. Entries with the same name are grouped under an
// intermediate package node so the tree has three levels: type > package >
// version. apt has a fourth, type > release > package > version, with
// releases from manifest.VersionEntry.AptReleases against aptDefault, the
// server's default suite: a version in two releases is listed under both. A
// release in releaseVersions, as manifest.AptReleaseVersionsByRelease returns
// it, reads "{name} {version}".
func BuildTree(store *manifest.Store, statuses []inventory.EntryStatus, aptDefault string, releaseVersions map[string]manifest.AptReleaseVersion) []TreeNode {
	ctx := context.Background()

	statusMap := make(map[string]inventory.EntryStatus, len(statuses))
	for _, st := range statuses {
		statusMap[st.Type+"/"+st.Name] = st
	}
	// A node with no status row reports no backend rather than the default
	// name: "nothing probed this yet" and "probed, and it lives on the
	// default backend" are different answers, and the pane prints them apart.
	statusOf := func(key string) (bool, string) {
		st, ok := statusMap[key]
		if !ok {
			return false, ""
		}
		return st.Present, inventory.EffectiveBackend(st.Backend)
	}

	var roots []TreeNode

	// Helper: group entries by name, producing intermediate package nodes
	// when there are multiple versions, or a direct entry when there's only one.
	type entryInfo struct {
		label     string // display-only version label (ref, version, name@*); may include suffix/decoration
		version   string // raw version identifier — VersionEntry.Version, or Ref when Version is empty; keyed by ScopeToVersion
		name      string // entry name for lookups
		versioned string // VersionedName for the status lookup
		platform  string // "linux/amd64", "any", or ""
		releases  []string
		hidden    bool
		frozen    bool
	}

	platformSuffix := func(platform string) string {
		if platform == "" || platform == "any" {
			return ""
		}
		return " (" + platform + ")"
	}

	buildGroup := func(typeName string, entries []entryInfo) TreeNode {
		group := TreeNode{
			Label:     typeName + "/",
			EntryType: typeName,
			IsGroup:   true,
			Expanded:  false,
		}

		// Group entries by name.
		nameOrder := []string{}
		byName := make(map[string][]entryInfo)
		for _, e := range entries {
			if _, exists := byName[e.name]; !exists {
				nameOrder = append(nameOrder, e.name)
			}
			byName[e.name] = append(byName[e.name], e)
		}

		for _, name := range nameOrder {
			versions := byName[name]
			pkgNode := TreeNode{
				Label:     name,
				EntryType: typeName,
				Name:      name,
				IsGroup:   true,
				Expanded:  false,
			}
			for _, v := range versions {
				stored, backend := statusOf(typeName + "/" + v.versioned)
				pkgNode.Children = append(pkgNode.Children, TreeNode{
					Label:     v.label + platformSuffix(v.platform),
					EntryType: typeName,
					Name:      v.name,
					Version:   v.version,
					Stored:    stored,
					Backend:   backend,
					Hidden:    v.hidden,
					Frozen:    v.frozen,
				})
			}
			group.Children = append(group.Children, pkgNode)
		}
		return group
	}

	// Helper: collect entryInfo for all versions of all packages of a given type.
	collectEntries := func(typeName string, labelFn func(ve manifest.VersionEntry) string) []entryInfo {
		var entries []entryInfo
		for _, safeName := range store.ListPackages(typeName) {
			pm, err := store.GetPackage(ctx, typeName, safeName)
			if err != nil || pm == nil {
				continue
			}
			for _, ve := range pm.Versions {
				label := labelFn(ve)
				if label == "" {
					label = ve.Version
				}
				if label == "" {
					label = ve.Ref
				}
				// Policy entries (e.g. "*") get prefixed with name@ for clarity.
				if label == "*" {
					label = pm.Name + "@*"
				}
				// Raw version key that ScopeToVersion expects: prefer
				// Version, fall back to Ref (git-style entries).
				rawVersion := ve.Version
				if rawVersion == "" {
					rawVersion = ve.Ref
				}
				var releases []string
				if typeName == manifest.TypeApt {
					releases = ve.AptReleases(aptDefault)
				}
				entries = append(entries, entryInfo{
					label:     label,
					version:   rawVersion,
					name:      pm.Name,
					versioned: ve.VersionedName(pm.Name),
					platform:  ve.Platform,
					releases:  releases,
					hidden:    ve.Hidden,
					frozen:    ve.Frozen,
				})
			}
		}
		return entries
	}

	// apt
	aptEntries := collectEntries(manifest.TypeApt, func(ve manifest.VersionEntry) string { return ve.Version })
	byRelease := make(map[string][]entryInfo)
	for _, e := range aptEntries {
		rels := e.releases
		if len(rels) == 0 {
			rels = []string{noRelease}
		}
		for _, rel := range rels {
			byRelease[rel] = append(byRelease[rel], e)
		}
	}
	releases := make([]string, 0, len(byRelease))
	for rel := range byRelease {
		releases = append(releases, rel)
	}
	sort.Strings(releases)
	aptGroup := TreeNode{Label: manifest.TypeApt + "/", EntryType: manifest.TypeApt, IsGroup: true}
	for _, rel := range releases {
		pkgs := buildGroup(manifest.TypeApt, byRelease[rel]).Children
		node := TreeNode{
			Label:     fmt.Sprintf("%s (%d)", aptReleaseLabel(rel, releaseVersions), len(pkgs)),
			EntryType: manifest.TypeApt,
			IsGroup:   true,
			Children:  pkgs,
		}
		setRelease(&node, rel)
		aptGroup.Children = append(aptGroup.Children, node)
	}
	roots = append(roots, aptGroup)

	// git
	gitEntries := collectEntries(manifest.TypeGit, func(ve manifest.VersionEntry) string { return ve.Ref })
	roots = append(roots, buildGroup(manifest.TypeGit, gitEntries))

	// pypi — special grouping by base package name
	pypiGroup := TreeNode{
		Label:     "pypi/",
		EntryType: manifest.TypePypi,
		IsGroup:   true,
		Expanded:  false,
	}
	var pypiEntries []entryInfo
	for _, safeName := range store.ListPackages(manifest.TypePypi) {
		pm, err := store.GetPackage(ctx, manifest.TypePypi, safeName)
		if err != nil || pm == nil {
			continue
		}
		for _, ve := range pm.Versions {
			ver := ve.Version
			if ver == "" {
				ver = pm.Name
			}
			rawVersion := ve.Version
			if rawVersion == "" {
				rawVersion = ve.Ref
			}
			pypiEntries = append(pypiEntries, entryInfo{
				label:     ver,
				version:   rawVersion,
				name:      pm.Name,
				versioned: pm.Name,
				hidden:    ve.Hidden,
				frozen:    ve.Frozen,
			})
		}
	}
	nameOrder := []string{}
	byName := make(map[string][]entryInfo)
	for _, e := range pypiEntries {
		baseName := pkgBaseNameForGrouping(e.name)
		if _, exists := byName[baseName]; !exists {
			nameOrder = append(nameOrder, baseName)
		}
		byName[baseName] = append(byName[baseName], e)
	}
	for _, baseName := range nameOrder {
		versions := byName[baseName]
		pkgNode := TreeNode{
			Label:     baseName,
			EntryType: manifest.TypePypi,
			Name:      baseName,
			IsGroup:   true,
			Expanded:  false,
		}
		for _, v := range versions {
			stored, backend := statusOf(manifest.TypePypi + "/wheels")
			pkgNode.Children = append(pkgNode.Children, TreeNode{
				Label:     v.label,
				EntryType: manifest.TypePypi,
				Name:      v.name,
				Version:   v.version,
				Stored:    stored,
				Backend:   backend,
				Hidden:    v.hidden,
				Frozen:    v.frozen,
			})
		}
		pypiGroup.Children = append(pypiGroup.Children, pkgNode)
	}
	roots = append(roots, pypiGroup)

	// binary
	binEntries := collectEntries(manifest.TypeBinary, func(ve manifest.VersionEntry) string { return ve.Version })
	roots = append(roots, buildGroup(manifest.TypeBinary, binEntries))

	// gomod
	gomodEntries := collectEntries(manifest.TypeGomod, func(ve manifest.VersionEntry) string { return ve.Version })
	roots = append(roots, buildGroup(manifest.TypeGomod, gomodEntries))

	// helm
	helmEntries := collectEntries(manifest.TypeHelm, func(ve manifest.VersionEntry) string { return ve.Version })
	roots = append(roots, buildGroup(manifest.TypeHelm, helmEntries))

	// npm
	npmEntries := collectEntries(manifest.TypeNpm, func(ve manifest.VersionEntry) string { return ve.Version })
	roots = append(roots, buildGroup(manifest.TypeNpm, npmEntries))

	// cargo
	cargoEntries := collectEntries(manifest.TypeCargo, func(ve manifest.VersionEntry) string { return ve.Version })
	roots = append(roots, buildGroup(manifest.TypeCargo, cargoEntries))

	// maven
	mavenEntries := collectEntries(manifest.TypeMaven, func(ve manifest.VersionEntry) string { return ve.Version })
	roots = append(roots, buildGroup(manifest.TypeMaven, mavenEntries))

	// rubygems — a platform build's suffix is part of the version.
	rubygemsEntries := collectEntries(manifest.TypeRubygems, func(ve manifest.VersionEntry) string { return ve.Version })
	roots = append(roots, buildGroup(manifest.TypeRubygems, rubygemsEntries))

	composerEntries := collectEntries(manifest.TypeComposer, func(ve manifest.VersionEntry) string { return ve.Version })
	roots = append(roots, buildGroup(manifest.TypeComposer, composerEntries))

	// oci — the version is the tag.
	ociEntries := collectEntries(manifest.TypeOCI, func(ve manifest.VersionEntry) string { return ve.Version })
	roots = append(roots, buildGroup(manifest.TypeOCI, ociEntries))

	// rpm — the version is epoch:version-release.
	rpmEntries := collectEntries(manifest.TypeRpm, func(ve manifest.VersionEntry) string { return ve.Version })
	roots = append(roots, buildGroup(manifest.TypeRpm, rpmEntries))

	// freebsd — the version is the ABI, which is what a mirrored repository
	// has one of per entry.
	freebsdEntries := collectEntries(manifest.TypeFreeBSD, func(ve manifest.VersionEntry) string { return ve.Version })
	roots = append(roots, buildGroup(manifest.TypeFreeBSD, freebsdEntries))

	// distfiles — no version; the distinfo name carries it.
	distfilesEntries := collectEntries(manifest.TypeDistfiles, func(ve manifest.VersionEntry) string { return ve.Version })
	roots = append(roots, buildGroup(manifest.TypeDistfiles, distfilesEntries))

	return roots
}

// aptReleaseLabel is rel with its upstream version beside it, the form the web
// dashboard shows, or rel alone when no mirrored Release gave one.
func aptReleaseLabel(rel string, versions map[string]manifest.AptReleaseVersion) string {
	if v, ok := versions[rel]; ok && v.Version != "" {
		return rel + " " + v.Version
	}
	return rel
}

// aptReleaseVersions reads what the server's package routes read for the same
// answer. A failed read leaves the releases named alone, as before versions
// were recorded, rather than emptying the tree.
func aptReleaseVersions(db *audit.DB, defaultArchive []string) map[string]manifest.AptReleaseVersion {
	if db == nil {
		return nil
	}
	byKey, err := db.AptReleaseVersions(context.Background())
	if err != nil {
		return nil
	}
	return manifest.AptReleaseVersionsByRelease(byKey, defaultArchive)
}

// noRelease names the node holding apt versions AptReleases gave no release,
// which happens only when the default suite is empty: listing them under a
// name beats dropping them from the tree.
const noRelease = "(none)"

// setRelease stamps rel on n and everything below it.
func setRelease(n *TreeNode, rel string) {
	n.Release = rel
	for i := range n.Children {
		setRelease(&n.Children[i], rel)
	}
}

// pkgBaseNameForGrouping strips version specifiers from a pip package name
// for grouping purposes (e.g. "examplesdk==1.26.0" -> "examplesdk").
func pkgBaseNameForGrouping(name string) string {
	for i, r := range name {
		if r == '>' || r == '<' || r == '=' || r == '!' || r == '~' {
			return strings.TrimSpace(name[:i])
		}
	}
	// Strip extras like [security] for grouping.
	if idx := strings.IndexByte(name, '['); idx >= 0 {
		return name[:idx]
	}
	return name
}

// newSourcesModel creates the sources pane from a set of root tree nodes.
func newSourcesModel(roots []TreeNode) sourcesModel {
	m := sourcesModel{tree: roots}
	m.flatList = flatten(roots, m.filter)
	return m
}

// Refresh rebuilds the tree from a fresh store and status list.
func (m *sourcesModel) Refresh(store *manifest.Store, statuses []inventory.EntryStatus) {
	m.tree = BuildTree(store, statuses, m.aptDefault, aptReleaseVersions(m.auditDB, m.aptSuites))
	m.flatList = flatten(m.tree, m.filter)
	if m.cursor >= len(m.flatList) && len(m.flatList) > 0 {
		m.cursor = len(m.flatList) - 1
	}
	m.ensureCursorVisible()
}

// Selected returns the tree node at the current cursor, or nil.
func (m *sourcesModel) Selected() *TreeNode {
	if m.cursor < 0 || m.cursor >= len(m.flatList) {
		return nil
	}
	return m.flatList[m.cursor].node
}

// CursorUp moves the cursor up one row.
func (m *sourcesModel) CursorUp() {
	if m.cursor > 0 {
		m.cursor--
		m.ensureCursorVisible()
	}
}

// CursorDown moves the cursor down one row.
func (m *sourcesModel) CursorDown() {
	if m.cursor < len(m.flatList)-1 {
		m.cursor++
		m.ensureCursorVisible()
	}
}

// ensureCursorVisible adjusts scrollOffset so the cursor is within the visible window.
func (m *sourcesModel) ensureCursorVisible() {
	visibleRows := m.height
	if visibleRows <= 0 {
		return
	}
	if m.cursor < m.scrollOffset {
		m.scrollOffset = m.cursor
	}
	if m.cursor >= m.scrollOffset+visibleRows {
		m.scrollOffset = m.cursor - visibleRows + 1
	}
}

// CursorToParent moves the cursor to the parent group of the current node.
// If on an expanded group, collapses it instead.
func (m *sourcesModel) CursorToParent() {
	if m.cursor < 0 || m.cursor >= len(m.flatList) {
		return
	}
	row := m.flatList[m.cursor]

	// If on an expanded group, collapse it.
	if row.node.IsGroup && row.node.Expanded {
		m.ToggleExpand()
		return
	}

	// Walk backwards to find the nearest group at a lower depth.
	targetDepth := row.depth - 1
	if targetDepth < 0 {
		return
	}
	for i := m.cursor - 1; i >= 0; i-- {
		if m.flatList[i].depth == targetDepth && m.flatList[i].node.IsGroup {
			m.cursor = i
			m.ensureCursorVisible()
			return
		}
	}
}

// CursorToFirstChild expands the current group and moves to its first child.
// If already expanded, just moves to the first child. No-op on leaf nodes.
func (m *sourcesModel) CursorToFirstChild() {
	if m.cursor < 0 || m.cursor >= len(m.flatList) {
		return
	}
	row := m.flatList[m.cursor]
	if !row.node.IsGroup {
		return
	}

	if !row.node.Expanded {
		m.ToggleExpand()
	}

	// After expansion, the first child is at cursor+1.
	if m.cursor+1 < len(m.flatList) && m.flatList[m.cursor+1].depth > row.depth {
		m.cursor++
		m.ensureCursorVisible()
	}
}

// CursorToEntry finds an entry by type and name, expands parent groups as
// needed, and moves the cursor to it. Returns true if found.
func (m *sourcesModel) CursorToEntry(entryType, name string) bool {
	return m.cursorToPath(pathTo(m.tree, func(n *TreeNode) bool {
		return !n.IsGroup && n.EntryType == entryType && n.Name == name
	}))
}

// CursorToNode moves the cursor to the package header for entryType/name, or
// to its version leaf when version is set, expanding the groups above it. An
// apt package or version listed under several releases opens under the first
// by name. Returns false, leaving the cursor where it was, when no such row
// exists.
func (m *sourcesModel) CursorToNode(entryType, name, version string) bool {
	return m.cursorToPath(pathTo(m.tree, func(n *TreeNode) bool {
		if n.EntryType != entryType || n.Name != name {
			return false
		}
		if version == "" {
			return n.IsGroup
		}
		return !n.IsGroup && n.Version == version
	}))
}

// pathTo returns the nodes from a root down to the first node, in tree order,
// that match accepts, or nil when none does.
func pathTo(nodes []TreeNode, match func(*TreeNode) bool) []*TreeNode {
	for i := range nodes {
		n := &nodes[i]
		if match(n) {
			return []*TreeNode{n}
		}
		if p := pathTo(n.Children, match); p != nil {
			return append([]*TreeNode{n}, p...)
		}
	}
	return nil
}

// cursorToPath expands every group on path above its last node and moves the
// cursor to that node.
func (m *sourcesModel) cursorToPath(path []*TreeNode) bool {
	if len(path) == 0 {
		return false
	}
	for _, n := range path[:len(path)-1] {
		n.Expanded = true
	}
	m.flatList = flatten(m.tree, m.filter)
	target := path[len(path)-1]
	for i, row := range m.flatList {
		if row.node == target {
			m.cursor = i
			m.ensureCursorVisible()
			return true
		}
	}
	return false
}

// ToggleExpand expands or collapses the selected group node.
func (m *sourcesModel) ToggleExpand() {
	if m.cursor < 0 || m.cursor >= len(m.flatList) {
		return
	}
	row := m.flatList[m.cursor]
	if !row.node.IsGroup {
		return
	}
	row.node.Expanded = !row.node.Expanded
	// Rebuild the flat list preserving cursor on the toggled group.
	// Collect all roots from depth-0 rows.
	roots := m.roots()
	m.flatList = flatten(roots, m.filter)
	// Keep cursor in bounds.
	if m.cursor >= len(m.flatList) && len(m.flatList) > 0 {
		m.cursor = len(m.flatList) - 1
	}
}

// ToggleMark toggles the Marked flag on the current entry.
// If the cursor is on a group node, all descendants are toggled recursively.
func (m *sourcesModel) ToggleMark() {
	if m.cursor < 0 || m.cursor >= len(m.flatList) {
		return
	}
	node := m.flatList[m.cursor].node
	if node.IsGroup {
		// Count all leaf descendants to determine toggle direction.
		marked, total := countMarkedLeaves(node)
		newState := marked < total // if not all marked, mark all; otherwise unmark all
		setMarkedRecursive(node, newState)
	} else {
		node.Marked = !node.Marked
	}
}

// countMarkedLeaves counts marked and total leaf nodes under a group, recursively.
func countMarkedLeaves(node *TreeNode) (marked, total int) {
	for i := range node.Children {
		c := &node.Children[i]
		if c.IsGroup {
			m, t := countMarkedLeaves(c)
			marked += m
			total += t
		} else {
			total++
			if c.Marked {
				marked++
			}
		}
	}
	return
}

// setMarkedRecursive sets the Marked flag on all leaf descendants.
func setMarkedRecursive(node *TreeNode, state bool) {
	for i := range node.Children {
		c := &node.Children[i]
		if c.IsGroup {
			setMarkedRecursive(c, state)
		} else {
			c.Marked = state
		}
	}
}

// SelectAll marks all non-group entries. If all are already marked, unmarks all.
func (m *sourcesModel) SelectAll() {
	marked := 0
	total := 0
	for i := range m.flatList {
		if !m.flatList[i].node.IsGroup {
			total++
			if m.flatList[i].node.Marked {
				marked++
			}
		}
	}
	newState := marked < total
	roots := m.roots()
	for i := range roots {
		setMarkedRecursive(&roots[i], newState)
	}
}

// MarkedEntries returns all marked non-group nodes. If none are marked,
// returns the currently selected entry (if it's not a group).
// An apt version listed under two releases is one entry, returned once.
func (m *sourcesModel) MarkedEntries() []*TreeNode {
	var marked []*TreeNode
	seen := make(map[string]bool)
	for i := range m.flatList {
		n := m.flatList[i].node
		key := n.EntryType + "/" + n.Name + "/" + n.Version
		if !n.IsGroup && n.Marked && !seen[key] {
			seen[key] = true
			marked = append(marked, n)
		}
	}
	if len(marked) == 0 {
		sel := m.Selected()
		if sel != nil && !sel.IsGroup {
			marked = append(marked, sel)
		}
	}
	return marked
}

// ClearMarks unmarks all entries.
func (m *sourcesModel) ClearMarks() {
	for i := range m.flatList {
		m.flatList[i].node.Marked = false
	}
}

// SetFilter applies a substring filter and rebuilds the flat list.
// When a filter is first applied, the expand/collapse state is saved and all
// groups are expanded so matches are visible. When the filter is cleared, the
// previous state is restored.
func (m *sourcesModel) SetFilter(f string) {
	wasFiltering := m.filter != ""
	m.filter = f
	roots := m.roots()

	if f != "" && !wasFiltering {
		// Entering filter mode: save current expand state and expand everything.
		m.savedExpanded = snapshotExpanded(roots)
		setAllExpanded(roots, true)
	} else if f == "" && wasFiltering && m.savedExpanded != nil {
		// Leaving filter mode: restore saved expand state.
		restoreExpanded(roots, m.savedExpanded)
		m.savedExpanded = nil
	} else if f != "" {
		// Still filtering: keep everything expanded.
		setAllExpanded(roots, true)
	}

	m.flatList = flatten(roots, f)
	m.cursor = 0
	m.scrollOffset = 0
}

// snapshotExpanded captures the Expanded state of all group nodes.
func snapshotExpanded(nodes []TreeNode) map[string]bool {
	state := make(map[string]bool)
	var walk func([]TreeNode, string)
	walk = func(nodes []TreeNode, prefix string) {
		for i := range nodes {
			n := &nodes[i]
			if n.IsGroup {
				key := prefix + n.EntryType + "/" + n.Label
				state[key] = n.Expanded
				walk(n.Children, key+"/")
			}
		}
	}
	walk(nodes, "")
	return state
}

// restoreExpanded restores the Expanded state of all group nodes from a snapshot.
func restoreExpanded(nodes []TreeNode, state map[string]bool) {
	var walk func([]TreeNode, string)
	walk = func(nodes []TreeNode, prefix string) {
		for i := range nodes {
			n := &nodes[i]
			if n.IsGroup {
				key := prefix + n.EntryType + "/" + n.Label
				if expanded, ok := state[key]; ok {
					n.Expanded = expanded
				}
				walk(n.Children, key+"/")
			}
		}
	}
	walk(nodes, "")
}

// setAllExpanded sets the Expanded flag on all group nodes recursively.
func setAllExpanded(nodes []TreeNode, state bool) {
	for i := range nodes {
		if nodes[i].IsGroup {
			nodes[i].Expanded = state
			setAllExpanded(nodes[i].Children, state)
		}
	}
}

// roots returns the tree's root nodes, filtered out or not.
func (m *sourcesModel) roots() []TreeNode {
	return m.tree
}

// filterTerm is one whitespace-separated word of the filter. kind is
// "release" for release:{name}, which keeps the versions filed under that
// release, and "name" for anything else, which keeps the versions whose
// name@version contains it.
type filterTerm struct {
	kind  string
	value string
}

func parseFilter(filter string) []filterTerm {
	var terms []filterTerm
	for _, w := range strings.Fields(strings.ToLower(filter)) {
		if rel, ok := strings.CutPrefix(w, "release:"); ok {
			if rel != "" {
				terms = append(terms, filterTerm{kind: "release", value: rel})
			}
			continue
		}
		terms = append(terms, filterTerm{kind: "name", value: w})
	}
	return terms
}

// visible reports whether n shows under terms: a version when every term
// matches it, a group when some version below it does.
func visible(n *TreeNode, terms []filterTerm) bool {
	if len(terms) == 0 {
		return true
	}
	if n.IsGroup {
		for i := range n.Children {
			if visible(&n.Children[i], terms) {
				return true
			}
		}
		return false
	}
	for _, t := range terms {
		switch t.kind {
		case "release":
			if strings.ToLower(n.Release) != t.value {
				return false
			}
		default:
			if !strings.Contains(strings.ToLower(n.Name+"@"+n.Label), t.value) {
				return false
			}
		}
	}
	return true
}

// flatten converts a slice of root nodes to a flat, ordered list of visible rows.
func flatten(roots []TreeNode, filter string) []flatRow {
	var rows []flatRow
	flattenNodes(roots, parseFilter(filter), 0, &rows)
	return rows
}

func flattenNodes(nodes []TreeNode, terms []filterTerm, depth int, rows *[]flatRow) {
	for i := range nodes {
		n := &nodes[i]
		if !visible(n, terms) {
			continue
		}
		*rows = append(*rows, flatRow{node: n, depth: depth})
		if n.IsGroup && n.Expanded {
			flattenNodes(n.Children, terms, depth+1, rows)
		}
	}
}

// View renders the sources pane content (without the outer border).
func (m sourcesModel) View() string {
	if len(m.flatList) == 0 {
		return dimStyle.Render("  (empty)")
	}

	var sb strings.Builder
	innerWidth := m.width - 4 // subtract border (2) + padding (2)
	if innerWidth < 1 {
		innerWidth = 1
	}

	// Determine visible window.
	visibleRows := m.height
	if visibleRows <= 0 {
		visibleRows = len(m.flatList)
	}
	start := m.scrollOffset
	if start < 0 {
		start = 0
	}
	end := start + visibleRows
	if end > len(m.flatList) {
		end = len(m.flatList)
	}

	for i := start; i < end; i++ {
		row := m.flatList[i]
		indent := strings.Repeat("  ", row.depth)
		var line string
		if row.node.IsGroup {
			// Group header row (type or package).
			expandMark := "v"
			if !row.node.Expanded {
				expandMark = ">"
			}
			if row.depth == 0 {
				// Top-level type group: show colored icon.
				icon := typeIcon(row.node.EntryType)
				label := fmt.Sprintf("%s %s %s", expandMark, icon, row.node.Label)
				line = lipgloss.NewStyle().
					Foreground(colorTypeLabel).
					Bold(true).
					Render(label)
			} else {
				// Package sub-group.
				line = indent + expandMark + " " + row.node.Label
			}
		} else {
			// Leaf entry row.
			icon := statusIcon(row.node.Stored, row.node.Frozen, row.node.Hidden)
			mark := " "
			if row.node.Marked {
				mark = "*"
			}
			label := row.node.Label
			// Policy/meta entries (e.g. "python3@*") render dimmed.
			if strings.HasSuffix(label, "@*") {
				label = dimStyle.Render(label)
			}
			line = indent + mark + icon + " " + label
		}

		// Trim to available width.
		visible := lipgloss.Width(line)
		if visible > innerWidth {
			// Strip styling, truncate, re-apply only for plain text overflow.
			plain := stripAnsi(line)
			if len(plain) > innerWidth-1 {
				plain = plain[:innerWidth-1] + "~"
			}
			line = plain
		}

		if i == m.cursor && m.focused {
			line = selectedRowStyle.Width(innerWidth).Render(lipgloss.NewStyle().Render(stripAnsi(line)))
		}

		sb.WriteString(line)
		sb.WriteByte('\n')
	}

	return sb.String()
}

// stripAnsi removes ANSI escape sequences from s, returning plain text.
// This is a lightweight implementation sufficient for our controlled output.
func stripAnsi(s string) string {
	var out strings.Builder
	inEsc := false
	for _, r := range s {
		switch {
		case r == '\x1b':
			inEsc = true
		case inEsc && r == 'm':
			inEsc = false
		case inEsc:
			// still inside escape sequence
		default:
			out.WriteRune(r)
		}
	}
	return out.String()
}
