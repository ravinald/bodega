// Package tui provides the three-pane terminal UI for the bodega shell command.
//
// Layout:
//
//	┌─ Sources ────────┬─ Details ─────────────────┐
//	│ tree view        │ metadata for selection     │
//	├──────────────────┴────────────────────────────┤
//	│ log output (read-only scrolling viewport)     │
//	└───────────────────────────────────────────────┘
package tui

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os/exec"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/table"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/ravinald/bodega/internal/audit"
	"github.com/ravinald/bodega/internal/builder"
	"github.com/ravinald/bodega/internal/config"
	"github.com/ravinald/bodega/internal/hostpkg"
	"github.com/ravinald/bodega/internal/inventory"
	"github.com/ravinald/bodega/internal/manifest"
	"github.com/ravinald/bodega/internal/policy"
	bos3 "github.com/ravinald/bodega/internal/s3"
	"github.com/ravinald/bodega/internal/storage"
)

// focusTarget identifies which pane currently has keyboard focus.
type focusTarget int

const (
	focusSources focusTarget = iota
	focusDetails
	focusLog
)

// storageStatusMsg carries async per-entry storage status back into the
// event loop. The probe reads whichever backend each entry records, so a
// local-only install fills it the same way an s3 install does.
type storageStatusMsg struct {
	statuses []inventory.EntryStatus
	err      error
}

// storeRefreshMsg signals that the manifest store was reloaded.
type storeRefreshMsg struct {
	store *manifest.Store
}

// appModel is the root bubbletea model that composes the three panes.
type appModel struct {
	sources sourcesModel
	details detailsModel
	popup   popupModel

	// log is a pointer because Update, handleKey and handleSourcesKey all take
	// appModel by value: a popup callback closes over the frame it was built
	// in, and appending to that frame's pane writes to a copy bubbletea threw
	// away when the keystroke returned. Sharing one pane across the copies is
	// what puts a save's own report on screen.
	log      *logPaneModel
	focus    focusTarget
	statuses []inventory.EntryStatus

	cfg      *config.Config
	store    *manifest.Store
	s3client *bos3.Client
	stores   storage.Resolver
	auditDB  *audit.DB

	// dialS3 and initBucket are the two steps of the I action that reach AWS.
	dialS3     storage.S3Dialer
	initBucket initBucketFunc
	initSeq    uint64 // numbers each I request; see popupModel.initSeq

	width     int
	height    int
	logHeight int    // configurable log pane height
	logPath   string // session log file path for display

	// filterMode is true when the user has pressed / in the Sources pane.
	filterMode  bool
	filterInput string

	// logSearchMode is true while the Log pane's find (/) or filter (f) query
	// is being typed. logSearchFilter picks which of the two is being edited.
	logSearchMode   bool
	logSearchFilter bool
	logSearchInput  string

	// lastCreated tracks the most recently created entry for post-save focus.
	lastCreatedType string
	lastCreatedName string

	quitting bool
}

// newAppModel constructs the initial application model.
func newAppModel(cfg *config.Config, store *manifest.Store, s3client *bos3.Client, stores storage.Resolver, auditDB *audit.DB) appModel {
	logH := cfg.LogWindowHeight
	if logH <= 0 {
		logH = DefaultLogHeight
	}
	m := appModel{
		cfg:       cfg,
		store:     store,
		s3client:  s3client,
		stores:    stores,
		auditDB:   auditDB,
		focus:     focusSources,
		logHeight: logH,

		dialS3:     bos3.NewClient,
		initBucket: bos3.InitBucket,
	}
	m.sources = newSourcesModel(nil) // populated once the storage status arrives
	m.sources.aptDefault = cfg.AptCodename
	m.sources.focused = true
	m.details = newDetailsModel(store, cfg)
	m.details.stores = stores
	logPane := newLogPane()
	m.log = &logPane
	m.logPath = cfg.LogDir
	return m
}

// loadManifestStore opens the manifest store the rest of the process reads.
//
// The choice is config.Config.UsesLocalManifests and nothing else. Both reload
// paths used to test "cfg.LocalConfig || s3c == nil", and s3c is non-nil
// whenever a bucket is configured — so an install running
// storage_backend: local with a leftover bucket key reloaded manifests out of
// S3 on Ctrl+R and labelled them s3://<bucket>/manifests/, while every other
// path in the binary read the local directory.
//
// The nil client is still a fallback rather than a branch of its own: an s3
// install whose client failed to build has no store to read, and a local one
// is a better answer than a panic.
//
// def is the default backend, for a driver that is neither local nor s3: the
// s3 client above is built from the bucket name alone, so on a gcs install it
// would ask AWS for a Cloud Storage bucket's manifests.
func loadManifestStore(ctx context.Context, cfg *config.Config, s3c *bos3.Client, def storage.ObjectStore) (*manifest.Store, error) {
	var store *manifest.Store
	switch {
	case cfg.UsesLocalManifests() || (s3c == nil && def == nil):
		store = manifest.NewLocalStore(cfg.ManifestDir)
	case s3c == nil:
		store = manifest.NewStore(&manifest.S3Backend{
			Prefix:   "manifests/",
			GetFn:    def.Get,
			PutFn:    def.Put,
			DeleteFn: def.Delete,
			ListFn:   def.List,
			Label_:   def.Label() + "/manifests/",
		})
	default:
		store = manifest.NewStore(&manifest.S3Backend{
			Prefix:   "manifests/",
			GetFn:    s3c.GetObject,
			PutFn:    s3c.PutBytes,
			DeleteFn: s3c.DeleteObject,
			ListFn:   s3c.ListPrefix,
			Label_:   fmt.Sprintf("s3://%s/manifests/", cfg.Bucket),
		})
	}
	if err := store.LoadIndex(ctx); err != nil {
		return nil, err
	}
	return store, nil
}

// defaultStore is the default backend when it is one manifests are read
// through and no s3 client covers: nil on a local or s3 install.
func (m appModel) defaultStore() storage.ObjectStore {
	if m.stores == nil || m.s3client != nil || m.cfg.UsesLocalManifests() {
		return nil
	}
	return m.stores.Default()
}

// Init fires the initial storage status check.
func (m appModel) Init() tea.Cmd {
	return tea.Batch(m.fetchStorageStatus(), tea.EnableBracketedPaste)
}

// fetchStorageStatus returns a command that probes every type against the
// backend each entry records.
func (m appModel) fetchStorageStatus() tea.Cmd {
	if m.stores == nil {
		return nil
	}
	store := m.store
	stores := m.stores
	return func() tea.Msg {
		statuses, err := inventory.CheckStatus(context.Background(), stores, store, manifest.AllTypes)
		return storageStatusMsg{statuses: statuses, err: err}
	}
}

// Update handles all incoming messages.
func (m appModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {

	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		m.relayout()
		return m, nil

	case storageStatusMsg:
		if msg.err != nil {
			m.log.appendLog(errorStyle.Render("storage status check failed: " + msg.err.Error()))
		}
		m.statuses = msg.statuses
		m.sources.Refresh(m.store, m.statuses)
		if m.sources.cursor == 0 && len(m.sources.flatList) > 0 {
			m.syncDetails()
		}
		return m, nil

	case initTargetMsg:
		if m.popup.kind != popupInitPending || m.popup.initSeq != msg.seq {
			return m, nil
		}
		m.popup.initCancel()
		if msg.err != nil {
			m.popup.dismiss()
			m.log.appendLog(errorStyle.Render("Error: " + msg.err.Error()))
			return m, nil
		}
		m.popup = popupModel{
			kind: popupConfirm,
			message: fmt.Sprintf("Initialize storage backend %q: bucket s3://%s in %s — are you sure?",
				msg.target.Name, msg.target.Bucket, msg.client.Region()),
			pendingAsyncCmd: executeInit(msg.target, msg.client, m.initBucket),
		}
		return m, nil

	case storeRefreshMsg:
		m.store = msg.store
		m.details.store = msg.store
		m.details.refreshSigningKeys()
		m.sources.Refresh(m.store, m.statuses)
		m.syncDetails()
		return m, m.fetchStorageStatus()

	case cmdOutputMsg:
		if msg.err == errQuit {
			m.quitting = true
			return m, tea.Quit
		}
		if msg.output != "" {
			m.log.appendLog(msg.output)
		}
		if msg.err != nil {
			m.log.appendLog(errorStyle.Render("Error: " + msg.err.Error()))
		}
		if msg.refresh {
			cfg := m.cfg
			s3c, def := m.s3client, m.defaultStore()
			return m, func() tea.Msg {
				store, err := loadManifestStore(context.Background(), cfg, s3c, def)
				if err != nil {
					return cmdOutputMsg{err: fmt.Errorf("reload manifests: %w", err)}
				}
				return storeRefreshMsg{store: store}
			}
		}
		return m, nil

	case tea.KeyMsg:
		return m.handleKey(msg)
	}

	return m, nil
}

// handleKey processes keyboard events, delegating to the focused pane.
func (m appModel) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.popup.Active() {
		return m.handlePopupKey(msg)
	}
	if m.filterMode {
		return m.handleFilterKey(msg)
	}
	if m.logSearchMode {
		return m.handleLogSearchKey(msg)
	}

	switch msg.String() {
	case "ctrl+c":
		m.quitting = true
		return m, tea.Quit
	case "ctrl+r":
		// Reload manifests from whichever store the install reads.
		m.log.appendLog(dimStyle.Render("Reloading manifests..."))
		cfg := m.cfg
		s3c, def := m.s3client, m.defaultStore()
		return m, func() tea.Msg {
			store, err := loadManifestStore(context.Background(), cfg, s3c, def)
			if err != nil {
				return cmdOutputMsg{err: fmt.Errorf("reload manifests: %w", err)}
			}
			return storeRefreshMsg{store: store}
		}
	case "tab":
		m = m.toggleFocus()
		return m, nil
	}

	switch m.focus {
	case focusSources:
		return m.handleSourcesKey(msg)
	case focusDetails:
		return m.handleDetailsKey(msg)
	default:
		return m.handleLogKey(msg)
	}
}

// handleDetailsKey handles keypresses when Details pane has focus.
func (m appModel) handleDetailsKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "up", "k":
		m.details.ScrollUp()
	case "down", "j":
		m.details.ScrollDown()
	case "tab", "esc":
		m = m.toggleFocus()
	case "q":
		m.popup = popupModel{
			kind:    popupConfirm,
			message: "Quit bodega?",
			onYes: func() {
				m.quitting = true
			},
			pendingAsyncCmd: tea.Quit,
		}
		return m, nil
	}
	return m, nil
}

// handlePopupKey dispatches key events to the appropriate popup handler.
// For popups that carry an async command (confirm, build menu), the command
// is stored in popup.pendingAsyncCmd and returned here after dismissal so
// bubbletea can dispatch it.
func (m appModel) handlePopupKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := msg.String()

	switch m.popup.kind {
	case popupChoice:
		if m.popup.HandleChoiceKey(key) {
			chosen, purpose := m.popup.chosen, m.popup.choiceFor
			m.popup.dismiss()
			if chosen == "" {
				return m, nil
			}
			if purpose == choiceIntegration {
				p, err := m.openIntegrationForm(chosen)
				if err != nil {
					m.log.appendLog(errorStyle.Render("Integrations: " + err.Error()))
					return m, nil
				}
				m.popup = p
				return m, nil
			}
			return m.beginInit(chosen)
		}
		return m, nil

	case popupInitPending:
		if key == "esc" {
			m.popup.initCancel()
			m.popup.dismiss()
			m.log.appendLog(dimStyle.Render("Init canceled"))
		}
		return m, nil

	case popupBuildMenu:
		dismissed := m.popup.HandleBuildMenuKey(key)
		if dismissed {
			cmd := m.popup.pendingAsyncCmd
			m.popup.pendingAsyncCmd = nil
			return m, cmd
		}
		return m, nil

	case popupForm:
		// JSON overlay intercepts all input when active.
		if m.popup.jsonInput {
			applyFn := m.makeJSONApplyFn()
			dismissed, cmd := m.popup.HandleJSONOverlayKey(msg, applyFn)
			_ = dismissed
			return m, cmd
		}

		if key == "ctrl+t" && m.popup.onTest != nil && !m.popup.selectOpen {
			m.log.appendLog(dimStyle.Render("Testing integration with one real query..."))
			return m, m.popup.onTest(m.popup.formFields)
		}

		// Open JSON overlay on "j" key (before printable-rune handling).
		if key == "j" && !m.popup.selectOpen && !m.popup.integrationForm {
			initialJSON := formFieldsToJSON(m.popup.formFields)
			m.popup.OpenJSONOverlay(m.width, m.height, initialJSON, m.popup.formTitle)
			return m, nil
		}

		// Ctrl+T: load defaults into form fields.
		if key == "ctrl+t" && !m.popup.selectOpen && !m.popup.integrationForm {
			m.popup.formFields = configDefaultFields()
			if m.popup.onChange != nil {
				m.popup.onChange(&m.popup)
			}
			m.log.appendLog(dimStyle.Render("Config form populated with defaults"))
			return m, nil
		}

		// Ctrl+R: reset to defaults with confirmation.
		//
		// The reset reaches the eleven fields this form edits and nothing else,
		// and Save writes only what differs from the resolved config, so both
		// the prompt and the report name the fields rather than the file. A
		// line saying the config was reset left an admin_permit_cidr of
		// 0.0.0.0/0 in place under a success message (#183, #227).
		if key == "ctrl+r" && !m.popup.selectOpen && !m.popup.integrationForm {
			m.popup = popupModel{
				kind:    popupConfirm,
				message: "Reset this form's fields to their defaults and save?\nConfig keys the form does not edit are left as they are.",
				onYes: func() {
					m.cfg.Bucket = ""
					m.cfg.Region = config.DefaultRegion
					m.cfg.BuildRoot = config.DefaultBuildRoot
					m.cfg.ManifestDir = config.DefaultManifestDir(m.cfg.StoragePath)
					m.cfg.LogDir = config.DefaultLogDir
					m.cfg.LogWindowHeight = config.DefaultLogWindowHeight
					m.cfg.AptRoot = ""
					m.cfg.GitRoot = ""
					m.cfg.PypiRoot = ""
					m.cfg.BinaryRoot = ""
					m.cfg.Clear(allConfigFormKeys()...)
					path, written, err := m.cfg.SaveReport()
					switch {
					case err != nil:
						m.log.appendLog(errorStyle.Render("Failed to save: " + err.Error()))
					case len(written) == 0:
						m.log.appendLog(dimStyle.Render(path + " named none of this form's keys; it is unchanged"))
					default:
						m.log.appendLog(successStyle.Render("Removed " + strings.Join(written, ", ") + " from " + path))
					}
				},
				pendingAsyncCmd: nil,
			}
			return m, nil
		}

		// Bracketed paste: insert all runes at once.
		if msg.Paste && len(msg.Runes) > 0 {
			for _, r := range msg.Runes {
				m.popup.HandleFormRune(r)
			}
			return m, nil
		}

		// Printable runes (not control keys) go to the active field.
		if len(msg.Runes) == 1 {
			isControl := key == "enter" || key == "tab" || key == "shift+tab" || key == "backspace" || key == "esc" ||
				key == "up" || key == "down" || key == "left" || key == "right" || key == "home" || key == "end"
			// Space is a control key on checkbox, Select, and LabelSelect fields.
			if key == " " && m.popup.formCursor < len(m.popup.formFields) {
				f := m.popup.formFields[m.popup.formCursor]
				if f.Checkbox || f.Select || f.LabelSelect {
					isControl = true
				}
			}
			if !isControl {
				m.popup.HandleFormRune(msg.Runes[0])
				return m, nil
			}
		}
		dismissed := m.popup.HandleFormKey(key)
		if dismissed {
			// Refresh the sources tree in case the form modified the store
			// (create, edit). Harmless no-op if nothing changed.
			m.sources.Refresh(m.store, m.statuses)
			// Navigate to the newly created entry if one was just saved.
			if m.lastCreatedName != "" {
				m.sources.CursorToEntry(m.lastCreatedType, m.lastCreatedName)
				m.lastCreatedType = ""
				m.lastCreatedName = ""
			}
			m.syncDetails()
			return m, nil
		}
		return m, nil

	case popupJSONEdit:
		// The raw-JSON edit popup is the textarea overlay for its entire
		// lifecycle — always route keys to the JSON overlay handler. On
		// Ctrl+S, applyFn invokes onEditSave; a non-nil error keeps the
		// popup open with the error message shown at the bottom.
		applyFn := func(buf string) string {
			if m.popup.onEditSave == nil {
				return "no save handler configured"
			}
			if err := m.popup.onEditSave([]byte(buf)); err != nil {
				return err.Error()
			}
			return ""
		}
		dismissed, cmd := m.popup.HandleJSONOverlayKey(msg, applyFn)
		if dismissed {
			m.sources.Refresh(m.store, m.statuses)
			// Refresh rebuilds the tree collapsed and keeps only the row
			// index, which then points at an unrelated row. A version-scoped
			// save may have renamed its version, hence the header fallback.
			if !m.sources.CursorToNode(m.popup.editType, m.popup.editName, m.popup.editVersion) {
				m.sources.CursorToNode(m.popup.editType, m.popup.editName, "")
			}
			m.syncDetails()
			// Unlike popupForm, where the overlay is a sub-mode the form
			// returns to, this popup has nothing behind the textarea. Leaving
			// the kind set renders an empty box that swallows every key.
			m.popup.dismiss()
		}
		return m, cmd

	case popupAuditTable:
		_, cmd := m.popup.HandleAuditTableKey(msg)
		return m, cmd

	case popupQueue:
		if m.popup.queue.handleKey(msg) {
			m.popup.dismiss()
		}
		return m, nil

	case popupInventory:
		if m.popup.inventory.handleKey(msg) {
			m.popup.dismiss()
		}
		return m, nil

	case popupTokenManager:
		dismissed := m.popup.HandleTokenManagerKey(key)
		if dismissed {
			return m, nil
		}
		return m, nil

	default:
		// popupConfirm and popupHelp.
		switch key {
		case "y", "Y":
			cmd := m.popup.pendingAsyncCmd
			m.popup.confirm() // calls onYes synchronously, then clears popup
			return m, tea.Batch(cmd, m.fetchStorageStatus())
		case "n", "N", "esc", "?":
			m.popup.dismiss()
		}
		return m, nil
	}
}

// handleFilterKey handles keypresses while the / filter is active.
func (m appModel) handleFilterKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc", "enter":
		m.filterMode = false
	case "backspace":
		if len(m.filterInput) > 0 {
			runes := []rune(m.filterInput)
			m.filterInput = string(runes[:len(runes)-1])
		}
		m.sources.SetFilter(m.filterInput)
	default:
		if len(msg.Runes) > 0 {
			m.filterInput += string(msg.Runes)
			m.sources.SetFilter(m.filterInput)
		}
	}
	m.syncDetails()
	return m, nil
}

// handleLogSearchKey handles keypresses while the Log pane's / or f query is
// being typed. The query applies on every keystroke, so the pane shows what the
// current input matches before Enter commits it.
func (m appModel) handleLogSearchKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "enter":
		m.logSearchMode = false
	case "esc":
		m.logSearchMode = false
		m.logSearchInput = ""
		m.log.ClearSearch()
	case "backspace":
		if len(m.logSearchInput) > 0 {
			runes := []rune(m.logSearchInput)
			m.logSearchInput = string(runes[:len(runes)-1])
		}
		m.log.SetSearch(m.logSearchInput, m.logSearchFilter)
	default:
		if len(msg.Runes) > 0 {
			m.logSearchInput += string(msg.Runes)
			m.log.SetSearch(m.logSearchInput, m.logSearchFilter)
		}
	}
	return m, nil
}

// handleSourcesKey handles keypresses when Sources pane has focus.
func (m appModel) handleSourcesKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	node := m.sources.Selected()

	switch msg.String() {
	case "up", "k":
		m.sources.CursorUp()
		m.syncDetails()

	case "down", "j":
		m.sources.CursorDown()
		m.syncDetails()

	case "enter":
		m.sources.ToggleExpand()
		m.syncDetails()

	case "right", "l":
		m.sources.CursorToFirstChild()
		m.syncDetails()

	case "left", "h":
		m.sources.CursorToParent()
		m.syncDetails()

	case "q":
		m.popup = popupModel{
			kind:    popupConfirm,
			message: "Quit bodega?",
			onYes: func() {
				m.quitting = true
			},
			pendingAsyncCmd: tea.Quit,
		}
		return m, nil

	case "C":
		// The per-type roots are shown unconditionally. custom_paths used to
		// hide them and gated nothing: builder.rootFor reads each root
		// directly, so a root left in the file stayed in force while the form
		// stopped showing the value that was still deciding where artifacts
		// land.
		fields := []formField{
			{Label: "Bucket", Value: m.cfg.Bucket},
			{Label: "Region", Value: m.cfg.Region},
			{Label: "Build root", Value: m.cfg.BuildRoot},
			{Label: "APT root", Value: m.cfg.AptRoot},
			{Label: "Git root", Value: m.cfg.GitRoot},
			{Label: "PyPI root", Value: m.cfg.PypiRoot},
			{Label: "Binary root", Value: m.cfg.BinaryRoot},
		}
		fields = append(fields,
			formField{Label: "Manifest dir", Value: m.cfg.ManifestDir},
			formField{Label: "Log dir", Value: m.cfg.LogDir},
			formField{Label: "Log window height", Value: fmt.Sprintf("%d", m.cfg.LogWindowHeight)},
		)
		cfgRef := m.cfg // capture for closures
		p := popupModel{
			kind:       popupForm,
			formTitle:  "Configure bodega (" + config.ConfigPath() + ")",
			formNote:   "Deny list, admin CIDRs and trusted proxies are not here: the config file seeds them into the audit database on first start and is inert afterwards. Edit them with \"bodega acl deny\", \"bodega acl admin\" and \"bodega acl proxies\".",
			formFields: fields,
			onChange: func(p *popupModel) {
				// When Custom paths is toggled, show/hide per-type fields.
				custom := fieldValue(p.formFields, "Custom paths") == "yes"
				hasPerType := false
				for _, f := range p.formFields {
					if f.Label == "APT root" {
						hasPerType = true
						break
					}
				}
				if custom && !hasPerType {
					buildRoot := fieldValue(p.formFields, "Build root")
					p.formFields = append(p.formFields,
						formField{Label: "APT root", Value: buildRoot},
						formField{Label: "Git root", Value: buildRoot},
						formField{Label: "PyPI root", Value: buildRoot},
						formField{Label: "Binary root", Value: buildRoot},
					)
				} else if !custom && hasPerType {
					var filtered []formField
					for _, f := range p.formFields {
						if f.Label != "APT root" && f.Label != "Git root" && f.Label != "PyPI root" && f.Label != "Binary root" {
							filtered = append(filtered, f)
						}
					}
					p.formFields = filtered
					if p.formCursor >= len(p.formFields) {
						p.formCursor = len(p.formFields) - 1
					}
				}
			},
			onFormSave: func(fields []formField) {
				cfgRef.Bucket = fieldValue(fields, "Bucket")
				cfgRef.Region = fieldValue(fields, "Region")
				cfgRef.BuildRoot = fieldValue(fields, "Build root")
				cfgRef.ManifestDir = fieldValue(fields, "Manifest dir")
				cfgRef.LogDir = fieldValue(fields, "Log dir")
				if h := fieldValue(fields, "Log window height"); h != "" {
					var v int
					if _, err := fmt.Sscanf(h, "%d", &v); err == nil && v > 0 {
						cfgRef.LogWindowHeight = v
					}
				}
				cfgRef.AptRoot = fieldValue(fields, "APT root")
				cfgRef.GitRoot = fieldValue(fields, "Git root")
				cfgRef.PypiRoot = fieldValue(fields, "PyPI root")
				cfgRef.BinaryRoot = fieldValue(fields, "Binary root")
				cfgRef.Pin(editedConfigKeys(fields)...)
				path, written, err := cfgRef.SaveReport()
				switch {
				case err != nil:
					m.log.appendLog(errorStyle.Render("Failed to save config: " + err.Error()))
				case len(written) == 0:
					m.log.appendLog(dimStyle.Render("No changes to save; " + path + " is unchanged"))
				default:
					m.log.appendLog(successStyle.Render("Saved " + strings.Join(written, ", ") + " to " + path))
				}
			},
		}
		m.popup = p
		return m, nil

	case "?":
		m.popup.kind = popupHelp

	case "Q":
		m.popup = popupModel{kind: popupQueue, queue: newQueueView(m.auditDB, m.cfg)}
		return m, nil

	case "i":
		m.popup = popupModel{kind: popupInventory, inventory: newInventoryView(m.auditDB, m.cfg, m.store)}
		return m, nil

	case "T":
		// Open token manager popup.
		m.popup = popupModel{kind: popupTokenManager}
		if m.auditDB != nil {
			tokens, err := m.auditDB.ListTokens(context.Background())
			if err == nil {
				for _, t := range tokens {
					row := tokenDisplayRow{
						ID:      t.ID,
						Label:   t.Label,
						Comment: t.Comment,
					}
					if t.ExpiresAt != nil {
						row.Expires = t.ExpiresAt.Format("2006-01-02")
						row.Expired = t.ExpiresAt.Before(time.Now())
					} else {
						row.Expires = "never"
					}
					if t.LastUsed != nil {
						row.LastUsed = t.LastUsed.Format("2006-01-02 15:04")
					} else {
						row.LastUsed = "-"
					}
					m.popup.tokenList = append(m.popup.tokenList, row)
				}
			}
		}
		return m, nil

	case "/":
		m.filterMode = true
		m.filterInput = ""
		m.sources.SetFilter("")

	case " ", "m":
		// Toggle selection on current entry (and all children recursively).
		m.sources.ToggleMark()

	case "ctrl+a":
		// Select/deselect all entries.
		m.sources.SelectAll()

	case "b", "B":
		// Open build menu for marked entries (or current entry if none marked).
		entries := m.sources.MarkedEntries()
		if len(entries) == 0 {
			return m, nil
		}

		cfg := m.cfg
		store := m.store
		stores := m.stores
		auditDB := m.auditDB

		// Build a title showing what will be built.
		var title string
		if len(entries) == 1 {
			title = "Build: " + entries[0].Label
		} else {
			title = fmt.Sprintf("Build: %d selected package(s)", len(entries))
		}

		// Capture the entries for the closure.
		buildEntries := make([]struct{ typ, name string }, len(entries))
		for i, e := range entries {
			buildEntries[i] = struct{ typ, name string }{e.EntryType, e.Name}
		}

		p := popupModel{
			kind:       popupBuildMenu,
			buildTitle: title,
		}
		p.onBuildSelect = func(stage BuildStage, force bool) tea.Cmd {
			// Run entries sequentially to prevent log interleaving.
			var cmds []tea.Cmd
			for _, be := range buildEntries {
				cmds = append(cmds, executeStage(stage, be.typ, be.name, cfg, store, stores, auditDB, force))
			}
			m.sources.ClearMarks()
			return tea.Sequence(cmds...)
		}
		m.popup = p
		return m, nil

	case "S":
		if m.stores == nil {
			m.log.appendLog(errorStyle.Render("sync requires a configured storage backend"))
			return m, nil
		}
		m.log.appendLog(dimStyle.Render("Syncing all artifacts to storage..."))
		return m, executeSyncAll(nil, m.cfg, m.store, m.stores, m.auditDB)

	case "I":
		names := storage.S3TargetNames(m.cfg)
		if len(names) <= 1 {
			// With nothing to choose between, the default is resolved so a
			// local-driver install hears the refusal `bodega init` prints.
			name := storage.DefaultName
			if len(names) == 1 {
				name = names[0]
			}
			return m.beginInit(name)
		}
		m.popup = popupModel{
			kind:        popupChoice,
			choiceTitle: "Initialize which s3 backend?",
			choices:     names,
		}
		return m, nil

	case "L":
		m.popup = m.buildAuditPopup()
		return m, nil

	case "G":
		p, err := buildIntegrationPicker()
		if err != nil {
			m.log.appendLog(errorStyle.Render("Integrations: " + err.Error()))
			return m, nil
		}
		m.popup = p
		return m, nil

	case "v":
		m.log.appendLog(dimStyle.Render("Verifying manifests..."))
		return m, executeVerify(m.cfg, m.store)

	case "c":
		m.popup = m.buildCreatePopup()

	case "E":
		// E opens the raw-JSON editor. A version row edits a single scoped
		// VersionEntry; a package header edits the full PackageManifest. A
		// type-group header (no Name) has nothing concrete to edit and is
		// silently ignored.
		if node == nil || node.Name == "" {
			return m, nil
		}
		p, err := m.openEditPopup(node)
		if err != nil {
			m.log.appendLog(errorStyle.Render("Edit failed: " + err.Error()))
			return m, nil
		}
		m.popup = p

	case "H":
		entries := m.sources.MarkedEntries()
		if len(entries) == 0 {
			return m, nil
		}
		for _, e := range entries {
			toggleHidden(m.store, e.EntryType, e.Name, m.auditDB)
		}
		m.sources.Refresh(m.store, m.statuses)
		m.syncDetails()
		count := len(entries)
		if count == 1 {
			m.log.appendLog(dimStyle.Render(fmt.Sprintf("Toggled hidden on %s/%s", entries[0].EntryType, entries[0].Name)))
		} else {
			m.log.appendLog(dimStyle.Render(fmt.Sprintf("Toggled hidden on %d entries", count)))
		}

	case "d", "D":
		entries := m.sources.MarkedEntries()
		if len(entries) == 0 {
			return m, nil
		}
		var msg string
		if len(entries) == 1 {
			msg = fmt.Sprintf("Delete %s/%s from manifest?", entries[0].EntryType, entries[0].Name)
		} else {
			msg = fmt.Sprintf("Delete %d selected entries from manifests?", len(entries))
		}
		var cmds []tea.Cmd
		for _, e := range entries {
			cmds = append(cmds, executeDelete(e.EntryType, e.Name, m.cfg, m.store, m.auditDB))
		}
		m.popup = popupModel{
			kind:            popupConfirm,
			message:         msg,
			pendingAsyncCmd: tea.Sequence(cmds...),
		}

	case "R":
		entries := m.sources.MarkedEntries()
		if len(entries) == 0 {
			return m, nil
		}
		var msg string
		if len(entries) == 1 {
			msg = fmt.Sprintf("Remove stored %s/%s artifact from its backend?", entries[0].EntryType, entries[0].Name)
		} else {
			msg = fmt.Sprintf("Remove %d selected artifacts from their backends?", len(entries))
		}
		var cmds []tea.Cmd
		for _, e := range entries {
			cmds = append(cmds, executeRemoveStored(e.EntryType, e.Name, m.cfg, m.store, m.stores))
		}
		m.popup = popupModel{
			kind:            popupConfirm,
			message:         msg,
			pendingAsyncCmd: tea.Sequence(cmds...),
		}

	case "F":
		entries := m.sources.MarkedEntries()
		if len(entries) == 0 {
			return m, nil
		}
		var cmds []tea.Cmd
		for _, e := range entries {
			cmds = append(cmds, executeFreeze(e.EntryType, e.Name, m.cfg, m.store, m.auditDB))
		}
		return m, tea.Sequence(cmds...)
	}

	return m, nil
}

// handleLogKey handles keypresses when Log pane has focus.
func (m appModel) handleLogKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "up", "k":
		m.log.ScrollUp()
	case "down", "j":
		m.log.ScrollDown()
	case "/", "f":
		// / finds and scrolls to a match; f hides everything that does not
		// match. Both edit the same query, so switching between them keeps
		// what was already typed.
		m.logSearchMode = true
		m.logSearchFilter = msg.String() == "f"
		m.logSearchInput = m.log.query
		m.log.SetSearch(m.logSearchInput, m.logSearchFilter)
	case "n":
		m.log.NextMatch()
	case "N":
		m.log.PrevMatch()
	case "tab":
		m = m.toggleFocus()
	case "esc":
		// Esc drops an active query first; a second press changes pane.
		if m.log.Searching() {
			m.log.ClearSearch()
			return m, nil
		}
		m = m.toggleFocus()
	case "q":
		m.popup = popupModel{
			kind:    popupConfirm,
			message: "Quit bodega?",
			onYes: func() {
				m.quitting = true
			},
			pendingAsyncCmd: tea.Quit,
		}
		return m, nil
	}
	return m, nil
}

// toggleFocus cycles keyboard focus Sources > Details > Log > Sources.
func (m appModel) toggleFocus() appModel {
	m.sources.focused = false
	m.details.focused = false
	m.log.Blur()

	switch m.focus {
	case focusSources:
		m.focus = focusDetails
		m.details.focused = true
	case focusDetails:
		m.focus = focusLog
		m.log.Focus()
	default:
		m.focus = focusSources
		m.sources.focused = true
	}
	return m
}

// syncDetails pushes the currently selected tree node to the details pane.
func (m *appModel) syncDetails() {
	m.details.SetNode(m.sources.Selected())
}

// fieldValue returns the Value for the first form field whose Label matches key,
// or an empty string if not found.
// buildAuditPopup constructs a form popup for querying the audit trail.
func (m *appModel) buildAuditPopup() popupModel {
	logPane := m.log
	cfg := m.cfg
	width, height := m.width, m.height
	next := &popupModel{}

	p := popupModel{
		kind:      popupForm,
		formTitle: "Audit Log Query",
		nextPopup: next,
		formFields: []formField{
			{Label: "Event type", Value: "", Select: true,
				Options: auditEventOptions()},
			{Label: "Pkg type", Value: "", Select: true,
				Options: auditTypeOptions()},
			{Label: "Pkg name", Value: ""},
			{Label: "Client IP", Value: ""},
			{Label: "Limit", Value: "50"},
		},
	}

	p.onFormSave = func(fields []formField) {
		db, err := audit.OpenWithSink(cfg.AuditDB, audit.SinkConfig{Kind: cfg.AuditSink, DSN: cfg.AuditSinkDSN})
		if err != nil {
			logPane.appendLog(errorStyle.Render("Could not open audit store: " + err.Error()))
			return
		}
		defer db.Close()
		if !db.EventsQueryable() {
			logPane.appendLog(errorStyle.Render((&audit.UnqueryableSinkError{Sink: db.SinkName(), Op: "the audit events this pane lists"}).Error()))
			return
		}

		limit := 50
		if l := fieldValue(fields, "Limit"); l != "" {
			if v, err := fmt.Sscanf(l, "%d", &limit); v != 1 || err != nil {
				limit = 50
			}
		}

		f := audit.Filter{
			EventType: audit.EventType(fieldValue(fields, "Event type")),
			PkgType:   fieldValue(fields, "Pkg type"),
			PkgName:   fieldValue(fields, "Pkg name"),
			ClientIP:  fieldValue(fields, "Client IP"),
			Limit:     limit,
		}

		ctx := context.Background()
		events, err := db.Query(ctx, f)
		if err != nil {
			logPane.appendLog(errorStyle.Render("Audit query failed: " + err.Error()))
			return
		}

		if len(events) == 0 {
			logPane.appendLog(dimStyle.Render("No matching audit events."))
			return
		}

		logPane.appendLog(dimStyle.Render(fmt.Sprintf("Audit query returned %d events.", len(events))))
		*next = popupModel{
			kind:       popupAuditTable,
			auditTitle: fmt.Sprintf("Audit Log (%d events)", len(events)),
			auditTable: newAuditTable(events, width, height),
		}
	}

	return p
}

// auditColumns are the audit table's columns in display order. Width is filled
// in from the data by newAuditTable.
var auditColumns = []string{"TIMESTAMP", "EVENT", "TYPE", "NAME", "STATUS", "CLIENT", "DURATION"}

// auditNameColumn is the index of NAME, the column that gives up width first:
// a package path is the only cell long enough to push the rest off-screen, and
// the only one a reader can still identify from its head.
const auditNameColumn = 3

// elideHead shortens s to w cells by dropping its leading characters. Package
// names are paths, and the segment that identifies one is at the end.
func elideHead(s string, w int) string {
	runes := []rune(s)
	if w < 2 || len(runes) <= w {
		return s
	}
	return "…" + string(runes[len(runes)-(w-1):])
}

// newAuditTable builds the results table for an audit query. Column widths come
// from the data rather than a constant, because the values that overflow a
// guessed width (serve_fetch, dists/jammy-updates/InRelease) are the common
// case, not the exception.
func newAuditTable(events []audit.StoredEvent, screenW, screenH int) table.Model {
	rows := make([]table.Row, 0, len(events))
	for _, ev := range events {
		dur := ""
		if ev.DurationMs > 0 {
			dur = fmt.Sprintf("%dms", ev.DurationMs)
		}
		name := ev.PkgName
		if ev.PkgVersion != "" {
			name += "@" + ev.PkgVersion
		}
		rows = append(rows, table.Row{
			ev.Timestamp.Format("2006-01-02 15:04:05"),
			string(ev.EventType),
			ev.PkgType,
			name,
			ev.Status,
			ev.ClientIP,
			dur,
		})
	}

	// A column no event filled in (DURATION on served requests, for one) is
	// width spent on nothing, and NAME is the column paying for it.
	empty := make([]bool, len(auditColumns))
	for i := range empty {
		empty[i] = true
	}
	widths := make([]int, len(auditColumns))
	for i, title := range auditColumns {
		widths[i] = len(title)
	}
	for _, r := range rows {
		for i, cell := range r {
			if cell != "" {
				empty[i] = false
			}
			if w := lipgloss.Width(cell); w > widths[i] {
				widths[i] = w
			}
		}
	}

	// Each column costs its width plus the cell style's one-cell padding on
	// both sides. Anything over budget comes out of NAME, which truncates
	// with an ellipsis rather than shifting its neighbours.
	const cellPadding = 2
	budget := screenW*90/100 - 8
	total := 0
	for i, w := range widths {
		if empty[i] {
			continue
		}
		total += w + cellPadding
	}
	if over := total - budget; over > 0 {
		widths[auditNameColumn] -= over
		if widths[auditNameColumn] < 12 {
			widths[auditNameColumn] = 12
		}
	}

	// The table truncates a cell at its tail, which makes every
	// dists/<suite>/InRelease row read the same. Cut the head instead.
	for _, r := range rows {
		r[auditNameColumn] = elideHead(r[auditNameColumn], widths[auditNameColumn])
	}

	cols := make([]table.Column, 0, len(auditColumns))
	for i, title := range auditColumns {
		if empty[i] {
			continue
		}
		cols = append(cols, table.Column{Title: title, Width: widths[i]})
	}
	for i := range rows {
		kept := make(table.Row, 0, len(cols))
		for j, cell := range rows[i] {
			if empty[j] {
				continue
			}
			kept = append(kept, cell)
		}
		rows[i] = kept
	}

	// The table subtracts its header from the height it is given, so a table
	// asked for len(rows) shows one row fewer than it holds.
	height := len(rows) + 1
	if maxH := screenH - 10; height > maxH {
		height = maxH
	}
	if height < 4 {
		height = 4
	}

	t := table.New(
		table.WithColumns(cols),
		table.WithRows(rows),
		table.WithHeight(height),
		table.WithFocused(true),
	)
	st := table.DefaultStyles()
	st.Header = st.Header.Bold(true).Foreground(colorTypeLabel)
	st.Selected = st.Selected.Foreground(lipgloss.Color("255")).Background(colorSelectedBg)
	t.SetStyles(st)
	return t
}

func fieldValue(fields []formField, key string) string {
	for _, f := range fields {
		if f.Label == key {
			return f.Value
		}
	}
	return ""
}

// configFormKeys maps a config form label onto the config.json key it writes.
var configFormKeys = map[string]string{
	"Bucket":            "bucket",
	"Region":            "region",
	"Build root":        "build_root",
	"Manifest dir":      "manifest_dir",
	"Log dir":           "log_dir",
	"Log window height": "logwindow_height",
	"APT root":          "apt_root",
	"Git root":          "git_root",
	"PyPI root":         "pypi_root",
	"Binary root":       "binary_root",
}

// allConfigFormKeys names every config.json key the form owns. Ctrl+R removes
// exactly these, so every other key in the file stays whoever else's setting it
// was.
func allConfigFormKeys() []string {
	keys := make([]string, 0, len(configFormKeys))
	for _, k := range configFormKeys {
		keys = append(keys, k)
	}
	return keys
}

// editedConfigKeys names the config keys behind the fields the operator typed
// in. Save writes only what differs from the resolved config, which is what
// keeps `bodega --manifest-dir /srv/m shell` plus a save from pinning the flag;
// the fields are prefilled from that same resolved config, so an operator who
// does mean to pin it types a value the diff cannot see. These keys are pinned
// so they are written either way.
func editedConfigKeys(fields []formField) []string {
	var keys []string
	for _, f := range fields {
		if !f.edited {
			continue
		}
		if key, ok := configFormKeys[f.Label]; ok {
			keys = append(keys, key)
		}
	}
	return keys
}

// Edit popup: leaf nodes → scoped single-version blob; package header → full
// manifest. Save path is shared with pkg edit CLI and the web API.
func (m *appModel) openEditPopup(node *TreeNode) (popupModel, error) {
	ctx := context.Background()
	pm, err := m.store.GetPackage(ctx, node.EntryType, node.Name)
	if err != nil {
		return popupModel{}, fmt.Errorf("load %s/%s: %w", node.EntryType, node.Name, err)
	}
	if pm == nil {
		return popupModel{}, fmt.Errorf("%s/%s not found", node.EntryType, node.Name)
	}

	var target any
	editVersion := ""
	if node.Version != "" {
		scoped := pm.ScopeToVersion(node.Version)
		if scoped == nil {
			return popupModel{}, fmt.Errorf("version %q not found in %s/%s", node.Version, node.EntryType, node.Name)
		}
		target = scoped
		editVersion = node.Version
	} else {
		target = pm
	}
	payload, err := json.MarshalIndent(target, "", "  ")
	if err != nil {
		return popupModel{}, fmt.Errorf("marshal edit target: %w", err)
	}

	title := "Edit: " + node.EntryType + "/" + node.Name
	if editVersion != "" {
		title += "@" + editVersion
	}

	p := popupModel{
		kind:        popupJSONEdit,
		editType:    node.EntryType,
		editName:    node.Name,
		editVersion: editVersion,
	}
	p.OpenJSONOverlay(m.width, m.height, string(payload), title)
	p.onEditSave = m.makeEditSave(node.EntryType, node.Name, editVersion)
	return p, nil
}

func (m *appModel) makeEditSave(entryType, entryName, editVersion string) func(buf []byte) error {
	return func(buf []byte) error {
		ctx := context.Background()
		pm, err := m.store.GetPackage(ctx, entryType, entryName)
		if err != nil {
			return fmt.Errorf("reload %s/%s: %w", entryType, entryName, err)
		}
		if pm == nil {
			return fmt.Errorf("%s/%s disappeared during edit", entryType, entryName)
		}
		beforeJSON, _ := json.MarshalIndent(pm, "", "  ")

		if editVersion == "" {
			// Rename via edit is blocked below; use create/delete for that.
			var edited manifest.PackageManifest
			if err := json.Unmarshal(buf, &edited); err != nil {
				return fmt.Errorf("parse JSON: %w", err)
			}
			if edited.Name != pm.Name || edited.Type != pm.Type {
				return fmt.Errorf("cannot change Name or Type via edit (was %s/%s, got %s/%s)",
					pm.Type, pm.Name, edited.Type, edited.Name)
			}
			edited.ConfigVersion = manifest.CurrentConfigVersion
			*pm = edited
		} else {
			var scoped manifest.PackageManifest
			if err := json.Unmarshal(buf, &scoped); err != nil {
				return fmt.Errorf("parse JSON: %w", err)
			}
			if len(scoped.Versions) != 1 {
				return fmt.Errorf("expected exactly one entry in versions[], got %d", len(scoped.Versions))
			}
			newVE := scoped.Versions[0]
			idx := -1
			for i, ve := range pm.Versions {
				if ve.Version == editVersion || ve.Ref == editVersion {
					idx = i
					break
				}
			}
			if idx < 0 {
				return fmt.Errorf("version %q no longer present in %s/%s", editVersion, entryType, entryName)
			}
			pm.Versions[idx] = newVE
		}

		// Mirrors pkg import's enforceImportPolicy.
		if m.auditDB != nil {
			checker := policy.NewChecker(m.auditDB)
			for _, ve := range pm.Versions {
				candidate := policy.CandidateFor(pm.Type, pm.Name, ve.URL)
				if candidate == "" {
					continue
				}
				if err := checker.Check(ctx, pm.Type, candidate); err != nil {
					return fmt.Errorf("policy check: %w", err)
				}
			}
		}

		if err := m.store.SavePackage(ctx, pm); err != nil {
			return fmt.Errorf("save package: %w", err)
		}
		if err := m.store.SaveIndex(ctx); err != nil {
			return fmt.Errorf("save index: %w", err)
		}

		if m.auditDB != nil {
			afterJSON, _ := json.MarshalIndent(pm, "", "  ")
			_ = m.auditDB.Record(ctx, audit.Event{
				EventType:  audit.EventEdit,
				PkgType:    entryType,
				PkgName:    entryName,
				PkgVersion: editVersion,
				Actor:      audit.CurrentActor(),
				Status:     "success",
				Details:    audit.FormatDiff(beforeJSON, afterJSON),
			})
		}

		target := entryName
		if editVersion != "" {
			target += "@" + editVersion
		}
		m.log.appendLog(successStyle.Render("Updated " + entryType + "/" + target))
		return nil
	}
}

// --- Create form helpers ---

// createTypeOptions is the alphabetically sorted list of types for the create form,
// with a placeholder prompt as the first entry.
var createTypeOptions = []string{
	"Select...",
	manifest.TypeApt,
	manifest.TypeBinary,
	manifest.TypeCargo,
	manifest.TypeComposer,
	manifest.TypeDistfiles,
	manifest.TypeFreeBSD,
	manifest.TypeGit,
	manifest.TypeGomod,
	manifest.TypeHelm,
	manifest.TypeMaven,
	manifest.TypeNpm,
	manifest.TypeOCI,
	manifest.TypePypi,
	manifest.TypeRpm,
	manifest.TypeRubygems,
}

// auditEventOptions is the event-type filter for the audit query form, with
// an empty first entry meaning "any event". audit.EventTypes supplies the
// rest, so an event the TUI records is always one the form can select.
func auditEventOptions() []string {
	types := audit.EventTypes()
	out := make([]string, 0, len(types)+1)
	out = append(out, "")
	for _, t := range types {
		out = append(out, string(t))
	}
	return out
}

// auditTypeOptions is the package-type filter for the audit query form, with an
// empty first entry meaning "any type".
//
// Derived from AllTypes rather than written out: this list was hardcoded to
// eight values and lost cargo, and unlike createTypeOptions no test held it to
// anything. A filter missing a type silently returns no rows for it, which
// reads as "nothing happened" rather than as a bug.
func auditTypeOptions() []string {
	out := make([]string, 0, len(manifest.AllTypes)+1)
	out = append(out, "")
	return append(out, manifest.AllTypes...)
}

// buildCreatePopup constructs the initial popupModel for the "c" create flow.
// It starts with only the Type Select field; the onChange hook rebuilds the
// remaining fields when the user confirms a type selection.
func (m *appModel) buildCreatePopup() popupModel {
	store := m.store
	logPane := m.log

	p := popupModel{
		kind:      popupForm,
		formTitle: "Create Entry",
		formFields: []formField{
			{
				Label:   "Type",
				Value:   "Select...",
				Select:  true,
				Options: createTypeOptions,
			},
		},
	}

	// Don't expand fields yet -- user must select a type first.

	p.onChange = func(pp *popupModel) {
		entryType := fieldValueFromSlice(pp.formFields, "Type")
		pp.formFields = rebuildCreateFields(entryType, pp.formFields)
		// Update checksum hint on every change.
		updateChecksumHint(pp.formFields)

		// Auto-fill Name from Source URL when navigating away from it.
		if pp.prevCursor != pp.formCursor &&
			pp.prevCursor < len(pp.formFields) &&
			pp.formFields[pp.prevCursor].Label == "Source URL" {
			urlVal := fieldValueFromSlice(pp.formFields, "Source URL")
			if urlVal != "" && strings.Contains(urlVal, "://") {
				nameVal := fieldValueFromSlice(pp.formFields, "Name")
				if nameVal == "" {
					derived := extractNameFromURL(urlVal, entryType)
					for i := range pp.formFields {
						if pp.formFields[i].Label == "Name" {
							pp.formFields[i].Value = derived
							pp.formFields[i].cursor = len([]rune(derived))
							break
						}
					}
				}
			}
		}

		// Auto-fill Name from Package Name when navigating away from it.
		if pp.prevCursor != pp.formCursor &&
			pp.prevCursor < len(pp.formFields) &&
			pp.formFields[pp.prevCursor].Label == "Package Name" {
			pkgName := fieldValueFromSlice(pp.formFields, "Package Name")
			if pkgName != "" {
				nameVal := fieldValueFromSlice(pp.formFields, "Name")
				if nameVal == "" {
					for i := range pp.formFields {
						if pp.formFields[i].Label == "Name" {
							pp.formFields[i].Value = pkgName
							pp.formFields[i].cursor = len([]rune(pkgName))
							break
						}
					}
				}
			}
		}
	}

	p.validate = func(fields []formField) string {
		if msg := validateCreateFields(fields); msg != "" {
			return msg
		}
		entryType := fieldValueFromSlice(fields, "Type")
		name := fieldValueFromSlice(fields, "Name")
		ctx := context.Background()
		pm, _ := store.GetPackage(ctx, entryType, name)
		if pm != nil {
			return fmt.Sprintf("%s/%s already exists", entryType, name)
		}
		return ""
	}

	p.onFormSave = func(fields []formField) {
		if err := saveCreateEntry(store, fields); err != nil {
			logPane.appendLog(errorStyle.Render("Create failed: " + err.Error()))
		} else {
			entryType := fieldValueFromSlice(fields, "Type")
			name := fieldValueFromSlice(fields, "Name")
			if name == "" {
				name = extractNameFromURL(fieldValueFromSlice(fields, "Source URL"), entryType)
			}
			if name == "" {
				if pkgName := fieldValueFromSlice(fields, "Package Name"); pkgName != "" {
					name = pkgName
				}
			}
			m.lastCreatedType = entryType
			m.lastCreatedName = name
			logPane.appendLog(successStyle.Render(
				fmt.Sprintf("Created %s/%s", entryType, name),
			))

			// Apt post-create: resolve concrete version + dependency discovery.
			if entryType == manifest.TypeApt {
				aptMode := fieldValueFromSlice(fields, "Apt Mode")
				pkgName := fieldValueFromSlice(fields, "Package Name")

				// Auto-resolve concrete version when * (any) is used.
				if aptMode == "Package Name" && pkgName != "" {
					version := fieldValueFromSlice(fields, "Version")
					if version == "*" || version == "" {
						ctx := context.Background()
						var resolveBuf strings.Builder
						builder.ResolveAndCreateConcreteVersion(ctx, store, pkgName, &resolveBuf)
						if resolveBuf.Len() > 0 {
							logPane.appendLog(dimStyle.Render(strings.TrimSpace(resolveBuf.String())))
						}
					}
				}

				// Dependency discovery.
				includeDeps := fieldValueFromSlice(fields, "Include Deps")
				if aptMode == "Package Name" && includeDeps != "None" {
					depth := "direct"
					if includeDeps == "Transitive" {
						depth = "transitive"
					}
					var buf strings.Builder
					deps := builder.DiscoverAptDeps(store, pkgName, depth, &buf)
					if buf.Len() > 0 {
						logPane.appendLog(dimStyle.Render(strings.TrimSpace(buf.String())))
					}
					if len(deps) > 0 {
						ctx := context.Background()
						var importBuf strings.Builder
						added := builder.ImportAptDeps(ctx, store, name, deps, &importBuf)
						if importBuf.Len() > 0 {
							logPane.appendLog(dimStyle.Render(strings.TrimSpace(importBuf.String())))
						}
						logPane.appendLog(successStyle.Render(
							fmt.Sprintf("Discovered %d deps for %s, added %d new entries", len(deps), pkgName, added),
						))
					} else {
						logPane.appendLog(dimStyle.Render("No dependencies found for " + pkgName))
					}
				}
			}

			// Record create audit event with the full new manifest.
			if m.auditDB != nil {
				ctx := context.Background()
				if pm, err := store.GetPackage(ctx, entryType, name); err == nil && pm != nil {
					afterJSON, _ := json.MarshalIndent(pm, "", "  ")
					_ = m.auditDB.Record(ctx, audit.Event{
						EventType: audit.EventCreate,
						PkgType:   entryType,
						PkgName:   name,
						Actor:     audit.CurrentActor(),
						Status:    "success",
						Details:   audit.FormatDiff(nil, afterJSON),
					})
				}
			}
		}
	}

	return p
}

// rebuildCreateFields returns a new field slice appropriate for entryType,
// carrying over any values already entered into matching fields from prev.
// The Type field (index 0) is always preserved as the first element.
func rebuildCreateFields(entryType string, prev []formField) []formField {
	prevValues := make(map[string]string, len(prev))
	prevCursors := make(map[string]int, len(prev))
	prevLabelSelect := make(map[string]string, len(prev))
	for _, f := range prev {
		prevValues[f.Label] = f.Value
		prevCursors[f.Label] = f.cursor
		if f.LabelSelect {
			prevLabelSelect[f.Label] = f.LabelSelectValue
		}
	}

	typeField := formField{
		Label:   "Type",
		Value:   entryType,
		Select:  true,
		Options: createTypeOptions,
	}

	// If no type selected yet, just return the type field alone.
	if entryType == "Select..." || entryType == "" {
		return []formField{typeField}
	}

	restore := func(label, defaultVal string) string {
		if v, ok := prevValues[label]; ok && v != "" {
			return v
		}
		return defaultVal
	}

	restoreCursors := func(fields []formField) []formField {
		for i := range fields {
			if c, ok := prevCursors[fields[i].Label]; ok {
				fields[i].cursor = c
			}
		}
		return fields
	}

	switch entryType {
	case manifest.TypeGit:
		return restoreCursors([]formField{
			typeField,
			{Label: "Name", Value: restore("Name", ""),
				Hint: "leave blank to derive from Source URL"},
			{Label: "Source URL", Value: restore("Source URL", "")},
			{Label: "Ref", Value: restore("Ref", "")},
			{Label: "Skip validation", Value: restore("Skip validation", "no"), Checkbox: true,
				Hint: "skip URL/ref reachability check"},
			{Label: "Auto-import deps", Value: restore("Auto-import deps", "yes"), Checkbox: true,
				Hint: "auto-import discovered dependencies; disable for interactive review"},
		})

	case manifest.TypePypi:
		modeVal := restore("Mode", "hosted")
		isProxy := modeVal == "proxy"
		constraintVal := prevLabelSelect["Version"]
		if constraintVal == "" {
			constraintVal = "exact (=)"
		}
		if !isProxy {
			constraintVal = "exact (=)"
		}
		versionDisabled := constraintVal == "latest (*)"
		versionVal := restore("Version", "")
		if versionDisabled {
			versionVal = "*"
		}
		return restoreCursors([]formField{
			typeField,
			{Label: "Mode", Value: modeVal, Select: true,
				Options: []string{"hosted", "proxy"},
				Hint:    "hosted = build wheels locally; proxy = fetch from upstream PyPI on demand"},
			{Label: "Name", Value: restore("Name", ""),
				Hint: "pip package specifier, e.g. examplesdk or social-auth-core[openidconnect]"},
			{Label: "Version", Value: versionVal, Disabled: versionDisabled,
				LabelSelect: true, LabelSelectValue: constraintVal,
				LabelSelectOptions: []string{"exact (=)", "compatible (^)", "patch (~)", "latest (*)"},
				Hint:               "e.g. 1.6.1 (leave blank for latest)"},
			{Label: "Required By", Value: restore("Required By", ""),
				Hint: "comma-separated, e.g. widget,standalone"},
		})

	case manifest.TypeBinary:
		latestVal := restore("Latest", "no")
		versionDisabled := latestVal == "yes"
		versionVal := restore("Version", "")
		if latestVal == "yes" {
			versionVal = "latest"
		}
		checksumVal := restore("Checksum", "")
		return restoreCursors([]formField{
			typeField,
			{Label: "Name", Value: restore("Name", ""),
				Hint: "leave blank to derive from Source URL"},
			{Label: "Version", Value: versionVal, Disabled: versionDisabled,
				LabelSelect: true, LabelSelectValue: "exact (=)",
				LabelSelectOptions: []string{"exact (=)", "compatible (^)", "patch (~)", "latest (*)"}},
			{Label: "Source URL", Value: restore("Source URL", "")},
			{Label: "Filename", Value: restore("Filename", ""),
				Hint: "leave empty to derive from Source URL"},
			{Label: "Checksum", Value: checksumVal,
				Hint: checksumHint(checksumVal)},
			{Label: "Latest", Value: latestVal, Checkbox: true},
			{Label: "Skip validation", Value: restore("Skip validation", "no"), Checkbox: true,
				Hint: "skip URL reachability check"},
		})

	case manifest.TypeGomod:
		modeVal := restore("Mode", "hosted")
		isProxy := modeVal == "proxy"
		constraintVal := prevLabelSelect["Version"]
		if constraintVal == "" {
			constraintVal = "exact (=)"
		}
		if !isProxy {
			constraintVal = "exact (=)"
		}
		versionDisabled := constraintVal == "latest (*)"
		versionVal := restore("Version", "")
		if versionDisabled {
			versionVal = "*"
		}
		checksumVal := restore("Checksum", "")
		return restoreCursors([]formField{
			typeField,
			{Label: "Mode", Value: modeVal, Select: true,
				Options: []string{"hosted", "proxy"},
				Hint:    "hosted = stored artifacts only; proxy = fetch from upstream on cache miss"},
			{Label: "Name", Value: restore("Name", ""),
				Hint: "module path, e.g. example.com/example-corp/widget-sdk"},
			{Label: "Version", Value: versionVal, Disabled: versionDisabled,
				LabelSelect: true, LabelSelectValue: constraintVal,
				LabelSelectOptions: []string{"exact (=)", "compatible (^)", "patch (~)", "latest (*)"},
				Hint:               "e.g. v1.30.0"},
			{Label: "Source URL", Value: restore("Source URL", ""),
				Hint: "upstream GOPROXY URL; leave empty for proxy.golang.org"},
			{Label: "Checksum", Value: checksumVal,
				Hint: checksumHint(checksumVal)},
			{Label: "Skip validation", Value: restore("Skip validation", "no"), Checkbox: true,
				Hint: "skip URL reachability check"},
		})

	case manifest.TypeHelm:
		modeVal := restore("Mode", "hosted")
		isProxy := modeVal == "proxy"
		constraintVal := prevLabelSelect["Version"]
		if constraintVal == "" {
			constraintVal = "exact (=)"
		}
		if !isProxy {
			constraintVal = "exact (=)"
		}
		versionDisabled := constraintVal == "latest (*)"
		versionVal := restore("Version", "")
		if versionDisabled {
			versionVal = "*"
		}
		checksumVal := restore("Checksum", "")
		return restoreCursors([]formField{
			typeField,
			{Label: "Mode", Value: modeVal, Select: true,
				Options: []string{"hosted", "proxy"},
				Hint:    "hosted = stored artifacts only; proxy = fetch from upstream on cache miss"},
			{Label: "Name", Value: restore("Name", ""),
				Hint: "chart name, e.g. ingress-nginx"},
			{Label: "Version", Value: versionVal, Disabled: versionDisabled,
				LabelSelect: true, LabelSelectValue: constraintVal,
				LabelSelectOptions: []string{"exact (=)", "compatible (^)", "patch (~)", "latest (*)"}},
			{Label: "Source URL", Value: restore("Source URL", ""),
				Hint: "chart repo URL or direct .tgz download URL"},
			{Label: "App Version", Value: restore("App Version", "")},
			{Label: "Checksum", Value: checksumVal,
				Hint: checksumHint(checksumVal)},
			{Label: "Skip validation", Value: restore("Skip validation", "no"), Checkbox: true,
				Hint: "skip URL reachability check"},
		})

	case manifest.TypeNpm:
		modeVal := restore("Mode", "hosted")
		isProxy := modeVal == "proxy"
		constraintVal := prevLabelSelect["Version"]
		if constraintVal == "" {
			constraintVal = "exact (=)"
		}
		if !isProxy {
			constraintVal = "exact (=)"
		}
		versionDisabled := constraintVal == "latest (*)"
		versionVal := restore("Version", "")
		if versionDisabled {
			versionVal = "*"
		}
		checksumVal := restore("Checksum", "")
		return restoreCursors([]formField{
			typeField,
			{Label: "Mode", Value: modeVal, Select: true,
				Options: []string{"hosted", "proxy"},
				Hint:    "hosted = stored artifacts only; proxy = fetch from upstream on cache miss"},
			{Label: "Name", Value: restore("Name", ""),
				Hint: "package name, e.g. lodash or @scope/pkg"},
			{Label: "Version", Value: versionVal, Disabled: versionDisabled,
				LabelSelect: true, LabelSelectValue: constraintVal,
				LabelSelectOptions: []string{"exact (=)", "compatible (^)", "patch (~)", "latest (*)"}},
			{Label: "Source URL", Value: restore("Source URL", ""),
				Hint: "upstream registry URL; leave empty for registry.npmjs.org"},
			{Label: "Checksum", Value: checksumVal,
				Hint: checksumHint(checksumVal)},
			{Label: "Skip validation", Value: restore("Skip validation", "no"), Checkbox: true,
				Hint: "skip URL reachability check"},
		})

	case manifest.TypeCargo, manifest.TypeRubygems:
		nameHint, sourceHint := "crate name, e.g. serde or tokio", "sparse index URL; leave empty for index.crates.io"
		if entryType == manifest.TypeRubygems {
			nameHint, sourceHint = "gem name, exactly as published, e.g. rack or concurrent-ruby", "registry root; leave empty for rubygems_upstream"
		}
		modeVal := restore("Mode", "hosted")
		isProxy := modeVal == "proxy"
		constraintVal := prevLabelSelect["Version"]
		if constraintVal == "" {
			constraintVal = "exact (=)"
		}
		versionVal := restore("Version", "")
		versionDisabled := false
		if isProxy {
			versionVal = ""
			versionDisabled = true
		}
		checksumVal := restore("Checksum", "")
		return restoreCursors([]formField{
			typeField,
			{Label: "Mode", Value: modeVal, Select: true,
				Options: []string{"hosted", "proxy"},
				Hint:    "hosted = stored artifacts only; proxy = fetch from upstream on cache miss"},
			{Label: "Name", Value: restore("Name", ""),
				Hint: nameHint},
			{Label: "Version", Value: versionVal, Disabled: versionDisabled,
				LabelSelect: true, LabelSelectValue: constraintVal,
				LabelSelectOptions: []string{"exact (=)", "compatible (^)", "patch (~)", "latest (*)"}},
			{Label: "Source URL", Value: restore("Source URL", ""),
				Hint: sourceHint},
			{Label: "Checksum", Value: checksumVal,
				Hint: checksumHint(checksumVal)},
			{Label: "Skip validation", Value: restore("Skip validation", "no"), Checkbox: true,
				Hint: "skip URL reachability check"},
		})

	case manifest.TypeMaven:
		// No Source URL: every maven entry resolves through maven_upstreams,
		// and the route composes the path from the coordinate.
		modeVal := restore("Mode", "proxy")
		constraintVal := prevLabelSelect["Version"]
		if constraintVal == "" {
			constraintVal = "exact (=)"
		}
		return restoreCursors([]formField{
			typeField,
			{Label: "Mode", Value: modeVal, Select: true,
				Options: []string{"hosted", "proxy"},
				Hint:    "hosted = stored artifacts only; proxy = fetch from upstream on cache miss"},
			{Label: "Name", Value: restore("Name", ""),
				Hint: "<groupId>:<artifactId>, e.g. org.slf4j:slf4j-api"},
			{Label: "Version", Value: restore("Version", ""),
				LabelSelect: true, LabelSelectValue: constraintVal,
				LabelSelectOptions: []string{"exact (=)", "compatible (^)", "patch (~)", "latest (*)"}},
			{Label: "Checksum", Value: restore("Checksum", ""),
				Hint: checksumHint(restore("Checksum", ""))},
		})

	case manifest.TypeComposer:
		// No Source URL: every composer entry resolves through
		// composer_upstream, and each archive's URL comes from its metadata.
		modeVal := restore("Mode", "proxy")
		constraintVal := prevLabelSelect["Version"]
		if constraintVal == "" {
			constraintVal = "exact (=)"
		}
		return restoreCursors([]formField{
			typeField,
			{Label: "Mode", Value: modeVal, Select: true,
				Options: []string{"hosted", "proxy"},
				Hint:    "hosted = stored artifacts only; proxy = fetch from upstream on cache miss"},
			{Label: "Name", Value: restore("Name", ""),
				Hint: "<vendor>/<package>, e.g. symfony/console"},
			{Label: "Version", Value: restore("Version", ""),
				LabelSelect: true, LabelSelectValue: constraintVal,
				LabelSelectOptions: []string{"exact (=)", "compatible (^)", "patch (~)", "latest (*)"}},
			{Label: "Dist reference", Value: restore("Dist reference", ""),
				Hint: "the commit the archive is of; leave empty unless one is uploaded for it"},
			{Label: "Checksum", Value: restore("Checksum", ""),
				Hint: checksumHint(restore("Checksum", ""))},
		})

	case manifest.TypeOCI:
		// No Source URL: the registry is the first segment of the name, and
		// oci_upstreams says where bodega fetches it.
		modeVal := restore("Mode", "proxy")
		constraintVal := prevLabelSelect["Tag"]
		if constraintVal == "" {
			constraintVal = "exact (=)"
		}
		return restoreCursors([]formField{
			typeField,
			{Label: "Mode", Value: modeVal, Select: true,
				Options: []string{"hosted", "proxy"},
				Hint:    "hosted = stored artifacts only; proxy = fetch from upstream on cache miss"},
			{Label: "Name", Value: restore("Name", ""),
				Hint: "<registry>/<repository>, e.g. docker.io/library/nginx"},
			{Label: "Tag", Value: restore("Tag", ""),
				LabelSelect: true, LabelSelectValue: constraintVal,
				LabelSelectOptions: []string{"exact (=)", "compatible (^)", "patch (~)", "latest (*)"}},
			{Label: "Manifest digest", Value: restore("Manifest digest", ""),
				Hint: "sha256:<hex> of the manifest; leave empty unless one is uploaded for it"},
		})

	case manifest.TypeRpm:
		// No Source URL and no hosted mode: every rpm package is pulled
		// through a repository in rpm_upstreams, which a request names.
		constraintVal := prevLabelSelect["Version"]
		if constraintVal == "" {
			constraintVal = "exact (=)"
		}
		return restoreCursors([]formField{
			typeField,
			{Label: "Mode", Value: "proxy", Select: true,
				Options: []string{"proxy"},
				Hint:    "proxy = pulled through /rpm/ from the repositories in rpm_upstreams"},
			{Label: "Name", Value: restore("Name", ""),
				Hint: "the RPM package name, e.g. nginx"},
			{Label: "Version", Value: restore("Version", ""),
				Hint:        "epoch:version-release, the epoch left off when it is 0, e.g. 2:1.20.1-20.el9",
				LabelSelect: true, LabelSelectValue: constraintVal,
				LabelSelectOptions: []string{"exact (=)", "compatible (^)", "patch (~)", "latest (*)"}},
		})

	case manifest.TypeFreeBSD:
		// A freebsd entry is a repository, not a package, so the form asks
		// for the two halves of the path a pkg client composes: the
		// repository directory as the name, and the ABI above it as the
		// version. Nothing here asks for a build command — bodega produces
		// none of these bytes.
		return restoreCursors([]formField{
			typeField,
			{Label: "Mode", Value: restore("Mode", "hosted"), Select: true,
				Options: []string{"hosted", "proxy"},
				Hint:    "hosted = mirror the repository into storage; proxy = fetch from upstream on cache miss"},
			{Label: "Name", Value: restore("Name", ""),
				Hint: "repository directory, e.g. latest, quarterly or base_latest"},
			{Label: "ABI", Value: restore("ABI", ""),
				Hint: "the ${ABI} directory above the repository, e.g. FreeBSD:14:amd64"},
			{Label: "Source URL", Value: restore("Source URL", ""),
				Hint: "repository root with ${ABI} already substituted, e.g. https://pkg.freebsd.org/FreeBSD:14:amd64/latest"},
			{Label: "Skip validation", Value: restore("Skip validation", "no"), Checkbox: true,
				Hint: "skip URL reachability check"},
		})

	case manifest.TypeDistfiles:
		// A distfile is named, not versioned: the name is the distinfo name
		// with DIST_SUBDIR in it, and the digest comes from the ports tree
		// when it is fetched, so there is no version, URL or checksum to ask
		// for. Asking for a checksum here would invite the operator to type
		// the value this type exists to read from distinfo instead.
		return restoreCursors([]formField{
			typeField,
			{Label: "Name", Value: restore("Name", ""),
				Hint: "the name inside a distinfo line's parentheses, e.g. pcpustat/1.6.tar.bz2"},
		})

	default: // manifest.TypeApt
		aptMode := restore("Apt Mode", "Package Name")
		buildFrom := restore("Build From", "Git repo")
		versionVal := restore("Version", "")
		checksumVal := restore("Checksum", "")
		constraintVal := prevLabelSelect["Version"]
		if constraintVal == "" {
			constraintVal = "exact (=)"
		}

		isPkgName := aptMode == "Package Name"
		isDirectURL := aptMode == "Direct URL"
		isSourceBuild := aptMode == "Source Build"
		isBuildFromGit := isSourceBuild && buildFrom == "Git repo"
		isBuildFromAptSrc := isSourceBuild && buildFrom == "apt-get source"

		var nameHint string
		switch {
		case isPkgName:
			nameHint = "leave blank to derive from Package Name"
		case isDirectURL, isBuildFromGit:
			nameHint = "leave blank to derive from Source URL"
		case isBuildFromAptSrc:
			nameHint = "leave blank to derive from Package Name"
		}

		return restoreCursors([]formField{
			typeField,
			{Label: "Apt Mode", Value: aptMode, Select: true,
				Options: []string{"Package Name", "Direct URL", "Source Build"},
				Hint:    "how to acquire the .deb package"},
			{Label: "Build From", Value: buildFrom, Select: true,
				Options:  []string{"Git repo", "apt-get source"},
				Disabled: !isSourceBuild,
				Hint:     "clone a git repo or rebuild official source package"},
			{Label: "Name", Value: restore("Name", ""),
				Hint: nameHint},
			{Label: "Package Name", Value: restore("Package Name", ""),
				Disabled: isDirectURL || isBuildFromGit,
				Hint:     "upstream apt package name, e.g. nginx"},
			{Label: "Version", Value: versionVal,
				LabelSelect: true, LabelSelectValue: constraintVal,
				LabelSelectOptions: []string{"exact (=)", "compatible (^)", "patch (~)", "latest (*)"}},
			{Label: "Source URL", Value: restore("Source URL", ""),
				Disabled: isPkgName || isBuildFromAptSrc,
				Hint:     "URL to .deb file or git repo"},
			{Label: "Build Cmd", Value: restore("Build Cmd", ""),
				Disabled: !isBuildFromGit,
				Hint:     "shell command to produce a .deb"},
			{Label: "Deb Glob", Value: restore("Deb Glob", ""),
				Disabled: !isSourceBuild,
				Hint:     "glob pattern to find .deb after build"},
			{Label: "Source Package", Value: restore("Source Package", ""),
				Hint: "Debian source package; Ubuntu and Debian advisories are keyed on it, not on the binary name"},
			{Label: "Capture Suite", Value: restore("Capture Suite", hostpkg.LocalAptSuite()),
				Hint: "release this version came from; blank records none rather than guessing"},
			{Label: "Include Deps", Value: restore("Include Deps", "None"), Select: true,
				Disabled: !isPkgName,
				Options:  []string{"None", "Direct", "Transitive"},
				Hint:     "auto-discover and add apt dependencies"},
			{Label: "Checksum", Value: checksumVal,
				Disabled: isPkgName,
				Hint:     checksumHint(checksumVal)},
			{Label: "Skip validation", Value: restore("Skip validation", "no"), Checkbox: true,
				Hint: "skip reachability/existence checks"},
		})
	}
}

// updateChecksumHint refreshes the Hint on any Checksum field based on its current Value.
func updateChecksumHint(fields []formField) {
	for i := range fields {
		if fields[i].Label == "Checksum" {
			fields[i].Hint = checksumHint(fields[i].Value)
		}
		// Handle Latest ↔ Version coupling for binary entries.
		if fields[i].Label == "Latest" {
			latestOn := fields[i].Value == "yes"
			for j := range fields {
				if fields[j].Label == "Version" && fields[j].LabelSelect {
					fields[j].Disabled = latestOn
					if latestOn {
						fields[j].Value = "latest"
					} else if fields[j].Value == "latest" {
						fields[j].Value = ""
					}
				}
			}
		}
		// Handle Mode ↔ Constraint coupling: constraint only active in proxy mode.
		if fields[i].Label == "Mode" && fields[i].Select {
			isProxy := fields[i].Value == "proxy"
			for j := range fields {
				if fields[j].Label == "Version" && fields[j].LabelSelect {
					if !isProxy {
						fields[j].LabelSelectValue = "equals"
						fields[j].Disabled = false
						if fields[j].Value == "*" {
							fields[j].Value = ""
						}
					}
				}
			}
		}
		// Handle Constraint ↔ Version coupling and dynamic hint.
		if fields[i].Label == "Version" && fields[i].LabelSelect {
			anyOn := fields[i].LabelSelectValue == "latest (*)"
			// Don't override if Latest is also active.
			latestOn := false
			for _, f := range fields {
				if f.Label == "Latest" && f.Value == "yes" {
					latestOn = true
					break
				}
			}
			if !latestOn {
				fields[i].Disabled = anyOn
				if anyOn {
					fields[i].Value = "*"
				} else if fields[i].Value == "*" {
					fields[i].Value = ""
				}
			}
			// Update hint based on selected constraint.
			switch fields[i].LabelSelectValue {
			case "exact (=)":
				fields[i].Hint = "only this exact version"
			case "compatible (^)":
				fields[i].Hint = "same major, any minor/patch (^5.2 = 5.2.0 to 5.x.x)"
			case "patch (~)":
				fields[i].Hint = "same major.minor, any patch (~5.2 = 5.2.0 to 5.2.x)"
			case "latest (*)":
				fields[i].Hint = "all available versions"
			}
		}
		// Note: Name auto-fill from URL is handled in the onChange callback
		// of buildCreatePopup, triggered only when navigating away from the URL field.
	}
}

// validateCreateFields returns a non-empty error message when the fields are not
// ready to be saved, or an empty string when everything is valid.
func validateCreateFields(fields []formField) string {
	entryType := fieldValueFromSlice(fields, "Type")
	if !isValidType(entryType) {
		return "select a valid type"
	}
	name := fieldValueFromSlice(fields, "Name")
	if name == "" {
		// Allow blank if we can derive from URL or Package Name.
		url := fieldValueFromSlice(fields, "Source URL")
		if url != "" {
			name = extractNameFromURL(url, entryType)
		}
		if name == "" {
			pkgName := fieldValueFromSlice(fields, "Package Name")
			if pkgName != "" {
				name = pkgName
			}
		}
		if name == "" {
			return "Name is required"
		}
	}
	switch entryType {
	case manifest.TypeApt:
		aptMode := fieldValueFromSlice(fields, "Apt Mode")
		switch aptMode {
		case "Package Name":
			if fieldValueFromSlice(fields, "Package Name") == "" {
				return "Package Name is required"
			}
		case "Direct URL":
			if fieldValueFromSlice(fields, "Source URL") == "" {
				return "Source URL is required for direct URL mode"
			}
		case "Source Build":
			buildFrom := fieldValueFromSlice(fields, "Build From")
			if buildFrom == "Git repo" && fieldValueFromSlice(fields, "Source URL") == "" {
				return "Source URL is required for git source build"
			}
			if buildFrom == "apt-get source" && fieldValueFromSlice(fields, "Package Name") == "" {
				return "Package Name is required for apt-get source build"
			}
		}
	case manifest.TypeGit:
		if fieldValueFromSlice(fields, "Source URL") == "" {
			return "Source URL is required for git entries"
		}
		if fieldValueFromSlice(fields, "Ref") == "" {
			return "Ref is required for git entries"
		}
	case manifest.TypeBinary:
		if fieldValueFromSlice(fields, "Source URL") == "" {
			return "Source URL is required for binary entries"
		}
	case manifest.TypeGomod:
		if fieldValueFromSlice(fields, "Version") == "" {
			return "Version is required for gomod entries"
		}
	case manifest.TypeHelm:
		if fieldValueFromSlice(fields, "Version") == "" {
			return "Version is required for helm entries"
		}
		if fieldValueFromSlice(fields, "Source URL") == "" {
			return "Source URL is required for helm entries"
		}
	case manifest.TypeNpm:
		if fieldValueFromSlice(fields, "Version") == "" {
			return "Version is required for npm entries"
		}
	case manifest.TypeCargo, manifest.TypeRubygems:
		if fieldValueFromSlice(fields, "Version") == "" {
			return "Version is required for " + entryType + " entries"
		}
	case manifest.TypeMaven:
		if group, artifact, ok := strings.Cut(fieldValueFromSlice(fields, "Name"), ":"); !ok || group == "" || artifact == "" {
			return "Name must be <groupId>:<artifactId> for maven entries, e.g. org.slf4j:slf4j-api"
		}
		if fieldValueFromSlice(fields, "Version") == "" {
			return "Version is required for maven entries"
		}
	case manifest.TypeComposer:
		if !manifest.ComposerValidName(fieldValueFromSlice(fields, "Name")) {
			return "Name must be a lowercase <vendor>/<package> for composer entries, e.g. symfony/console"
		}
		if fieldValueFromSlice(fields, "Version") == "" {
			return "Version is required for composer entries"
		}
		if ref := fieldValueFromSlice(fields, "Dist reference"); ref != "" && !manifest.ComposerValidReference(ref) {
			return "Dist reference must be a commit or tag name"
		}
	case manifest.TypeRpm:
		if !manifest.RpmValidName(fieldValueFromSlice(fields, "Name")) {
			return "Name must be an RPM package name for rpm entries, e.g. nginx"
		}
		if !manifest.RpmValidEVR(fieldValueFromSlice(fields, "Version")) {
			return "Version must be epoch:version-release for rpm entries, e.g. 2:1.20.1-20.el9"
		}
	case manifest.TypeOCI:
		registry, repo, _ := strings.Cut(fieldValueFromSlice(fields, "Name"), "/")
		if !manifest.OCIValidRegistryName(registry) || !manifest.OCIValidRepository(repo) {
			return "Name must be a lowercase <registry>/<repository> for oci entries, e.g. docker.io/library/nginx"
		}
		if !manifest.OCIValidTag(fieldValueFromSlice(fields, "Tag")) {
			return "Tag is required for oci entries: letters, digits, '_', '.' and '-', up to 128"
		}
		if d := fieldValueFromSlice(fields, "Manifest digest"); d != "" && !manifest.OCIValidDigest(d) {
			return "Manifest digest must be sha256:<64 hex>"
		}
	case manifest.TypeFreeBSD:
		// Both halves of the path a pkg client composes, checked against what
		// the route will accept rather than against emptiness: an entry whose
		// ABI the route refuses is one whose every request answers 400, and
		// here is where that costs a keystroke instead of an incident.
		abi := fieldValueFromSlice(fields, "ABI")
		if abi == "" {
			return "ABI is required for freebsd entries, e.g. FreeBSD:14:amd64"
		}
		if !manifest.FreeBSDValidABI(abi) {
			return "ABI must be one path segment of letters, digits, '.', '_', '-' or ':', e.g. FreeBSD:14:amd64"
		}
		if !manifest.FreeBSDValidRepo(name) {
			return "Name must be the repository directory, one path segment, e.g. latest or base_latest"
		}
		if fieldValueFromSlice(fields, "Source URL") == "" {
			return "Source URL is required for freebsd entries: the repository root with ${ABI} substituted"
		}
	case manifest.TypeDistfiles:
		if err := manifest.DistfilesValidName(name); err != nil {
			return "Name must be a distinfo name, [DIST_SUBDIR/]file: " + err.Error()
		}
	}
	// Block save if checksum is present but invalid.
	chk := fieldValueFromSlice(fields, "Checksum")
	if chk != "" && detectChecksumAlgorithm(chk) == "" {
		return "invalid checksum value"
	}

	// Remote reachability checks (skipped when "Skip validation" is toggled).
	if fieldValueFromSlice(fields, "Skip validation") != "yes" {
		if msg := validateRemote(entryType, fields); msg != "" {
			return msg
		}
	}
	return ""
}

// validateRemote checks that remote resources (URLs, git refs) are reachable.
func validateRemote(entryType string, fields []formField) string {
	switch entryType {
	case manifest.TypeGit:
		url := fieldValueFromSlice(fields, "Source URL")
		ref := fieldValueFromSlice(fields, "Ref")
		return validateGitRef(url, ref)
	case manifest.TypeBinary:
		url := fieldValueFromSlice(fields, "Source URL")
		return validateURLReachable(url)
	case manifest.TypeApt:
		aptMode := fieldValueFromSlice(fields, "Apt Mode")
		switch aptMode {
		case "Direct URL":
			return validateURLReachable(fieldValueFromSlice(fields, "Source URL"))
		case "Source Build":
			buildFrom := fieldValueFromSlice(fields, "Build From")
			if buildFrom == "Git repo" {
				return validateURLReachable(fieldValueFromSlice(fields, "Source URL"))
			}
			// apt-get source: validate source package exists.
			pkgName := fieldValueFromSlice(fields, "Package Name")
			if pkgName != "" {
				return builder.ValidateAptSource(pkgName)
			}
		case "Package Name":
			pkgName := fieldValueFromSlice(fields, "Package Name")
			if pkgName != "" {
				return builder.ValidateAptPackage(pkgName)
			}
		}
	case manifest.TypeHelm:
		url := fieldValueFromSlice(fields, "Source URL")
		return validateURLReachable(url)
	case manifest.TypeGomod:
		url := fieldValueFromSlice(fields, "Source URL")
		if url != "" {
			return validateURLReachable(url)
		}
	case manifest.TypeNpm, manifest.TypeCargo, manifest.TypeRubygems:
		url := fieldValueFromSlice(fields, "Source URL")
		if url != "" {
			return validateURLReachable(url)
		}
	}
	return ""
}

// validateGitRef uses git ls-remote to verify the URL is reachable and the ref
// exists. Returns an error message or empty string on success.
func validateGitRef(url, ref string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "git", "ls-remote", "--refs", url).CombinedOutput()
	if err != nil {
		return fmt.Sprintf("cannot reach %s: %v", url, err)
	}
	// ls-remote output: "<sha>\t<refname>\n" per line.
	// Match ref against tag refs, branch refs, or exact ref names.
	lines := strings.Split(string(out), "\n")
	for _, line := range lines {
		parts := strings.Fields(line)
		if len(parts) < 2 {
			continue
		}
		remoteName := parts[1]
		// Match tags: refs/tags/v1.0.0
		if remoteName == "refs/tags/"+ref || remoteName == "refs/heads/"+ref || remoteName == ref {
			return ""
		}
	}
	return fmt.Sprintf("ref %q not found in %s", ref, url)
}

// validateURLReachable sends an HTTP HEAD request to verify the URL is reachable.
func validateURLReachable(url string) string {
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Head(url)
	if err != nil {
		return fmt.Sprintf("cannot reach %s: %v", url, err)
	}
	resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Sprintf("Source URL returned %d: %s", resp.StatusCode, url)
	}
	return ""
}

// toggleHidden flips the Hidden flag on all versions of a manifest entry and saves.
func toggleHidden(store *manifest.Store, entryType, name string, auditDB *audit.DB) {
	ctx := context.Background()
	pm, err := store.GetPackage(ctx, entryType, name)
	if err != nil || pm == nil {
		return
	}

	beforeJSON, _ := json.MarshalIndent(pm, "", "  ")

	// Determine new state: if all hidden, unhide; otherwise hide all.
	allHidden := len(pm.Versions) > 0
	for _, ve := range pm.Versions {
		if !ve.Hidden {
			allHidden = false
			break
		}
	}
	newState := !allHidden
	for i := range pm.Versions {
		pm.Versions[i].Hidden = newState
	}
	_ = store.SavePackage(ctx, pm)

	if auditDB != nil {
		afterJSON, _ := json.MarshalIndent(pm, "", "  ")
		_ = auditDB.Record(ctx, audit.Event{
			EventType: audit.EventHide,
			PkgType:   entryType,
			PkgName:   name,
			Actor:     audit.CurrentActor(),
			Status:    "success",
			Details:   audit.FormatDiff(beforeJSON, afterJSON),
		})
	}
}

// constraintToManifest maps the form dropdown value to a manifest constant.
// Returns "" for "equals" (the default, omitted from JSON).
func constraintToManifest(formVal string) string {
	switch formVal {
	case "latest (*)":
		return manifest.ConstraintAny
	case "compatible (^)":
		return manifest.ConstraintCompatible
	case "patch (~)":
		return manifest.ConstraintPatch
	default:
		return "" // "exact (=)" → omit
	}
}

// manifestToConstraint is constraintToManifest's inverse: the dropdown value
// a manifest constraint is shown under.
func manifestToConstraint(c string) string {
	switch c {
	case manifest.ConstraintAny:
		return "latest (*)"
	case manifest.ConstraintCompatible:
		return "compatible (^)"
	case manifest.ConstraintPatch:
		return "patch (~)"
	default:
		return "exact (=)"
	}
}

// saveCreateEntry builds the appropriate manifest VersionEntry from fields and
// adds it to the store via AddVersion, then persists the index.
func saveCreateEntry(store *manifest.Store, fields []formField) error {
	ctx := context.Background()
	entryType := fieldValueFromSlice(fields, "Type")
	name := fieldValueFromSlice(fields, "Name")
	if name == "" {
		name = extractNameFromURL(fieldValueFromSlice(fields, "Source URL"), entryType)
	}
	if name == "" {
		if pkgName := fieldValueFromSlice(fields, "Package Name"); pkgName != "" {
			name = pkgName
		}
	}

	var chksum *manifest.Checksum
	if chkVal := fieldValueFromSlice(fields, "Checksum"); chkVal != "" {
		algo := detectChecksumAlgorithm(chkVal)
		if algo != "" {
			chksum = &manifest.Checksum{Algorithm: algo, Value: chkVal}
		}
	}

	version := fieldValueFromSlice(fields, "Version")
	constraint := constraintToManifest(labelSelectValue(fields, "Version"))
	mode := fieldValueFromSlice(fields, "Mode")
	if mode == manifest.ModeHosted {
		mode = "" // omit default
	}

	ve := manifest.VersionEntry{
		Version:           version,
		URL:               fieldValueFromSlice(fields, "Source URL"),
		Mode:              mode,
		VersionConstraint: constraint,
		Checksum:          chksum,
	}

	switch entryType {
	case manifest.TypeApt:
		aptMode := fieldValueFromSlice(fields, "Apt Mode")
		switch aptMode {
		case "Package Name":
			ve.URL = ""
			ve.SourceName = fieldValueFromSlice(fields, "Package Name")
			ve.BuildCmd = ""
			ve.DebGlob = ""
		case "Direct URL":
			ve.SourceName = ""
			ve.BuildCmd = ""
			ve.DebGlob = ""
		case "Source Build":
			buildFrom := fieldValueFromSlice(fields, "Build From")
			if buildFrom == "Git repo" {
				ve.SourceName = ""
				ve.BuildCmd = fieldValueFromSlice(fields, "Build Cmd")
			} else {
				// apt-get source
				ve.URL = ""
				ve.SourceName = fieldValueFromSlice(fields, "Package Name")
				ve.BuildCmd = "dpkg-buildpackage -us -uc"
			}
			ve.DebGlob = fieldValueFromSlice(fields, "Deb Glob")
		}
		// SourceName is what `apt-get download` needs and SourcePackage is the
		// Debian source, which is the only key Ubuntu and Debian advisories
		// carry. An entry with no source package makes the OSV gate warn rather
		// than answer, because an empty result under a binary name cannot be
		// read as clean.
		ve.SourcePackage = fieldValueFromSlice(fields, "Source Package")
		// CaptureSuite and not Suites: Suites decides which dists/<suite>/ the
		// entry publishes to, so a release written there drops the entry out of
		// every generated index on a server whose apt_codename is a house name.
		ve.CaptureSuite = fieldValueFromSlice(fields, "Capture Suite")

	case manifest.TypeGit:
		ve.Ref = fieldValueFromSlice(fields, "Ref")
		ve.URL = fieldValueFromSlice(fields, "Source URL")
		ve.Version = "" // git uses Ref not Version

	case manifest.TypePypi:
		var requiredBy []string
		if rb := fieldValueFromSlice(fields, "Required By"); rb != "" {
			for _, s := range strings.Split(rb, ",") {
				s = strings.TrimSpace(s)
				if s != "" {
					requiredBy = append(requiredBy, s)
				}
			}
		}
		ve.RequiredBy = requiredBy

	case manifest.TypeBinary:
		ve.Filename = fieldValueFromSlice(fields, "Filename")

	case manifest.TypeHelm:
		ve.AppVersion = fieldValueFromSlice(fields, "App Version")

	case manifest.TypeGomod, manifest.TypeNpm, manifest.TypeCargo, manifest.TypeMaven, manifest.TypeRubygems, manifest.TypeRpm:
		// nothing extra

	case manifest.TypeComposer:
		ve.Ref = fieldValueFromSlice(fields, "Dist reference")

	case manifest.TypeOCI:
		// The tag is the version, as the /v2/ route judges it, and its
		// constraint rides on the Tag label rather than on a Version field
		// this form does not have.
		ve.Version = fieldValueFromSlice(fields, "Tag")
		ve.VersionConstraint = constraintToManifest(labelSelectValue(fields, "Tag"))
		ve.Ref = fieldValueFromSlice(fields, "Manifest digest")

	case manifest.TypeFreeBSD:
		// The version of a freebsd entry is the ABI directory above the
		// repository, and the form asks for it under that name because that
		// is what a pkg client substitutes for ${ABI}. Nothing else on this
		// form carries it: a save that read "Version" stored an empty one,
		// and an entry with no version is a repository the route can never
		// resolve a mode, a URL or a backend for.
		ve.Version = fieldValueFromSlice(fields, "ABI")
		ve.VersionConstraint = ""

	case manifest.TypeDistfiles:
		// No version: it is part of the filename, and the digest the entry
		// is fetched against lives in the ports tree.
		ve.Version = ""
		ve.VersionConstraint = ""

	default:
		return fmt.Errorf("unknown entry type %q", entryType)
	}

	if err := store.AddVersion(ctx, entryType, name, ve); err != nil {
		return err
	}

	// Save dep policy on the package manifest if set.
	if entryType == manifest.TypeApt {
		depPolicy := strings.ToLower(fieldValueFromSlice(fields, "Include Deps"))
		if depPolicy != "" && depPolicy != "none" {
			if pm, err := store.GetPackage(ctx, entryType, name); err == nil && pm != nil {
				pm.DepPolicy = depPolicy
				_ = store.SavePackage(ctx, pm)
			}
		}
	}

	return store.SaveIndex(ctx)
}

// makeJSONApplyFn returns the function passed to HandleJSONOverlayKey that
// parses the JSON buffer (as a PackageManifest) and populates the form fields from it.
func (m *appModel) makeJSONApplyFn() func(buf string) string {
	p := &m.popup
	return func(buf string) string {
		entryType := fieldValueFromSlice(p.formFields, "Type")
		// Parse as a PackageManifest and extract first VersionEntry.
		var pm manifest.PackageManifest
		if err := json.Unmarshal([]byte(buf), &pm); err != nil {
			// Also try parsing as a plain VersionEntry map for convenience.
			return "invalid JSON: " + err.Error()
		}
		p.formFields = rebuildCreateFields(entryType, p.formFields)
		setFieldValue(p.formFields, "Name", pm.Name)

		if len(pm.Versions) > 0 {
			ve := pm.Versions[0]
			setFieldValue(p.formFields, "Version", ve.Version)
			if entryType == manifest.TypeFreeBSD {
				// The freebsd form has no Version field; its version is the
				// ABI, under the label a pkg client would recognize.
				setFieldValue(p.formFields, "ABI", ve.Version)
			}
			if entryType == manifest.TypeOCI {
				setFieldValue(p.formFields, "Tag", ve.Version)
				setFieldValue(p.formFields, "Manifest digest", ve.Ref)
				if ve.VersionConstraint != "" {
					setLabelSelectValue(p.formFields, "Tag", manifestToConstraint(ve.VersionConstraint))
				}
			}
			setFieldValue(p.formFields, "Source URL", ve.URL)
			if ve.Ref != "" {
				setFieldValue(p.formFields, "Ref", ve.Ref)
			}
			if ve.Filename != "" {
				setFieldValue(p.formFields, "Filename", ve.Filename)
			}
			if ve.SourceName != "" {
				// "Package Name" is the apt form's label for it; "Source Name"
				// matches no field, so this set was a no-op.
				setFieldValue(p.formFields, "Package Name", ve.SourceName)
			}
			if ve.SourcePackage != "" {
				setFieldValue(p.formFields, "Source Package", ve.SourcePackage)
			}
			if ve.CaptureSuite != "" {
				setFieldValue(p.formFields, "Capture Suite", ve.CaptureSuite)
			}
			if ve.BuildCmd != "" {
				setFieldValue(p.formFields, "Build Cmd", ve.BuildCmd)
			}
			if ve.DebGlob != "" {
				setFieldValue(p.formFields, "Deb Glob", ve.DebGlob)
			}
			if len(ve.RequiredBy) > 0 {
				setFieldValue(p.formFields, "Required By", strings.Join(ve.RequiredBy, ", "))
			}
			if ve.Checksum != nil {
				setFieldValue(p.formFields, "Checksum", ve.Checksum.Value)
			}
			if ve.Frozen {
				setFieldValue(p.formFields, "Frozen", "yes")
			}
		}
		updateChecksumHint(p.formFields)
		return ""
	}
}

// detectChecksumAlgorithm infers the hash algorithm from the hex string length.
// Returns "md5" (32), "sha1" (40), "sha256" (64), "sha512" (128), or "" for
// unrecognised input. The empty string is also returned for an empty input.
func detectChecksumAlgorithm(hex string) string {
	if hex == "" {
		return ""
	}
	for _, c := range hex {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return ""
		}
	}
	switch len(hex) {
	case 32:
		return "md5"
	case 40:
		return "sha1"
	case 64:
		return "sha256"
	case 128:
		return "sha512"
	default:
		return ""
	}
}

// checksumHint returns the appropriate Hint string for a Checksum field value.
func checksumHint(val string) string {
	if val == "" {
		return "(optional — auto-generated on build)"
	}
	algo := detectChecksumAlgorithm(val)
	if algo != "" {
		return "detected: " + algo
	}
	return "invalid checksum"
}

// extractNameFromURL derives a logical entry name from a URL and entry type.
// For git URLs it strips the .git suffix and returns the repo base name.
// For binary URLs it strips common archive suffixes.
// Returns an empty string when no sensible name can be derived.
func extractNameFromURL(rawURL, entryType string) string {
	switch entryType {
	case manifest.TypeGit:
		// For git URLs, extract org/repo: https://github.com/org/repo.git -> org/repo
		rawURL = strings.TrimSuffix(rawURL, ".git")
		rawURL = strings.TrimSuffix(rawURL, "/")
		parts := strings.Split(rawURL, "/")
		if len(parts) >= 2 {
			return parts[len(parts)-2] + "/" + parts[len(parts)-1]
		}
		if len(parts) >= 1 {
			return parts[len(parts)-1]
		}
		return ""
	case manifest.TypeGomod:
		// Go module paths are already the name: example.com/example-corp/widget-sdk
		return rawURL
	case manifest.TypeNpm:
		// npm: last segment or @scope/name
		seg := lastURLSegment(rawURL)
		return seg
	case manifest.TypeCargo, manifest.TypeMaven, manifest.TypeRubygems, manifest.TypeComposer, manifest.TypeOCI, manifest.TypeRpm:
		// No Source URL here names a package: cargo's and rubygems' are the
		// registry root and maven's, composer's, oci's and rpm's forms have none.
		// The Name field is required.
		return ""
	default:
		seg := lastURLSegment(rawURL)
		if seg == "" {
			return ""
		}
		// Strip common archive extensions for binary/apt.
		for _, ext := range []string{".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".zip", ".deb", ".rpm"} {
			if strings.HasSuffix(seg, ext) {
				seg = seg[:len(seg)-len(ext)]
				break
			}
		}
		return seg
	}
}

// fieldValueFromSlice is like fieldValue but operates on a plain slice (not the
// appModel — useful inside closures that do not have access to the receiver).
func fieldValueFromSlice(fields []formField, key string) string {
	for _, f := range fields {
		if f.Label == key {
			return f.Value
		}
	}
	return ""
}

// labelSelectValue returns the LabelSelectValue of the first LabelSelect field with the given label.
func labelSelectValue(fields []formField, label string) string {
	for _, f := range fields {
		if f.Label == label && f.LabelSelect {
			return f.LabelSelectValue
		}
	}
	return ""
}

// setFieldValue updates the Value of the first field whose Label matches key.
// It also resets the field's cursor to the end of the new value.
func setLabelSelectValue(fields []formField, key, value string) {
	for i := range fields {
		if fields[i].Label == key && fields[i].LabelSelect {
			fields[i].LabelSelectValue = value
			return
		}
	}
}

func setFieldValue(fields []formField, key, value string) {
	for i := range fields {
		if fields[i].Label == key {
			fields[i].Value = value
			fields[i].cursor = len([]rune(value))
			return
		}
	}
}

// configDefaultFields returns the config form fields populated with default values.
func configDefaultFields() []formField {
	return []formField{
		{Label: "Bucket", Value: ""},
		{Label: "Region", Value: config.DefaultRegion},
		{Label: "Build root", Value: config.DefaultBuildRoot},
		{Label: "Custom paths", Checkbox: true, Value: "no"},
		{Label: "Manifest dir", Value: "manifests"},
		{Label: "Log dir", Value: config.DefaultLogDir},
		{Label: "Log window height", Value: fmt.Sprintf("%d", config.DefaultLogWindowHeight)},
	}
}

// formFieldsToJSON builds a JSON object from the current form fields.
// Checkbox fields are omitted. Select/Disabled fields are included.
func formFieldsToJSON(fields []formField) string {
	m := make(map[string]string)
	for _, f := range fields {
		if f.Checkbox || f.Secret || f.Value == "" {
			continue
		}
		m[f.Label] = f.Value
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return "{}"
	}
	return string(data)
}

// DefaultLogHeight is the default number of content lines for the log pane.
const DefaultLogHeight = 12

// relayout recalculates pane dimensions from the terminal size.
func (m *appModel) relayout() {
	if m.width == 0 || m.height == 0 {
		return
	}

	border := paneStyle(false)
	frameW, frameH := border.GetFrameSize()

	availH := m.height - 1

	logContentH := m.logHeight
	if logContentH < 4 {
		logContentH = 4
	}
	logTotalH := logContentH + frameH

	topTotalH := availH - logTotalH
	if topTotalH < frameH+2 {
		topTotalH = frameH + 2
	}
	topContentH := topTotalH - frameH

	sourcesTotalW := m.width * 30 / 100
	if sourcesTotalW < 20+frameW {
		sourcesTotalW = 20 + frameW
	}
	detailsTotalW := m.width - sourcesTotalW

	sourcesContentW := sourcesTotalW - frameW
	detailsContentW := detailsTotalW - frameW
	logContentW := m.width - frameW

	m.sources.width = sourcesContentW
	m.sources.height = topContentH
	m.details.SetSize(detailsContentW, topContentH)
	m.log.SetSize(logContentW, logContentH)
}

// View renders the full screen.
func (m appModel) View() string {
	if m.quitting {
		return ""
	}
	if m.width == 0 {
		return "Initialising..."
	}

	sourcesInner := m.sources.View()
	sourcesPane := paneStyle(m.focus == focusSources).
		Width(m.sources.width).
		Height(m.sources.height).
		Render(sourcesInner)
	sourcesTitle := titleStyle(m.focus == focusSources).Render(" Sources ")
	sourcesPane = overlayTitle(sourcesPane, sourcesTitle)

	if m.filterMode || m.filterInput != "" {
		filterIndicator := dimStyle.Render(" /" + m.filterInput)
		sourcesPane = overlayTitle(sourcesPane, sourcesTitle+filterIndicator)
	}

	detailsInner := m.details.View()
	detailsPane := paneStyle(m.focus == focusDetails).
		Width(m.details.width).
		Height(m.details.height).
		Render(detailsInner)
	detailsTitle := titleStyle(false).Render(" Details ")
	detailsPane = overlayTitle(detailsPane, detailsTitle)

	topRow := lipgloss.JoinHorizontal(lipgloss.Top, sourcesPane, detailsPane)

	logInner := m.log.View()
	logPane := paneStyle(m.focus == focusLog).
		Width(m.log.width).
		Height(m.log.height).
		Render(logInner)
	logLabel := " Log "
	if m.logPath != "" {
		logLabel = " Log - " + m.logPath + " "
	}
	logTitle := titleStyle(m.focus == focusLog).Render(logLabel)
	logPane = overlayTitle(logPane, logTitle+m.logSearchIndicator())

	screen := lipgloss.JoinVertical(lipgloss.Left, topRow, logPane)

	if m.popup.Active() {
		popupView := m.popup.View(m.width, m.height)
		if popupView != "" {
			screen = overlayPopup(screen, popupView, m.width, m.height)
		}
	}

	return screen
}

// overlayTitle inserts a title string into the top border of a rendered box.
// It replaces runes starting at position 2 to preserve the multi-byte Unicode
// corner character (╭).
func overlayTitle(box, title string) string {
	lines := strings.Split(box, "\n")
	if len(lines) == 0 {
		return box
	}

	topRunes := []rune(stripAnsi(lines[0]))
	titleRuneLen := len([]rune(stripAnsi(title)))

	if titleRuneLen+3 > len(topRunes) {
		return box
	}

	insertAt := 2
	newTop := string(topRunes[:insertAt]) + title + string(topRunes[insertAt+titleRuneLen:])
	lines[0] = newTop
	return strings.Join(lines, "\n")
}

// overlayPopup places the popup string on top of the screen string.
func overlayPopup(screen, popup string, _, _ int) string {
	_ = screen
	return popup
}

// Run starts the bubbletea program with the given configuration.
func Run(cfg *config.Config, store *manifest.Store, s3client *bos3.Client, stores storage.Resolver, auditDB *audit.DB) error {
	m := newAppModel(cfg, store, s3client, stores, auditDB)
	p := tea.NewProgram(m, tea.WithAltScreen())
	_, err := p.Run()
	return err
}

// logSearchIndicator renders the Log pane's find/filter state into its title:
// the prefix that entered the mode, the query, and the match position. A query
// with no hits reads (0/0) rather than disappearing.
func (m appModel) logSearchIndicator() string {
	if !m.logSearchMode && !m.log.Searching() {
		return ""
	}
	prefix := "/"
	if m.logSearchFilter {
		prefix = "filter:"
	}
	label := " " + prefix + m.logSearchInput
	if m.log.Searching() {
		if m.logSearchFilter {
			label += fmt.Sprintf(" (%d)", m.log.MatchCount())
		} else {
			label += fmt.Sprintf(" (%d/%d)", m.log.MatchPos(), m.log.MatchCount())
		}
	}
	if m.logSearchMode {
		label += "_"
	}
	return dimStyle.Render(label + " ")
}
