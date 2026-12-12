package tui

import (
	"context"
	"strings"

	"github.com/charmbracelet/bubbles/table"
	"github.com/charmbracelet/bubbles/textarea"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// popupKind identifies which popup is currently shown.
type popupKind int

const (
	popupNone         popupKind = iota
	popupHelp                   // ? key
	popupConfirm                // destructive action confirmation
	popupBuildMenu              // B key — per-entry build stage picker
	popupForm                   // c key — per-type create form
	popupTokenManager           // T key — API token management
	popupJSONEdit               // E key — raw-JSON editor for a package or a single version
	popupAuditTable             // results table for an audit-log query
	popupChoice                 // pick one of several named options
	popupInitPending            // I key — waiting on a backend's dial
	popupQueue                  // Q key — the refusal review queue
	popupInventory              // i key — host inventory and each host's report
	popupStats                  // u key — what bodega served, by type and host
)

// choicePurpose names what a choice popup is choosing.
type choicePurpose int

const (
	choiceInitBackend choicePurpose = iota // I: which s3 backend to initialize
	choiceIntegration                      // G: which integration type to configure
)

// popupModel holds the state for the overlay popup.
type popupModel struct {
	kind    popupKind
	message string // used for confirm popup
	onYes   func() // callback executed when user presses Y (confirm)

	// pendingAsyncCmd is the tea.Cmd that should be dispatched after the popup
	// is dismissed by a confirming action (Y for confirm, stage key for build
	// menu). The app's handlePopupKey reads and clears this field.
	pendingAsyncCmd tea.Cmd

	// --- build menu popup ---
	buildTitle     string
	buildEntryType string
	buildEntryName string
	buildForce     bool // force re-fetch even if already fetched
	// onBuildSelect is called with the chosen BuildStage when the user selects
	// an option from the build menu. It returns the tea.Cmd to execute;
	// HandleBuildMenuKey assigns the result to pendingAsyncCmd on the receiver.
	onBuildSelect func(stage BuildStage, force bool) tea.Cmd

	// --- choice popup ---
	choiceTitle  string
	choices      []string
	choiceCursor int
	// chosen is the option Enter picked, left on the dismissed popup for the
	// app to act on in the same Update, before any other key can open a popup.
	chosen string
	// choiceKeys, when set, is what chosen carries for each option in place
	// of its display text.
	choiceKeys []string
	// choiceFor says which action the choice answers.
	choiceFor choicePurpose

	// --- init pending popup ---
	// initSeq names the I request this popup is waiting on. A resolution
	// carrying any other number belongs to a request the operator already
	// left, and must not replace whatever is showing now.
	initSeq    uint64
	initCancel context.CancelFunc

	// --- form popup ---
	formTitle string
	// formNote is standing prose under the title, for what the form
	// deliberately does not edit. A field the server ignores is worse than no
	// field: it accepts a value, saves it, and reports success.
	formNote   string
	formFields []formField
	formCursor int // index of the focused field
	prevCursor int // index of the previously focused field (before last navigation)
	// onFormSave is called with the completed field slice when the user presses Enter.
	onFormSave func(fields []formField)
	// onChange is called after every key or rune input. The hook may mutate
	// p.formFields to implement dynamic behaviors (type-based rebuilds, hints, etc.).
	// prevCursor holds the field index that was focused before any navigation.
	onChange func(p *popupModel)
	// validate is called when Enter is pressed. If it returns a non-empty string
	// the save is blocked and the message is displayed at the bottom of the form.
	validate func(fields []formField) string
	// validationError is the last error returned by validate.
	validationError string
	// integrationForm marks a form generated from an integration
	// descriptor. The config form's Ctrl+T, Ctrl+R and raw-JSON keys belong
	// to that form alone, so they are off here and every rune is typed.
	integrationForm bool
	// onTest is the integration form's Ctrl+T: one real query, answered in
	// the log pane.
	onTest func(fields []formField) tea.Cmd

	// --- inline select submenu ---
	selectOpen   bool // is the inline submenu currently displayed?
	selectCursor int  // cursor within the submenu options

	// --- raw JSON overlay ---
	jsonInput    bool           // is the raw JSON overlay open?
	jsonTitle    string         // title shown at the top of the JSON overlay
	jsonTextarea textarea.Model // bubbles textarea for JSON editing
	jsonError    string         // validation error shown at the bottom of the overlay

	// --- refusal queue ---
	queue *queueView

	// --- host inventory ---
	inventory *inventoryView

	// --- traffic stats ---
	stats *statsView

	// --- audit results table ---
	auditTable table.Model
	auditTitle string

	// nextPopup replaces this popup when it saves, instead of closing the
	// overlay: a query form hands its results to the popup that displays
	// them. The builder allocates it empty and onFormSave fills it in place,
	// because the popup the app is driving is a copy of the one the closure
	// captured and only the pointer is shared between them.
	nextPopup *popupModel

	// --- raw-JSON edit popup ---
	// editVersion is "" for full-manifest edits.
	editType    string
	editName    string
	editVersion string
	// Called on Ctrl+S; nonzero err keeps the popup open with the message shown.
	onEditSave func(buf []byte) error

	// --- token manager popup ---
	tokenList     []tokenDisplayRow // rows rendered in the token table
	tokenCursor   int               // selected row index
	tokenCreating bool              // showing the create sub-form
	tokenCreated  string            // raw token to display after creation (ephemeral)
	tokenError    string            // error message
}

// tokenDisplayRow holds one row for the token manager table.
type tokenDisplayRow struct {
	ID       string
	Label    string
	Expires  string
	LastUsed string
	Comment  string
	Expired  bool
}

// formField represents a single labelled field in the form popup.
type formField struct {
	Label              string
	Value              string
	Checkbox           bool     // if true, this is a toggle field (Value is "yes" or "no")
	Select             bool     // if true, Enter/Space opens inline submenu
	Options            []string // choices for Select fields
	Disabled           bool     // greyed out, not editable
	Hint               string   // displayed below the field in dim text (not a separate field)
	LabelSelect        bool     // embed a dropdown in the label: "Label [value]▾:"
	LabelSelectValue   string   // current value of the label-embedded dropdown
	LabelSelectOptions []string // options for the label-embedded dropdown
	LabelSelectOpen    bool     // is the label dropdown currently showing
	// Secret masks Value on screen and keeps it out of the raw-JSON view.
	Secret bool
	// key is the setting the field edits, for a form generated from a
	// descriptor whose labels are display text.
	key    string
	cursor int // cursor position within Value (for text editing)

	// edited records that a keystroke changed this field, which is not the
	// same as its value differing from the prefill. A form seeded with a
	// resolved config value is how an operator is shown what is in force, and
	// retyping that value is how they pin it; comparing strings cannot tell
	// that from leaving the field alone.
	edited bool
}

func (p *popupModel) Active() bool {
	return p.kind != popupNone
}

// dismiss hides the popup without any action.
func (p *popupModel) dismiss() {
	*p = popupModel{}
}

// confirm executes onYes and dismisses.
func (p *popupModel) confirm() {
	if p.onYes != nil {
		p.onYes()
	}
	p.dismiss()
}

// helpText is the content rendered inside the help popup.
const helpText = `Navigation:
  Up/Down/j/k  Move cursor
  Right/l      Expand group / enter children
  Left/h       Collapse group / go to parent
  Enter        Toggle expand/collapse
  Space/m      Select / deselect (recursive)
  Ctrl+A       Select / deselect all
  /            Filter / search
  Ctrl+R       Reload manifests from backend
  Tab          Cycle focus: Sources > Details > Log
  ?            Toggle this help
  q            Quit

Entry management:
  c          Create new entry (form)
  C          Configure application settings
  d/D        Delete selected entries
  E          Edit selected entry (raw JSON)
  F          Toggle freeze on selected entries
  H          Toggle hidden on selected entries

Build pipeline:
  B          Open build menu for marked package(s)
               A=All     B=Build  D=Deploy
               F=Fetch   P=Package  Esc=Cancel

Storage operations:
  I          Initialize an s3 backend's bucket (asks which when several; with confirmation)
  R          Remove stored artifact from its backend (with confirmation)
  S          Upload all local artifacts to their backends
  v          Verify manifest checksums

Audit:
  L          Query audit log (with filters)
  Q          Refusal queue: a=approve  x=dismiss
  i          Host inventory: Enter=host report  Esc=back
  u          Traffic: w=window  Enter=host  /=search

Integrations:
  G          Pick an external check type and configure it
             (Ctrl+T in its form runs one real query)

Log pane (Tab to focus):
  Tab        Return to Sources
  Up/Down    Scroll log
  /          Find text, jump to first match
  f          Filter to matching lines only
  n / N      Next / previous match
  Esc        Clear the query, then return to Sources
  q          Quit

Audit results table:
  Up/Down    Scroll rows
  Esc / q    Close

Form editor:
  Enter      Save
  Esc        Cancel
  Space      Toggle checkbox / open select
  Tab        Next field
  Up/Down    Move between fields
  j          Open raw JSON editor`

// helpGutter separates two help columns.
const helpGutter = 3

// renderHelpColumns lays the help sections out in as few columns as fit the
// screen height, so the popup grows sideways instead of running off the top and
// bottom of a terminal that cannot scroll it. Sections are never split, and the
// order down a column then across matches the single-column reading order.
func renderHelpColumns(text string, screenWidth, screenHeight int) string {
	blocks := strings.Split(strings.TrimRight(text, "\n"), "\n\n")

	// The box costs 2 rows of border and 2 of padding; leave 2 more so the
	// popup does not sit flush against the top and bottom of the screen.
	availH := screenHeight - 6
	if availH < 1 {
		availH = 1
	}
	availW := screenWidth - 8
	if availW < 1 {
		availW = 1
	}

	for n := 1; n <= len(blocks); n++ {
		cols := packHelpColumns(blocks, n)
		if len(cols) < n && n > 1 {
			break // no further split is possible
		}
		w, h := helpColumnsSize(cols)
		if h <= availH && w <= availW {
			return joinHelpColumns(cols)
		}
		if w > availW {
			// Wider will not help; take the tallest layout that still fits
			// across, which is the one before this.
			if n == 1 {
				return text
			}
			return joinHelpColumns(packHelpColumns(blocks, n-1))
		}
	}
	return joinHelpColumns(packHelpColumns(blocks, len(blocks)))
}

// packHelpColumns fills n columns with whole blocks, aiming for equal heights.
func packHelpColumns(blocks []string, n int) [][]string {
	total := 0
	for _, b := range blocks {
		total += lipgloss.Height(b) + 1 // the blank line between blocks
	}
	target := (total + n - 1) / n

	cols := make([][]string, 0, n)
	cur := []string{}
	curH := 0
	for i, b := range blocks {
		h := lipgloss.Height(b) + 1
		remaining := len(blocks) - i
		// Start a new column once this one has met its share, as long as
		// there are enough blocks left to fill the columns still empty.
		if curH > 0 && curH+h > target && len(cols) < n-1 && remaining >= n-len(cols) {
			cols = append(cols, cur)
			cur = []string{}
			curH = 0
		}
		cur = append(cur, b)
		curH += h
	}
	if len(cur) > 0 {
		cols = append(cols, cur)
	}
	return cols
}

// helpColumnsSize returns the rendered width and height of a packed layout.
func helpColumnsSize(cols [][]string) (int, int) {
	width, height := 0, 0
	for i, col := range cols {
		text := strings.Join(col, "\n\n")
		if h := lipgloss.Height(text); h > height {
			height = h
		}
		width += lipgloss.Width(text)
		if i < len(cols)-1 {
			width += helpGutter
		}
	}
	return width, height
}

// joinHelpColumns renders the packed columns side by side, tops aligned.
func joinHelpColumns(cols [][]string) string {
	rendered := make([]string, 0, len(cols))
	for i, col := range cols {
		text := strings.Join(col, "\n\n")
		if i < len(cols)-1 {
			text = lipgloss.NewStyle().PaddingRight(helpGutter).Render(text)
		}
		rendered = append(rendered, text)
	}
	return lipgloss.JoinHorizontal(lipgloss.Top, rendered...)
}

// View renders the popup centered over the given screen dimensions.
func (p *popupModel) View(screenWidth, screenHeight int) string {
	if p.kind == popupNone {
		return ""
	}

	// JSON overlay takes priority when active.
	if (p.kind == popupForm || p.kind == popupJSONEdit) && p.jsonInput {
		return p.renderJSONOverlay(screenWidth, screenHeight)
	}

	if p.kind == popupAuditTable {
		return p.renderAuditTable(screenWidth, screenHeight)
	}

	var content string
	switch p.kind {
	case popupHelp:
		content = renderHelpColumns(helpText, screenWidth, screenHeight)

	case popupConfirm:
		content = p.message + "\n\n[Y] confirm   [N] cancel"

	case popupBuildMenu:
		content = p.renderBuildMenu()

	case popupChoice:
		content = p.renderChoice()

	case popupInitPending:
		content = p.message + "\n\n" + dimStyle.Render("Esc to cancel")

	case popupForm:
		content = p.renderForm()

	case popupTokenManager:
		content = p.renderTokenManager()

	case popupQueue:
		content = p.queue.render()

	case popupInventory:
		content = p.inventory.render(screenHeight)

	case popupStats:
		content = p.stats.render(screenHeight)
	}

	box := popupStyle.Render(content)
	lines := strings.Split(box, "\n")
	boxHeight := len(lines)
	boxWidth := 0
	for _, l := range lines {
		if w := lipgloss.Width(l); w > boxWidth {
			boxWidth = w
		}
	}

	// Center vertically and horizontally.
	topPad := (screenHeight - boxHeight) / 2
	if topPad < 0 {
		topPad = 0
	}
	leftPad := (screenWidth - boxWidth) / 2
	if leftPad < 0 {
		leftPad = 0
	}

	leftStr := strings.Repeat(" ", leftPad)
	topStr := strings.Repeat("\n", topPad)

	var sb strings.Builder
	sb.WriteString(topStr)
	for _, l := range lines {
		sb.WriteString(leftStr)
		sb.WriteString(l)
		sb.WriteByte('\n')
	}
	return sb.String()
}

// renderChoice renders the option list with the cursor row marked.
func (p *popupModel) renderChoice() string {
	var sb strings.Builder
	sb.WriteString(buildMenuTitleStyle.Render(p.choiceTitle))
	sb.WriteString("\n\n")
	for i, c := range p.choices {
		marker := "  "
		if i == p.choiceCursor {
			marker = buildMenuKeyStyle.Render("> ")
		}
		sb.WriteString("  " + marker + c + "\n")
	}
	sb.WriteString("\n")
	sb.WriteString(dimStyle.Render("  Up/Down to move, Enter to choose, Esc to cancel"))
	return sb.String()
}

// renderBuildMenu renders the build stage picker content.
func (p *popupModel) renderBuildMenu() string {
	title := buildMenuTitleStyle.Render("Build: " + p.buildEntryName)

	items := []struct {
		key   string
		label string
	}{
		{"F", "Fetch source"},
		{"B", "Build from source"},
		{"P", "Package (create artifact)"},
		{"D", "Deploy (upload to storage)"},
		{"A", "All (full pipeline)"},
	}

	var sb strings.Builder
	sb.WriteString(title)
	sb.WriteString("\n\n")
	for _, item := range items {
		keyPart := buildMenuKeyStyle.Render("[" + item.key + "]")
		sb.WriteString("  " + keyPart + " " + item.label + "\n")
	}
	sb.WriteString("\n")
	forceState := "[ ]"
	if p.buildForce {
		forceState = "[x]"
	}
	sb.WriteString("  " + buildMenuKeyStyle.Render("[!]") + " Force re-fetch " + forceState + "\n")
	sb.WriteString("\n")
	sb.WriteString(dimStyle.Render("  Esc to cancel"))
	return sb.String()
}

// renderForm renders the form popup content with focusable labelled fields.
func (p *popupModel) renderForm() string {
	title := buildMenuTitleStyle.Render(p.formTitle)

	var sb strings.Builder
	sb.WriteString(title)
	sb.WriteString("\n\n")
	if p.formNote != "" {
		sb.WriteString(dimStyle.Width(76).Render(p.formNote))
		sb.WriteString("\n\n")
	}

	// Find the longest label to align colons.
	// For LabelSelect fields, include the " [value]▾" suffix in the display width.
	maxLabel := 0
	for _, f := range p.formFields {
		w := len(f.Label)
		if f.LabelSelect {
			// " [value]▾" — space + bracket + value + bracket + indicator (1 cell).
			w += 1 + 1 + len(f.LabelSelectValue) + 1 + 1
		}
		if w > maxLabel {
			maxLabel = w
		}
	}

	for i, f := range p.formFields {
		// Build label portion.
		var label string
		labelTextLen := len(f.Label)
		if f.LabelSelect {
			// Display width of " [value]▾": space + bracket + value + bracket + 1 cell for ▾.
			selectDisplayLen := 1 + 1 + len(f.LabelSelectValue) + 1 + 1
			labelTextLen += selectDisplayLen
			pad := ""
			if labelTextLen < maxLabel {
				pad = strings.Repeat(" ", maxLabel-labelTextLen)
			}
			selectPart := "[" + f.LabelSelectValue + "]▾"
			if f.Disabled {
				label = dimStyle.Render(f.Label+" "+selectPart+pad) + dimStyle.Render(":")
			} else if i == p.formCursor && f.LabelSelectOpen {
				label = formLabelStyle.UnsetWidth().Render(f.Label+" ") +
					formActiveValueStyle.Render(selectPart) +
					formLabelStyle.UnsetWidth().Render(pad+":")
			} else if i == p.formCursor {
				label = formLabelStyle.UnsetWidth().Render(f.Label+" ") +
					formValueStyle.Render(selectPart) +
					formLabelStyle.UnsetWidth().Render(pad+":")
			} else {
				label = formLabelStyle.UnsetWidth().Render(f.Label + " " + selectPart + pad + ":")
			}
		} else {
			padded := f.Label + strings.Repeat(" ", maxLabel-labelTextLen)
			if f.Disabled {
				label = dimStyle.Render(padded + ":")
			} else {
				label = formLabelStyle.UnsetWidth().Render(padded + ":")
			}
		}

		// Build value portion.
		var value string
		switch {
		case f.Checkbox:
			check := "[ ]"
			if f.Value == "yes" {
				check = "[x]"
			}
			if i == p.formCursor && !f.Disabled {
				value = formActiveValueStyle.Render(" " + check)
			} else if f.Disabled {
				value = dimStyle.Render(" " + check)
			} else {
				value = formValueStyle.Render(" " + check)
			}

		case f.Select:
			indicator := " ▾"
			if i == p.formCursor && !f.Disabled {
				value = formActiveValueStyle.Render(" " + f.Value + indicator)
			} else if f.Disabled {
				value = dimStyle.Render(" " + f.Value + indicator)
			} else {
				value = formValueStyle.Render(" " + f.Value + indicator)
			}

		default:
			shown := f.Value
			if f.Secret {
				shown = strings.Repeat("*", len([]rune(f.Value)))
			}
			if i == p.formCursor && !f.Disabled {
				runes := []rune(shown)
				cur := f.cursor
				if cur > len(runes) {
					cur = len(runes)
				}
				before := " " + string(runes[:cur])
				after := ""
				cursorChar := " "
				if cur < len(runes) {
					cursorChar = string(runes[cur])
					after = string(runes[cur+1:])
				}
				value = formValueStyle.Render(before) +
					formCursorStyle.Render(cursorChar) +
					formValueStyle.Render(after)
			} else if f.Disabled {
				value = dimStyle.Render(" " + shown)
			} else {
				value = formValueStyle.Render(" " + shown)
			}
		}

		sb.WriteString("  " + label + value + "\n")

		// Render hint below the field in dim text.
		if f.Hint != "" {
			hintPad := strings.Repeat(" ", maxLabel+4) // align under value
			hint := dimStyle.Render(f.Hint)
			if p.integrationForm {
				// Descriptor help is prose, not a one-word hint, so it
				// wraps and every line keeps the value column.
				hint = strings.ReplaceAll(dimStyle.Width(72).Render(f.Hint), "\n", "\n"+hintPad)
			}
			sb.WriteString(hintPad + hint + "\n")
		}

		// Render inline submenu for Select fields or LabelSelect dropdown.
		if f.Select && i == p.formCursor && p.selectOpen {
			sb.WriteString(p.renderSelectMenu(f, maxLabel))
		}
		if f.LabelSelect && i == p.formCursor && f.LabelSelectOpen {
			sb.WriteString(p.renderLabelSelectMenu(f, maxLabel))
		}
	}

	sb.WriteString("\n")
	if p.validationError != "" {
		sb.WriteString(errorStyle.Render("  "+p.validationError) + "\n")
	}
	sb.WriteString(dimStyle.Render("  Tab=next  Space=toggle  Enter=save  Esc=cancel  j=JSON  ^T=defaults  ^R=reset"))
	return sb.String()
}

// renderLabelSelectMenu renders the inline submenu for a LabelSelect dropdown.
// The menu is indented to align under the label's "[value]▾" portion.
func (p *popupModel) renderLabelSelectMenu(f formField, labelWidth int) string {
	// Indent to align under the label select: "  " + label + " [".
	indent := strings.Repeat(" ", len(f.Label)+4)
	var sb strings.Builder
	border := dimStyle.Render(strings.Repeat("─", 12))
	sb.WriteString(indent + border + "\n")
	for i, opt := range f.LabelSelectOptions {
		var rendered string
		if i == p.selectCursor {
			rendered = formActiveValueStyle.Render("> " + opt)
		} else {
			rendered = formValueStyle.Render("  " + opt)
		}
		sb.WriteString(indent + rendered + "\n")
	}
	sb.WriteString(indent + border + "\n")
	return sb.String()
}

// renderSelectMenu renders the inline submenu for a Select field.
func (p *popupModel) renderSelectMenu(f formField, labelWidth int) string {
	var sb strings.Builder
	indent := strings.Repeat(" ", labelWidth+4)
	border := dimStyle.Render(strings.Repeat("─", 16))
	sb.WriteString(indent + border + "\n")
	for i, opt := range f.Options {
		prefix := "  "
		var rendered string
		if i == p.selectCursor {
			rendered = formActiveValueStyle.Render("> " + opt)
		} else {
			rendered = formValueStyle.Render(prefix + opt)
		}
		sb.WriteString(indent + rendered + "\n")
	}
	sb.WriteString(indent + border + "\n")
	return sb.String()
}

// OpenJSONOverlay initialises the textarea and opens the JSON overlay.
// If initialValue is non-empty, the textarea is pre-populated with it.
func (p *popupModel) OpenJSONOverlay(width, height int, initialValue string, title string) {
	ta := textarea.New()
	ta.Placeholder = "Paste or type JSON here..."
	ta.ShowLineNumbers = true
	ta.SetWidth(width * 70 / 100)
	ta.SetHeight(height/2 - 4)
	if initialValue != "" {
		ta.SetValue(initialValue)
	}
	ta.Focus()
	p.jsonTextarea = ta
	p.jsonInput = true
	p.jsonTitle = title
	p.jsonError = ""
}

// renderJSONOverlay renders the raw JSON input overlay using the textarea component.
func (p *popupModel) renderJSONOverlay(screenWidth, screenHeight int) string {
	titleText := "Package JSON Config"
	if p.jsonTitle != "" {
		titleText = p.jsonTitle
	}
	// Ctrl+T loads a type-specific template; only makes sense during Create.
	hintSuffix := " — Ctrl+S to apply, Esc to discard"
	if p.kind == popupForm {
		hintSuffix = " — Ctrl+S to apply, Ctrl+T for template, Esc to discard"
	}
	title := buildMenuTitleStyle.Render(titleText + hintSuffix)

	var sb strings.Builder
	sb.WriteString(title)
	sb.WriteString("\n\n")
	sb.WriteString(p.jsonTextarea.View())
	sb.WriteString("\n")
	if p.jsonError != "" {
		sb.WriteString("\n" + errorStyle.Render(p.jsonError))
	}

	targetW := screenWidth * 80 / 100
	if targetW < 40 {
		targetW = 40
	}
	return centerBox(sb.String(), screenWidth, screenHeight, targetW)
}

// renderAuditTable renders the audit results table. The box is sized to the
// table so the columns the table already padded are not padded again.
func (p *popupModel) renderAuditTable(screenWidth, screenHeight int) string {
	title := buildMenuTitleStyle.Render(p.auditTitle + " — Up/Down to scroll, Esc to close")

	view := p.auditTable.View()
	// centerBox's Width is the outer width, so the box has to carry the box
	// style's own horizontal padding on top of the table, or the last column
	// wraps onto its own line.
	return centerBox(title+"\n\n"+view, screenWidth, screenHeight, lipgloss.Width(view)+4)
}

// HandleAuditTableKey processes a key event while the audit results table is
// shown. Returns (dismissed, cmd); every key it does not consume drives the
// table's own navigation.
func (p *popupModel) HandleAuditTableKey(msg tea.KeyMsg) (bool, tea.Cmd) {
	switch msg.String() {
	case "esc", "q":
		p.dismiss()
		return true, nil
	}
	var cmd tea.Cmd
	p.auditTable, cmd = p.auditTable.Update(msg)
	return false, cmd
}

// centerBox draws content inside a rounded border of the given inner width and
// centers it on the screen.
func centerBox(content string, screenWidth, screenHeight, targetW int) string {
	boxStyle := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(colorFocusedBorder).
		Padding(1, 2).
		Width(targetW)

	box := boxStyle.Render(content)
	lines := strings.Split(box, "\n")
	boxHeight := len(lines)
	boxWidth := 0
	for _, l := range lines {
		if w := lipgloss.Width(l); w > boxWidth {
			boxWidth = w
		}
	}

	topPad := (screenHeight - boxHeight) / 2
	if topPad < 0 {
		topPad = 0
	}
	leftPad := (screenWidth - boxWidth) / 2
	if leftPad < 0 {
		leftPad = 0
	}

	leftStr := strings.Repeat(" ", leftPad)
	topStr := strings.Repeat("\n", topPad)

	var out strings.Builder
	out.WriteString(topStr)
	for _, l := range lines {
		out.WriteString(leftStr)
		out.WriteString(l)
		out.WriteByte('\n')
	}
	return out.String()
}

// HandleFormKey processes a key event while the form popup is active.
// Returns true if the popup should be dismissed (saved or cancelled).
func (p *popupModel) HandleFormKey(key string) (dismiss bool) {
	// While the select submenu is open, route navigation to it.
	if p.selectOpen {
		return p.handleSelectMenuKey(key)
	}

	// While a LabelSelect dropdown is open, route navigation to it.
	if p.formCursor < len(p.formFields) && p.formFields[p.formCursor].LabelSelectOpen {
		return p.handleLabelSelectMenuKey(key)
	}

	switch key {
	case "esc":
		p.dismiss()
		return true

	case "enter":
		// Validate before saving.
		if p.validate != nil {
			if msg := p.validate(p.formFields); msg != "" {
				p.validationError = msg
				return false
			}
		}
		p.validationError = ""
		if p.onFormSave != nil {
			p.onFormSave(p.formFields)
		}
		next := p.nextPopup
		p.dismiss()
		if next != nil && next.kind != popupNone {
			*p = *next
		}
		return true

	case "tab", "shift+tab", "up", "down":
		if len(p.formFields) == 0 {
			return false
		}
		p.prevCursor = p.formCursor
		if key == "tab" || key == "down" {
			next := (p.formCursor + 1) % len(p.formFields)
			// Skip disabled fields.
			for next != p.formCursor && p.formFields[next].Disabled {
				next = (next + 1) % len(p.formFields)
			}
			p.formCursor = next
		} else {
			prev := (p.formCursor - 1 + len(p.formFields)) % len(p.formFields)
			for prev != p.formCursor && p.formFields[prev].Disabled {
				prev = (prev - 1 + len(p.formFields)) % len(p.formFields)
			}
			p.formCursor = prev
		}
		// Reset cursor to end of new field's value.
		if p.formCursor < len(p.formFields) {
			p.formFields[p.formCursor].cursor = len([]rune(p.formFields[p.formCursor].Value))
		}
		if p.onChange != nil {
			p.onChange(p)
		}

	case "left":
		if p.formCursor < len(p.formFields) && !p.formFields[p.formCursor].Checkbox && !p.formFields[p.formCursor].Select && !p.formFields[p.formCursor].Disabled {
			if p.formFields[p.formCursor].cursor > 0 {
				p.formFields[p.formCursor].cursor--
			}
		}

	case "right":
		if p.formCursor < len(p.formFields) && !p.formFields[p.formCursor].Checkbox && !p.formFields[p.formCursor].Select && !p.formFields[p.formCursor].Disabled {
			runes := []rune(p.formFields[p.formCursor].Value)
			if p.formFields[p.formCursor].cursor < len(runes) {
				p.formFields[p.formCursor].cursor++
			}
		}

	case "home":
		if p.formCursor < len(p.formFields) && !p.formFields[p.formCursor].Disabled {
			p.formFields[p.formCursor].cursor = 0
		}

	case "end":
		if p.formCursor < len(p.formFields) && !p.formFields[p.formCursor].Disabled {
			p.formFields[p.formCursor].cursor = len([]rune(p.formFields[p.formCursor].Value))
		}

	case " ":
		if p.formCursor >= len(p.formFields) || p.formFields[p.formCursor].Disabled {
			return false
		}
		f := &p.formFields[p.formCursor]
		if f.Checkbox {
			if f.Value == "yes" {
				f.Value = "no"
			} else {
				f.Value = "yes"
			}
			f.edited = true
			if p.onChange != nil {
				p.onChange(p)
			}
		} else if f.Select {
			p.openSelectMenu()
		} else if f.LabelSelect {
			p.openLabelSelectMenu()
		}

	case "backspace":
		if p.formCursor < len(p.formFields) && !p.formFields[p.formCursor].Checkbox && !p.formFields[p.formCursor].Select && !p.formFields[p.formCursor].Disabled {
			f := &p.formFields[p.formCursor]
			runes := []rune(f.Value)
			if f.cursor > 0 && f.cursor <= len(runes) {
				f.Value = string(runes[:f.cursor-1]) + string(runes[f.cursor:])
				f.cursor--
				f.edited = true
			}
			if p.onChange != nil {
				p.onChange(p)
			}
		}
	}
	return false
}

// openLabelSelectMenu opens the dropdown embedded in the field's label.
func (p *popupModel) openLabelSelectMenu() {
	if p.formCursor >= len(p.formFields) {
		return
	}
	f := &p.formFields[p.formCursor]
	if !f.LabelSelect || f.Disabled {
		return
	}
	f.LabelSelectOpen = true
	p.selectCursor = 0
	for i, opt := range f.LabelSelectOptions {
		if opt == f.LabelSelectValue {
			p.selectCursor = i
			break
		}
	}
}

// handleLabelSelectMenuKey handles navigation within an open label select dropdown.
func (p *popupModel) handleLabelSelectMenuKey(key string) (dismiss bool) {
	if p.formCursor >= len(p.formFields) {
		return false
	}
	f := &p.formFields[p.formCursor]

	switch key {
	case "up", "k":
		if p.selectCursor > 0 {
			p.selectCursor--
		}
	case "down", "j":
		if p.selectCursor < len(f.LabelSelectOptions)-1 {
			p.selectCursor++
		}
	case "enter", " ":
		if p.selectCursor < len(f.LabelSelectOptions) {
			f.LabelSelectValue = f.LabelSelectOptions[p.selectCursor]
		}
		f.LabelSelectOpen = false
		if p.onChange != nil {
			p.onChange(p)
		}
	case "esc":
		f.LabelSelectOpen = false
	}
	return false
}

// openSelectMenu initialises the submenu cursor to the currently selected option.
func (p *popupModel) openSelectMenu() {
	if p.formCursor >= len(p.formFields) {
		return
	}
	f := &p.formFields[p.formCursor]
	p.selectOpen = true
	p.selectCursor = 0
	// Position submenu cursor on the current value.
	for i, opt := range f.Options {
		if opt == f.Value {
			p.selectCursor = i
			break
		}
	}
}

// handleSelectMenuKey handles navigation within an open inline submenu.
// Returns true if the popup should be dismissed (which never happens here).
func (p *popupModel) handleSelectMenuKey(key string) (dismiss bool) {
	if p.formCursor >= len(p.formFields) {
		p.selectOpen = false
		return false
	}
	f := &p.formFields[p.formCursor]

	switch key {
	case "up", "k":
		if p.selectCursor > 0 {
			p.selectCursor--
		}
	case "down", "j":
		if p.selectCursor < len(f.Options)-1 {
			p.selectCursor++
		}
	case "enter", " ":
		if p.selectCursor < len(f.Options) {
			f.Value = f.Options[p.selectCursor]
			f.edited = true
		}
		p.selectOpen = false
		if p.onChange != nil {
			p.onChange(p)
		}
	case "esc":
		p.selectOpen = false
	}
	return false
}

// HandleFormRune appends a printable rune to the currently focused field.
// Checkbox and Select fields ignore rune input; Disabled fields are also skipped.
func (p *popupModel) HandleFormRune(r rune) {
	if p.formCursor >= len(p.formFields) {
		return
	}
	f := &p.formFields[p.formCursor]
	if f.Checkbox || f.Select || f.Disabled {
		return
	}
	runes := []rune(f.Value)
	if f.cursor >= len(runes) {
		f.Value += string(r)
	} else {
		f.Value = string(runes[:f.cursor]) + string(r) + string(runes[f.cursor:])
	}
	f.cursor++
	f.edited = true
	if p.onChange != nil {
		p.onChange(p)
	}
}

// HandleJSONOverlayKey processes a key event while the raw JSON overlay is open.
// Returns (dismissed bool, cmd tea.Cmd). The cmd may contain textarea commands
// (e.g., blink cursor) that must be returned to bubbletea.
func (p *popupModel) HandleJSONOverlayKey(msg tea.KeyMsg, applyFn func(buf string) string) (bool, tea.Cmd) {
	key := msg.String()
	switch key {
	case "esc":
		p.jsonInput = false
		p.jsonError = ""
		return true, nil
	case "ctrl+s":
		buf := p.jsonTextarea.Value()
		if errMsg := applyFn(buf); errMsg != "" {
			p.jsonError = errMsg
			return false, nil
		}
		p.jsonInput = false
		p.jsonError = ""
		return true, nil
	case "ctrl+t":
		// Template loading is a create-time affordance. In edit mode the
		// buffer is already seeded from the persisted manifest; blowing it
		// away with a stub template would be destructive.
		if p.kind == popupJSONEdit {
			return false, nil
		}
		// Insert a JSON template with all keys and empty values.
		entryType := ""
		for _, f := range p.formFields {
			if f.Label == "Type" {
				entryType = f.Value
				break
			}
		}
		tmpl := jsonTemplateForType(entryType)
		p.jsonTextarea.SetValue(tmpl)
		return false, nil
	default:
		// Forward all other keys to the textarea component.
		var cmd tea.Cmd
		p.jsonTextarea, cmd = p.jsonTextarea.Update(msg)
		return false, cmd
	}
}

// jsonTemplateForType returns a JSON template with all keys for the given entry type.
func jsonTemplateForType(entryType string) string {
	switch entryType {
	case "apt":
		return `{
  "name": "",
  "version": "",
  "source_name": "",
  "url": "",
  "build_cmd": "",
  "deb_glob": "",
  "checksum": null,
  "frozen": false
}`
	case "git":
		return `{
  "name": "",
  "url": "",
  "ref": "",
  "frozen": false
}`
	case "pypi":
		return `{
  "name": "",
  "required_by": [],
  "checksum": null,
  "frozen": false
}`
	case "binary":
		return `{
  "name": "",
  "version": "",
  "url": "",
  "sha256": null,
  "checksum": null,
  "filename": "",
  "frozen": false
}`
	default:
		return `{
  "name": "",
  "url": ""
}`
	}
}

// HandleChoiceKey moves the cursor or chooses the option under it. Returns
// true when the popup is dismissed, with the option Enter picked in chosen,
// or chosen empty when Esc canceled.
func (p *popupModel) HandleChoiceKey(key string) (dismiss bool) {
	switch key {
	case "up", "k":
		if p.choiceCursor > 0 {
			p.choiceCursor--
		}
		return false
	case "down", "j":
		if p.choiceCursor < len(p.choices)-1 {
			p.choiceCursor++
		}
		return false
	case "esc":
		p.dismiss()
		return true
	case "enter":
		var chosen string
		switch {
		case p.choiceCursor < len(p.choiceKeys):
			chosen = p.choiceKeys[p.choiceCursor]
		case p.choiceCursor < len(p.choices):
			chosen = p.choices[p.choiceCursor]
		}
		*p = popupModel{chosen: chosen, choiceFor: p.choiceFor}
		return true
	}
	return false
}

// HandleBuildMenuKey maps a key press to a BuildStage and calls onBuildSelect.
// Returns true if the popup should be dismissed.
func (p *popupModel) HandleBuildMenuKey(key string) (dismiss bool) {
	var stage BuildStage
	switch key {
	case "f", "F":
		stage = StageFetch
	case "b", "B":
		stage = StageBuild
	case "p", "P":
		stage = StagePackage
	case "d", "D":
		stage = StageDeploy
	case "a", "A":
		stage = StageAll
	case "!":
		p.buildForce = !p.buildForce
		return false
	case "esc":
		p.dismiss()
		return true
	default:
		return false
	}
	if p.onBuildSelect != nil {
		// Store the returned command before dismiss() zeroes the struct.
		cmd := p.onBuildSelect(stage, p.buildForce)
		p.pendingAsyncCmd = cmd
	}
	// Mark as dismissed by zeroing kind; pendingAsyncCmd is preserved so the
	// caller can read it after dismiss returns.
	p.kind = popupNone
	p.onBuildSelect = nil
	return true
}

// ---- Token Manager Popup ---------------------------------------------------

// renderTokenManager renders the token management table and controls.
func (p *popupModel) renderTokenManager() string {
	var sb strings.Builder
	sb.WriteString("API Token Manager\n")
	sb.WriteString(strings.Repeat("─", 60) + "\n\n")

	if p.tokenCreated != "" {
		sb.WriteString("Token created. Save this now — it cannot be retrieved later.\n\n")
		sb.WriteString("  " + p.tokenCreated + "\n\n")
		sb.WriteString("[Enter] dismiss\n")
		return sb.String()
	}

	if p.tokenCreating {
		sb.WriteString("Create new token:\n\n")
		sb.WriteString(p.renderForm())
		return sb.String()
	}

	if len(p.tokenList) == 0 {
		sb.WriteString("  No tokens configured.\n\n")
	} else {
		// Header.
		sb.WriteString("  ID        Label                Expires       Last Used       Comment\n")
		sb.WriteString("  " + strings.Repeat("─", 56) + "\n")
		for i, row := range p.tokenList {
			cursor := "  "
			if i == p.tokenCursor {
				cursor = "> "
			}
			expires := row.Expires
			if row.Expired {
				expires += " !"
			}
			comment := row.Comment
			if len(comment) > 20 {
				comment = comment[:17] + "..."
			}
			sb.WriteString(cursor)
			sb.WriteString(padRight(row.ID, 10))
			sb.WriteString(padRight(row.Label, 21))
			sb.WriteString(padRight(expires, 14))
			sb.WriteString(padRight(row.LastUsed, 16))
			sb.WriteString(comment)
			sb.WriteByte('\n')
		}
		sb.WriteByte('\n')
	}

	if p.tokenError != "" {
		sb.WriteString("  Error: " + p.tokenError + "\n\n")
	}

	sb.WriteString("[c] create   [d] revoke   [Esc] close")
	return sb.String()
}

// HandleTokenManagerKey handles key events in the token manager popup.
// Returns true if the popup should be dismissed.
func (p *popupModel) HandleTokenManagerKey(key string) (dismiss bool) {
	// If we just created a token, any key dismisses the display.
	if p.tokenCreated != "" {
		p.tokenCreated = ""
		return false // stay in the manager, don't dismiss
	}

	switch key {
	case "esc", "q":
		p.kind = popupNone
		return true
	case "up", "k":
		if p.tokenCursor > 0 {
			p.tokenCursor--
		}
	case "down", "j":
		if p.tokenCursor < len(p.tokenList)-1 {
			p.tokenCursor++
		}
	}
	return false
}

func padRight(s string, width int) string {
	if len(s) >= width {
		return s[:width]
	}
	return s + strings.Repeat(" ", width-len(s))
}
