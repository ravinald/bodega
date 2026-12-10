package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/ravinald/bodega/internal/audit"
)

const tokenPrefix = "bodega_ak_"

func newTokenCmd(gf *globalFlags) *cobra.Command {
	parent := &cobra.Command{
		Use:   "token",
		Short: "Manage API tokens for the mutation API",
		Long: `Manage API tokens. Each token holds the scopes it was minted with:
read, write, admin, approve, superadmin, or inventory alone. Each is granted
only by naming it, and admin implies neither approve nor superadmin.

approve casts override votes. An override needs override_quorum (default 2)
identities holding approve; a requester without approve (a write-only CI
token) does not count toward it, and an approval through a token the
requester minted does not count either. superadmin mints, lists and revokes
tokens, so give approve and superadmin to different people: one holder of
both can mint a second voter. bodega doctor names every token holding both.`,
	}
	parent.AddCommand(
		newTokenGenerateCmd(gf),
		newTokenListCmd(gf),
		newTokenRevokeCmd(gf),
		newTokenPepperCmd(),
	)
	return parent
}

// bodega token pepper
func newTokenPepperCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "pepper",
		Short: "Create the token pepper without minting a token",
		Long: `Create the pepper every token and session hash is keyed on, exactly as the
first 'token generate' would, and mint nothing. A pepper already in force is
left alone, so the command is safe to run on every install. An install that
backs the pepper up, or checks it with 'bodega doctor', can then do so before
any credential exists.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			pst, err := audit.LoadOrCreatePepper(audit.DefaultPepperPaths)
			if err != nil {
				return fmt.Errorf("pepper: %w", err)
			}
			if err := audit.VerifyPepperHandoff(pst.Path); err != nil {
				return err
			}
			for _, c := range pst.Shadowed {
				fmt.Fprintf(os.Stderr, "warning: a second pepper at %s is ignored; %s is in force\n", c.Path, pst.Path)
			}
			if pst.Created {
				fmt.Printf("created %s\n", pst.Path)
			} else {
				fmt.Printf("%s is already in force; unchanged\n", pst.Path)
			}
			return nil
		},
	}
}

// bodega token generate <label> [expiry <days|date|never>] [comment]
func newTokenGenerateCmd(gf *globalFlags) *cobra.Command {
	var scopeArgs []string
	var output string
	c := &cobra.Command{
		Use:     "generate <label> [expiry <duration|date|never>] [comment]",
		Aliases: []string{"create"},
		Short:   "Generate a new API token",
		Long: `Generate a cryptographically random API token. The raw token is displayed
once and cannot be retrieved later. A SHA-256 hash (with pepper) is stored.

On a terminal the token is shown on the alternate screen, which terminals,
tmux and screen keep out of scrollback, until Enter is pressed; the summary
left behind omits it. --output <file> writes the token alone to a new file
with mode 0600, and --output - writes it alone to stdout with the summary on
stderr, for a pipe into pbcopy or a secret manager. Output that is not a
terminal carries the token on its Token: line, as it always has.

--scope is required and says what the token may do. It is one or more of:

  read        the package-serving routes (apt, pip, npm, go, cargo, ...)
  write       the package mutation routes (create, import, delete, hide,
              freeze) and requesting an override
  admin       policies, the audit trail, the configuration, inventory,
              profiles, and listing overrides and the refusal queue
  approve     approving or rejecting an override, and approving or
              dismissing a refusal-queue row
  superadmin  minting, listing and revoking tokens

read and write may be narrowed to package types with a colon: write:npm,pypi.
No scope includes another, so admin alone does not read packages or load the
web page; a token holds each scope only by naming it, as in --scope read,admin. An override counts only identities holding approve, and the
requester only when its own token held approve when it asked. A request outside the token's scopes is refused with 403 naming
the scope it lacks. Repeat the flag or separate scopes with commas.

--scope inventory reaches reads and the push routes inventory sources
register, which is what a host posting its installed packages needs and
nothing more. It combines with no other scope, and needs an identity binding
before a source accepts it:
  bodega identity bind token <id> <identity>

Examples:
  bodega token generate ci-pipeline --scope read,write:npm
  bodega token generate ci-pipeline expiry 90d --scope read --scope write:pypi
  bodega token generate ops expiry 2027-06-01 --scope admin
  bodega token generate mirror-reader expiry never --scope read
  bodega token generate ci-pipeline expiry 90d "Jenkins deploy key" --scope write:npm
  bodega token create web-01 --scope inventory
  bodega token generate web-01 --scope read --output web-01.token
  bodega token generate ci-pipeline --scope read --output - | pbcopy`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(scopeArgs) == 0 {
				return fmt.Errorf("--scope is required: name what the token may do, e.g. --scope read, --scope write:npm, or --scope read,write,admin")
			}
			scope, err := audit.CanonicalScopes(strings.Join(scopeArgs, ","))
			if err != nil {
				return fmt.Errorf("--scope: %w", err)
			}
			label := args[0]
			expiry, comment := parseExpiryAndComment(args[1:])

			cfg, err := loadConfig(gf)
			if err != nil {
				return fmt.Errorf("load config: %w", err)
			}
			if err := ensureMutable(cfg); err != nil {
				return err
			}

			// Open audit DB.
			adb := openAuditDB(gf)
			if adb == nil {
				return fmt.Errorf("could not open audit database")
			}
			defer adb.Close()

			// The file is created before the token is stored, so a path that
			// cannot take it fails the command with nothing minted.
			var outFile *os.File
			stored := false
			if output != "" && output != "-" {
				outFile, err = createTokenFile(output)
				if err != nil {
					return err
				}
				defer func() {
					if !stored {
						_ = outFile.Close()
						_ = os.Remove(output)
					}
				}()
			}

			pepper, err := mintPepper("token")
			if err != nil {
				return err
			}

			// Generate random token.
			b := make([]byte, 32)
			if _, err := rand.Read(b); err != nil {
				return fmt.Errorf("generate random bytes: %w", err)
			}
			token := tokenPrefix + hex.EncodeToString(b)

			// Hash with pepper using HMAC-SHA256.
			hash := audit.HashToken(token, pepper)

			// Generate short ID.
			idBytes := make([]byte, 16)
			if _, err := rand.Read(idBytes); err != nil {
				return fmt.Errorf("generate token ID: %w", err)
			}
			id := hex.EncodeToString(idBytes)

			// Compute expiry time.
			var expiresAt *time.Time
			if expiry != "never" && expiry != "" {
				t, err := parseExpiryValue(expiry)
				if err != nil {
					return fmt.Errorf("invalid expiry %q: %w", expiry, err)
				}
				expiresAt = &t
			}

			// Store in DB.
			ctx := context.Background()
			if err := adb.InsertScopedToken(ctx, id, label, hash, comment, scope, audit.CurrentActor(), expiresAt); err != nil {
				return fmt.Errorf("store token: %w", err)
			}
			stored = true

			// Record audit event.
			_ = adb.Record(ctx, audit.Event{
				EventType: audit.EventCreate,
				PkgType:   "token",
				PkgName:   label,
				Actor:     audit.CurrentActor(),
				Status:    "success",
				Details:   fmt.Sprintf("id=%s scope=%s", id, scope),
			})

			sum := tokenSummary{id: id, label: label, scope: scope, comment: comment, expires: "never"}
			if expiresAt != nil {
				sum.expires = expiresAt.Format("2006-01-02")
			}
			switch {
			case outFile != nil:
				if _, err := fmt.Fprintln(outFile, token); err != nil {
					return fmt.Errorf("--output %s: %w (token %s is stored; revoke it: bodega token revoke %s)", output, err, id, id)
				}
				if err := outFile.Close(); err != nil {
					return fmt.Errorf("--output %s: %w (token %s is stored; revoke it: bodega token revoke %s)", output, err, id, id)
				}
				fmt.Printf("Token generated and written to %s. It cannot be retrieved later.\n\n", output)
				sum.write(os.Stdout)
			case output == "-":
				fmt.Println(token)
				fmt.Fprint(os.Stderr, "Token generated and written to stdout. It cannot be retrieved later.\n\n")
				sum.write(os.Stderr)
			default:
				return showToken(token, sum)
			}
			return nil
		},
	}
	c.Flags().StringVar(&output, "output", "",
		"Write the token alone to this new file (mode 0600) instead of showing it, or to stdout with -, the summary then going to stderr")
	c.Flags().StringArrayVar(&scopeArgs, "scope", nil, "What the token may do: read, write (each optionally :<type>,..., e.g. write:npm,pypi), admin, approve, superadmin; or inventory. Required")
	return c
}

// tokenSummary is what token generate says about a token besides the secret,
// which is all that stays on the screen once the secret has been shown.
type tokenSummary struct {
	id, label, scope, expires, comment string
}

func (s tokenSummary) write(w io.Writer) {
	fmt.Fprintf(w, "  ID:      %s\n", s.id)
	fmt.Fprintf(w, "  Label:   %s\n", s.label)
	fmt.Fprintf(w, "  Scope:   %s\n", s.scope)
	if note := scopeReadNote(s.scope); note != "" {
		fmt.Fprintf(w, "  %s\n", note)
	}
	fmt.Fprintf(w, "  Expires: %s\n", s.expires)
	if s.comment != "" {
		fmt.Fprintf(w, "  Comment: %s\n", s.comment)
	}
	if s.scope == audit.ScopeInventory {
		fmt.Fprintf(w, "\nBind it to the host it was minted for:\n  bodega identity bind token %s <identity>\n", s.id)
	}
}

// Seams for the terminal path: tests report stdout as a terminal and supply
// the reader Enter arrives on.
var (
	tokenStdoutIsTerminal = func() bool { return term.IsTerminal(int(os.Stdout.Fd())) }
	tokenOpenTTY          = func() (io.ReadCloser, error) { return os.Open("/dev/tty") }
)

const (
	altScreenEnter = "\x1b[?1049h"
	altScreenLeave = "\x1b[?1049l"
)

// showToken puts the secret on the terminal's alternate screen, which
// terminals, tmux and screen keep out of scrollback, and leaves only the
// summary on the main screen. Output that is not a terminal keeps the Token:
// line every script reading it parses.
func showToken(token string, sum tokenSummary) error {
	if !tokenStdoutIsTerminal() {
		printTokenPlain(token, sum)
		return nil
	}
	tty, err := tokenOpenTTY()
	if err != nil {
		printTokenPlain(token, sum)
		return nil
	}
	defer tty.Close()

	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigs)

	fmt.Print(altScreenEnter + "\x1b[H\x1b[2J")
	fmt.Printf("Token for %s (ID %s):\n\n  %s\n\nCopy the token, then press Enter. It will not be shown again.\n", sum.label, sum.id, token)
	entered := make(chan struct{})
	go func() {
		_, _ = bufio.NewReader(tty).ReadString('\n')
		close(entered)
	}()
	select {
	case <-entered:
	case <-sigs:
		fmt.Print(altScreenLeave)
		return fmt.Errorf("interrupted: token %s is stored. If you did not copy it, revoke it: bodega token revoke %s", sum.id, sum.id)
	}
	fmt.Print(altScreenLeave)
	fmt.Println("Token generated. It was shown once and cannot be retrieved later.")
	fmt.Println()
	sum.write(os.Stdout)
	return nil
}

func printTokenPlain(token string, sum tokenSummary) {
	fmt.Println("Token generated. Save this now — it cannot be retrieved later.")
	fmt.Println()
	fmt.Printf("  Token:   %s\n", token)
	sum.write(os.Stdout)
}

// createTokenFile opens a new file for the token, readable by its owner
// alone. O_EXCL refuses a path that exists, a symlink included, so the token
// never lands in a file someone else created or can already read.
func createTokenFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return nil, fmt.Errorf("--output %s already exists; name a new file, or remove it first", path)
	}
	if err != nil {
		return nil, fmt.Errorf("--output %s: %w", path, err)
	}
	// The umask can only narrow 0600, never widen it; Chmod makes the mode
	// exactly 0600 whatever the umask is.
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, fmt.Errorf("--output %s: %w", path, err)
	}
	return f, nil
}

// mintPepper loads or creates the pepper a new credential is keyed on, and
// warns about any second pepper a server might read instead. what names the
// credential in the warning.
func mintPepper(what string) (string, error) {
	pst, err := audit.LoadOrCreatePepper(audit.DefaultPepperPaths)
	if err != nil {
		return "", fmt.Errorf("pepper: %w", err)
	}
	// The mint aborts rather than keying a credential on a pepper the server
	// cannot open. A pepper written before this check existed reaches here
	// readable by root alone, and root is not who validates the credential.
	if err := audit.VerifyPepperHandoff(pst.Path); err != nil {
		return "", err
	}
	for _, c := range pst.Shadowed {
		fmt.Fprintf(os.Stderr, "warning: a second pepper at %s is ignored. This %s is keyed on %s, "+
			"and a server reading %s will refuse it.\n", c.Path, what, pst.Path, c.Path)
		if c.Err != nil {
			fmt.Fprintf(os.Stderr, "warning: %s cannot be read either: %v\n", c.Path, c.Err)
		}
	}
	return pst.Pepper, nil
}

func newTokenListCmd(gf *globalFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List all API tokens",
		RunE: func(cmd *cobra.Command, args []string) error {
			adb := openAuditDB(gf)
			if adb == nil {
				return fmt.Errorf("could not open audit database")
			}
			defer adb.Close()

			tokens, err := adb.ListTokens(context.Background())
			if err != nil {
				return fmt.Errorf("list tokens: %w", err)
			}

			if len(tokens) == 0 {
				fmt.Println("No tokens configured.")
				return nil
			}

			w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(w, "ID\tLABEL\tSCOPE\tCREATED\tEXPIRES\tLAST USED\tCOMMENT")
			broad := 0
			for _, t := range tokens {
				created := t.CreatedAt.Format("2006-01-02")
				expires := "never"
				if t.ExpiresAt != nil {
					if t.ExpiresAt.Before(time.Now()) {
						expires = t.ExpiresAt.Format("2006-01-02") + " EXPIRED"
					} else {
						expires = t.ExpiresAt.Format("2006-01-02")
					}
				}
				lastUsed := "-"
				if t.LastUsed != nil {
					lastUsed = t.LastUsed.Format("2006-01-02 15:04")
				}
				comment := t.Comment
				if t.Subject != "" {
					comment = "exchanged for " + t.Subject
				}
				if sc, err := audit.ParseScopes(t.Scope); err == nil && sc.HoldsAll() {
					broad++
				}
				if len(comment) > 40 {
					comment = comment[:37] + "..."
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
					t.ID, t.Label, t.Scope, created, expires, lastUsed, comment)
			}
			if err := w.Flush(); err != nil {
				return err
			}
			if broad > 0 {
				fmt.Fprintf(os.Stderr, "\n%d token(s) hold read, write and admin unrestricted; mint narrower ones and revoke these (bodega doctor lists them)\n", broad)
			}
			return nil
		},
	}
}

func newTokenRevokeCmd(gf *globalFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "revoke <id|label>",
		Short: "Revoke an API token",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target := args[0]

			cfg, err := loadConfig(gf)
			if err != nil {
				return fmt.Errorf("load config: %w", err)
			}
			if err := ensureMutable(cfg); err != nil {
				return err
			}

			adb := openAuditDB(gf)
			if adb == nil {
				return fmt.Errorf("could not open audit database")
			}
			defer adb.Close()

			ctx := context.Background()

			// Try by ID first, then by label.
			found, err := adb.DeleteToken(ctx, target)
			if err != nil {
				return fmt.Errorf("revoke token: %w", err)
			}
			if !found {
				// ID didn't match — try by label.
				if err := adb.DeleteTokenByLabel(ctx, target); err != nil {
					return fmt.Errorf("revoke token: %w", err)
				}
			}

			_ = adb.Record(ctx, audit.Event{
				EventType: audit.EventDelete,
				PkgType:   "token",
				PkgName:   target,
				Actor:     audit.CurrentActor(),
				Status:    "success",
			})

			fmt.Printf("Token %q revoked.\n", target)
			return nil
		},
	}
}

// parseExpiryAndComment parses the remaining args after the label.
// Pattern: [expiry <value>] [comment words...]
func parseExpiryAndComment(args []string) (expiry, comment string) {
	if len(args) == 0 {
		return "365d", ""
	}

	if args[0] == "expiry" {
		if len(args) < 2 {
			return "365d", ""
		}
		expiry = args[1]
		if len(args) > 2 {
			comment = strings.Join(args[2:], " ")
		}
		return expiry, comment
	}

	// No expiry keyword — everything is the comment.
	return "365d", strings.Join(args, " ")
}

// parseExpiryValue converts an expiry string to a time.Time.
// Accepts: "30d", "90d", "365d", "1y", "2027-01-01"
func parseExpiryValue(s string) (time.Time, error) {
	now := time.Now().UTC()

	// Try duration with 'd' suffix.
	if strings.HasSuffix(s, "d") {
		days, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
		if err == nil && days > 0 {
			return now.AddDate(0, 0, days), nil
		}
	}

	// Try duration with 'y' suffix.
	if strings.HasSuffix(s, "y") {
		years, err := strconv.Atoi(strings.TrimSuffix(s, "y"))
		if err == nil && years > 0 {
			return now.AddDate(years, 0, 0), nil
		}
	}

	// Try date format.
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return t, nil
	}

	// Try RFC3339.
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}

	return time.Time{}, fmt.Errorf("expected duration (30d, 1y), date (2027-01-01), or 'never'")
}

// scopeReadNote warns when a token holds an operator scope but not read. An
// operator minting admin tends to assume it covers read; it does not, and
// without this line the first sign is the web page refusing to load.
func scopeReadNote(scope string) string {
	sc, err := audit.ParseScopes(scope)
	if err != nil || sc.Has(audit.ScopeRead) {
		return ""
	}
	if !sc.Has(audit.ScopeAdmin) && !sc.Has(audit.ScopeApprove) && !sc.Has(audit.ScopeSuperadmin) {
		return ""
	}
	note := "Note:    no scope includes read, so this token cannot read packages or load the web page; mint --scope read,admin for an operator who browses"
	if scope != "admin" {
		note += ", or --scope read," + scope + " to keep these scopes"
	}
	return note + "."
}
