package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"

	"github.com/ravinald/bodega/internal/audit"
)

// A token minted on the CLI records the invoking user as its creator, which
// the override quorum reads to discount a vote cast on it by that user's
// request. approve and superadmin are accepted by name.
func TestTokenGenerateRecordsCreator(t *testing.T) {
	dbPath, _ := osquerySecretEnv(t)
	t.Setenv("SUDO_USER", "alice")

	gen := newTokenGenerateCmd(&globalFlags{})
	if err := gen.Flags().Set("scope", "read,approve,superadmin"); err != nil {
		t.Fatal(err)
	}
	var runErr error
	out := captureStdout(t, func() { runErr = gen.RunE(gen, []string{"oncall"}) })
	if runErr != nil {
		t.Fatalf("generate: %v\n%s", runErr, out)
	}
	id := regexp.MustCompile(`ID:\s+([0-9a-f]{32})`).FindStringSubmatch(out)
	if id == nil {
		t.Fatalf("generate printed no id:\n%s", out)
	}

	adb, err := audit.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer adb.Close()
	tokens, err := adb.ListTokens(context.Background())
	if err != nil || len(tokens) != 1 {
		t.Fatalf("tokens = %+v, %v; want the one minted", tokens, err)
	}
	if got := tokens[0]; got.ID != id[1] || got.CreatedBy != "alice" || got.Scope != "read,approve,superadmin" {
		t.Errorf("stored token = %+v, want id %s created by alice with scope read,approve,superadmin", got, id[1])
	}
}

// A token holding admin, approve or superadmin but not read cannot load the
// web page, and the mint says so; a token holding read, or an inventory token,
// gets no such line.
func TestTokenGenerateWarnsWithoutRead(t *testing.T) {
	cases := []struct {
		scope string
		warn  bool
	}{
		{"admin", true},
		{"approve,superadmin", true},
		{"read,admin", false},
		{"read:npm,admin", false},
		{"write", false},
		{"inventory", false},
	}
	for _, c := range cases {
		t.Run(c.scope, func(t *testing.T) {
			osquerySecretEnv(t)
			gen := newTokenGenerateCmd(&globalFlags{})
			if err := gen.Flags().Set("scope", c.scope); err != nil {
				t.Fatal(err)
			}
			var runErr error
			out := captureStdout(t, func() { runErr = gen.RunE(gen, []string{"ops"}) })
			if runErr != nil {
				t.Fatalf("generate: %v\n%s", runErr, out)
			}
			warned := strings.Contains(out, "cannot read packages or load the web page")
			if warned != c.warn {
				t.Fatalf("scope %s: warned = %v, want %v:\n%s", c.scope, warned, c.warn, out)
			}
			if !c.warn {
				return
			}
			scopeLine := strings.Index(out, "Scope:")
			note := strings.Index(out, "cannot read packages")
			if scopeLine < 0 || note < scopeLine || strings.Count(out[scopeLine:note], "\n") != 1 {
				t.Errorf("the note is not the line after Scope:\n%s", out)
			}
			if c.scope == "admin" && !strings.Contains(out, "--scope read,admin") {
				t.Errorf("admin-only mint does not name --scope read,admin:\n%s", out)
			}
		})
	}
}

// The --scope help says no scope includes another, and that admin alone does
// not read packages.
func TestTokenGenerateHelpSaysScopesDoNotNest(t *testing.T) {
	osquerySecretEnv(t)
	long := strings.Join(strings.Fields(newTokenGenerateCmd(&globalFlags{}).Long), " ")
	if !strings.Contains(long, "No scope includes another, so admin alone does not read packages") {
		t.Errorf("--scope help does not say admin alone does not read packages:\n%s", long)
	}
}

// docs/usage.md's token section says admin does not include read.
func TestUsageDocSaysAdminDoesNotIncludeRead(t *testing.T) {
	usage := readDoc(t, "usage.md")
	start := strings.Index(usage, "### `bodega token generate")
	end := strings.Index(usage, "### `bodega token list`")
	if start < 0 || end < start {
		t.Fatal("docs/usage.md has no bodega token generate section")
	}
	if !strings.Contains(usage[start:end], "`admin` does not include `read`") {
		t.Error("docs/usage.md's token generate section does not say admin does not include read")
	}
}

// docs/usage.md hands a token over without leaving it in scrollback or shell
// history: token generate explains the alternate screen and both --output
// forms, doctor names --token-file and --token -, and both
// --write-credentials examples read the token from a file.
func TestUsageDocTokenHandoff(t *testing.T) {
	usage := readDoc(t, "usage.md")
	section := func(startHeading, endHeading string) string {
		t.Helper()
		start := strings.Index(usage, startHeading)
		if start < 0 {
			t.Fatalf("docs/usage.md has no %q heading", startHeading)
		}
		end := strings.Index(usage[start+len(startHeading):], endHeading)
		if end < 0 {
			t.Fatalf("docs/usage.md has no %q heading after %q", endHeading, startHeading)
		}
		return usage[start : start+len(startHeading)+end]
	}

	generate := section("### `bodega token generate", "### `bodega token list`")
	for _, want := range []string{
		"alternate screen",
		"Copy the token, then press Enter. It will not be shown again.",
		"keep the alternate screen out of scrollback",
		"`bodega token revoke {id}`",
		"`/dev/tty`",
		"**`--output {path}`:**",
		"mode `0600`",
		"An existing path is refused by name",
		"**`--output -`:**",
		"the summary to stderr",
		"the output is unchanged, with the token on the `Token:` line",
		"stays in scrollback until it is cleared: Cmd-K in Terminal.app and iTerm2, `clear && printf '\\e[3J'` elsewhere.",
	} {
		if !strings.Contains(generate, want) {
			t.Errorf("token generate section lacks %q", want)
		}
	}

	doctor := section("### `bodega doctor [--write-credentials --token TOKEN", "\n### ")
	for _, want := range []string{
		"`--token-file {path}` reads the token",
		"refuses a file group or other can read, naming the path and its mode",
		"`--token -` reads it as one line from stdin",
		"lands in shell history and is visible to other users through `ps`",
	} {
		if !strings.Contains(doctor, want) {
			t.Errorf("doctor section lacks %q", want)
		}
	}

	for _, want := range []string{
		"bodega doctor --write-credentials --token-file devbox-3.token --url https://bodega.internal",
		"bodega doctor --write-credentials --token-file devbox-3.token --url https://bodega-host:8080",
	} {
		if !strings.Contains(usage, want) {
			t.Errorf("docs/usage.md lacks the example %q", want)
		}
	}
	if strings.Contains(usage, "--write-credentials --token bodega_ak_") {
		t.Error("docs/usage.md still has a --write-credentials example with the token on the command line")
	}
	if n := strings.Count(usage, "--scope read --output devbox-3.token"); n < 2 {
		t.Errorf("docs/usage.md has %d --write-credentials examples minting to devbox-3.token, want 2", n)
	}
}

func TestTokenMintWarningNamesReadAdmin(t *testing.T) {
	for _, verb := range []string{"generate", "create"} {
		for _, scope := range []string{"admin", "approve", "superadmin", "approve,superadmin", "write:npm,admin"} {
			t.Run(verb+"/"+scope, func(t *testing.T) {
				osquerySecretEnv(t)
				cmd := newTokenCmd(&globalFlags{})
				cmd.SetArgs([]string{verb, "ops", "--scope", scope})
				var runErr error
				output := captureStdout(t, func() { runErr = cmd.Execute() })
				if runErr != nil {
					t.Fatalf("mint: %v", runErr)
				}
				_, tail, found := strings.Cut(output, "Scope:")
				lines := strings.SplitN(tail, "\n", 3)
				if !found || len(lines) < 2 {
					t.Fatal("mint output has no line after Scope")
				}
				if !strings.Contains(lines[1], "--scope read,admin") {
					t.Errorf("line after Scope = %q; want --scope read,admin", lines[1])
				}
			})
		}
	}
}

// token pepper creates the pepper a first mint would, mints nothing, and
// leaves it alone on a second run, so an install can back it up before any
// credential exists.
func TestTokenPepperCreatesWithoutMinting(t *testing.T) {
	dbPath, _ := osquerySecretEnv(t)
	path := audit.DefaultPepperPaths[0]
	run := func() string {
		c := newTokenPepperCmd()
		var runErr error
		out := captureStdout(t, func() { runErr = c.RunE(c, nil) })
		if runErr != nil {
			t.Fatalf("token pepper: %v\n%s", runErr, out)
		}
		return out
	}
	if out := run(); !strings.Contains(out, "created "+path) {
		t.Fatalf("first run did not create %s:\n%s", path, out)
	}
	first, err := os.ReadFile(path)
	if err != nil || len(strings.TrimSpace(string(first))) != 64 {
		t.Fatalf("pepper %s = %q, %v; want 64 hex characters", path, first, err)
	}
	if out := run(); !strings.Contains(out, "unchanged") {
		t.Errorf("second run should leave the pepper alone:\n%s", out)
	}
	if again, _ := os.ReadFile(path); string(again) != string(first) {
		t.Errorf("second run rewrote the pepper")
	}
	adb, err := audit.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer adb.Close()
	if tokens, err := adb.ListTokens(context.Background()); err != nil || len(tokens) != 0 {
		t.Errorf("tokens = %+v, %v; want none minted", tokens, err)
	}
}

// runGenerate mints a token through the command with stdout and stderr
// captured, the way a person or a script runs it.
func runGenerate(t *testing.T, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	outR, outW, _ := os.Pipe()
	errR, errW, _ := os.Pipe()
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = outW, errW
	gen := newTokenGenerateCmd(&globalFlags{})
	gen.SetArgs(args)
	gen.SetOut(io.Discard)
	gen.SetErr(io.Discard)
	gen.SilenceUsage, gen.SilenceErrors = true, true
	err = gen.Execute()
	os.Stdout, os.Stderr = oldOut, oldErr
	_ = outW.Close()
	_ = errW.Close()
	o, _ := io.ReadAll(outR)
	e, _ := io.ReadAll(errR)
	return string(o), string(e), err
}

// fakeTerminal reports stdout as a terminal and hands generate tty as the
// reader Enter arrives on.
func fakeTerminal(t *testing.T, tty io.ReadCloser, ttyErr error) {
	t.Helper()
	prevTerm, prevOpen := tokenStdoutIsTerminal, tokenOpenTTY
	tokenStdoutIsTerminal = func() bool { return true }
	tokenOpenTTY = func() (io.ReadCloser, error) { return tty, ttyErr }
	t.Cleanup(func() { tokenStdoutIsTerminal, tokenOpenTTY = prevTerm, prevOpen })
}

var mintedToken = regexp.MustCompile(`bodega_ak_[0-9a-f]{64}`)

// On a terminal the secret appears only on the alternate screen, and what
// stays on the main screen afterward is the summary without it.
func TestTokenGenerateTerminalUsesAlternateScreen(t *testing.T) {
	osquerySecretEnv(t)
	fakeTerminal(t, io.NopCloser(strings.NewReader("\n")), nil)

	out, errOut, err := runGenerate(t, "ops", "expiry", "never", "on-call laptop", "--scope", "read,admin")
	if err != nil {
		t.Fatalf("generate: %v\n%s%s", err, out, errOut)
	}
	enter, leave := strings.Index(out, altScreenEnter), strings.Index(out, altScreenLeave)
	if enter < 0 || leave < enter {
		t.Fatalf("output does not enter then leave the alternate screen: %q", out)
	}
	tokens := mintedToken.FindAllStringIndex(out, -1)
	if len(tokens) != 1 || tokens[0][0] < enter || tokens[0][1] > leave {
		t.Fatalf("token at %v, want once between %d and %d: %q", tokens, enter, leave, out)
	}
	if mintedToken.MatchString(errOut) {
		t.Errorf("stderr carries the token: %q", errOut)
	}
	shown := out[enter:leave]
	if !strings.Contains(shown, "Copy the token, then press Enter. It will not be shown again.") {
		t.Errorf("alternate screen lacks the prompt: %q", shown)
	}
	after := out[leave+len(altScreenLeave):]
	for _, want := range []string{"ID:      ", "Label:   ops", "Scope:   read,admin", "Expires: never", "Comment: on-call laptop"} {
		if !strings.Contains(after, want) {
			t.Errorf("summary after the alternate screen lacks %q:\n%s", want, after)
		}
	}
	if strings.Contains(after, "Token:") {
		t.Errorf("main screen keeps a Token: line:\n%s", after)
	}
}

// Without a /dev/tty to read Enter from, generate prints what a pipe gets.
func TestTokenGenerateTerminalWithoutTTYFallsBack(t *testing.T) {
	osquerySecretEnv(t)
	fakeTerminal(t, nil, errors.New("no tty"))
	out, _, err := runGenerate(t, "ops", "--scope", "read")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, altScreenEnter) || !regexp.MustCompile(`(?m)^  Token:   bodega_ak_[0-9a-f]{64}$`).MatchString(out) {
		t.Fatalf("fallback output = %q, want the plain Token: line", out)
	}
}

// interruptingTTY delivers SIGINT to the process the first time generate
// waits on it, then blocks the way a terminal nobody touches does.
type interruptingTTY struct{ closed chan struct{} }

func (r *interruptingTTY) Read([]byte) (int, error) {
	_ = syscall.Kill(os.Getpid(), syscall.SIGINT)
	<-r.closed
	return 0, io.EOF
}

func (r *interruptingTTY) Close() error { close(r.closed); return nil }

// SIGINT while the token is shown leaves the alternate screen, and the error
// names the stored token and the command that revokes it.
func TestTokenGenerateSIGINTLeavesAlternateScreen(t *testing.T) {
	osquerySecretEnv(t)
	fakeTerminal(t, &interruptingTTY{closed: make(chan struct{})}, nil)

	out, _, err := runGenerate(t, "ops", "--scope", "read")
	if err == nil || !strings.Contains(err.Error(), "bodega token revoke ") || !strings.Contains(err.Error(), "is stored") {
		t.Fatalf("err = %v, want the stored token and its revoke command", err)
	}
	leave := strings.LastIndex(out, altScreenLeave)
	if leave < 0 || leave < strings.Index(out, altScreenEnter) {
		t.Fatalf("SIGINT left the terminal on the alternate screen: %q", out)
	}
	if mintedToken.MatchString(out[leave:]) {
		t.Errorf("token printed after the alternate screen: %q", out[leave:])
	}
}

// --output writes the token alone to a new 0600 file, keeps it off stdout,
// and refuses a path that exists without minting anything.
func TestTokenGenerateOutputFile(t *testing.T) {
	dbPath, _ := osquerySecretEnv(t)
	path := filepath.Join(t.TempDir(), "ops.token")

	out, _, err := runGenerate(t, "ops", "--scope", "read", "--output", path)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode = %04o, want 0600", fi.Mode().Perm())
	}
	body, _ := os.ReadFile(path)
	if !regexp.MustCompile(`^bodega_ak_[0-9a-f]{64}\n$`).Match(body) {
		t.Errorf("file = %q, want the token and a newline", body)
	}
	if mintedToken.MatchString(out) || !strings.Contains(out, "ID:      ") {
		t.Errorf("stdout = %q, want the summary without the token", out)
	}

	_, _, err = runGenerate(t, "again", "--scope", "read", "--output", path)
	if err == nil || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("err = %v, want a refusal naming %s", err, path)
	}
	if after, _ := os.ReadFile(path); string(after) != string(body) {
		t.Errorf("refused run changed the file: %q", after)
	}
	adb, err := audit.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer adb.Close()
	if tokens, _ := adb.ListTokens(context.Background()); len(tokens) != 1 {
		t.Errorf("tokens = %d, want only the first: a refused --output mints nothing", len(tokens))
	}
}

// --output - puts the token alone on stdout and the summary on stderr, so a
// pipe into pbcopy or a secret manager carries the secret and nothing else.
func TestTokenGenerateOutputStdout(t *testing.T) {
	osquerySecretEnv(t)
	fakeTerminal(t, nil, errors.New("unused"))
	out, errOut, err := runGenerate(t, "ops", "--scope", "read", "--output", "-")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^bodega_ak_[0-9a-f]{64}\n$`).MatchString(out) {
		t.Errorf("stdout = %q, want the token and a newline alone", out)
	}
	if mintedToken.MatchString(errOut) || !strings.Contains(errOut, "Label:   ops") {
		t.Errorf("stderr = %q, want the summary without the token", errOut)
	}
}

// Output that is not a terminal is the format the e2e suites and
// selftest.sh parse, byte for byte.
func TestTokenGeneratePipedOutputUnchanged(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"ops", "expiry", "2031-01-02", "pager", "--scope", "admin"},
			"Token generated. Save this now — it cannot be retrieved later.\n\n" +
				"  Token:   TOKEN\n  ID:      ID\n  Label:   ops\n  Scope:   admin\n" +
				"  " + scopeReadNote("admin") + "\n" +
				"  Expires: 2031-01-02\n  Comment: pager\n"},
		{[]string{"web-01", "expiry", "never", "--scope", "inventory"},
			"Token generated. Save this now — it cannot be retrieved later.\n\n" +
				"  Token:   TOKEN\n  ID:      ID\n  Label:   web-01\n  Scope:   inventory\n" +
				"  Expires: never\n" +
				"\nBind it to the host it was minted for:\n  bodega identity bind token ID <identity>\n"},
	}
	for _, c := range cases {
		t.Run(c.args[0], func(t *testing.T) {
			osquerySecretEnv(t)
			prev := tokenStdoutIsTerminal
			tokenStdoutIsTerminal = func() bool { return false }
			t.Cleanup(func() { tokenStdoutIsTerminal = prev })
			out, _, err := runGenerate(t, c.args...)
			if err != nil {
				t.Fatal(err)
			}
			tok := mintedToken.FindString(out)
			id := regexp.MustCompile(`ID:\s+([0-9a-f]{32})`).FindStringSubmatch(out)
			if tok == "" || id == nil {
				t.Fatalf("no token or id in %q", out)
			}
			want := strings.NewReplacer("TOKEN", tok, "ID:      ID", "ID:      "+id[1], "token ID", "token "+id[1]).Replace(c.want)
			if out != want {
				t.Errorf("output =\n%q\nwant\n%q", out, want)
			}
		})
	}
}
