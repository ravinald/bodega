package audit

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// SessionMethodToken is the method of a session started by pasting a bodega
// token into the web page's sign-in field.
const SessionMethodToken = "token"

// SessionMethodOIDC is the method of a session started by signing in through
// an OIDC provider from the web page. Its token was minted for the session
// and is revoked when the session is signed out.
const SessionMethodOIDC = "oidc"

// WebSession is a browser session and the token it stands in for. ExpiresAt
// is the session's own expiry; the token's is on Token.
type WebSession struct {
	TokenID   string
	Method    string
	CreatedAt time.Time
	ExpiresAt time.Time
	Token     TokenHash
}

// EffectiveExpiry is when the session stops authorizing: its own expiry or
// its token's, whichever comes first.
func (s WebSession) EffectiveExpiry() time.Time {
	if s.Token.ExpiresAt != nil && s.Token.ExpiresAt.Before(s.ExpiresAt) {
		return *s.Token.ExpiresAt
	}
	return s.ExpiresAt
}

// InsertWebSession stores a session under idHash, the peppered HMAC of the id
// the browser holds, and prunes sessions already past their expiry.
func (a *DB) InsertWebSession(ctx context.Context, idHash, tokenID, method string, created, expires time.Time) error {
	if idHash == "" || tokenID == "" || method == "" {
		return errors.New("a web session needs an id hash, a token id and a method")
	}
	w := a.writer()
	if _, err := w.ExecContext(ctx, "DELETE FROM web_sessions WHERE expires_at < ?", created.UTC().Format(time.RFC3339Nano)); err != nil {
		return err
	}
	_, err := w.ExecContext(ctx,
		"INSERT INTO web_sessions (id_hash, token_id, method, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
		idHash, tokenID, method, created.UTC().Format(time.RFC3339Nano), expires.UTC().Format(time.RFC3339Nano))
	return err
}

// LookupWebSession returns the session stored under idHash with the token it
// names, read from api_tokens on every call so a revoked token ends its
// sessions on the next request. It reports false for an unknown session, one
// past its own expiry or its token's, and one whose token is gone.
func (a *DB) LookupWebSession(ctx context.Context, idHash string, now time.Time) (WebSession, bool, error) {
	var s WebSession
	var created, expires string
	var tokExpires sql.NullString
	err := a.db.QueryRowContext(ctx,
		`SELECT s.token_id, s.method, s.created_at, s.expires_at,
		        t.id, t.hash, t.expires_at, t.scope, t.subject, t.issuer, t.created_by
		 FROM web_sessions s JOIN api_tokens t ON t.id = s.token_id
		 WHERE s.id_hash = ?`, idHash,
	).Scan(&s.TokenID, &s.Method, &created, &expires,
		&s.Token.ID, &s.Token.Hash, &tokExpires, &s.Token.Scope, &s.Token.Subject, &s.Token.Issuer, &s.Token.CreatedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return WebSession{}, false, nil
	}
	if err != nil {
		return WebSession{}, false, err
	}
	s.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	if s.ExpiresAt, err = time.Parse(time.RFC3339Nano, expires); err != nil {
		return WebSession{}, false, nil
	}
	if tokExpires.Valid {
		t, err := time.Parse(time.RFC3339, tokExpires.String)
		if err != nil {
			return WebSession{}, false, nil
		}
		s.Token.ExpiresAt = &t
	}
	if !now.Before(s.EffectiveExpiry()) {
		return WebSession{}, false, nil
	}
	return s, true, nil
}

// DeleteWebSession ends the session stored under idHash, active or past its
// expiry, and returns its token id and method. It reports false when no row
// was stored. The token it stood in for is untouched.
func (a *DB) DeleteWebSession(ctx context.Context, idHash string) (WebSession, bool, error) {
	var s WebSession
	err := a.writer().QueryRowContext(ctx,
		"DELETE FROM web_sessions WHERE id_hash = ? RETURNING token_id, method", idHash,
	).Scan(&s.TokenID, &s.Method)
	if errors.Is(err, sql.ErrNoRows) {
		return WebSession{}, false, nil
	}
	if err != nil {
		return WebSession{}, false, err
	}
	return s, true, nil
}
