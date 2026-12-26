package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// APIToken is a scoped, time-limited API credential. The plaintext token is
// never stored; only its SHA-256 hash is persisted. Scopes are explicit and
// deny-by-default (no implicit read from write scopes).
type APIToken struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name"`
	Prefix     string     `json:"prefix"`
	Scopes     []string   `json:"scopes"`
	ExpiresAt  time.Time  `json:"expires_at"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	Revoked    bool       `json:"revoked"`
	Expired    bool       `json:"expired"`
}

type APITokenAudit struct {
	ID        int64     `json:"id"`
	TokenID   *int64    `json:"token_id,omitempty"`
	Action    string    `json:"action"`
	Method    string    `json:"method,omitempty"`
	Path      string    `json:"path,omitempty"`
	Status    int       `json:"status,omitempty"`
	Detail    string    `json:"detail,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

func scanAPIToken(sc interface{ Scan(...any) error }, now time.Time) (*APIToken, error) {
	var t APIToken
	var raw []byte
	var revoked, lastUsed sql.NullTime
	if err := sc.Scan(&t.ID, &t.Name, &t.Prefix, &raw, &t.ExpiresAt, &revoked, &lastUsed, &t.CreatedAt); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &t.Scopes); err != nil {
		return nil, err
	}
	if t.Scopes == nil {
		t.Scopes = []string{}
	}
	if revoked.Valid {
		v := revoked.Time
		t.RevokedAt = &v
	}
	if lastUsed.Valid {
		v := lastUsed.Time
		t.LastUsedAt = &v
	}
	t.Revoked = t.RevokedAt != nil
	t.Expired = !now.Before(t.ExpiresAt)
	return &t, nil
}

func (d *DB) CreateAPIToken(ctx context.Context, name, prefix, hash string, scopes []string, expiresAt time.Time) (*APIToken, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 100 {
		return nil, validationErr("token name must be 1-100 characters")
	}
	if len(hash) != 64 {
		return nil, validationErr("token hash must be sha256 hex")
	}
	if len(scopes) == 0 {
		return nil, validationErr("at least one scope is required")
	}
	raw, err := json.Marshal(scopes)
	if err != nil {
		return nil, err
	}
	var id int64
	if err := d.QueryRowContext(ctx, `INSERT INTO api_tokens(name, prefix, token_hash, scopes, expires_at)
VALUES ($1,$2,$3,$4::jsonb,$5) RETURNING id`, name, prefix, hash, string(raw), expiresAt).Scan(&id); err != nil {
		return nil, err
	}
	return d.GetAPIToken(ctx, id)
}

func (d *DB) GetAPIToken(ctx context.Context, id int64) (*APIToken, error) {
	t, err := scanAPIToken(d.QueryRowContext(ctx, `SELECT id,name,prefix,scopes,expires_at,revoked_at,last_used_at,created_at
FROM api_tokens WHERE id=$1`, id), time.Now().UTC())
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return t, err
}

func (d *DB) ListAPITokens(ctx context.Context) ([]*APIToken, error) {
	rows, err := d.QueryContext(ctx, `SELECT id,name,prefix,scopes,expires_at,revoked_at,last_used_at,created_at
FROM api_tokens ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := time.Now().UTC()
	out := []*APIToken{}
	for rows.Next() {
		t, err := scanAPIToken(rows, now)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// AuthenticateAPIToken atomically verifies hash + not revoked + not expired and
// stamps last_used_at. Returns (nil, nil) when no active token matches.
func (d *DB) AuthenticateAPIToken(ctx context.Context, hash string, now time.Time) (*APIToken, error) {
	t, err := scanAPIToken(d.QueryRowContext(ctx, `UPDATE api_tokens SET last_used_at=$2
WHERE token_hash=$1 AND revoked_at IS NULL AND expires_at > $2
RETURNING id,name,prefix,scopes,expires_at,revoked_at,last_used_at,created_at`, hash, now), now)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return t, err
}

// RevokeAPIToken revokes a token idempotently. Returns (nil, nil) if it does not exist.
func (d *DB) RevokeAPIToken(ctx context.Context, id int64, now time.Time) (*APIToken, error) {
	if _, err := d.ExecContext(ctx, `UPDATE api_tokens SET revoked_at=COALESCE(revoked_at,$2) WHERE id=$1`, id, now); err != nil {
		return nil, err
	}
	t, err := d.GetAPIToken(ctx, id)
	if err != nil {
		return nil, err
	}
	return t, nil
}

func (d *DB) AuditAPIToken(ctx context.Context, tokenID *int64, action, method, path string, status int, detail string) error {
	if len(detail) > 500 {
		detail = detail[:500]
	}
	_, err := d.ExecContext(ctx, `INSERT INTO api_token_audit(token_id,action,method,path,status,detail)
VALUES ($1,$2,$3,$4,$5,$6)`, tokenID, action, method, path, status, detail)
	return err
}

func (d *DB) ListAPITokenAudit(ctx context.Context, tokenID int64, limit int) ([]*APITokenAudit, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := d.QueryContext(ctx, `SELECT id,token_id,action,method,path,status,detail,created_at
FROM api_token_audit WHERE token_id=$1 ORDER BY id DESC LIMIT $2`, tokenID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*APITokenAudit{}
	for rows.Next() {
		var a APITokenAudit
		var tid sql.NullInt64
		if err := rows.Scan(&a.ID, &tid, &a.Action, &a.Method, &a.Path, &a.Status, &a.Detail, &a.CreatedAt); err != nil {
			return nil, err
		}
		if tid.Valid {
			v := tid.Int64
			a.TokenID = &v
		}
		out = append(out, &a)
	}
	return out, rows.Err()
}
