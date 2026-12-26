package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// VaultSecret is the encrypted secret metadata row. Ciphertext/Nonce are
// intentionally excluded from JSON responses; no API ever returns them.
type VaultSecret struct {
	ID          int64          `json:"id"`
	ScopeKind   string         `json:"scope_kind"`
	ScopeID     int64          `json:"scope_id"`
	Name        string         `json:"name"`
	Kind        string         `json:"kind"`
	Description string         `json:"description"`
	Metadata    map[string]any `json:"metadata"`
	KeyVersion  int            `json:"key_version"`
	Version     int            `json:"version"`
	ExpiresAt   *time.Time     `json:"expires_at,omitempty"`
	RevokedAt   *time.Time     `json:"revoked_at,omitempty"`
	LastUsedAt  *time.Time     `json:"last_used_at,omitempty"`
	CreatedAt   time.Time      `json:"created_at"`
	UpdatedAt   time.Time      `json:"updated_at"`
	Ciphertext  []byte         `json:"-"`
	Nonce       []byte         `json:"-"`
}

// VaultAudit is one append-only vault audit entry (never contains plaintext).
type VaultAudit struct {
	ID        int64     `json:"id"`
	SecretID  *int64    `json:"secret_id,omitempty"`
	TaskID    int64     `json:"task_id"`
	Actor     string    `json:"actor"`
	Action    string    `json:"action"`
	Result    string    `json:"result"`
	Detail    string    `json:"detail"`
	CreatedAt time.Time `json:"created_at"`
}

// VaultScope identifies one effective scope in a task's lineage.
type VaultScope struct {
	Kind string `json:"kind"`
	ID   int64  `json:"id"`
}

const vaultSecretCols = `id,scope_kind,scope_id,name,kind,description,metadata,ciphertext,nonce,key_version,version,expires_at,revoked_at,last_used_at,created_at,updated_at`

type rowScanner interface {
	Scan(dest ...any) error
}

func scanVaultSecret(sc rowScanner) (*VaultSecret, error) {
	var s VaultSecret
	var attrs []byte
	var expires, revoked, used sql.NullTime
	err := sc.Scan(&s.ID, &s.ScopeKind, &s.ScopeID, &s.Name, &s.Kind, &s.Description,
		&attrs, &s.Ciphertext, &s.Nonce, &s.KeyVersion, &s.Version,
		&expires, &revoked, &used, &s.CreatedAt, &s.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if expires.Valid {
		t := expires.Time
		s.ExpiresAt = &t
	}
	if revoked.Valid {
		t := revoked.Time
		s.RevokedAt = &t
	}
	if used.Valid {
		t := used.Time
		s.LastUsedAt = &t
	}
	s.Metadata = map[string]any{}
	if len(attrs) > 0 {
		_ = json.Unmarshal(attrs, &s.Metadata)
	}
	if s.Metadata == nil {
		s.Metadata = map[string]any{}
	}
	return &s, nil
}

func marshalVaultMetadata(meta map[string]any) []byte {
	if meta == nil {
		return []byte("{}")
	}
	b, err := json.Marshal(meta)
	if err != nil {
		return []byte("{}")
	}
	return b
}

// CreateVaultSecret inserts an encrypted secret row.
func (d *DB) CreateVaultSecret(s *VaultSecret) (*VaultSecret, error) {
	if s == nil {
		return nil, errors.New("nil vault secret")
	}
	var expires any
	if s.ExpiresAt != nil {
		expires = *s.ExpiresAt
	}
	var id int64
	err := d.QueryRow(`INSERT INTO vault_secrets
(scope_kind,scope_id,name,kind,description,metadata,ciphertext,nonce,key_version,version,expires_at)
VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7,$8,$9,$10,$11) RETURNING id`,
		s.ScopeKind, s.ScopeID, s.Name, s.Kind, s.Description, string(marshalVaultMetadata(s.Metadata)),
		s.Ciphertext, s.Nonce, s.KeyVersion, s.Version, expires).Scan(&id)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return nil, conflictErr("vault secret name already exists in this scope")
		}
		return nil, err
	}
	return d.GetVaultSecret(id)
}

// GetVaultSecret loads one secret by id (nil if absent).
func (d *DB) GetVaultSecret(id int64) (*VaultSecret, error) {
	if id <= 0 {
		return nil, nil
	}
	row := d.QueryRow(`SELECT `+vaultSecretCols+` FROM vault_secrets WHERE id=$1`, id)
	return scanVaultSecret(row)
}

// FindVaultSecret loads one secret by exact scope/name (nil if absent).
func (d *DB) FindVaultSecret(scopeKind string, scopeID int64, name string) (*VaultSecret, error) {
	row := d.QueryRow(`SELECT `+vaultSecretCols+` FROM vault_secrets WHERE scope_kind=$1 AND scope_id=$2 AND name=$3`,
		scopeKind, scopeID, name)
	return scanVaultSecret(row)
}

// ListVaultSecrets lists metadata rows (newest first). scopeKind empty means
// all scopes. limit is clamped to 1..500.
func (d *DB) ListVaultSecrets(scopeKind string, scopeID int64, includeRevoked bool, limit int) ([]*VaultSecret, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	query := `SELECT ` + vaultSecretCols + ` FROM vault_secrets WHERE 1=1`
	args := []any{}
	if scopeKind != "" {
		args = append(args, scopeKind)
		query += ` AND scope_kind=$` + itoa(int64(len(args)))
		if scopeKind != "global" {
			args = append(args, scopeID)
			query += ` AND scope_id=$` + itoa(int64(len(args)))
		}
	}
	if !includeRevoked {
		query += ` AND revoked_at IS NULL`
	}
	args = append(args, limit)
	query += ` ORDER BY id DESC LIMIT $` + itoa(int64(len(args)))
	rows, err := d.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*VaultSecret{}
	for rows.Next() {
		s, err := scanVaultSecret(rows)
		if err != nil {
			return nil, err
		}
		if s != nil {
			out = append(out, s)
		}
	}
	return out, rows.Err()
}

// UpdateVaultSecret updates metadata and, when rotate is true, replaces the
// ciphertext/nonce/version/key_version. Revoked secrets cannot be updated.
func (d *DB) UpdateVaultSecret(id int64, kind, description string, metadata map[string]any, expiresAt *time.Time, ciphertext, nonce []byte, version, keyVersion int, rotate bool) (*VaultSecret, error) {
	if id <= 0 {
		return nil, nil
	}
	var expires any
	if expiresAt != nil {
		expires = *expiresAt
	}
	var res sql.Result
	var err error
	if rotate {
		res, err = d.Exec(`UPDATE vault_secrets SET kind=$2,description=$3,metadata=$4::jsonb,expires_at=$5,
ciphertext=$6,nonce=$7,version=$8,key_version=$9 WHERE id=$1 AND revoked_at IS NULL`,
			id, kind, description, string(marshalVaultMetadata(metadata)), expires, ciphertext, nonce, version, keyVersion)
	} else {
		res, err = d.Exec(`UPDATE vault_secrets SET kind=$2,description=$3,metadata=$4::jsonb,expires_at=$5
WHERE id=$1 AND revoked_at IS NULL`, id, kind, description, string(marshalVaultMetadata(metadata)), expires)
	}
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		existing, gerr := d.GetVaultSecret(id)
		if gerr != nil {
			return nil, gerr
		}
		if existing == nil {
			return nil, notFoundErr("vault secret not found")
		}
		return nil, conflictErr("revoked vault secret cannot be updated")
	}
	return d.GetVaultSecret(id)
}

// RevokeVaultSecret marks a secret revoked (idempotent).
func (d *DB) RevokeVaultSecret(id int64) (*VaultSecret, error) {
	if id <= 0 {
		return nil, nil
	}
	if _, err := d.Exec(`UPDATE vault_secrets SET revoked_at=COALESCE(revoked_at,now()) WHERE id=$1`, id); err != nil {
		return nil, err
	}
	return d.GetVaultSecret(id)
}

// DeleteVaultSecret removes a vault row. Audit rows keep history with a NULL
// secret_id (ON DELETE SET NULL) and the sanitized detail.
func (d *DB) DeleteVaultSecret(id int64) error {
	res, err := d.Exec(`DELETE FROM vault_secrets WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return notFoundErr("vault secret not found")
	}
	return nil
}

// MarkVaultSecretUsed updates last_used_at after a successful injection.
func (d *DB) MarkVaultSecretUsed(id int64) error {
	_, err := d.Exec(`UPDATE vault_secrets SET last_used_at=now() WHERE id=$1`, id)
	return err
}

// AppendVaultAudit inserts one append-only audit event. Callers fail closed
// when audit persistence fails for a secret resolution/injection.
func (d *DB) AppendVaultAudit(a *VaultAudit) error {
	if a == nil {
		return errors.New("nil vault audit")
	}
	if a.Result == "" {
		a.Result = "ok"
	}
	return d.QueryRow(`INSERT INTO vault_audit(secret_id,task_id,actor,action,result,detail)
VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
		a.SecretID, a.TaskID, a.Actor, a.Action, a.Result, a.Detail).Scan(&a.ID)
}

// ListVaultAudit returns newest-first audit rows, optionally filtered.
func (d *DB) ListVaultAudit(secretID, taskID int64, limit int) ([]*VaultAudit, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	query := `SELECT id,secret_id,task_id,actor,action,result,detail,created_at FROM vault_audit WHERE 1=1`
	args := []any{}
	if secretID > 0 {
		args = append(args, secretID)
		query += ` AND secret_id=$` + itoa(int64(len(args)))
	}
	if taskID > 0 {
		args = append(args, taskID)
		query += ` AND task_id=$` + itoa(int64(len(args)))
	}
	args = append(args, limit)
	query += ` ORDER BY id DESC LIMIT $` + itoa(int64(len(args)))
	rows, err := d.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*VaultAudit{}
	for rows.Next() {
		var a VaultAudit
		var sid sql.NullInt64
		if err := rows.Scan(&a.ID, &sid, &a.TaskID, &a.Actor, &a.Action, &a.Result, &a.Detail, &a.CreatedAt); err != nil {
			return nil, err
		}
		if sid.Valid {
			v := sid.Int64
			a.SecretID = &v
		}
		out = append(out, &a)
	}
	return out, rows.Err()
}

// TaskVaultScopes resolves the effective vault scope lineage for a task in
// priority order: task, campaign, program, companies, global. A task that
// does not exist returns an error (fail-closed).
func (d *DB) TaskVaultScopes(taskID int64) ([]VaultScope, error) {
	if taskID <= 0 {
		return nil, notFoundErr("task not found")
	}
	var companyID, campaignID sql.NullInt64
	err := d.QueryRow(`SELECT company_id, campaign_id FROM tasks WHERE id=$1 AND deleted_at IS NULL`, taskID).
		Scan(&companyID, &campaignID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, notFoundErr("task not found")
	}
	if err != nil {
		return nil, err
	}
	var stateCampaign, programID, programCompany sql.NullInt64
	err = d.QueryRow(`SELECT s.campaign_id, s.program_id, p.company_id
FROM task_campaign_state s JOIN programs p ON p.id=s.program_id WHERE s.task_id=$1`, taskID).
		Scan(&stateCampaign, &programID, &programCompany)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if stateCampaign.Valid {
		campaignID = stateCampaign
	}
	scopes := []VaultScope{{Kind: "task", ID: taskID}}
	if campaignID.Valid && campaignID.Int64 > 0 {
		scopes = append(scopes, VaultScope{Kind: "campaign", ID: campaignID.Int64})
		if !programID.Valid {
			// Campaign table can still resolve the program/company lineage.
			var campProgram, campCompany sql.NullInt64
			if cerr := d.QueryRow(`SELECT c.program_id, p.company_id FROM campaigns c
JOIN programs p ON p.id=c.program_id WHERE c.id=$1`, campaignID.Int64).Scan(&campProgram, &campCompany); cerr == nil {
				programID = campProgram
				if !programCompany.Valid {
					programCompany = campCompany
				}
			}
		}
	}
	if programID.Valid && programID.Int64 > 0 {
		scopes = append(scopes, VaultScope{Kind: "program", ID: programID.Int64})
		if !programCompany.Valid {
			var pc sql.NullInt64
			if perr := d.QueryRow(`SELECT company_id FROM programs WHERE id=$1`, programID.Int64).Scan(&pc); perr == nil {
				programCompany = pc
			}
		}
	}
	companySet := map[int64]bool{}
	order := []int64{}
	addCompany := func(id int64) {
		if id > 0 && !companySet[id] {
			companySet[id] = true
			order = append(order, id)
		}
	}
	if companyID.Valid {
		addCompany(companyID.Int64)
	}
	if programCompany.Valid {
		addCompany(programCompany.Int64)
	}
	rows, qerr := d.Query(`SELECT DISTINCT company_id FROM task_scope WHERE task_id=$1 AND kind='company' AND company_id IS NOT NULL ORDER BY company_id`, taskID)
	if qerr == nil {
		for rows.Next() {
			var cid int64
			if serr := rows.Scan(&cid); serr == nil {
				addCompany(cid)
			}
		}
		_ = rows.Close()
	}
	for _, cid := range order {
		scopes = append(scopes, VaultScope{Kind: "company", ID: cid})
	}
	scopes = append(scopes, VaultScope{Kind: "global", ID: 0})
	return scopes, nil
}
