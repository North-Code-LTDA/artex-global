package db

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

// ValidPromptModes enumerates the engagement modes stored in agent_prompts and
// agent_prompt_current. redteam shares pentest prompts and has no row of its own.
var ValidPromptModes = []string{EngagementModePentest, EngagementModeBounty}

// NormalizePromptMode validates and normalizes a prompt engagement_mode.
// Empty/whitespace input defaults to EngagementModePentest. Only "pentest" and
// "bounty" are valid storage modes.
func NormalizePromptMode(mode string) (string, error) {
	m := strings.TrimSpace(mode)
	if m == "" {
		return EngagementModePentest, nil
	}
	switch m {
	case EngagementModePentest, EngagementModeBounty:
		return m, nil
	default:
		return "", validationErr("invalid prompt engagement_mode %q (must be pentest or bounty)", mode)
	}
}

type PromptVersion struct {
	Version        int       `json:"version"`
	EngagementMode string    `json:"engagement_mode,omitempty"`
	Template       string    `json:"template_text"`
	Note           string    `json:"note,omitempty"`
	CreatedAt      time.Time `json:"ts"`
}

// CurrentPrompt returns the agent's active pentest template text ("" if none set yet).
func (d *DB) CurrentPrompt(agentID int64) (string, error) {
	return d.CurrentPromptForMode(agentID, EngagementModePentest)
}

// CurrentPromptForMode returns the agent's active template text for the given
// engagement mode ("pentest" or "bounty"; empty defaults to "pentest"). Returns
// "" without error when no prompt is set for that mode. For pentest, if
// agent_prompt_current is missing a row while agents.current_prompt_id is set
// (legacy state), it falls back to agents.current_prompt_id and best-effort
// backfills agent_prompt_current without overwriting any prompt content.
func (d *DB) CurrentPromptForMode(agentID int64, mode string) (string, error) {
	m, err := NormalizePromptMode(mode)
	if err != nil {
		return "", err
	}
	var tmpl sql.NullString
	err = d.QueryRow(`
SELECT p.template_text
FROM agent_prompt_current c
JOIN agent_prompts p ON p.id = c.current_prompt_id
WHERE c.agent_id = $1 AND c.engagement_mode = $2`, agentID, m).Scan(&tmpl)
	if err == nil {
		return tmpl.String, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	if m != EngagementModePentest {
		return "", nil
	}
	var legacyID int64
	err = d.QueryRow(`
SELECT a.current_prompt_id, p.template_text
FROM agents a
JOIN agent_prompts p ON p.id = a.current_prompt_id
WHERE a.id = $1 AND p.engagement_mode = 'pentest'`, agentID).Scan(&legacyID, &tmpl)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	// Best-effort additive backfill so subsequent reads hit agent_prompt_current.
	_, _ = d.Exec(`
INSERT INTO agent_prompt_current(agent_id, engagement_mode, current_prompt_id)
VALUES ($1, 'pentest', $2)
ON CONFLICT (agent_id, engagement_mode) DO NOTHING`, agentID, legacyID)
	return tmpl.String, nil
}

// SeedPromptIfEmpty writes the code-default pentest template as the agent's first
// prompt version ONLY when it has none yet. Idempotent and never overwrites
// existing overrides; keeps agent_prompt_current synchronized.
func (d *DB) SeedPromptIfEmpty(agentID int64, tmpl string) error {
	return d.SeedPromptForModeIfEmpty(agentID, EngagementModePentest, tmpl)
}

// SeedPromptForModeIfEmpty writes tmpl as version 1 for (agentID, mode) ONLY when
// that mode has no active or historical prompt yet. Never overwrites existing
// overrides. If a legacy pentest pointer (agents.current_prompt_id) or existing
// version row already exists without an agent_prompt_current entry, it backfills
// the pointer without inserting a new version.
func (d *DB) SeedPromptForModeIfEmpty(agentID int64, mode, tmpl string) error {
	m, err := NormalizePromptMode(mode)
	if err != nil {
		return err
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var legacyCur sql.NullInt64
	if err := tx.QueryRow(`SELECT current_prompt_id FROM agents WHERE id=$1 FOR UPDATE`, agentID).Scan(&legacyCur); err != nil {
		return err
	}

	var modeCur int64
	err = tx.QueryRow(`SELECT current_prompt_id FROM agent_prompt_current WHERE agent_id=$1 AND engagement_mode=$2`, agentID, m).Scan(&modeCur)
	if err == nil {
		// Already seeded or user-edited for this mode → leave untouched.
		if m == EngagementModePentest && !legacyCur.Valid {
			if _, err := tx.Exec(`UPDATE agents SET current_prompt_id=$1 WHERE id=$2`, modeCur, agentID); err != nil {
				return err
			}
		}
		return tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}

	// Pentest legacy pointer exists without an agent_prompt_current row → backfill
	// only, preserving the existing prompt and current_prompt_id.
	if m == EngagementModePentest && legacyCur.Valid {
		if _, err := tx.Exec(`
INSERT INTO agent_prompt_current(agent_id, engagement_mode, current_prompt_id)
VALUES ($1, 'pentest', $2)
ON CONFLICT (agent_id, engagement_mode) DO NOTHING`, agentID, legacyCur.Int64); err != nil {
			return err
		}
		return tx.Commit()
	}

	// If versions already exist for this (agent, mode) without a current pointer,
	// backfill to the latest version rather than overwriting user history.
	var latestID int64
	err = tx.QueryRow(`
SELECT id FROM agent_prompts
WHERE agent_id=$1 AND engagement_mode=$2
ORDER BY version DESC
LIMIT 1`, agentID, m).Scan(&latestID)
	if err == nil {
		if _, err := tx.Exec(`
INSERT INTO agent_prompt_current(agent_id, engagement_mode, current_prompt_id)
VALUES ($1, $2, $3)
ON CONFLICT (agent_id, engagement_mode) DO NOTHING`, agentID, m, latestID); err != nil {
			return err
		}
		if m == EngagementModePentest && !legacyCur.Valid {
			if _, err := tx.Exec(`UPDATE agents SET current_prompt_id=$1 WHERE id=$2`, latestID, agentID); err != nil {
				return err
			}
		}
		return tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}

	if _, err := savePromptForModeTx(tx, agentID, m, tmpl, "内置默认", "system"); err != nil {
		return err
	}
	return tx.Commit()
}

// ResetPromptToDefault appends the code-default pentest template as a new version
// and points current at it — the explicit "恢复为内置默认" action.
func (d *DB) ResetPromptToDefault(agentID int64, tmpl string) (int, error) {
	return d.ResetPromptForModeToDefault(agentID, EngagementModePentest, tmpl)
}

// ResetPromptForModeToDefault appends tmpl as a new version for (agentID, mode)
// and updates agent_prompt_current (plus agents.current_prompt_id for pentest).
func (d *DB) ResetPromptForModeToDefault(agentID int64, mode, tmpl string) (int, error) {
	return d.SavePromptForMode(agentID, mode, tmpl, "恢复为内置默认", "system")
}

// SavePrompt appends a new pentest version and points agents.current_prompt_id
// and agent_prompt_current('pentest') at it.
func (d *DB) SavePrompt(agentID int64, template, note, by string) (int, error) {
	return d.SavePromptForMode(agentID, EngagementModePentest, template, note, by)
}

// SavePromptForMode appends a new version (max(version)+1 per mode) within a
// transaction and upserts agent_prompt_current. For pentest mode it also updates
// agents.current_prompt_id; for bounty mode agents.current_prompt_id is untouched.
func (d *DB) SavePromptForMode(agentID int64, mode, template, note, by string) (int, error) {
	m, err := NormalizePromptMode(mode)
	if err != nil {
		return 0, err
	}
	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	// Lock the agent row to serialize per-mode version numbering.
	var lockedID int64
	if err := tx.QueryRow(`SELECT id FROM agents WHERE id=$1 FOR UPDATE`, agentID).Scan(&lockedID); err != nil {
		return 0, err
	}
	ver, err := savePromptForModeTx(tx, agentID, m, template, note, by)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return ver, nil
}

func savePromptForModeTx(tx *sql.Tx, agentID int64, mode, template, note, by string) (int, error) {
	var ver int
	if err := tx.QueryRow(`
SELECT COALESCE(max(version),0)+1
FROM agent_prompts
WHERE agent_id=$1 AND engagement_mode=$2`, agentID, mode).Scan(&ver); err != nil {
		return 0, err
	}
	var pid int64
	if err := tx.QueryRow(`
INSERT INTO agent_prompts(agent_id, engagement_mode, version, template_text, note, updated_by)
VALUES ($1,$2,$3,$4,NULLIF($5,''),NULLIF($6,''))
RETURNING id`, agentID, mode, ver, template, note, by).Scan(&pid); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`
INSERT INTO agent_prompt_current(agent_id, engagement_mode, current_prompt_id)
VALUES ($1, $2, $3)
ON CONFLICT (agent_id, engagement_mode) DO UPDATE
    SET current_prompt_id = EXCLUDED.current_prompt_id,
        updated_at = now()`, agentID, mode, pid); err != nil {
		return 0, err
	}
	if mode == EngagementModePentest {
		if _, err := tx.Exec(`UPDATE agents SET current_prompt_id=$1 WHERE id=$2`, pid, agentID); err != nil {
			return 0, err
		}
	}
	return ver, nil
}

// ListPromptVersions returns the pentest prompt version history (newest first).
func (d *DB) ListPromptVersions(agentID int64) ([]PromptVersion, error) {
	return d.ListPromptVersionsForMode(agentID, EngagementModePentest)
}

// ListPromptVersionsForMode returns the prompt version history for (agentID, mode)
// ordered by version DESC, isolated strictly to that engagement mode.
func (d *DB) ListPromptVersionsForMode(agentID int64, mode string) ([]PromptVersion, error) {
	m, err := NormalizePromptMode(mode)
	if err != nil {
		return nil, err
	}
	rows, err := d.Query(`
SELECT version, engagement_mode, template_text, COALESCE(note,''), created_at
FROM agent_prompts
WHERE agent_id=$1 AND engagement_mode=$2
ORDER BY version DESC`, agentID, m)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PromptVersion{}
	for rows.Next() {
		var v PromptVersion
		if err := rows.Scan(&v.Version, &v.EngagementMode, &v.Template, &v.Note, &v.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
