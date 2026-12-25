package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ReconImport is one committed recon import batch.
type ReconImport struct {
	ID              int64     `json:"id"`
	TaskID          int64     `json:"task_id"`
	ProgramID       *int64    `json:"program_id,omitempty"`
	CampaignID      *int64    `json:"campaign_id,omitempty"`
	SourceType      string    `json:"source_type"`
	Filename        string    `json:"filename,omitempty"`
	Bytes           int       `json:"bytes"`
	TotalItems      int       `json:"total_items"`
	NewCount        int       `json:"new_count"`
	DuplicateCount  int       `json:"duplicate_count"`
	OutOfScopeCount int       `json:"out_of_scope_count"`
	InvalidCount    int       `json:"invalid_count"`
	RejectedCount   int       `json:"rejected_count"`
	Actor           string    `json:"actor,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
}

// ReconImportItemRecord is one item row written for an import batch.
type ReconImportItemRecord struct {
	Kind     string
	Value    string
	Status   string // new | duplicate | out_of_scope | invalid | rejected
	Reason   string
	TargetID *int64
	AssetID  *int64
	Priority int
}

// ReconImportRecord is the full batch persisted atomically.
type ReconImportRecord struct {
	TaskID          int64
	ProgramID       *int64
	CampaignID      *int64
	SourceType      string
	Filename        string
	Bytes           int
	NewCount        int
	DuplicateCount  int
	OutOfScopeCount int
	InvalidCount    int
	RejectedCount   int
	Actor           string
	Items           []ReconImportItemRecord
}

// ReconTarget is one queue entry (in-scope normalized target).
type ReconTarget struct {
	ID          int64           `json:"id"`
	TaskID      int64           `json:"task_id"`
	Kind        string          `json:"kind"`
	DedupKey    string          `json:"-"`
	Value       string          `json:"value"`
	AssetID     *int64          `json:"asset_id,omitempty"`
	Priority    int             `json:"priority"`
	Status      string          `json:"status"`
	SourceType  string          `json:"source_type,omitempty"`
	ImportID    *int64          `json:"import_id,omitempty"`
	Provenance  json.RawMessage `json:"provenance"`
	SeenCount   int64           `json:"seen_count"`
	FirstSeenAt time.Time       `json:"first_seen_at"`
	LastSeenAt  time.Time       `json:"last_seen_at"`
}

// ReconQueueCounts summarizes the queue statuses for a task.
type ReconQueueCounts struct {
	Queued    int `json:"queued"`
	Tested    int `json:"tested"`
	Dismissed int `json:"dismissed"`
	Total     int `json:"total"`
}

var validReconTargetStatuses = map[string]bool{"queued": true, "tested": true, "dismissed": true}

// CreateReconImport persists a batch header and all of its item rows in one
// transaction. It never creates assets or targets itself; callers do that via
// GetOrCreateReconTarget/Upsert so import bookkeeping stays auditable.
func (d *DB) CreateReconImport(ctx context.Context, rec ReconImportRecord) (*ReconImport, error) {
	if rec.TaskID <= 0 {
		return nil, fmt.Errorf("task_id is required")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	out := &ReconImport{
		TaskID: rec.TaskID, ProgramID: rec.ProgramID, CampaignID: rec.CampaignID,
		SourceType: rec.SourceType, Filename: rec.Filename, Bytes: rec.Bytes,
		TotalItems: len(rec.Items), NewCount: rec.NewCount, DuplicateCount: rec.DuplicateCount,
		OutOfScopeCount: rec.OutOfScopeCount, InvalidCount: rec.InvalidCount,
		RejectedCount: rec.RejectedCount, Actor: rec.Actor,
	}
	err = tx.QueryRowContext(ctx, `
INSERT INTO recon_imports(task_id, program_id, campaign_id, source_type, filename, bytes,
  total_items, new_count, duplicate_count, out_of_scope_count, invalid_count, rejected_count, actor)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
RETURNING id, created_at`,
		out.TaskID, out.ProgramID, out.CampaignID, out.SourceType, out.Filename, out.Bytes,
		out.TotalItems, out.NewCount, out.DuplicateCount, out.OutOfScopeCount, out.InvalidCount,
		out.RejectedCount, out.Actor).Scan(&out.ID, &out.CreatedAt)
	if err != nil {
		return nil, err
	}
	for _, it := range rec.Items {
		kind := truncateDB(it.Kind, 32)
		value := truncateDB(it.Value, 2048)
		reason := truncateDB(it.Reason, 300)
		if _, err := tx.ExecContext(ctx, `
INSERT INTO recon_import_items(import_id, task_id, kind, value, status, reason, target_id, asset_id, priority)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
			out.ID, out.TaskID, kind, value, it.Status, reason, it.TargetID, it.AssetID, it.Priority); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

// GetOrCreateReconTarget atomically inserts a new target or bumps seen_count
// for an existing (task_id, kind, dedup_key). created reports whether this call
// inserted the row. Provenance is preserved from the first observation.
func (d *DB) GetOrCreateReconTarget(ctx context.Context, taskID int64, kind, dedupKey, value string, priority int, sourceType string, importID int64, provenance map[string]any) (id int64, created bool, err error) {
	if provenance == nil {
		provenance = map[string]any{}
	}
	provRaw, err := json.Marshal(provenance)
	if err != nil {
		return 0, false, err
	}
	var importAny any
	if importID > 0 {
		importAny = importID
	}
	err = d.QueryRowContext(ctx, `
INSERT INTO recon_targets(task_id, kind, dedup_key, value, priority, source_type, import_id, provenance)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb)
ON CONFLICT (task_id, kind, dedup_key) DO UPDATE SET
  seen_count = recon_targets.seen_count + 1,
  last_seen_at = now(),
  import_id = EXCLUDED.import_id,
  updated_at = now()
RETURNING id, (xmax = 0)`,
		taskID, kind, dedupKey, value, priority, sourceType, importAny, string(jsonbClean(provRaw))).Scan(&id, &created)
	return id, created, err
}

// SetReconTargetAsset links a queue target to its asset graph row.
func (d *DB) SetReconTargetAsset(ctx context.Context, targetID, assetID int64) error {
	if targetID <= 0 || assetID <= 0 {
		return nil
	}
	_, err := d.ExecContext(ctx, `UPDATE recon_targets SET asset_id=$2, updated_at=now() WHERE id=$1`, targetID, assetID)
	return err
}

// UpdateReconTargetStatus changes a queue item's status within the owning task.
func (d *DB) UpdateReconTargetStatus(ctx context.Context, taskID, targetID int64, status string) (bool, error) {
	status = strings.ToLower(strings.TrimSpace(status))
	if !validReconTargetStatuses[status] {
		return false, fmt.Errorf("invalid queue status %q", status)
	}
	res, err := d.ExecContext(ctx, `UPDATE recon_targets SET status=$3, updated_at=now() WHERE id=$1 AND task_id=$2`, targetID, taskID, status)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ListReconQueue returns queue entries for a task. status="" returns all; a
// specific status filters. Results are priority DESC, id ASC (highest value
// untested targets first).
func (d *DB) ListReconQueue(ctx context.Context, taskID int64, status string, limit, offset int) ([]*ReconTarget, int, error) {
	if taskID <= 0 {
		return nil, 0, nil
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	status = strings.ToLower(strings.TrimSpace(status))
	if status == "all" {
		status = ""
	}
	where := `task_id=$1`
	args := []any{taskID}
	if status != "" {
		if !validReconTargetStatuses[status] {
			return nil, 0, fmt.Errorf("invalid queue status %q", status)
		}
		where += ` AND status=$2`
		args = append(args, status)
	}
	var total int
	if err := d.QueryRowContext(ctx, `SELECT count(*) FROM recon_targets WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	args = append(args, limit, offset)
	rows, err := d.QueryContext(ctx, fmt.Sprintf(`
SELECT id, task_id, kind, dedup_key, value, asset_id, priority, status, source_type, import_id,
       provenance, seen_count, first_seen_at, last_seen_at
FROM recon_targets WHERE %s
ORDER BY priority DESC, id ASC LIMIT $%d OFFSET $%d`, where, len(args)-1, len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []*ReconTarget
	for rows.Next() {
		var t ReconTarget
		var assetID, importID sql.NullInt64
		var prov []byte
		if err := rows.Scan(&t.ID, &t.TaskID, &t.Kind, &t.DedupKey, &t.Value, &assetID, &t.Priority,
			&t.Status, &t.SourceType, &importID, &prov, &t.SeenCount, &t.FirstSeenAt, &t.LastSeenAt); err != nil {
			return nil, 0, err
		}
		if assetID.Valid {
			v := assetID.Int64
			t.AssetID = &v
		}
		if importID.Valid {
			v := importID.Int64
			t.ImportID = &v
		}
		if len(prov) > 0 {
			t.Provenance = prov
		} else {
			t.Provenance = json.RawMessage(`{}`)
		}
		out = append(out, &t)
	}
	return out, total, rows.Err()
}

// ReconQueueCounts returns queue totals grouped by status for a task.
func (d *DB) ReconQueueCounts(ctx context.Context, taskID int64) (ReconQueueCounts, error) {
	var c ReconQueueCounts
	if taskID <= 0 {
		return c, nil
	}
	rows, err := d.QueryContext(ctx, `SELECT status, count(*) FROM recon_targets WHERE task_id=$1 GROUP BY status`, taskID)
	if err != nil {
		return c, err
	}
	defer rows.Close()
	for rows.Next() {
		var status string
		var n int
		if err := rows.Scan(&status, &n); err != nil {
			return c, err
		}
		switch status {
		case "queued":
			c.Queued = n
		case "tested":
			c.Tested = n
		case "dismissed":
			c.Dismissed = n
		}
		c.Total += n
	}
	return c, rows.Err()
}

// ExistingReconTargetKeys returns the subset of dedup keys already known for a
// task. Used by preview to report duplicates without writing anything.
func (d *DB) ExistingReconTargetKeys(ctx context.Context, taskID int64, keys []string) (map[string]bool, error) {
	out := map[string]bool{}
	if taskID <= 0 || len(keys) == 0 {
		return out, nil
	}
	const chunk = 2000
	for start := 0; start < len(keys); start += chunk {
		end := start + chunk
		if end > len(keys) {
			end = len(keys)
		}
		rows, err := d.QueryContext(ctx, `SELECT dedup_key FROM recon_targets WHERE task_id=$1 AND dedup_key = ANY($2::text[])`, taskID, keys[start:end])
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var k string
			if err := rows.Scan(&k); err != nil {
				rows.Close()
				return nil, err
			}
			out[k] = true
		}
		if err := rows.Close(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// ListReconImports returns recent import batches for a task (newest first).
func (d *DB) ListReconImports(ctx context.Context, taskID int64, limit int) ([]*ReconImport, error) {
	if taskID <= 0 {
		return nil, nil
	}
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := d.QueryContext(ctx, `
SELECT id, task_id, program_id, campaign_id, source_type, filename, bytes,
       total_items, new_count, duplicate_count, out_of_scope_count, invalid_count, rejected_count, actor, created_at
FROM recon_imports WHERE task_id=$1 ORDER BY id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*ReconImport
	for rows.Next() {
		var r ReconImport
		var pid, cid sql.NullInt64
		if err := rows.Scan(&r.ID, &r.TaskID, &pid, &cid, &r.SourceType, &r.Filename, &r.Bytes,
			&r.TotalItems, &r.NewCount, &r.DuplicateCount, &r.OutOfScopeCount, &r.InvalidCount,
			&r.RejectedCount, &r.Actor, &r.CreatedAt); err != nil {
			return nil, err
		}
		if pid.Valid {
			v := pid.Int64
			r.ProgramID = &v
		}
		if cid.Valid {
			v := cid.Int64
			r.CampaignID = &v
		}
		out = append(out, &r)
	}
	return out, rows.Err()
}

// TaskCampaignLink returns program_id/campaign_id for a task's campaign state
// (nil when the task is not linked to a campaign).
func (d *DB) TaskCampaignLink(ctx context.Context, taskID int64) (programID, campaignID *int64, err error) {
	if taskID <= 0 {
		return nil, nil, nil
	}
	var pid, cid sql.NullInt64
	err = d.QueryRowContext(ctx, `SELECT program_id, campaign_id FROM task_campaign_state WHERE task_id=$1`, taskID).Scan(&pid, &cid)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if pid.Valid {
		v := pid.Int64
		programID = &v
	}
	if cid.Valid {
		v := cid.Int64
		campaignID = &v
	}
	return programID, campaignID, nil
}

func truncateDB(s string, max int) string {
	if max <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max])
}

// ReconCommitCandidate is an in-scope normalized target ready to be queued.
type ReconCommitCandidate struct {
	Kind       string
	DedupKey   string
	Value      string
	Priority   int
	AssetID    *int64
	SourceType string
	Provenance map[string]any
}

// ReconCommitNonTarget is a rejected/invalid/out-of-scope entry recorded for
// audit/counting only; it never creates a recon_targets row or an asset.
type ReconCommitNonTarget struct {
	Kind     string
	Value    string
	Status   string // out_of_scope | invalid | rejected
	Reason   string
	Priority int
}

// ReconCommitItem is one entry in a recon import commit.
type ReconCommitItem struct {
	Candidate *ReconCommitCandidate
	NonTarget *ReconCommitNonTarget
}

// ReconCommitHeader carries batch metadata.
type ReconCommitHeader struct {
	TaskID           int64
	ProgramID        *int64
	CampaignID       *int64
	SourceType       string
	Filename         string
	Bytes            int
	Actor            string
	WithinDuplicates int
}

// ReconAssetUpserter creates/updates the asset graph row for one in-scope
// recon candidate inside the CommitReconImportWithAssets transaction.
type ReconAssetUpserter func(as *AssetStore, c *ReconCommitCandidate) (int64, error)

// CommitReconImport commits an import batch where candidates already carry
// asset ids (used by tests/low-level callers). See CommitReconImportWithAssets
// for the transactional asset-creation variant used by the API.
func (d *DB) CommitReconImport(ctx context.Context, header ReconCommitHeader, items []ReconCommitItem) (*ReconImport, error) {
	return d.commitReconImport(ctx, header, items, nil)
}

// CommitReconImportWithAssets atomically creates the import batch, queue
// targets, asset graph rows + provenance links via upsert, and item audit rows
// in ONE transaction. Any error (including an asset upsert failure) rolls back
// everything, so no orphan assets/links are left behind.
func (d *DB) CommitReconImportWithAssets(ctx context.Context, header ReconCommitHeader, items []ReconCommitItem, upsert ReconAssetUpserter) (*ReconImport, error) {
	if upsert == nil {
		return nil, fmt.Errorf("recon asset upserter is required")
	}
	return d.commitReconImport(ctx, header, items, upsert)
}

func (d *DB) commitReconImport(ctx context.Context, header ReconCommitHeader, items []ReconCommitItem, upsert ReconAssetUpserter) (*ReconImport, error) {
	if header.TaskID <= 0 {
		return nil, fmt.Errorf("task_id is required")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := lockCompanyScopeMutation(tx); err != nil {
		return nil, err
	}
	as := &AssetStore{db: d, company: d.Companies(), tx: tx}
	out := &ReconImport{
		TaskID: header.TaskID, ProgramID: header.ProgramID, CampaignID: header.CampaignID,
		SourceType: header.SourceType, Filename: header.Filename, Bytes: header.Bytes,
		Actor: header.Actor, DuplicateCount: header.WithinDuplicates,
	}
	if err := tx.QueryRowContext(ctx, `
INSERT INTO recon_imports(task_id, program_id, campaign_id, source_type, filename, bytes, actor)
VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id, created_at`,
		header.TaskID, header.ProgramID, header.CampaignID, header.SourceType, header.Filename, header.Bytes, header.Actor).
		Scan(&out.ID, &out.CreatedAt); err != nil {
		return nil, err
	}
	insertItem := func(kind, value, status, reason string, targetID, assetID *int64, priority int) error {
		if len([]rune(value)) > 2048 {
			value = string([]rune(value)[:2048]) + "…"
		}
		if len([]rune(reason)) > 300 {
			reason = string([]rune(reason)[:300])
		}
		if len([]rune(kind)) > 32 {
			kind = string([]rune(kind)[:32])
		}
		_, err := tx.ExecContext(ctx, `
INSERT INTO recon_import_items(import_id, task_id, kind, value, status, reason, target_id, asset_id, priority)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
			out.ID, header.TaskID, kind, value, status, reason, targetID, assetID, priority)
		return err
	}
	for _, it := range items {
		if it.Candidate != nil {
			c := it.Candidate
			prov := c.Provenance
			if prov == nil {
				prov = map[string]any{}
			}
			if _, has := prov["import_id"]; !has {
				prov["import_id"] = out.ID
			}
			provRaw, err := json.Marshal(prov)
			if err != nil {
				return nil, err
			}
			var targetID int64
			var created bool
			var existingAsset sql.NullInt64
			err = tx.QueryRowContext(ctx, `
INSERT INTO recon_targets(task_id, kind, dedup_key, value, priority, source_type, import_id, provenance, asset_id)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9)
ON CONFLICT (task_id, kind, dedup_key) DO UPDATE SET
  seen_count = recon_targets.seen_count + 1,
  last_seen_at = now(),
  import_id = EXCLUDED.import_id,
  updated_at = now()
RETURNING id, (xmax = 0), asset_id`,
				header.TaskID, c.Kind, c.DedupKey, c.Value, c.Priority, c.SourceType, out.ID,
				string(jsonbClean(provRaw)), c.AssetID).Scan(&targetID, &created, &existingAsset)
			if err != nil {
				return nil, err
			}
			assetID := c.AssetID
			if existingAsset.Valid {
				v := existingAsset.Int64
				assetID = &v
			} else {
				if assetID == nil && upsert != nil {
					id, uerr := upsert(as, c)
					if uerr != nil {
						return nil, uerr
					}
					assetID = &id
				}
				if assetID != nil {
					if _, err := tx.ExecContext(ctx, `UPDATE recon_targets SET asset_id=$2, updated_at=now() WHERE id=$1`, targetID, *assetID); err != nil {
						return nil, err
					}
				}
			}
			status := "duplicate"
			if created {
				status = "new"
				out.NewCount++
			} else {
				out.DuplicateCount++
			}
			if err := insertItem(c.Kind, c.Value, status, "", &targetID, assetID, c.Priority); err != nil {
				return nil, err
			}
			continue
		}
		if it.NonTarget == nil {
			continue
		}
		n := it.NonTarget
		switch n.Status {
		case "out_of_scope":
			out.OutOfScopeCount++
		case "invalid":
			out.InvalidCount++
		case "rejected":
			out.RejectedCount++
		default:
			return nil, fmt.Errorf("invalid non-target status %q", n.Status)
		}
		if err := insertItem(n.Kind, n.Value, n.Status, n.Reason, nil, nil, n.Priority); err != nil {
			return nil, err
		}
	}
	out.TotalItems = out.NewCount + out.DuplicateCount + out.OutOfScopeCount + out.InvalidCount + out.RejectedCount
	if _, err := tx.ExecContext(ctx, `
UPDATE recon_imports SET total_items=$2, new_count=$3, duplicate_count=$4,
 out_of_scope_count=$5, invalid_count=$6, rejected_count=$7 WHERE id=$1`,
		out.ID, out.TotalItems, out.NewCount, out.DuplicateCount, out.OutOfScopeCount, out.InvalidCount, out.RejectedCount); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}
