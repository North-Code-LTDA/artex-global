package db

import (
	"context"
	"database/sql"
)

// TouchTaskCampaignProgressTx records a relevant progress event for a bounty
// task inside the caller's transaction. It is a no-op for tasks without a
// task_campaign_state row (pentest/redteam/legacy tasks).
func TouchTaskCampaignProgressTx(ctx context.Context, tx *sql.Tx, taskID int64) error {
	if tx == nil || taskID <= 0 {
		return nil
	}
	_, err := tx.ExecContext(ctx, `
UPDATE task_campaign_state
SET last_progress_at = now(),
    updated_at = now()
WHERE task_id = $1`, taskID)
	return err
}

// TouchTaskCampaignProgress is the non-transactional variant. Best-effort
// callers should log and continue; it returns nil for non-campaign tasks.
func (d *DB) TouchTaskCampaignProgress(taskID int64) error {
	if d == nil || taskID <= 0 {
		return nil
	}
	_, err := d.Exec(`
UPDATE task_campaign_state
SET last_progress_at = now(),
    updated_at = now()
WHERE task_id = $1`, taskID)
	return err
}

// TouchTaskCampaignProgressForExplorationTx records progress for the bounty
// task owning explorationID (if any). Used by graph writers that only know the
// exploration id (AddNode / SetNodeState).
func TouchTaskCampaignProgressForExplorationTx(ctx context.Context, tx *sql.Tx, explorationID int64) error {
	if tx == nil || explorationID <= 0 {
		return nil
	}
	_, err := tx.ExecContext(ctx, `
UPDATE task_campaign_state s
SET last_progress_at = now(),
    updated_at = now()
FROM tasks t
WHERE s.task_id = t.id
  AND t.exploration_id = $1`, explorationID)
	return err
}

// TouchTaskCampaignProgressForExploration is the non-transactional variant.
func (d *DB) TouchTaskCampaignProgressForExploration(explorationID int64) error {
	if d == nil || explorationID <= 0 {
		return nil
	}
	_, err := d.Exec(`
UPDATE task_campaign_state s
SET last_progress_at = now(),
    updated_at = now()
FROM tasks t
WHERE s.task_id = t.id
  AND t.exploration_id = $1`, explorationID)
	return err
}
