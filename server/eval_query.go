package server

import (
	"context"
	"database/sql"

	"github.com/Autumn-27/artex/db"
)

type sqlRows = sql.Rows

func queryEvalRows(ctx context.Context, pg *db.DB, limit int, campaignID *int64) (*sql.Rows, error) {
	if campaignID != nil {
		return pg.QueryContext(ctx, `SELECT id,suite,campaign_id,target_url,status,metrics,details,created_at
FROM eval_runs WHERE campaign_id=$1 ORDER BY id DESC LIMIT $2`, *campaignID, limit)
	}
	return pg.QueryContext(ctx, `SELECT id,suite,campaign_id,target_url,status,metrics,details,created_at
FROM eval_runs ORDER BY id DESC LIMIT $1`, limit)
}
