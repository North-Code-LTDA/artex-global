package db

import (
	"context"
	"time"
)

// LLMWorkerUsage aggregates llm_usage metering rows for one worker role
// (planner, worker, verification, reporter, etc.).
type LLMWorkerUsage struct {
	Worker           string  `json:"worker"`
	Calls            int64   `json:"calls"`
	InputTokens      int64   `json:"input_tokens"`
	OutputTokens     int64   `json:"output_tokens"`
	CacheReadTokens  int64   `json:"cache_read_tokens"`
	CacheWriteTokens int64   `json:"cache_write_tokens"`
	TotalTokens      int64   `json:"total_tokens"`
	AvgTokensPerCall float64 `json:"avg_tokens_per_call"`
}

// BudgetTelemetry is the live llm_usage telemetry used by the P13 dynamic
// budget estimator. It reads only the metering ledger (no prompts/secrets).
type BudgetTelemetry struct {
	Source           string           `json:"source"`
	Calls            int64            `json:"calls"`
	Tasks            int64            `json:"tasks"`
	InputTokens      int64            `json:"input_tokens"`
	OutputTokens     int64            `json:"output_tokens"`
	CacheReadTokens  int64            `json:"cache_read_tokens"`
	CacheWriteTokens int64            `json:"cache_write_tokens"`
	TotalTokens      int64            `json:"total_tokens"`
	AvgTokensPerCall float64          `json:"avg_tokens_per_call"`
	AvgTokensPerTask float64          `json:"avg_tokens_per_task"`
	P50TaskTokens    float64          `json:"p50_task_tokens"`
	P90TaskTokens    float64          `json:"p90_task_tokens"`
	ByWorker         []LLMWorkerUsage `json:"by_worker"`
	UpdatedAt        time.Time        `json:"updated_at"`
	Error            string           `json:"error,omitempty"`
}

// BudgetTelemetry aggregates live llm_usage rows (all time). Missing/corrupt
// rows simply yield zeros; the estimator always provides conservative fallback
// assumptions when telemetry is empty.
func (d *DB) BudgetTelemetry(ctx context.Context) (*BudgetTelemetry, error) {
	t := &BudgetTelemetry{Source: "llm_usage", ByWorker: []LLMWorkerUsage{}, UpdatedAt: time.Now().UTC()}
	if d == nil {
		return t, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := d.QueryRowContext(ctx, `
SELECT COUNT(*), COUNT(DISTINCT task_id),
       COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
       COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0)
FROM llm_usage`).Scan(&t.Calls, &t.Tasks, &t.InputTokens, &t.OutputTokens, &t.CacheReadTokens, &t.CacheWriteTokens); err != nil {
		return t, err
	}
	t.TotalTokens = t.InputTokens + t.OutputTokens + t.CacheReadTokens + t.CacheWriteTokens
	if t.Calls > 0 {
		t.AvgTokensPerCall = float64(t.TotalTokens) / float64(t.Calls)
	}
	rows, err := d.QueryContext(ctx, `
SELECT COALESCE(NULLIF(worker,''),'unknown') AS worker,
       COUNT(*), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
       COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0)
FROM llm_usage
GROUP BY 1
ORDER BY SUM(input_tokens) + SUM(output_tokens) + SUM(cache_read) + SUM(cache_write) DESC, 1
LIMIT 50`)
	if err != nil {
		return t, err
	}
	for rows.Next() {
		var w LLMWorkerUsage
		if serr := rows.Scan(&w.Worker, &w.Calls, &w.InputTokens, &w.OutputTokens, &w.CacheReadTokens, &w.CacheWriteTokens); serr != nil {
			_ = rows.Close()
			return t, serr
		}
		w.TotalTokens = w.InputTokens + w.OutputTokens + w.CacheReadTokens + w.CacheWriteTokens
		if w.Calls > 0 {
			w.AvgTokensPerCall = float64(w.TotalTokens) / float64(w.Calls)
		}
		t.ByWorker = append(t.ByWorker, w)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return t, err
	}
	_ = rows.Close()
	var perTaskCount int64
	if err := d.QueryRowContext(ctx, `
WITH per_task AS (
  SELECT task_id, SUM(input_tokens + output_tokens + cache_read + cache_write) AS tokens
  FROM llm_usage
  WHERE task_id IS NOT NULL AND task_id <> ''
  GROUP BY task_id
)
SELECT COUNT(*),
       COALESCE(AVG(tokens),0)::float8,
       COALESCE(percentile_cont(0.5) WITHIN GROUP (ORDER BY tokens),0)::float8,
       COALESCE(percentile_cont(0.9) WITHIN GROUP (ORDER BY tokens),0)::float8
FROM per_task`).Scan(&perTaskCount, &t.AvgTokensPerTask, &t.P50TaskTokens, &t.P90TaskTokens); err != nil {
		return t, err
	}
	return t, nil
}
