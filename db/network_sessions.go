package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// NetworkSession is one managed pivot/SOCKS/port-forward/listener/reverse-shell
// or C2 session tracked with lifecycle, graph and cleanup links (P12).
type NetworkSession struct {
	ID              int64          `json:"id"`
	TaskID          int64          `json:"task_id"`
	Kind            string         `json:"kind"`
	Tool            string         `json:"tool"`
	TargetHost      string         `json:"target_host"`
	TargetPort      int            `json:"target_port"`
	LocalPort       int            `json:"local_port"`
	Params          map[string]any `json:"params"`
	RunID           string         `json:"run_id"`
	RunnerSessionID string         `json:"runner_session_id"`
	Status          string         `json:"status"`
	GraphNodeID     *int64         `json:"graph_node_id,omitempty"`
	CleanupID       *int64         `json:"cleanup_id,omitempty"`
	ExpiresAt       time.Time      `json:"expires_at"`
	ClosedAt        *time.Time     `json:"closed_at,omitempty"`
	LastError       string         `json:"last_error"`
	CreatedAt       time.Time      `json:"created_at"`
	UpdatedAt       time.Time      `json:"updated_at"`
}

// NetworkSessionAudit is one append-only network-session audit event.
type NetworkSessionAudit struct {
	ID        int64     `json:"id"`
	SessionID *int64    `json:"session_id,omitempty"`
	TaskID    int64     `json:"task_id"`
	Actor     string    `json:"actor"`
	Action    string    `json:"action"`
	Result    string    `json:"result"`
	Detail    string    `json:"detail"`
	CreatedAt time.Time `json:"created_at"`
}

const networkSessionCols = `id,task_id,kind,tool,target_host,target_port,local_port,params,run_id,runner_session_id,status,graph_node_id,cleanup_id,expires_at,closed_at,last_error,created_at,updated_at`

func scanNetworkSession(sc rowScanner) (*NetworkSession, error) {
	var s NetworkSession
	var params []byte
	var graphID, cleanupID sql.NullInt64
	var closed sql.NullTime
	err := sc.Scan(&s.ID, &s.TaskID, &s.Kind, &s.Tool, &s.TargetHost, &s.TargetPort, &s.LocalPort,
		&params, &s.RunID, &s.RunnerSessionID, &s.Status, &graphID, &cleanupID,
		&s.ExpiresAt, &closed, &s.LastError, &s.CreatedAt, &s.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if graphID.Valid {
		v := graphID.Int64
		s.GraphNodeID = &v
	}
	if cleanupID.Valid {
		v := cleanupID.Int64
		s.CleanupID = &v
	}
	if closed.Valid {
		t := closed.Time
		s.ClosedAt = &t
	}
	s.Params = map[string]any{}
	if len(params) > 0 {
		_ = json.Unmarshal(params, &s.Params)
	}
	if s.Params == nil {
		s.Params = map[string]any{}
	}
	return &s, nil
}

func marshalNetworkParams(params map[string]any) []byte {
	if params == nil {
		return []byte("{}")
	}
	b, err := json.Marshal(params)
	if err != nil {
		return []byte("{}")
	}
	return b
}

// CreateNetworkSession inserts a session row.
func (d *DB) CreateNetworkSession(s *NetworkSession) (*NetworkSession, error) {
	if s == nil {
		return nil, errors.New("nil network session")
	}
	var id int64
	err := d.QueryRow(`INSERT INTO network_sessions
(task_id,kind,tool,target_host,target_port,local_port,params,run_id,runner_session_id,status,expires_at,last_error)
VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9,$10,$11,$12) RETURNING id`,
		s.TaskID, s.Kind, s.Tool, s.TargetHost, s.TargetPort, s.LocalPort,
		string(marshalNetworkParams(s.Params)), s.RunID, s.RunnerSessionID, s.Status, s.ExpiresAt, s.LastError).Scan(&id)
	if err != nil {
		return nil, err
	}
	return d.GetNetworkSessionByID(id)
}

// GetNetworkSessionByID loads a session by global id (nil if absent).
func (d *DB) GetNetworkSessionByID(id int64) (*NetworkSession, error) {
	if id <= 0 {
		return nil, nil
	}
	row := d.QueryRow(`SELECT `+networkSessionCols+` FROM network_sessions WHERE id=$1`, id)
	return scanNetworkSession(row)
}

// GetNetworkSession loads a session scoped to a task (nil if absent/mismatch).
func (d *DB) GetNetworkSession(taskID, id int64) (*NetworkSession, error) {
	if taskID <= 0 || id <= 0 {
		return nil, nil
	}
	row := d.QueryRow(`SELECT `+networkSessionCols+` FROM network_sessions WHERE id=$1 AND task_id=$2`, id, taskID)
	return scanNetworkSession(row)
}

// ListNetworkSessions lists sessions for a task (newest first).
func (d *DB) ListNetworkSessions(taskID int64, activeOnly bool, limit int) ([]*NetworkSession, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	query := `SELECT ` + networkSessionCols + ` FROM network_sessions WHERE task_id=$1`
	if activeOnly {
		query += ` AND status IN ('starting','active') AND closed_at IS NULL`
	}
	query += ` ORDER BY id DESC LIMIT $2`
	rows, err := d.Query(query, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*NetworkSession{}
	for rows.Next() {
		s, err := scanNetworkSession(rows)
		if err != nil {
			return nil, err
		}
		if s != nil {
			out = append(out, s)
		}
	}
	return out, rows.Err()
}

// ListOpenNetworkSessions returns all starting/active sessions across tasks
// (used by kill switch/emergency stop and reconciliation).
func (d *DB) ListOpenNetworkSessions(limit int) ([]*NetworkSession, error) {
	if limit <= 0 || limit > 1000 {
		limit = 500
	}
	rows, err := d.Query(`SELECT `+networkSessionCols+` FROM network_sessions
WHERE status IN ('starting','active') AND closed_at IS NULL ORDER BY id LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*NetworkSession{}
	for rows.Next() {
		s, err := scanNetworkSession(rows)
		if err != nil {
			return nil, err
		}
		if s != nil {
			out = append(out, s)
		}
	}
	return out, rows.Err()
}

// CountActiveNetworkSessions counts starting/active sessions globally.
func (d *DB) CountActiveNetworkSessions() (int, error) {
	var n int
	err := d.QueryRow(`SELECT count(*) FROM network_sessions WHERE status IN ('starting','active') AND closed_at IS NULL`).Scan(&n)
	return n, err
}

// CountTaskActiveNetworkSessions counts open sessions for one task.
func (d *DB) CountTaskActiveNetworkSessions(taskID int64) (int, error) {
	var n int
	err := d.QueryRow(`SELECT count(*) FROM network_sessions WHERE task_id=$1 AND status IN ('starting','active') AND closed_at IS NULL`, taskID).Scan(&n)
	return n, err
}

// NetworkSessionLocalPortInUse reports whether a loopback port is already
// claimed by an open session (the sidecar shares one network namespace).
func (d *DB) NetworkSessionLocalPortInUse(localPort int) (bool, error) {
	if localPort <= 0 {
		return false, nil
	}
	var n int
	err := d.QueryRow(`SELECT count(*) FROM network_sessions WHERE local_port=$1 AND status IN ('starting','active') AND closed_at IS NULL`, localPort).Scan(&n)
	return n > 0, err
}

// ActivateNetworkSession records the runner session id and optional redteam
// graph/cleanup links after the runner started the session.
func (d *DB) ActivateNetworkSession(id int64, runnerSessionID string) (*NetworkSession, error) {
	_, err := d.Exec(`UPDATE network_sessions SET runner_session_id=$2,status='active',last_error=''
WHERE id=$1 AND status='starting'`, id, runnerSessionID)
	if err != nil {
		return nil, err
	}
	return d.GetNetworkSessionByID(id)
}

// SetNetworkSessionLinks records the redteam graph node/cleanup item ids.
func (d *DB) SetNetworkSessionLinks(id int64, graphNodeID, cleanupID *int64) error {
	_, err := d.Exec(`UPDATE network_sessions SET graph_node_id=$2,cleanup_id=$3 WHERE id=$1`, id, graphNodeID, cleanupID)
	return err
}

// CloseNetworkSession transitions an open session to a terminal status.
// Returns the updated row (nil if not found).
func (d *DB) CloseNetworkSession(id int64, status, lastError string) (*NetworkSession, error) {
	if status != "closed" && status != "expired" && status != "failed" {
		status = "closed"
	}
	_, err := d.Exec(`UPDATE network_sessions SET status=$2,closed_at=COALESCE(closed_at,now()),last_error=$3
WHERE id=$1 AND status IN ('starting','active')`, id, status, lastError)
	if err != nil {
		return nil, err
	}
	return d.GetNetworkSessionByID(id)
}

// ListExpiredNetworkSessions lists still-open sessions past expires_at without
// mutating them. Callers must confirm runner cancellation (or reconcile a
// confirmed-absent session) before closing/verifying cleanup, so a failed
// cancellation leaves the row active/pending for retry.
func (d *DB) ListExpiredNetworkSessions(limit int) ([]*NetworkSession, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := d.Query(`SELECT `+networkSessionCols+` FROM network_sessions
WHERE status IN ('starting','active') AND expires_at <= now() ORDER BY id LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*NetworkSession{}
	for rows.Next() {
		s, err := scanNetworkSession(rows)
		if err != nil {
			return nil, err
		}
		if s != nil {
			out = append(out, s)
		}
	}
	return out, rows.Err()
}

// AppendNetworkSessionAudit inserts one audit row.
func (d *DB) AppendNetworkSessionAudit(a *NetworkSessionAudit) error {
	if a == nil {
		return errors.New("nil network session audit")
	}
	if a.Result == "" {
		a.Result = "ok"
	}
	return d.QueryRow(`INSERT INTO network_session_audit(session_id,task_id,actor,action,result,detail)
VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
		a.SessionID, a.TaskID, a.Actor, a.Action, a.Result, a.Detail).Scan(&a.ID)
}

// ListNetworkSessionAudit lists newest-first audit rows for a task/session.
func (d *DB) ListNetworkSessionAudit(taskID, sessionID int64, limit int) ([]*NetworkSessionAudit, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	query := `SELECT id,session_id,task_id,actor,action,result,detail,created_at FROM network_session_audit WHERE 1=1`
	args := []any{}
	if taskID > 0 {
		args = append(args, taskID)
		query += ` AND task_id=$` + itoa(int64(len(args)))
	}
	if sessionID > 0 {
		args = append(args, sessionID)
		query += ` AND session_id=$` + itoa(int64(len(args)))
	}
	args = append(args, limit)
	query += ` ORDER BY id DESC LIMIT $` + itoa(int64(len(args)))
	rows, err := d.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*NetworkSessionAudit{}
	for rows.Next() {
		var a NetworkSessionAudit
		var sid sql.NullInt64
		if err := rows.Scan(&a.ID, &sid, &a.TaskID, &a.Actor, &a.Action, &a.Result, &a.Detail, &a.CreatedAt); err != nil {
			return nil, err
		}
		if sid.Valid {
			v := sid.Int64
			a.SessionID = &v
		}
		out = append(out, &a)
	}
	return out, rows.Err()
}
