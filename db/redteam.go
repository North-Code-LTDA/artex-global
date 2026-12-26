package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

type RedTeamRoE struct {
	NoTouch     []string `json:"no_touch"`
	WindowStart string   `json:"window_start,omitempty"`
	WindowEnd   string   `json:"window_end,omitempty"`
	Timezone    string   `json:"timezone,omitempty"`
	Notes       string   `json:"notes,omitempty"`
}

type RedTeamOpSec struct {
	Level             string `json:"level"`
	EvidenceRedaction bool   `json:"evidence_redaction"`
	CleanupRequired   bool   `json:"cleanup_required"`
	Notes             string `json:"notes,omitempty"`
}

type RedTeamBudget struct {
	MaxActions    int `json:"max_actions"`
	MaxTechniques int `json:"max_techniques"`
	MaxFindings   int `json:"max_findings"`
}

type RedTeamPlan struct {
	TaskID        int64         `json:"task_id"`
	Phase         string        `json:"phase"`
	Status        string        `json:"status"`
	Objectives    []string      `json:"objectives"`
	RoE           RedTeamRoE    `json:"roe"`
	OpSec         RedTeamOpSec  `json:"opsec"`
	Budget        RedTeamBudget `json:"budget"`
	Deconfliction string        `json:"deconfliction"`
	CreatedAt     time.Time     `json:"created_at"`
	UpdatedAt     time.Time     `json:"updated_at"`
}

type RedTeamTechnique struct {
	ID          int64     `json:"id"`
	TaskID      int64     `json:"task_id"`
	TechniqueID string    `json:"technique_id"`
	Tactic      string    `json:"tactic"`
	Phase       string    `json:"phase"`
	Status      string    `json:"status"`
	Target      string    `json:"target"`
	Notes       string    `json:"notes"`
	FindingID   *int64    `json:"finding_id,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type RedTeamNode struct {
	ID         int64          `json:"id"`
	TaskID     int64          `json:"task_id"`
	Kind       string         `json:"kind"`
	Label      string         `json:"label"`
	ParentID   *int64         `json:"parent_id,omitempty"`
	Confidence string         `json:"confidence"`
	SecretRef  string         `json:"secret_ref,omitempty"`
	Attributes map[string]any `json:"attributes"`
	CreatedAt  time.Time      `json:"created_at"`
	UpdatedAt  time.Time      `json:"updated_at"`
}

type RedTeamCleanupItem struct {
	ID        int64     `json:"id"`
	TaskID    int64     `json:"task_id"`
	Action    string    `json:"action"`
	Target    string    `json:"target"`
	Status    string    `json:"status"`
	Note      string    `json:"note"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

var (
	defaultRedTeamBudgetMu sync.RWMutex
	defaultRedTeamBudget   = RedTeamBudget{MaxActions: 500, MaxTechniques: 200, MaxFindings: 100}
)

// SetDefaultRedTeamBudget overrides the default red-team plan budget (wired
// from the operator capability profile).
func SetDefaultRedTeamBudget(b RedTeamBudget) {
	defaultRedTeamBudgetMu.Lock()
	defer defaultRedTeamBudgetMu.Unlock()
	if b.MaxActions > 0 {
		defaultRedTeamBudget.MaxActions = b.MaxActions
	}
	if b.MaxTechniques > 0 {
		defaultRedTeamBudget.MaxTechniques = b.MaxTechniques
	}
	if b.MaxFindings > 0 {
		defaultRedTeamBudget.MaxFindings = b.MaxFindings
	}
}

func defaultRedTeamPlan(taskID int64) *RedTeamPlan {
	defaultRedTeamBudgetMu.RLock()
	budget := defaultRedTeamBudget
	defaultRedTeamBudgetMu.RUnlock()
	return &RedTeamPlan{
		TaskID: taskID, Phase: "recon", Status: "active",
		Objectives: []string{}, RoE: RedTeamRoE{NoTouch: []string{}},
		OpSec:  RedTeamOpSec{Level: "medium", EvidenceRedaction: true, CleanupRequired: true},
		Budget: budget,
	}
}

func scanRedTeamPlan(sc interface{ Scan(...any) error }, taskID int64) (*RedTeamPlan, error) {
	p := defaultRedTeamPlan(taskID)
	var objRaw, roeRaw, opsecRaw, budgetRaw []byte
	if err := sc.Scan(&p.TaskID, &p.Phase, &p.Status, &objRaw, &roeRaw, &opsecRaw, &budgetRaw, &p.Deconfliction, &p.CreatedAt, &p.UpdatedAt); err != nil {
		return nil, err
	}
	if len(objRaw) > 0 {
		_ = json.Unmarshal(objRaw, &p.Objectives)
	}
	if len(roeRaw) > 0 && string(roeRaw) != "{}" {
		_ = json.Unmarshal(roeRaw, &p.RoE)
	}
	if len(opsecRaw) > 0 && string(opsecRaw) != "{}" {
		_ = json.Unmarshal(opsecRaw, &p.OpSec)
	}
	if len(budgetRaw) > 0 && string(budgetRaw) != "{}" {
		_ = json.Unmarshal(budgetRaw, &p.Budget)
	}
	if p.Objectives == nil {
		p.Objectives = []string{}
	}
	if p.RoE.NoTouch == nil {
		p.RoE.NoTouch = []string{}
	}
	return p, nil
}

func (d *DB) GetRedTeamPlan(taskID int64) (*RedTeamPlan, error) {
	p, err := scanRedTeamPlan(d.QueryRow(`SELECT task_id,phase,status,objectives,roe,opsec,budget,deconfliction,created_at,updated_at FROM redteam_plans WHERE task_id=$1`, taskID), taskID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return p, err
}

func (d *DB) EnsureRedTeamPlan(taskID int64) (*RedTeamPlan, error) {
	def := defaultRedTeamPlan(taskID)
	obj, _ := json.Marshal(def.Objectives)
	roe, _ := json.Marshal(def.RoE)
	opsec, _ := json.Marshal(def.OpSec)
	budget, _ := json.Marshal(def.Budget)
	if _, err := d.Exec(`INSERT INTO redteam_plans(task_id,phase,status,objectives,roe,opsec,budget,deconfliction)
VALUES ($1,$2,$3,$4::jsonb,$5::jsonb,$6::jsonb,$7::jsonb,'') ON CONFLICT (task_id) DO NOTHING`,
		taskID, def.Phase, def.Status, string(obj), string(roe), string(opsec), string(budget)); err != nil {
		return nil, err
	}
	return d.GetRedTeamPlan(taskID)
}

func (d *DB) HasTask(taskID int64) (bool, error) {
	var n int
	err := d.QueryRow(`SELECT count(*) FROM tasks WHERE id=$1`, taskID).Scan(&n)
	return n > 0, err
}

func (d *DB) SaveRedTeamPlan(p *RedTeamPlan) error {
	if p == nil || p.TaskID <= 0 {
		return validationErr("task_id must be positive")
	}
	obj, _ := json.Marshal(p.Objectives)
	roe, _ := json.Marshal(p.RoE)
	opsec, _ := json.Marshal(p.OpSec)
	budget, _ := json.Marshal(p.Budget)
	if p.Deconfliction != "" {
		var other int64
		err := d.QueryRow(`SELECT task_id FROM redteam_plans WHERE lower(deconfliction)=lower($1) AND task_id<>$2 AND deconfliction<>'' LIMIT 1`, p.Deconfliction, p.TaskID).Scan(&other)
		if err == nil {
			return &ConflictError{Message: fmt.Sprintf("deconfliction identifier already used by task #%d", other)}
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	res, err := d.Exec(`UPDATE redteam_plans SET phase=$2,status=$3,objectives=$4::jsonb,roe=$5::jsonb,opsec=$6::jsonb,budget=$7::jsonb,deconfliction=$8 WHERE task_id=$1`,
		p.TaskID, p.Phase, p.Status, string(obj), string(roe), string(opsec), string(budget), p.Deconfliction)
	if err != nil {
		return mapRedTeamConflict(err, "deconfliction identifier already in use")
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return &NotFoundError{Message: "redteam plan not found"}
	}
	return nil
}

func (d *DB) ListRedTeamTechniques(taskID int64) ([]*RedTeamTechnique, error) {
	rows, err := d.QueryContext(context.Background(), `SELECT id,task_id,technique_id,tactic,phase,status,target,notes,finding_id,created_at,updated_at
FROM redteam_techniques WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*RedTeamTechnique{}
	for rows.Next() {
		var t RedTeamTechnique
		var fid sql.NullInt64
		if err := rows.Scan(&t.ID, &t.TaskID, &t.TechniqueID, &t.Tactic, &t.Phase, &t.Status, &t.Target, &t.Notes, &fid, &t.CreatedAt, &t.UpdatedAt); err != nil {
			return nil, err
		}
		if fid.Valid {
			v := fid.Int64
			t.FindingID = &v
		}
		out = append(out, &t)
	}
	return out, rows.Err()
}

func (d *DB) GetRedTeamTechnique(taskID, id int64) (*RedTeamTechnique, error) {
	var t RedTeamTechnique
	var fid sql.NullInt64
	err := d.QueryRow(`SELECT id,task_id,technique_id,tactic,phase,status,target,notes,finding_id,created_at,updated_at
FROM redteam_techniques WHERE task_id=$1 AND id=$2`, taskID, id).Scan(&t.ID, &t.TaskID, &t.TechniqueID, &t.Tactic, &t.Phase, &t.Status, &t.Target, &t.Notes, &fid, &t.CreatedAt, &t.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if fid.Valid {
		v := fid.Int64
		t.FindingID = &v
	}
	return &t, nil
}

func (d *DB) AddRedTeamTechnique(t *RedTeamTechnique) (*RedTeamTechnique, error) {
	var fid any
	if t.FindingID != nil {
		fid = *t.FindingID
	}
	var id int64
	err := d.QueryRow(`INSERT INTO redteam_techniques(task_id,technique_id,tactic,phase,status,target,notes,finding_id)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`, t.TaskID, t.TechniqueID, t.Tactic, t.Phase, t.Status, t.Target, t.Notes, fid).Scan(&id)
	if err != nil {
		return nil, mapRedTeamConflict(err, "technique already recorded for this task/target")
	}
	return d.GetRedTeamTechnique(t.TaskID, id)
}

func (d *DB) UpdateRedTeamTechnique(t *RedTeamTechnique) error {
	var fid any
	if t.FindingID != nil {
		fid = *t.FindingID
	}
	res, err := d.Exec(`UPDATE redteam_techniques SET technique_id=$3,tactic=$4,phase=$5,status=$6,target=$7,notes=$8,finding_id=$9 WHERE task_id=$1 AND id=$2`,
		t.TaskID, t.ID, t.TechniqueID, t.Tactic, t.Phase, t.Status, t.Target, t.Notes, fid)
	if err != nil {
		return mapRedTeamConflict(err, "technique already recorded for this task/target")
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return &NotFoundError{Message: "technique not found"}
	}
	return nil
}

func (d *DB) DeleteRedTeamTechnique(taskID, id int64) error {
	res, err := d.Exec(`DELETE FROM redteam_techniques WHERE task_id=$1 AND id=$2`, taskID, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return &NotFoundError{Message: "technique not found"}
	}
	return nil
}

func mapRedTeamConflict(err error, msg string) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrValidation) || errors.Is(err, ErrConflict) {
		return err
	}
	// Keep DB error readable for handlers; unique violations are mapped to conflict.
	if len(err.Error()) > 0 && (strings.Contains(err.Error(), "duplicate key") || strings.Contains(err.Error(), "23505")) {
		return &ConflictError{Message: msg}
	}
	return err
}

func (d *DB) ListRedTeamNodes(taskID int64) ([]*RedTeamNode, error) {
	rows, err := d.QueryContext(context.Background(), `SELECT id,task_id,kind,label,parent_id,confidence,secret_ref,attributes,created_at,updated_at
FROM redteam_graph_nodes WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*RedTeamNode{}
	for rows.Next() {
		var n RedTeamNode
		var parent sql.NullInt64
		var attrs []byte
		if err := rows.Scan(&n.ID, &n.TaskID, &n.Kind, &n.Label, &parent, &n.Confidence, &n.SecretRef, &attrs, &n.CreatedAt, &n.UpdatedAt); err != nil {
			return nil, err
		}
		if parent.Valid {
			v := parent.Int64
			n.ParentID = &v
		}
		n.Attributes = map[string]any{}
		if len(attrs) > 0 {
			_ = json.Unmarshal(attrs, &n.Attributes)
		}
		if n.Attributes == nil {
			n.Attributes = map[string]any{}
		}
		out = append(out, &n)
	}
	return out, rows.Err()
}

func (d *DB) GetRedTeamNode(taskID, id int64) (*RedTeamNode, error) {
	var n RedTeamNode
	var parent sql.NullInt64
	var attrs []byte
	err := d.QueryRow(`SELECT id,task_id,kind,label,parent_id,confidence,secret_ref,attributes,created_at,updated_at
FROM redteam_graph_nodes WHERE task_id=$1 AND id=$2`, taskID, id).Scan(&n.ID, &n.TaskID, &n.Kind, &n.Label, &parent, &n.Confidence, &n.SecretRef, &attrs, &n.CreatedAt, &n.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if parent.Valid {
		v := parent.Int64
		n.ParentID = &v
	}
	n.Attributes = map[string]any{}
	if len(attrs) > 0 {
		_ = json.Unmarshal(attrs, &n.Attributes)
	}
	if n.Attributes == nil {
		n.Attributes = map[string]any{}
	}
	return &n, nil
}

func (d *DB) AddRedTeamNode(n *RedTeamNode) (*RedTeamNode, error) {
	attrs, _ := json.Marshal(n.Attributes)
	var parent any
	if n.ParentID != nil {
		parent = *n.ParentID
	}
	var id int64
	err := d.QueryRow(`INSERT INTO redteam_graph_nodes(task_id,kind,label,parent_id,confidence,secret_ref,attributes)
VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb) RETURNING id`, n.TaskID, n.Kind, n.Label, parent, n.Confidence, n.SecretRef, string(attrs)).Scan(&id)
	if err != nil {
		return nil, err
	}
	return d.GetRedTeamNode(n.TaskID, id)
}

func (d *DB) UpdateRedTeamNode(n *RedTeamNode) error {
	attrs, _ := json.Marshal(n.Attributes)
	var parent any
	if n.ParentID != nil {
		parent = *n.ParentID
	}
	res, err := d.Exec(`UPDATE redteam_graph_nodes SET kind=$3,label=$4,parent_id=$5,confidence=$6,secret_ref=$7,attributes=$8::jsonb WHERE task_id=$1 AND id=$2`,
		n.TaskID, n.ID, n.Kind, n.Label, parent, n.Confidence, n.SecretRef, string(attrs))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return &NotFoundError{Message: "graph node not found"}
	}
	return nil
}

func (d *DB) DeleteRedTeamNode(taskID, id int64) error {
	res, err := d.Exec(`DELETE FROM redteam_graph_nodes WHERE task_id=$1 AND id=$2`, taskID, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return &NotFoundError{Message: "graph node not found"}
	}
	return nil
}

func (d *DB) ListRedTeamCleanup(taskID int64) ([]*RedTeamCleanupItem, error) {
	rows, err := d.QueryContext(context.Background(), `SELECT id,task_id,action,target,status,note,created_at,updated_at
FROM redteam_cleanup_items WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*RedTeamCleanupItem{}
	for rows.Next() {
		var c RedTeamCleanupItem
		if err := rows.Scan(&c.ID, &c.TaskID, &c.Action, &c.Target, &c.Status, &c.Note, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, &c)
	}
	return out, rows.Err()
}

func (d *DB) GetRedTeamCleanupItem(taskID, id int64) (*RedTeamCleanupItem, error) {
	var c RedTeamCleanupItem
	err := d.QueryRow(`SELECT id,task_id,action,target,status,note,created_at,updated_at FROM redteam_cleanup_items WHERE task_id=$1 AND id=$2`, taskID, id).
		Scan(&c.ID, &c.TaskID, &c.Action, &c.Target, &c.Status, &c.Note, &c.CreatedAt, &c.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (d *DB) AddRedTeamCleanupItem(c *RedTeamCleanupItem) (*RedTeamCleanupItem, error) {
	var id int64
	if err := d.QueryRow(`INSERT INTO redteam_cleanup_items(task_id,action,target,status,note) VALUES ($1,$2,$3,$4,$5) RETURNING id`,
		c.TaskID, c.Action, c.Target, c.Status, c.Note).Scan(&id); err != nil {
		return nil, err
	}
	return d.GetRedTeamCleanupItem(c.TaskID, id)
}

func (d *DB) UpdateRedTeamCleanupItem(c *RedTeamCleanupItem) error {
	res, err := d.Exec(`UPDATE redteam_cleanup_items SET action=$3,target=$4,status=$5,note=$6 WHERE task_id=$1 AND id=$2`,
		c.TaskID, c.ID, c.Action, c.Target, c.Status, c.Note)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return &NotFoundError{Message: "cleanup item not found"}
	}
	return nil
}

func (d *DB) DeleteRedTeamCleanupItem(taskID, id int64) error {
	res, err := d.Exec(`DELETE FROM redteam_cleanup_items WHERE task_id=$1 AND id=$2`, taskID, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return &NotFoundError{Message: "cleanup item not found"}
	}
	return nil
}

func (d *DB) CountTaskFindings(taskID int64) (int, error) {
	var n int
	err := d.QueryRow(`SELECT count(*) FROM findings WHERE task_id=$1`, taskID).Scan(&n)
	return n, err
}
