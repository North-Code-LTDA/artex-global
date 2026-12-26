package server

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/redteam"
)

func (s *Server) redteamTask(w http.ResponseWriter, r *http.Request) (*db.DB, *db.Task, int64, bool) {
	pg := s.pg(w)
	if pg == nil {
		return nil, nil, 0, false
	}
	id, ok := parsePositivePathID(w, r, "id")
	if !ok {
		return nil, nil, 0, false
	}
	t, err := pg.GetTask(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return nil, nil, 0, false
	}
	if t == nil {
		writeErr(w, 404, "task not found")
		return nil, nil, 0, false
	}
	if t.EngagementMode != db.EngagementModeRedteam {
		writeErr(w, 400, "task is not a redteam engagement")
		return nil, nil, 0, false
	}
	return pg, t, id, true
}

func (s *Server) redteamView(ctx context.Context, pg *db.DB, taskID int64) (map[string]any, error) {
	plan, err := pg.EnsureRedTeamPlan(taskID)
	if err != nil {
		return nil, err
	}
	techs, err := pg.ListRedTeamTechniques(taskID)
	if err != nil {
		return nil, err
	}
	nodes, err := pg.ListRedTeamNodes(taskID)
	if err != nil {
		return nil, err
	}
	cleanup, err := pg.ListRedTeamCleanup(taskID)
	if err != nil {
		return nil, err
	}
	findings, err := pg.CountTaskFindings(taskID)
	if err != nil {
		return nil, err
	}
	summary := redteam.Summary(plan, techs, nodes, cleanup, findings)
	return map[string]any{
		"task_id": taskID, "engagement_mode": db.EngagementModeRedteam,
		"plan": plan, "techniques": techs, "graph_nodes": nodes, "cleanup": cleanup,
		"usage": summary["usage"], "summary": summary,
		"markdown": redteam.RenderMarkdown(plan, techs, nodes, cleanup, findings),
	}, nil
}

func (s *Server) redteamEditablePlan(w http.ResponseWriter, pg *db.DB, taskID int64) (*db.RedTeamPlan, bool) {
	plan, err := pg.EnsureRedTeamPlan(taskID)
	if err != nil {
		writeCampaignDBErr(w, err)
		return nil, false
	}
	if plan.Status == "completed" {
		writeErr(w, 409, "completed redteam engagement is immutable")
		return nil, false
	}
	return plan, true
}

func (s *Server) redteamAttackCatalog(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{
		"phases": redteam.Phases, "statuses": redteam.Statuses,
		"technique_statuses": redteam.TechStatuses, "graph_kinds": redteam.GraphKinds,
		"cleanup_statuses": redteam.CleanupStatuses, "tactics": redteam.Tactics,
		"tactic_phase": redteam.TacticPhaseMap(), "catalog": redteam.Catalog,
	})
}

func (s *Server) getRedTeamPlan(w http.ResponseWriter, r *http.Request) {
	pg, _, id, ok := s.redteamTask(w, r)
	if !ok {
		return
	}
	view, err := s.redteamView(r.Context(), pg, id)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	writeJSON(w, 200, view)
}

func (s *Server) putRedTeamPlan(w http.ResponseWriter, r *http.Request) {
	pg, _, id, ok := s.redteamTask(w, r)
	if !ok {
		return
	}
	var req struct {
		Phase         *string   `json:"phase"`
		Status        *string   `json:"status"`
		Objectives    *[]string `json:"objectives"`
		Deconfliction *string   `json:"deconfliction"`
		RoE           *struct {
			NoTouch     *[]string `json:"no_touch"`
			WindowStart *string   `json:"window_start"`
			WindowEnd   *string   `json:"window_end"`
			Timezone    *string   `json:"timezone"`
			Notes       *string   `json:"notes"`
		} `json:"roe"`
		OpSec *struct {
			Level             *string `json:"level"`
			EvidenceRedaction *bool   `json:"evidence_redaction"`
			CleanupRequired   *bool   `json:"cleanup_required"`
			Notes             *string `json:"notes"`
		} `json:"opsec"`
		Budget *struct {
			MaxActions    *int `json:"max_actions"`
			MaxTechniques *int `json:"max_techniques"`
			MaxFindings   *int `json:"max_findings"`
		} `json:"budget"`
	}
	if err := newJSONDecoder(io.LimitReader(r.Body, 128<<10), &req); err != nil {
		writeErr(w, 400, "invalid redteam plan: "+err.Error())
		return
	}
	plan, err := pg.EnsureRedTeamPlan(id)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	if plan.Status == "completed" {
		writeErr(w, 409, "completed redteam engagement is immutable")
		return
	}
	oldPhase := plan.Phase
	oldCleanupRequired := plan.OpSec.CleanupRequired
	if req.Phase != nil {
		plan.Phase = strings.ToLower(strings.TrimSpace(*req.Phase))
	}
	if req.Status != nil {
		plan.Status = strings.ToLower(strings.TrimSpace(*req.Status))
	}
	if req.Objectives != nil {
		plan.Objectives = append([]string(nil), (*req.Objectives)...)
	}
	if req.Deconfliction != nil {
		plan.Deconfliction = strings.TrimSpace(*req.Deconfliction)
	}
	if req.RoE != nil {
		if req.RoE.NoTouch != nil {
			plan.RoE.NoTouch = append([]string(nil), (*req.RoE.NoTouch)...)
		}
		if req.RoE.WindowStart != nil {
			plan.RoE.WindowStart = strings.TrimSpace(*req.RoE.WindowStart)
		}
		if req.RoE.WindowEnd != nil {
			plan.RoE.WindowEnd = strings.TrimSpace(*req.RoE.WindowEnd)
		}
		if req.RoE.Timezone != nil {
			plan.RoE.Timezone = strings.TrimSpace(*req.RoE.Timezone)
		}
		if req.RoE.Notes != nil {
			plan.RoE.Notes = *req.RoE.Notes
		}
	}
	if req.OpSec != nil {
		if req.OpSec.Level != nil {
			plan.OpSec.Level = strings.ToLower(strings.TrimSpace(*req.OpSec.Level))
		}
		if req.OpSec.EvidenceRedaction != nil {
			plan.OpSec.EvidenceRedaction = *req.OpSec.EvidenceRedaction
		}
		if req.OpSec.CleanupRequired != nil {
			plan.OpSec.CleanupRequired = *req.OpSec.CleanupRequired
		}
		if req.OpSec.Notes != nil {
			plan.OpSec.Notes = *req.OpSec.Notes
		}
	}
	if req.Budget != nil {
		if req.Budget.MaxActions != nil {
			plan.Budget.MaxActions = *req.Budget.MaxActions
		}
		if req.Budget.MaxTechniques != nil {
			plan.Budget.MaxTechniques = *req.Budget.MaxTechniques
		}
		if req.Budget.MaxFindings != nil {
			plan.Budget.MaxFindings = *req.Budget.MaxFindings
		}
	}
	if err := redteam.ValidatePlan(plan); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if plan.Phase != oldPhase {
		if err := redteam.ValidatePhaseTransition(oldPhase, plan.Phase); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	techs, err := pg.ListRedTeamTechniques(id)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	cleanup, err := pg.ListRedTeamCleanup(id)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	findings, err := pg.CountTaskFindings(id)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	if oldCleanupRequired && !plan.OpSec.CleanupRequired && (len(techs) > 0 || len(cleanup) > 0) {
		writeErr(w, 409, "cleanup_required cannot be disabled after operations or cleanup items exist")
		return
	}
	for _, t := range techs {
		if strings.TrimSpace(t.Target) == "" {
			continue
		}
		if matched, rule := redteam.MatchNoTouch(plan.RoE.NoTouch, t.Target); matched {
			writeErr(w, 409, fmt.Sprintf("existing technique #%d target matches no_touch rule %q", t.ID, rule))
			return
		}
	}
	usage := redteam.ComputeUsage(plan, techs, cleanup, 0, findings)
	if err := redteam.BudgetExceeded(plan, usage); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	if plan.Status == "completed" {
		if plan.Phase != "objective" {
			writeErr(w, 409, "engagement can only be completed in the objective phase")
			return
		}
		if err := redteam.ValidateCompletion(plan, techs, cleanup); err != nil {
			writeErr(w, 409, err.Error())
			return
		}
	}
	if err := pg.SaveRedTeamPlan(plan); err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	view, err := s.redteamView(r.Context(), pg, id)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	writeJSON(w, 200, view)
}
func (s *Server) createRedTeamTechnique(w http.ResponseWriter, r *http.Request) {
	pg, _, id, ok := s.redteamTask(w, r)
	if !ok {
		return
	}
	plan, err := pg.EnsureRedTeamPlan(id)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	var req struct {
		TechniqueID string `json:"technique_id"`
		Tactic      string `json:"tactic"`
		Phase       string `json:"phase"`
		Status      string `json:"status"`
		Target      string `json:"target"`
		Notes       string `json:"notes"`
		FindingID   *int64 `json:"finding_id"`
	}
	if err := newJSONDecoder(io.LimitReader(r.Body, 64<<10), &req); err != nil {
		writeErr(w, 400, "invalid technique: "+err.Error())
		return
	}
	tid, tactic, phase, status, target, notes, err := redteam.NormalizeTechnique(req.TechniqueID, req.Tactic, req.Phase, req.Status, req.Target, req.Notes, plan.RoE.NoTouch)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.FindingID != nil {
		if *req.FindingID <= 0 {
			writeErr(w, 400, "invalid finding_id")
			return
		}
		f, ferr := pg.GetFinding(*req.FindingID)
		if ferr != nil {
			writeCampaignDBErr(w, ferr)
			return
		}
		if f == nil || f.TaskID == nil || *f.TaskID != id {
			writeErr(w, 400, "finding_id does not belong to this task")
			return
		}
	}
	techs, err := pg.ListRedTeamTechniques(id)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	cleanup, _ := pg.ListRedTeamCleanup(id)
	findings, _ := pg.CountTaskFindings(id)
	prospective := append(append([]*db.RedTeamTechnique{}, techs...), &db.RedTeamTechnique{Status: status})
	if err := redteam.BudgetExceeded(plan, redteam.ComputeUsage(plan, prospective, cleanup, 0, findings)); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	out, err := pg.AddRedTeamTechnique(&db.RedTeamTechnique{TaskID: id, TechniqueID: tid, Tactic: tactic, Phase: phase, Status: status, Target: target, Notes: notes, FindingID: req.FindingID})
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	writeJSON(w, 201, out)
}

func (s *Server) patchRedTeamTechnique(w http.ResponseWriter, r *http.Request) {
	pg, _, id, ok := s.redteamTask(w, r)
	if !ok {
		return
	}
	tid, ok := parsePositivePathID(w, r, "tid")
	if !ok {
		return
	}
	cur, err := pg.GetRedTeamTechnique(id, tid)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	if cur == nil {
		writeErr(w, 404, "technique not found")
		return
	}
	var req struct {
		TechniqueID *string `json:"technique_id"`
		Tactic      *string `json:"tactic"`
		Phase       *string `json:"phase"`
		Status      *string `json:"status"`
		Target      *string `json:"target"`
		Notes       *string `json:"notes"`
		FindingID   *int64  `json:"finding_id"`
	}
	if err := newJSONDecoder(io.LimitReader(r.Body, 64<<10), &req); err != nil {
		writeErr(w, 400, "invalid technique update: "+err.Error())
		return
	}
	plan, okEdit := s.redteamEditablePlan(w, pg, id)
	if !okEdit {
		return
	}
	rawID, rawTactic, rawPhase, rawStatus, rawTarget, rawNotes := cur.TechniqueID, cur.Tactic, cur.Phase, cur.Status, cur.Target, cur.Notes
	if req.TechniqueID != nil {
		rawID = *req.TechniqueID
	}
	if req.Tactic != nil {
		rawTactic = *req.Tactic
	}
	if req.Phase != nil {
		rawPhase = *req.Phase
	}
	if req.Status != nil {
		rawStatus = *req.Status
	}
	if req.Target != nil {
		rawTarget = *req.Target
	}
	if req.Notes != nil {
		rawNotes = *req.Notes
	}
	nid, tactic, phase, status, target, notes, nerr := redteam.NormalizeTechnique(rawID, rawTactic, rawPhase, rawStatus, rawTarget, rawNotes, plan.RoE.NoTouch)
	if nerr != nil {
		writeErr(w, 400, nerr.Error())
		return
	}
	if req.FindingID != nil {
		if *req.FindingID <= 0 {
			writeErr(w, 400, "invalid finding_id")
			return
		}
		f, ferr := pg.GetFinding(*req.FindingID)
		if ferr != nil {
			writeCampaignDBErr(w, ferr)
			return
		}
		if f == nil || f.TaskID == nil || *f.TaskID != id {
			writeErr(w, 400, "finding_id does not belong to this task")
			return
		}
		cur.FindingID = req.FindingID
	}
	cur.TechniqueID, cur.Tactic, cur.Phase, cur.Status, cur.Target, cur.Notes = nid, tactic, phase, status, target, notes
	techs, _ := pg.ListRedTeamTechniques(id)
	cleanup, _ := pg.ListRedTeamCleanup(id)
	findings, _ := pg.CountTaskFindings(id)
	adjusted := make([]*db.RedTeamTechnique, 0, len(techs))
	for _, x := range techs {
		if x.ID == cur.ID {
			adjusted = append(adjusted, cur)
		} else {
			adjusted = append(adjusted, x)
		}
	}
	if err := redteam.BudgetExceeded(plan, redteam.ComputeUsage(plan, adjusted, cleanup, 0, findings)); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	if err := pg.UpdateRedTeamTechnique(cur); err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	out, _ := pg.GetRedTeamTechnique(id, tid)
	writeJSON(w, 200, out)
}

func (s *Server) deleteRedTeamTechnique(w http.ResponseWriter, r *http.Request) {
	pg, _, id, ok := s.redteamTask(w, r)
	if !ok {
		return
	}
	if _, okEdit := s.redteamEditablePlan(w, pg, id); !okEdit {
		return
	}
	tid, ok := parsePositivePathID(w, r, "tid")
	if !ok {
		return
	}
	if err := pg.DeleteRedTeamTechnique(id, tid); err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) createRedTeamNode(w http.ResponseWriter, r *http.Request) {
	pg, _, id, ok := s.redteamTask(w, r)
	if !ok {
		return
	}
	if _, okEdit := s.redteamEditablePlan(w, pg, id); !okEdit {
		return
	}
	var req struct {
		Kind       string         `json:"kind"`
		Label      string         `json:"label"`
		ParentID   *int64         `json:"parent_id"`
		Confidence string         `json:"confidence"`
		SecretRef  string         `json:"secret_ref"`
		Attributes map[string]any `json:"attributes"`
	}
	if err := newJSONDecoder(io.LimitReader(r.Body, 64<<10), &req); err != nil {
		writeErr(w, 400, "invalid graph node: "+err.Error())
		return
	}
	if req.Confidence == "" {
		req.Confidence = "medium"
	}
	if err := redteam.ValidateGraphNode(req.Kind, req.Label, req.Confidence, req.SecretRef, req.Attributes); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.ParentID != nil {
		parent, err := pg.GetRedTeamNode(id, *req.ParentID)
		if err != nil {
			writeCampaignDBErr(w, err)
			return
		}
		if parent == nil {
			writeErr(w, 400, "parent node does not belong to this task")
			return
		}
	}
	out, err := pg.AddRedTeamNode(&db.RedTeamNode{TaskID: id, Kind: req.Kind, Label: strings.TrimSpace(req.Label), ParentID: req.ParentID, Confidence: req.Confidence, SecretRef: strings.TrimSpace(req.SecretRef), Attributes: req.Attributes})
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	writeJSON(w, 201, out)
}

func (s *Server) patchRedTeamNode(w http.ResponseWriter, r *http.Request) {
	pg, _, id, ok := s.redteamTask(w, r)
	if !ok {
		return
	}
	if _, okEdit := s.redteamEditablePlan(w, pg, id); !okEdit {
		return
	}
	nid, ok := parsePositivePathID(w, r, "nid")
	if !ok {
		return
	}
	cur, err := pg.GetRedTeamNode(id, nid)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	if cur == nil {
		writeErr(w, 404, "graph node not found")
		return
	}
	var req struct {
		Kind        *string         `json:"kind"`
		Label       *string         `json:"label"`
		ParentID    *int64          `json:"parent_id"`
		ClearParent bool            `json:"clear_parent"`
		Confidence  *string         `json:"confidence"`
		SecretRef   *string         `json:"secret_ref"`
		Attributes  *map[string]any `json:"attributes"`
	}
	if err := newJSONDecoder(io.LimitReader(r.Body, 64<<10), &req); err != nil {
		writeErr(w, 400, "invalid graph node update: "+err.Error())
		return
	}
	if req.Kind != nil {
		cur.Kind = *req.Kind
	}
	if req.Label != nil {
		cur.Label = *req.Label
	}
	if req.ClearParent {
		cur.ParentID = nil
	} else if req.ParentID != nil {
		if *req.ParentID == cur.ID {
			writeErr(w, 400, "node cannot be its own parent")
			return
		}
		parent, err := pg.GetRedTeamNode(id, *req.ParentID)
		if err != nil {
			writeCampaignDBErr(w, err)
			return
		}
		if parent == nil {
			writeErr(w, 400, "parent node does not belong to this task")
			return
		}
		// walk ancestors to prevent cycles
		seen := map[int64]bool{cur.ID: true}
		for p := parent; p != nil; {
			if seen[p.ID] {
				writeErr(w, 400, "graph parent cycle detected")
				return
			}
			seen[p.ID] = true
			if p.ParentID == nil {
				break
			}
			pp, perr := pg.GetRedTeamNode(id, *p.ParentID)
			if perr != nil || pp == nil {
				break
			}
			p = pp
		}
		cur.ParentID = req.ParentID
	}
	if req.Confidence != nil {
		cur.Confidence = *req.Confidence
	}
	if req.SecretRef != nil {
		cur.SecretRef = *req.SecretRef
	}
	if req.Attributes != nil {
		cur.Attributes = *req.Attributes
	}
	if err := redteam.ValidateGraphNode(cur.Kind, cur.Label, cur.Confidence, cur.SecretRef, cur.Attributes); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := pg.UpdateRedTeamNode(cur); err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	out, _ := pg.GetRedTeamNode(id, nid)
	writeJSON(w, 200, out)
}

func (s *Server) deleteRedTeamNode(w http.ResponseWriter, r *http.Request) {
	pg, _, id, ok := s.redteamTask(w, r)
	if !ok {
		return
	}
	if _, okEdit := s.redteamEditablePlan(w, pg, id); !okEdit {
		return
	}
	nid, ok := parsePositivePathID(w, r, "nid")
	if !ok {
		return
	}
	if err := pg.DeleteRedTeamNode(id, nid); err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) createRedTeamCleanup(w http.ResponseWriter, r *http.Request) {
	pg, _, id, ok := s.redteamTask(w, r)
	if !ok {
		return
	}
	if _, okEdit := s.redteamEditablePlan(w, pg, id); !okEdit {
		return
	}
	var req struct {
		Action string `json:"action"`
		Target string `json:"target"`
		Status string `json:"status"`
		Note   string `json:"note"`
	}
	if err := newJSONDecoder(io.LimitReader(r.Body, 64<<10), &req); err != nil {
		writeErr(w, 400, "invalid cleanup item: "+err.Error())
		return
	}
	req.Status = strings.ToLower(strings.TrimSpace(req.Status))
	if req.Status == "" {
		req.Status = "pending"
	}
	if err := redteam.ValidateCleanup(req.Action, req.Target, req.Status, req.Note); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	out, err := pg.AddRedTeamCleanupItem(&db.RedTeamCleanupItem{TaskID: id, Action: strings.TrimSpace(req.Action), Target: strings.TrimSpace(req.Target), Status: req.Status, Note: strings.TrimSpace(req.Note)})
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	writeJSON(w, 201, out)
}

func (s *Server) patchRedTeamCleanup(w http.ResponseWriter, r *http.Request) {
	pg, _, id, ok := s.redteamTask(w, r)
	if !ok {
		return
	}
	if _, okEdit := s.redteamEditablePlan(w, pg, id); !okEdit {
		return
	}
	cid, ok := parsePositivePathID(w, r, "cid")
	if !ok {
		return
	}
	cur, err := pg.GetRedTeamCleanupItem(id, cid)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	if cur == nil {
		writeErr(w, 404, "cleanup item not found")
		return
	}
	var req struct {
		Action *string `json:"action"`
		Target *string `json:"target"`
		Status *string `json:"status"`
		Note   *string `json:"note"`
	}
	if err := newJSONDecoder(io.LimitReader(r.Body, 64<<10), &req); err != nil {
		writeErr(w, 400, "invalid cleanup update: "+err.Error())
		return
	}
	if req.Action != nil {
		cur.Action = *req.Action
	}
	if req.Target != nil {
		cur.Target = *req.Target
	}
	if req.Status != nil {
		cur.Status = strings.ToLower(strings.TrimSpace(*req.Status))
	}
	if req.Note != nil {
		cur.Note = *req.Note
	}
	if err := redteam.ValidateCleanup(cur.Action, cur.Target, cur.Status, cur.Note); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := pg.UpdateRedTeamCleanupItem(cur); err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	out, _ := pg.GetRedTeamCleanupItem(id, cid)
	writeJSON(w, 200, out)
}

func (s *Server) deleteRedTeamCleanup(w http.ResponseWriter, r *http.Request) {
	pg, _, id, ok := s.redteamTask(w, r)
	if !ok {
		return
	}
	if _, okEdit := s.redteamEditablePlan(w, pg, id); !okEdit {
		return
	}
	cid, ok := parsePositivePathID(w, r, "cid")
	if !ok {
		return
	}
	if err := pg.DeleteRedTeamCleanupItem(id, cid); err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) redTeamReport(w http.ResponseWriter, r *http.Request) {
	pg, _, id, ok := s.redteamTask(w, r)
	if !ok {
		return
	}
	view, err := s.redteamView(r.Context(), pg, id)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "md" || format == "markdown" {
		writeDownload(w, "redteam-task-"+itoa64(id)+".md", "text/markdown; charset=utf-8", []byte(view["markdown"].(string)))
		return
	}
	if format != "" && format != "json" {
		writeErr(w, 400, "format must be json or md")
		return
	}
	writeJSON(w, 200, view)
}

func itoa64(n int64) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [24]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
