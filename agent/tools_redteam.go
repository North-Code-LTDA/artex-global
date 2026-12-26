package agent

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/redteam"
	actool "github.com/Autumn-27/norma/tool"
)

// P10/P7.1 red-team runtime tools: the planner/worker/chat agents advance the
// persisted plan with the exact same validation/budget/no-touch/cleanup gates as
// the HTTP API. Secrets are never accepted raw: credential nodes require an
// opaque secret_ref and attribute keys/values that look like secrets are rejected.

type redTeamTools struct {
	store  RedTeamStore
	taskID int64
	mode   string
}

func rtText(pt, en string) string { return pickPrompt(pt, en) }

// NewRedTeamTools returns the red-team plan/graph/cleanup tools bound to one
// task. The tools fail closed unless the task runs in engagement_mode=redteam.
func NewRedTeamTools(store RedTeamStore, taskID int64, mode string) []actool.CoreTool {
	rt := &redTeamTools{store: store, taskID: taskID, mode: mode}
	return []actool.CoreTool{
		rt.planStatusTool(),
		rt.advancePhaseTool(),
		rt.recordTechniqueTool(),
		rt.recordNodeTool(),
		rt.recordCleanupTool(),
	}
}

func (rt *redTeamTools) ready(ctx context.Context, tool string) error {
	if rt == nil || rt.store == nil {
		return errors.New(tool + ": redteam store unavailable (fail-closed)")
	}
	if rt.taskID <= 0 {
		return errors.New(tool + ": redteam task_id unavailable (fail-closed)")
	}
	if !IsRedTeamMode(rt.mode) {
		return errors.New(tool + ": only available for engagement_mode=redteam (fail-closed)")
	}
	ri := RunInfoFrom(ctx)
	if ri.EngagementMode != "" && !IsRedTeamMode(ri.EngagementMode) {
		return errors.New(tool + ": run engagement mode is not redteam (fail-closed)")
	}
	if ri.TaskID > 0 && ri.TaskID != rt.taskID {
		return errors.New(tool + ": cross-task redteam tool call rejected")
	}
	return nil
}

func (rt *redTeamTools) editablePlan(taskID int64) (*db.RedTeamPlan, error) {
	plan, err := rt.store.EnsureRedTeamPlan(taskID)
	if err != nil {
		return nil, err
	}
	if plan == nil {
		return nil, errors.New("redteam plan unavailable (fail-closed)")
	}
	if plan.Status == "completed" {
		return nil, errors.New("completed redteam engagement is immutable")
	}
	return plan, nil
}

func sanitizeStatusText(s string) string { return redteam.RedactSecrets(s) }

func sanitizeStatusRef(ref string) string {
	if strings.TrimSpace(ref) == "" {
		return ""
	}
	if !redteam.ValidSecretRef(ref) {
		return "[INVALID_SECRET_REF_REDACTED]"
	}
	return ref
}

func sanitizePlanStatus(plan *db.RedTeamPlan, techs []*db.RedTeamTechnique, nodes []*db.RedTeamNode, cleanup []*db.RedTeamCleanupItem) (*db.RedTeamPlan, []*db.RedTeamTechnique, []*db.RedTeamNode, []*db.RedTeamCleanupItem) {
	var pcp *db.RedTeamPlan
	if plan != nil {
		cp := *plan
		cp.Deconfliction = sanitizeStatusText(cp.Deconfliction)
		cp.RoE.Notes = sanitizeStatusText(cp.RoE.Notes)
		cp.RoE.NoTouch = append([]string(nil), cp.RoE.NoTouch...)
		for i := range cp.RoE.NoTouch {
			cp.RoE.NoTouch[i] = sanitizeStatusText(cp.RoE.NoTouch[i])
		}
		cp.OpSec.Notes = sanitizeStatusText(cp.OpSec.Notes)
		cp.Objectives = append([]string(nil), cp.Objectives...)
		for i := range cp.Objectives {
			cp.Objectives[i] = sanitizeStatusText(cp.Objectives[i])
		}
		pcp = &cp
	}
	tout := make([]*db.RedTeamTechnique, 0, len(techs))
	for _, t := range techs {
		cp := *t
		cp.Target = sanitizeStatusText(cp.Target)
		cp.Notes = sanitizeStatusText(cp.Notes)
		tout = append(tout, &cp)
	}
	nout := make([]*db.RedTeamNode, 0, len(nodes))
	for _, n := range nodes {
		cp := *n
		cp.Label = sanitizeStatusText(cp.Label)
		cp.SecretRef = sanitizeStatusRef(cp.SecretRef)
		for k, v := range cp.Attributes {
			if sv, ok := v.(string); ok && redteam.ContainsSecret(sv) {
				cp.Attributes[k] = "[REDACTED]"
			}
		}
		nout = append(nout, &cp)
	}
	cout := make([]*db.RedTeamCleanupItem, 0, len(cleanup))
	for _, c := range cleanup {
		cp := *c
		cp.Action = sanitizeStatusText(cp.Action)
		cp.Target = sanitizeStatusText(cp.Target)
		cp.Note = sanitizeStatusText(cp.Note)
		cout = append(cout, &cp)
	}
	return pcp, tout, nout, cout
}

func (rt *redTeamTools) planStatusTool() actool.CoreTool {
	return readTool("redteam_plan_status",
		rtText("Lê o plano red team atual (fase/status/objetivos/RoE/no_touch/janela/OPSEC/budget/uso/deconfliction), técnicas ATT&CK, grafo de credenciais/pivôs/loot e itens de limpeza. Não contém segredos brutos (apenas secret_ref opaco).",
			"Reads the current red-team plan (phase/status/objectives/RoE/no_touch/window/OPSEC/budget/usage/deconfliction), ATT&CK techniques, credential/pivot/loot graph and cleanup items. Never contains raw secrets (opaque secret_ref only)."),
		obj(map[string]any{}),
		func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			if err := rt.ready(ctx, "redteam_plan_status"); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			plan, err := rt.store.EnsureRedTeamPlan(rt.taskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if plan == nil {
				return actool.Errorf("redteam plan unavailable (fail-closed)"), nil
			}
			techs, err := rt.store.ListRedTeamTechniques(rt.taskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			nodes, err := rt.store.ListRedTeamNodes(rt.taskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			cleanup, err := rt.store.ListRedTeamCleanup(rt.taskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			findings, err := rt.store.CountTaskFindings(rt.taskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			usage := redTeamUsage(plan, techs, cleanup, len(nodes), findings)
			ready := redteam.ValidateCompletion(plan, techs, cleanup) == nil
			sp, st, sn, sc := sanitizePlanStatus(plan, techs, nodes, cleanup)
			return jsonResult(map[string]any{
				"task_id": rt.taskID, "plan": sp, "techniques": st,
				"graph_nodes": sn, "cleanup": sc, "usage": usage,
				"findings": findings, "cleanup_ready_for_completion": ready,
			})
		})
}

func (rt *redTeamTools) advancePhaseTool() actool.CoreTool {
	return writeTool("redteam_advance_phase",
		rtText("Avança a fase do plano red team (recon→initial_access→pivot→objective, nunca regride) e/ou altera o status (active/paused/stopped/completed). Concluir exige fase objective e gate de limpeza/budget; plano concluído é imutável.",
			"Advances the red-team plan phase (recon→initial_access→pivot→objective, never backwards) and/or sets status (active/paused/stopped/completed). Completion requires the objective phase and the cleanup/budget gate; a completed plan is immutable."),
		obj(map[string]any{
			"phase":  str(rtText("Nova fase (opcional): recon, initial_access, pivot ou objective", "New phase (optional): recon, initial_access, pivot or objective")),
			"status": str(rtText("Novo status (opcional): active, paused, stopped ou completed", "New status (optional): active, paused, stopped or completed")),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if err := rt.ready(ctx, "redteam_advance_phase"); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var req struct {
				Phase  *string `json:"phase"`
				Status *string `json:"status"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("invalid arguments: " + err.Error()), nil
			}
			plan, err := rt.editablePlan(rt.taskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			oldPhase := plan.Phase
			cp := *plan
			if req.Phase != nil && strings.TrimSpace(*req.Phase) != "" {
				cp.Phase = strings.ToLower(strings.TrimSpace(*req.Phase))
				if cp.Phase != oldPhase {
					if err := redteam.ValidatePhaseTransition(oldPhase, cp.Phase); err != nil {
						return actool.Errorf(err.Error()), nil
					}
				}
			}
			if req.Status != nil && strings.TrimSpace(*req.Status) != "" {
				cp.Status = strings.ToLower(strings.TrimSpace(*req.Status))
			}
			if err := redteam.ValidatePlan(&cp); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if cp.Phase == oldPhase && cp.Status == plan.Status {
				return actool.Errorf("no phase/status change requested"), nil
			}
			techs, err := rt.store.ListRedTeamTechniques(rt.taskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			cleanup, err := rt.store.ListRedTeamCleanup(rt.taskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			findings, _ := rt.store.CountTaskFindings(rt.taskID)
			if cp.Status == "completed" {
				if cp.Phase != "objective" {
					return actool.Errorf("engagement can only be completed in the objective phase"), nil
				}
				if err := redteam.ValidateCompletion(&cp, techs, cleanup); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			usage := redTeamUsage(&cp, techs, cleanup, 0, findings)
			if err := redteam.BudgetExceeded(&cp, redteam.Usage{
				Techniques: usage["techniques"].(int), Actions: usage["actions"].(int), Findings: usage["findings"].(int),
			}); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if err := rt.store.SaveRedTeamPlan(&cp); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"ok": true, "plan": &cp, "usage": usage})
		})
}

func (rt *redTeamTools) validateFinding(findingID *int64) error {
	if findingID == nil {
		return nil
	}
	if *findingID <= 0 {
		return errors.New("invalid finding_id")
	}
	f, err := rt.store.GetFinding(*findingID)
	if err != nil {
		return err
	}
	if f == nil || f.TaskID == nil || *f.TaskID != rt.taskID {
		return errors.New("finding_id does not belong to this task")
	}
	return nil
}

func (rt *redTeamTools) recordTechniqueTool() actool.CoreTool {
	return writeTool("redteam_record_technique",
		rtText("Registra (ou atualiza, passando id) uma técnica ATT&CK no plano red team (technique_id T1234[.567], tática/fase inferidas do catálogo, status planned/executed/detected/failed/rolled_back, alvo, notas, finding_id). Valida no_touch, fase/tática, budget e escopo do finding pertencer à task.",
			"Records (or updates when id is given) an ATT&CK technique on the red-team plan (technique_id T1234[.567], tactic/phase inferred from the catalog, status planned/executed/detected/failed/rolled_back, target, notes, finding_id). Validates no_touch, tactic/phase, budget and that finding_id belongs to the task."),
		obj(map[string]any{
			"id":           map[string]any{"type": "integer", "description": rtText("Opcional: id da técnica existente para atualizar", "Optional: existing technique id to update")},
			"technique_id": str(rtText("ID ATT&CK (ex.: T1595, T1078)", "ATT&CK id (e.g. T1595, T1078)")),
			"tactic":       str(rtText("Opcional: tática (obrigatória se ID fora do catálogo)", "Optional: tactic (required for ids outside the catalog)")),
			"phase":        str(rtText("Opcional: fase (deve casar com a tática)", "Optional: phase (must match the tactic)")),
			"status":       str(rtText("Status: planned, executed, detected, failed, rolled_back", "Status: planned, executed, detected, failed, rolled_back")),
			"target":       str(rtText("Alvo autorizado (host/URL/IP/CIDR); não pode casar no_touch", "Authorized target (host/URL/IP/CIDR); must not match no_touch")),
			"notes":        str(rtText("Notas curtas sem segredos brutos", "Short notes without raw secrets")),
			"finding_id":   map[string]any{"type": "integer", "description": rtText("Opcional: finding da mesma task", "Optional: finding of the same task")},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if err := rt.ready(ctx, "redteam_record_technique"); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var req struct {
				ID          *int64 `json:"id"`
				TechniqueID string `json:"technique_id"`
				Tactic      string `json:"tactic"`
				Phase       string `json:"phase"`
				Status      string `json:"status"`
				Target      string `json:"target"`
				Notes       string `json:"notes"`
				FindingID   *int64 `json:"finding_id"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("invalid arguments: " + err.Error()), nil
			}
			plan, err := rt.editablePlan(rt.taskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			rawID, rawTactic, rawPhase, rawStatus, rawTarget, rawNotes := req.TechniqueID, req.Tactic, req.Phase, req.Status, req.Target, req.Notes
			var cur *db.RedTeamTechnique
			if req.ID != nil && *req.ID > 0 {
				cur, err = rt.store.GetRedTeamTechnique(rt.taskID, *req.ID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if cur == nil {
					return actool.Errorf("technique not found"), nil
				}
				if strings.TrimSpace(rawID) == "" {
					rawID = cur.TechniqueID
				}
				if rawTactic == "" {
					rawTactic = cur.Tactic
				}
				if rawPhase == "" {
					rawPhase = cur.Phase
				}
				if rawStatus == "" {
					rawStatus = cur.Status
				}
				if rawTarget == "" {
					rawTarget = cur.Target
				}
				if rawNotes == "" {
					rawNotes = cur.Notes
				}
			}
			tid, tactic, phase, status, target, notes, err := redteam.NormalizeTechnique(rawID, rawTactic, rawPhase, rawStatus, rawTarget, rawNotes, plan.RoE.NoTouch)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if req.FindingID != nil {
				if err := rt.validateFinding(req.FindingID); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			techs, err := rt.store.ListRedTeamTechniques(rt.taskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			cleanup, _ := rt.store.ListRedTeamCleanup(rt.taskID)
			findings, _ := rt.store.CountTaskFindings(rt.taskID)
			if cur != nil {
				cur.TechniqueID, cur.Tactic, cur.Phase, cur.Status, cur.Target, cur.Notes = tid, tactic, phase, status, target, notes
				if req.FindingID != nil {
					cur.FindingID = req.FindingID
				}
				adjusted := make([]*db.RedTeamTechnique, 0, len(techs))
				for _, x := range techs {
					if x.ID == cur.ID {
						adjusted = append(adjusted, cur)
					} else {
						adjusted = append(adjusted, x)
					}
				}
				if err := redteam.BudgetExceeded(plan, redteam.ComputeUsage(plan, adjusted, cleanup, 0, findings)); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if err := rt.store.UpdateRedTeamTechnique(cur); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				out, _ := rt.store.GetRedTeamTechnique(rt.taskID, cur.ID)
				return jsonResult(map[string]any{"ok": true, "technique": out})
			}
			prospective := append(append([]*db.RedTeamTechnique{}, techs...), &db.RedTeamTechnique{Status: status})
			if err := redteam.BudgetExceeded(plan, redteam.ComputeUsage(plan, prospective, cleanup, 0, findings)); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out, err := rt.store.AddRedTeamTechnique(&db.RedTeamTechnique{
				TaskID: rt.taskID, TechniqueID: tid, Tactic: tactic, Phase: phase, Status: status,
				Target: target, Notes: notes, FindingID: req.FindingID,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"ok": true, "technique": out})
		})
}

func (rt *redTeamTools) recordNodeTool() actool.CoreTool {
	return writeTool("redteam_record_node",
		rtText("Registra um nó do grafo red team (credential/pivot/loot/target/identity) com pai opcional, confiança e atributos escalares. Credenciais exigem secret_ref opaco (vault://, secret://, cred:// etc.); nunca envie segredo bruto, senha/token/cookie ou chaves sensíveis em atributos.",
			"Records a red-team graph node (credential/pivot/loot/target/identity) with optional parent, confidence and scalar attributes. Credentials require an opaque secret_ref (vault://, secret://, cred:// etc.); never send raw secrets, passwords/tokens/cookies or sensitive attribute keys."),
		obj(map[string]any{
			"kind":       str(rtText("Tipo: credential, pivot, loot, target, identity", "Kind: credential, pivot, loot, target, identity")),
			"label":      str(rtText("Rótulo curto (sem segredos)", "Short label (no secrets)")),
			"parent_id":  map[string]any{"type": "integer", "description": rtText("Opcional: nó pai da mesma task", "Optional: parent node of the same task")},
			"confidence": str(rtText("Confiança: low, medium, high", "Confidence: low, medium, high")),
			"secret_ref": str(rtText("Referência opaca do segredo (obrigatória p/ credential; nunca valor bruto)", "Opaque secret reference (required for credential; never the raw value)")),
			"attributes": map[string]any{"type": "object", "description": rtText("Atributos escalares não sensíveis", "Non-sensitive scalar attributes")},
		}, "kind", "label", "confidence"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if err := rt.ready(ctx, "redteam_record_node"); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var req struct {
				Kind       string         `json:"kind"`
				Label      string         `json:"label"`
				ParentID   *int64         `json:"parent_id"`
				Confidence string         `json:"confidence"`
				SecretRef  string         `json:"secret_ref"`
				Attributes map[string]any `json:"attributes"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("invalid arguments: " + err.Error()), nil
			}
			if req.Confidence == "" {
				req.Confidence = "medium"
			}
			if _, err := rt.editablePlan(rt.taskID); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if err := redteam.ValidateGraphNode(req.Kind, req.Label, req.Confidence, req.SecretRef, req.Attributes); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if req.ParentID != nil {
				if *req.ParentID <= 0 {
					return actool.Errorf("invalid parent_id"), nil
				}
				parent, err := rt.store.GetRedTeamNode(rt.taskID, *req.ParentID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if parent == nil {
					return actool.Errorf("parent node does not belong to this task"), nil
				}
			}
			out, err := rt.store.AddRedTeamNode(&db.RedTeamNode{
				TaskID: rt.taskID, Kind: req.Kind, Label: strings.TrimSpace(req.Label),
				ParentID: req.ParentID, Confidence: req.Confidence,
				SecretRef: strings.TrimSpace(req.SecretRef), Attributes: req.Attributes,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"ok": true, "node": out})
		})
}

func (rt *redTeamTools) recordCleanupTool() actool.CoreTool {
	return writeTool("redteam_record_cleanup",
		rtText("Adiciona (sem id) ou atualiza (com id) um item de limpeza/restauração do red team (ação, alvo, status pending/done/verified, nota). Antes de concluir o engagement todos os itens precisam estar verified (quando cleanup_required=true).",
			"Adds (without id) or updates (with id) a red-team cleanup/restoration item (action, target, status pending/done/verified, note). Before completing the engagement all items must be verified (when cleanup_required=true)."),
		obj(map[string]any{
			"id":     map[string]any{"type": "integer", "description": rtText("Opcional: id do item existente para atualizar", "Optional: existing item id to update")},
			"action": str(rtText("Ação de limpeza/restauração", "Cleanup/restoration action")),
			"target": str(rtText("Alvo da limpeza", "Cleanup target")),
			"status": str(rtText("Status: pending, done, verified", "Status: pending, done, verified")),
			"note":   str(rtText("Nota sem segredos brutos", "Note without raw secrets")),
		}, "action"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if err := rt.ready(ctx, "redteam_record_cleanup"); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var req struct {
				ID     *int64  `json:"id"`
				Action *string `json:"action"`
				Target *string `json:"target"`
				Status *string `json:"status"`
				Note   *string `json:"note"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("invalid arguments: " + err.Error()), nil
			}
			if _, err := rt.editablePlan(rt.taskID); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if req.ID != nil && *req.ID > 0 {
				cur, err := rt.store.GetRedTeamCleanupItem(rt.taskID, *req.ID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if cur == nil {
					return actool.Errorf("cleanup item not found"), nil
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
				cur.Action, cur.Target, cur.Note = strings.TrimSpace(cur.Action), strings.TrimSpace(cur.Target), strings.TrimSpace(cur.Note)
				if err := redteam.ValidateCleanup(cur.Action, cur.Target, cur.Status, cur.Note); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if err := rt.store.UpdateRedTeamCleanupItem(cur); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				out, _ := rt.store.GetRedTeamCleanupItem(rt.taskID, cur.ID)
				return jsonResult(map[string]any{"ok": true, "cleanup": out})
			}
			action, target, status, note := "", "", "pending", ""
			if req.Action != nil {
				action = strings.TrimSpace(*req.Action)
			}
			if req.Target != nil {
				target = strings.TrimSpace(*req.Target)
			}
			if req.Status != nil && strings.TrimSpace(*req.Status) != "" {
				status = strings.ToLower(strings.TrimSpace(*req.Status))
			}
			if req.Note != nil {
				note = strings.TrimSpace(*req.Note)
			}
			if err := redteam.ValidateCleanup(action, target, status, note); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out, err := rt.store.AddRedTeamCleanupItem(&db.RedTeamCleanupItem{
				TaskID: rt.taskID, Action: action, Target: target, Status: status, Note: note,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"ok": true, "cleanup": out})
		})
}
