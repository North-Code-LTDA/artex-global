package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/db"
)

type mcpRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type mcpTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Scope       string         `json:"-"`
}

var mcpTools = []mcpTool{
	{Name: "list_programs", Description: "List bounty programs (limit/page).", Scope: "read",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{"limit": map[string]any{"type": "integer"}}}},
	{Name: "get_program", Description: "Get a program by id.", Scope: "read",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{"program_id": map[string]any{"type": "integer"}}, "required": []string{"program_id"}}},
	{Name: "list_campaigns", Description: "List campaigns, optionally filtered by program_id.", Scope: "read",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{"program_id": map[string]any{"type": "integer"}, "limit": map[string]any{"type": "integer"}}}},
	{Name: "get_campaign", Description: "Get a campaign by id.", Scope: "read",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{"campaign_id": map[string]any{"type": "integer"}}, "required": []string{"campaign_id"}}},
	{Name: "list_tasks", Description: "List tasks, optionally filtered by campaign_id.", Scope: "read",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{"campaign_id": map[string]any{"type": "integer"}}}},
	{Name: "get_task", Description: "Get a task by id.", Scope: "read",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{"task_id": map[string]any{"type": "integer"}}, "required": []string{"task_id"}}},
	{Name: "list_findings", Description: "List findings, optionally filtered by campaign_id.", Scope: "read",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{"campaign_id": map[string]any{"type": "integer"}, "limit": map[string]any{"type": "integer"}}}},
	{Name: "get_finding", Description: "Get finding metadata by id.", Scope: "read",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{"finding_id": map[string]any{"type": "integer"}}, "required": []string{"finding_id"}}},
	{Name: "set_finding_status", Description: "Triage a finding status (pending/in_progress/confirmed/resolved/fixed/false_positive/ignored/duplicate/risk_accepted).", Scope: "findings:write",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{"finding_id": map[string]any{"type": "integer"}, "status": map[string]any{"type": "string"}}, "required": []string{"finding_id", "status"}}},
	{Name: "get_campaign_export", Description: "Build the P2 campaign export bundle (JSON + Markdown, redacted metadata).", Scope: "evidence:read",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{"campaign_id": map[string]any{"type": "integer"}}, "required": []string{"campaign_id"}}},
	{Name: "get_config_bundle", Description: "Export prompts/report templates/skills as config-as-code JSON.", Scope: "config:read",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}}},
	{Name: "list_eval_suites", Description: "List built-in local evaluation suites.", Scope: "eval:read",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}}},
}

func mcpToolByName(name string) *mcpTool {
	for i := range mcpTools {
		if mcpTools[i].Name == name {
			return &mcpTools[i]
		}
	}
	return nil
}

func mcpWriteJSONRPC(w http.ResponseWriter, id json.RawMessage, result any) {
	if len(id) == 0 {
		id = []byte("null")
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(200)
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": json.RawMessage(id), "result": result})
}

func mcpWriteRPCError(w http.ResponseWriter, id json.RawMessage, code int, msg string) {
	if len(id) == 0 {
		id = []byte("null")
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(200)
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": json.RawMessage(id), "error": map[string]any{"code": code, "message": msg}})
}

func mcpToolText(text string, isError bool) map[string]any {
	return map[string]any{"content": []map[string]any{{"type": "text", "text": text}}, "isError": isError}
}

func (s *Server) mcpServer(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeErr(w, 400, "failed to read request")
		return
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		writeErr(w, 400, "empty JSON-RPC request")
		return
	}
	var req mcpRPCRequest
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(&req); err != nil || req.JSONRPC != "2.0" || strings.TrimSpace(req.Method) == "" {
		mcpWriteRPCError(w, req.ID, -32600, "invalid JSON-RPC 2.0 request")
		return
	}
	// Notifications (no id) must not receive a JSON-RPC result body.
	if len(bytes.TrimSpace(req.ID)) == 0 && strings.HasPrefix(req.Method, "notifications/") {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	switch req.Method {
	case "initialize":
		mcpWriteJSONRPC(w, req.ID, map[string]any{
			"protocolVersion": "2024-11-05",
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "artex", "version": BuildVersion},
		})
		return
	case "ping":
		mcpWriteJSONRPC(w, req.ID, map[string]any{})
		return
	case "tools/list":
		list := make([]map[string]any, 0, len(mcpTools))
		for _, t := range mcpTools {
			list = append(list, map[string]any{"name": t.Name, "description": t.Description, "inputSchema": t.InputSchema})
		}
		mcpWriteJSONRPC(w, req.ID, map[string]any{"tools": list})
		return
	case "tools/call":
		principal := apiTokenFromContext(r.Context())
		var params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.Name) == "" {
			mcpWriteRPCError(w, req.ID, -32602, "invalid params")
			return
		}
		tool := mcpToolByName(params.Name)
		if tool == nil {
			mcpWriteRPCError(w, req.ID, -32602, "unknown tool")
			return
		}
		if principal != nil && !tokenHasScope(principal, tool.Scope) {
			_ = pg.AuditAPIToken(r.Context(), &principal.ID, "mcp_denied", r.Method, r.URL.Path, http.StatusForbidden, "tool="+tool.Name+" scope="+tool.Scope)
			mcpWriteJSONRPC(w, req.ID, mcpToolText("API token lacks required scope: "+tool.Scope, true))
			return
		}
		text, terr := s.executeMCPTool(r.Context(), pg, tool.Name, params.Arguments)
		if terr != nil {
			mcpWriteJSONRPC(w, req.ID, mcpToolText(terr.Error(), true))
			return
		}
		mcpWriteJSONRPC(w, req.ID, mcpToolText(text, false))
		return
	default:
		mcpWriteRPCError(w, req.ID, -32601, "method not found")
		return
	}
}

func mcpIntArg(args map[string]any, key string) int64 {
	if args == nil {
		return 0
	}
	switch v := args[key].(type) {
	case float64:
		return int64(v)
	case int64:
		return v
	case json.Number:
		n, _ := v.Int64()
		return n
	}
	return 0
}

func mcpStringArg(args map[string]any, key string) string {
	if args == nil {
		return ""
	}
	v, _ := args[key].(string)
	return strings.TrimSpace(v)
}

func (s *Server) executeMCPTool(ctx context.Context, pg *db.DB, name string, args map[string]any) (string, error) {
	toJSON := func(v any) (string, error) {
		raw, err := json.Marshal(v)
		if err != nil {
			return "", err
		}
		return string(raw), nil
	}
	switch name {
	case "list_programs":
		limit := int(mcpIntArg(args, "limit"))
		if limit <= 0 || limit > 100 {
			limit = 50
		}
		items, total, err := pg.ListPrograms(db.ProgramListFilter{Limit: limit})
		if err != nil {
			return "", err
		}
		return toJSON(map[string]any{"programs": items, "total": total})
	case "get_program":
		id := mcpIntArg(args, "program_id")
		if id <= 0 {
			return "", errors.New("program_id is required")
		}
		p, err := pg.GetProgram(id)
		if err != nil {
			return "", err
		}
		if p == nil {
			return "", errors.New("program not found")
		}
		return toJSON(p)
	case "list_campaigns":
		limit := int(mcpIntArg(args, "limit"))
		if limit <= 0 || limit > 100 {
			limit = 50
		}
		pid := mcpIntArg(args, "program_id")
		var pidPtr *int64
		if pid > 0 {
			pidPtr = &pid
		}
		items, total, err := pg.ListCampaigns(db.CampaignListFilter{ProgramID: pidPtr, Limit: limit})
		if err != nil {
			return "", err
		}
		return toJSON(map[string]any{"campaigns": items, "total": total})
	case "get_campaign":
		id := mcpIntArg(args, "campaign_id")
		if id <= 0 {
			return "", errors.New("campaign_id is required")
		}
		c, err := pg.GetCampaign(id)
		if err != nil {
			return "", err
		}
		if c == nil {
			return "", errors.New("campaign not found")
		}
		return toJSON(c)
	case "list_tasks":
		cid := mcpIntArg(args, "campaign_id")
		var items any
		var err error
		if cid > 0 {
			items, err = pg.ListTasksByCampaign(cid)
		} else {
			items, err = pg.ListTasks()
		}
		if err != nil {
			return "", err
		}
		return toJSON(map[string]any{"tasks": items})
	case "get_task":
		id := mcpIntArg(args, "task_id")
		if id <= 0 {
			return "", errors.New("task_id is required")
		}
		t, err := pg.GetTask(id)
		if err != nil {
			return "", err
		}
		if t == nil {
			return "", errors.New("task not found")
		}
		return toJSON(t)
	case "list_findings":
		cid := mcpIntArg(args, "campaign_id")
		limit := int(mcpIntArg(args, "limit"))
		if limit <= 0 || limit > 200 {
			limit = 100
		}
		var rows *sqlRows
		var err error
		if cid > 0 {
			rows, err = pg.QueryContext(ctx, `SELECT id, COALESCE(task_id,0), COALESCE(name,''), COALESCE(vulnclass,''), COALESCE(severity,''), COALESCE(status,''), COALESCE(verification_status,'unverified'), COALESCE(campaign_id,0), COALESCE(program_id,0)
FROM findings WHERE campaign_id=$1 ORDER BY id DESC LIMIT $2`, cid, limit)
		} else {
			rows, err = pg.QueryContext(ctx, `SELECT id, COALESCE(task_id,0), COALESCE(name,''), COALESCE(vulnclass,''), COALESCE(severity,''), COALESCE(status,''), COALESCE(verification_status,'unverified'), COALESCE(campaign_id,0), COALESCE(program_id,0)
FROM findings ORDER BY id DESC LIMIT $1`, limit)
		}
		if err != nil {
			return "", err
		}
		defer rows.Close()
		out := []map[string]any{}
		for rows.Next() {
			var id, taskID, campaignID, programID int64
			var fname, vclass, sev, status, vstatus string
			if err := rows.Scan(&id, &taskID, &fname, &vclass, &sev, &status, &vstatus, &campaignID, &programID); err != nil {
				return "", err
			}
			out = append(out, map[string]any{"id": id, "task_id": taskID, "name": fname, "vulnclass": vclass,
				"severity": sev, "status": status, "verification_status": vstatus, "campaign_id": campaignID, "program_id": programID})
		}
		return toJSON(map[string]any{"findings": out})
	case "get_finding":
		id := mcpIntArg(args, "finding_id")
		if id <= 0 {
			return "", errors.New("finding_id is required")
		}
		f, err := pg.GetFinding(id)
		if err != nil {
			return "", err
		}
		if f == nil {
			return "", errors.New("finding not found")
		}
		summary := f.Summary
		if len(summary) > 1000 {
			summary = summary[:1000]
		}
		return toJSON(map[string]any{"id": f.ID, "task_id": f.TaskID, "name": f.Name, "vulnclass": f.VulnClass,
			"severity": f.Severity, "status": f.Status, "verification_status": f.VerificationStatus,
			"summary": summary, "program_id": f.ProgramID, "campaign_id": f.CampaignID,
			"fingerprint": f.Fingerprint, "endpoint": f.FPEndpoint})
	case "set_finding_status":
		id := mcpIntArg(args, "finding_id")
		status := mcpStringArg(args, "status")
		if id <= 0 || !validFindingTriageStatus(status) {
			return "", errors.New("valid finding_id and status are required")
		}
		f, err := pg.GetFinding(id)
		if err != nil {
			return "", err
		}
		if f == nil {
			return "", errors.New("finding not found")
		}
		if _, found, _, err := pg.SetFindingStatusWithNotify(ctx, id, status); err != nil {
			return "", err
		} else if !found {
			return "", errors.New("finding not found")
		}
		return toJSON(map[string]any{"ok": true, "finding_id": id, "status": status})
	case "get_campaign_export":
		id := mcpIntArg(args, "campaign_id")
		if id <= 0 {
			return "", errors.New("campaign_id is required")
		}
		if !s.campaignEnabled() {
			return "", errors.New("campaign feature is disabled")
		}
		b, code, err := s.buildCampaignExport(ctx, pg, id)
		if err != nil {
			return "", errors.New("export failed: " + http.StatusText(code) + ": " + err.Error())
		}
		return toJSON(map[string]any{"filename": b.BaseName + ".json", "json": json.RawMessage(b.JSON), "base_name": b.BaseName})
	case "get_config_bundle":
		b, err := s.exportConfigBundle(ctx, pg)
		if err != nil {
			return "", err
		}
		return toJSON(b)
	case "list_eval_suites":
		return toJSON(map[string]any{"suites": builtinEvalSuites})
	default:
		return "", errors.New("unknown tool")
	}
}

func validFindingTriageStatus(s string) bool {
	switch s {
	case db.FindingPending, db.FindingInProgress, db.FindingConfirmed, db.FindingResolved,
		db.FindingFixed, db.FindingFalsePositive, db.FindingIgnored, db.FindingDuplicate, db.FindingRiskAccepted:
		return true
	}
	return false
}
