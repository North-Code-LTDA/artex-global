package server

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func p7CreateRedTeamTask(t *testing.T, fx *p5APIFixture, name string) (string, int64) {
	t.Helper()
	task, err := fx.m.CreateTaskWithOptions(name, "authorized redteam objective", db.TaskCreateOptions{EngagementMode: db.EngagementModeRedteam})
	if err != nil {
		t.Fatalf("create redteam task: %v", err)
	}
	id, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = fx.m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	return task.ID, id
}

func TestP7RedTeamPlanATTACKGraphCleanupBudgetReport(t *testing.T) {
	fx := newP5APIFixture(t, true)
	defer fx.close()
	taskID, _ := p7CreateRedTeamTask(t, fx, "P7 redteam engagement")
	_, otherTID := p7CreateRedTeamTask(t, fx, "P7 second redteam")

	// Non-redteam task is rejected.
	if rec := fx.do("GET", fmt.Sprintf("/api/tasks/%d/redteam", fx.taskID), nil); rec.Code != 400 {
		t.Fatalf("bounty task redteam status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Catalog and default plan.
	if rec := fx.do("GET", "/api/redteam/attack-catalog", nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), "T1078") || !strings.Contains(rec.Body.String(), "initial_access") {
		t.Fatalf("attack catalog=%d %s", rec.Code, rec.Body.String())
	}
	rec := fx.do("GET", fmt.Sprintf("/api/tasks/%s/redteam", taskID), nil)
	if rec.Code != 200 {
		t.Fatalf("get redteam plan=%d %s", rec.Code, rec.Body.String())
	}
	var view struct {
		Plan  db.RedTeamPlan `json:"plan"`
		Usage struct {
			Actions int `json:"actions"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if view.Plan.Phase != "recon" || view.Plan.Status != "active" || view.Plan.Budget.MaxActions != 500 || view.Usage.Actions != 0 {
		t.Fatalf("default plan wrong: %+v", view)
	}
	// Phase/RoE/OPSEC/budget update.
	ws := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	we := time.Now().UTC().Add(8 * time.Hour).Format(time.RFC3339)
	rec = fx.do("PUT", fmt.Sprintf("/api/tasks/%s/redteam", taskID), map[string]any{
		"phase": "initial_access", "status": "active", "deconfliction": "team-alpha/eng-01",
		"objectives": []string{"Obtain authorized initial access"},
		"roe": map[string]any{
			"no_touch": []string{"10.0.0.0/8", "*.no-touch.example"}, "window_start": ws, "window_end": we,
			"timezone": "America/Sao_Paulo", "notes": "authorized scope only",
		},
		"opsec":  map[string]any{"level": "high", "evidence_redaction": true, "cleanup_required": true, "notes": "minimize noise"},
		"budget": map[string]any{"max_actions": 3, "max_techniques": 2, "max_findings": 5},
	})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"deconfliction":"team-alpha/eng-01"`) {
		t.Fatalf("save plan=%d %s", rec.Code, rec.Body.String())
	}
	// Partial PUT preserves omitted nested fields (no zeroing cleanup_required/no_touch/budget).
	rec = fx.do("PUT", fmt.Sprintf("/api/tasks/%s/redteam", taskID), map[string]any{
		"opsec": map[string]any{"level": "low"},
	})
	if rec.Code != 200 {
		t.Fatalf("partial opsec PUT=%d %s", rec.Code, rec.Body.String())
	}
	var partial struct {
		Plan db.RedTeamPlan `json:"plan"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &partial)
	if partial.Plan.OpSec.Level != "low" || !partial.Plan.OpSec.CleanupRequired || !partial.Plan.OpSec.EvidenceRedaction ||
		partial.Plan.Budget.MaxActions != 3 || partial.Plan.Budget.MaxTechniques != 2 || len(partial.Plan.RoE.NoTouch) != 2 || partial.Plan.Deconfliction != "team-alpha/eng-01" {
		t.Fatalf("partial PUT zeroed plan fields: %+v", partial.Plan)
	}
	// Duplicate deconfliction across active redteam plans => 409.
	if rec := fx.do("PUT", fmt.Sprintf("/api/tasks/%d/redteam", otherTID), map[string]any{"deconfliction": "TEAM-ALPHA/ENG-01"}); rec.Code != 409 {
		t.Fatalf("duplicate deconfliction=%d %s", rec.Code, rec.Body.String())
	}
	// Backward phase transition rejected.
	if rec := fx.do("PUT", fmt.Sprintf("/api/tasks/%s/redteam", taskID), map[string]any{"phase": "recon"}); rec.Code != 400 {
		t.Fatalf("backward phase=%d %s", rec.Code, rec.Body.String())
	}
	// ATT&CK techniques: known mapping, no-touch reject, phase/tactic mismatch, budget.
	rec = fx.do("POST", fmt.Sprintf("/api/tasks/%s/redteam/techniques", taskID), map[string]any{
		"technique_id": "T1078", "target": "https://app.example/login", "notes": "valid test account", "status": "executed",
	})
	if rec.Code != 201 || !strings.Contains(rec.Body.String(), `"tactic":"initial_access"`) {
		t.Fatalf("add technique=%d %s", rec.Code, rec.Body.String())
	}
	var tech1 struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &tech1)
	if rec := fx.do("POST", fmt.Sprintf("/api/tasks/%s/redteam/techniques", taskID), map[string]any{
		"technique_id": "T1078", "target": "10.1.2.3",
	}); rec.Code != 400 || !strings.Contains(strings.ToLower(rec.Body.String()), "no-touch") {
		t.Fatalf("no-touch technique=%d %s", rec.Code, rec.Body.String())
	}
	if rec := fx.do("POST", fmt.Sprintf("/api/tasks/%s/redteam/techniques", taskID), map[string]any{"technique_id": "T1190", "tactic": "initial_access", "phase": "objective"}); rec.Code != 400 {
		t.Fatalf("tactic/phase mismatch=%d %s", rec.Code, rec.Body.String())
	}
	if rec := fx.do("POST", fmt.Sprintf("/api/tasks/%s/redteam/techniques", taskID), map[string]any{"technique_id": "T1021", "target": "jump.example"}); rec.Code != 201 {
		t.Fatalf("second technique=%d %s", rec.Code, rec.Body.String())
	}
	if rec := fx.do("POST", fmt.Sprintf("/api/tasks/%s/redteam/techniques", taskID), map[string]any{"technique_id": "T1595"}); rec.Code != 409 || !strings.Contains(strings.ToLower(rec.Body.String()), "budget") {
		t.Fatalf("technique budget=%d %s", rec.Code, rec.Body.String())
	}
	if rec := fx.do("PATCH", fmt.Sprintf("/api/tasks/%s/redteam/techniques/%d", taskID, tech1.ID), map[string]any{"status": "detected", "notes": "detected by blue team"}); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"status":"detected"`) {
		t.Fatalf("patch technique=%d %s", rec.Code, rec.Body.String())
	}
	// Explicitly disabling cleanup_required after operations is rejected.
	if rec := fx.do("PUT", fmt.Sprintf("/api/tasks/%s/redteam", taskID), map[string]any{"opsec": map[string]any{"cleanup_required": false}}); rec.Code != 409 || !strings.Contains(strings.ToLower(rec.Body.String()), "cleanup") {
		t.Fatalf("disable cleanup_required after ops=%d %s", rec.Code, rec.Body.String())
	}
	// Adding no-touch rule matching an already recorded technique target is rejected.
	if rec := fx.do("PUT", fmt.Sprintf("/api/tasks/%s/redteam", taskID), map[string]any{"roe": map[string]any{"no_touch": []string{"app.example"}}}); rec.Code != 409 || !strings.Contains(strings.ToLower(rec.Body.String()), "no_touch") {
		t.Fatalf("no_touch applied over existing technique=%d %s", rec.Code, rec.Body.String())
	}
	// Graph: credential -> pivot -> loot, raw secret/sensitive attributes rejected, parent cycle rejected.
	rec = fx.do("POST", fmt.Sprintf("/api/tasks/%s/redteam/graph", taskID), map[string]any{
		"kind": "credential", "label": "test account", "confidence": "high", "secret_ref": "vault://eng/cred1", "attributes": map[string]any{"role": "tester"},
	})
	if rec.Code != 201 {
		t.Fatalf("add credential=%d %s", rec.Code, rec.Body.String())
	}
	var cred struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &cred)
	if rec := fx.do("POST", fmt.Sprintf("/api/tasks/%s/redteam/graph", taskID), map[string]any{
		"kind": "credential", "label": "bad", "secret_ref": "",
	}); rec.Code != 400 {
		t.Fatalf("credential without secret_ref=%d %s", rec.Code, rec.Body.String())
	}
	if rec := fx.do("POST", fmt.Sprintf("/api/tasks/%s/redteam/graph", taskID), map[string]any{
		"kind": "loot", "label": "raw", "secret_ref": "vault://x", "attributes": map[string]any{"password": "hunter2"},
	}); rec.Code != 400 || !strings.Contains(strings.ToLower(rec.Body.String()), "not allowed") {
		t.Fatalf("raw secret attr=%d %s", rec.Code, rec.Body.String())
	}
	for _, badNode := range []map[string]any{
		{"kind": "credential", "label": "rawref", "secret_ref": "hunter2"},
		{"kind": "credential", "label": "jwtref", "secret_ref": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturevalue"},
		{"kind": "loot", "label": "authattr", "secret_ref": "vault://x", "attributes": map[string]any{"auth": "hunter2"}},
		{"kind": "loot", "label": "nested", "secret_ref": "vault://x", "attributes": map[string]any{"cfg": map[string]any{"password": "hunter2"}}},
		{"kind": "loot", "label": "passattr", "secret_ref": "vault://x", "attributes": map[string]any{"pass": "hunter2"}},
	} {
		if rec := fx.do("POST", fmt.Sprintf("/api/tasks/%s/redteam/graph", taskID), badNode); rec.Code != 400 {
			t.Fatalf("bad graph node accepted %v: %d %s", badNode, rec.Code, rec.Body.String())
		}
	}
	rec = fx.do("POST", fmt.Sprintf("/api/tasks/%s/redteam/graph", taskID), map[string]any{
		"kind": "pivot", "label": "jump host", "parent_id": cred.ID, "confidence": "medium",
	})
	if rec.Code != 201 {
		t.Fatalf("add pivot=%d %s", rec.Code, rec.Body.String())
	}
	var pivot struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &pivot)
	if rec := fx.do("PATCH", fmt.Sprintf("/api/tasks/%s/redteam/graph/%d", taskID, cred.ID), map[string]any{"parent_id": pivot.ID}); rec.Code != 400 || !strings.Contains(strings.ToLower(rec.Body.String()), "cycle") {
		t.Fatalf("graph cycle=%d %s", rec.Code, rec.Body.String())
	}
	rec = fx.do("POST", fmt.Sprintf("/api/tasks/%s/redteam/graph", taskID), map[string]any{
		"kind": "loot", "label": "proof screenshot", "parent_id": pivot.ID, "confidence": "high", "secret_ref": "vault://eng/loot1",
	})
	if rec.Code != 201 {
		t.Fatalf("add loot=%d %s", rec.Code, rec.Body.String())
	}
	// API token scopes: read can GET plan/catalog, denied mutations; redteam:write can mutate.
	_, readTok := p6CreateToken(t, fx, []string{"read"}, 3600)
	if rec := p6DoToken(fx, "GET", fmt.Sprintf("/api/tasks/%s/redteam", taskID), readTok, nil); rec.Code != 200 {
		t.Fatalf("read token redteam GET=%d %s", rec.Code, rec.Body.String())
	}
	if rec := p6DoToken(fx, "GET", "/api/redteam/attack-catalog", readTok, nil); rec.Code != 200 {
		t.Fatalf("read token catalog=%d", rec.Code)
	}
	if rec := p6DoToken(fx, "POST", fmt.Sprintf("/api/tasks/%s/redteam/cleanup", taskID), readTok, map[string]any{"action": "x"}); rec.Code != 403 {
		t.Fatalf("read token redteam mutation=%d want 403", rec.Code)
	}
	_, rtWrite := p6CreateToken(t, fx, []string{"redteam:write"}, 3600)
	tokRec := p6DoToken(fx, "POST", fmt.Sprintf("/api/tasks/%s/redteam/cleanup", taskID), rtWrite, map[string]any{"action": "rotate test credential", "target": "app.example"})
	if tokRec.Code != 201 {
		t.Fatalf("redteam:write cleanup POST=%d %s", tokRec.Code, tokRec.Body.String())
	}
	var extraCleanup struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(tokRec.Body.Bytes(), &extraCleanup)
	if rec := p6DoToken(fx, "DELETE", fmt.Sprintf("/api/tasks/%s/redteam/cleanup/%d", taskID, extraCleanup.ID), rtWrite, nil); rec.Code != 200 {
		t.Fatalf("redteam:write cleanup DELETE=%d %s", rec.Code, rec.Body.String())
	}
	// Cleanup gate for completion.
	rec = fx.do("POST", fmt.Sprintf("/api/tasks/%s/redteam/cleanup", taskID), map[string]any{
		"action": "remove test upload", "target": "app.example", "note": "awaiting verification",
	})
	if rec.Code != 201 {
		t.Fatalf("add cleanup=%d %s", rec.Code, rec.Body.String())
	}
	var cleanup struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &cleanup)
	if rec := fx.do("PUT", fmt.Sprintf("/api/tasks/%s/redteam", taskID), map[string]any{"phase": "objective", "status": "completed", "opsec": map[string]any{"level": "high"}}); rec.Code != 409 || !strings.Contains(strings.ToLower(rec.Body.String()), "cleanup") {
		t.Fatalf("completion with pending cleanup/partial opsec=%d %s", rec.Code, rec.Body.String())
	}
	if rec := fx.do("PATCH", fmt.Sprintf("/api/tasks/%s/redteam/cleanup/%d", taskID, cleanup.ID), map[string]any{"status": "verified"}); rec.Code != 200 {
		t.Fatalf("verify cleanup=%d %s", rec.Code, rec.Body.String())
	}
	if rec := fx.do("PUT", fmt.Sprintf("/api/tasks/%s/redteam", taskID), map[string]any{"budget": map[string]any{"max_actions": 3, "max_techniques": 1, "max_findings": 5}}); rec.Code != 409 || !strings.Contains(strings.ToLower(rec.Body.String()), "budget") {
		t.Fatalf("budget reduction below usage=%d %s", rec.Code, rec.Body.String())
	}
	rec = fx.do("PUT", fmt.Sprintf("/api/tasks/%s/redteam", taskID), map[string]any{"phase": "objective", "status": "completed"})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"status":"completed"`) {
		t.Fatalf("complete engagement=%d %s", rec.Code, rec.Body.String())
	}
	// Completed engagement is immutable (no cleanup/technique/graph/plan mutation bypass).
	for _, req := range []struct {
		method string
		path   string
		body   any
	}{
		{"PUT", fmt.Sprintf("/api/tasks/%s/redteam", taskID), map[string]any{"status": "active"}},
		{"PATCH", fmt.Sprintf("/api/tasks/%s/redteam/techniques/%d", taskID, tech1.ID), map[string]any{"status": "failed"}},
		{"POST", fmt.Sprintf("/api/tasks/%s/redteam/techniques", taskID), map[string]any{"technique_id": "T1595"}},
		{"PATCH", fmt.Sprintf("/api/tasks/%s/redteam/cleanup/%d", taskID, cleanup.ID), map[string]any{"status": "pending"}},
		{"DELETE", fmt.Sprintf("/api/tasks/%s/redteam/cleanup/%d", taskID, cleanup.ID), nil},
		{"POST", fmt.Sprintf("/api/tasks/%s/redteam/cleanup", taskID), map[string]any{"action": "late cleanup"}},
		{"DELETE", fmt.Sprintf("/api/tasks/%s/redteam/graph/%d", taskID, cred.ID), nil},
	} {
		if rec := fx.do(req.method, req.path, req.body); rec.Code != 409 {
			t.Fatalf("post-completion mutation %s %s=%d %s, want 409", req.method, req.path, rec.Code, rec.Body.String())
		}
	}
	// POST technique on another completed plan with ample budget is rejected for immutability (not budget).
	if rec := fx.do("PUT", fmt.Sprintf("/api/tasks/%d/redteam", otherTID), map[string]any{"phase": "objective", "status": "completed"}); rec.Code != 200 {
		t.Fatalf("complete other engagement=%d %s", rec.Code, rec.Body.String())
	}
	if rec := fx.do("POST", fmt.Sprintf("/api/tasks/%d/redteam/techniques", otherTID), map[string]any{"technique_id": "T1595"}); rec.Code != 409 || !strings.Contains(strings.ToLower(rec.Body.String()), "immutable") {
		t.Fatalf("completed plan POST technique=%d %s, want 409 immutable", rec.Code, rec.Body.String())
	}
	// CIDR target overlapping the no-touch rule is rejected on another active plan.
	thirdID, thirdTID := p7CreateRedTeamTask(t, fx, "P7 cidr no-touch")
	_ = thirdID
	if rec := fx.do("PUT", fmt.Sprintf("/api/tasks/%d/redteam", thirdTID), map[string]any{"roe": map[string]any{"no_touch": []string{"10.1.0.0/16"}}}); rec.Code != 200 {
		t.Fatalf("save CIDR no_touch=%d %s", rec.Code, rec.Body.String())
	}
	if rec := fx.do("POST", fmt.Sprintf("/api/tasks/%d/redteam/techniques", thirdTID), map[string]any{"technique_id": "T1078", "target": "10.0.0.0/8"}); rec.Code != 400 || !strings.Contains(strings.ToLower(rec.Body.String()), "no-touch") {
		t.Fatalf("CIDR target covering no-touch=%d %s", rec.Code, rec.Body.String())
	}
	// Report Markdown and JSON summary.
	rec = fx.do("GET", fmt.Sprintf("/api/tasks/%s/redteam/report?format=md", taskID), nil)
	if rec.Code != 200 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/markdown") {
		t.Fatalf("report md=%d headers=%v", rec.Code, rec.Header())
	}
	for _, want := range []string{"# Relatório Red Team", "team-alpha/eng-01", "T1078", "vault://eng/cred1", "remove test upload", "10.0.0.0/8"} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Fatalf("report missing %q:\n%s", want, rec.Body.String())
		}
	}
	rec = fx.do("GET", fmt.Sprintf("/api/tasks/%s/redteam/report?format=json", taskID), nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"cleanup_ready_for_completion":true`) {
		t.Fatalf("report json=%d %s", rec.Code, rec.Body.String())
	}

}
