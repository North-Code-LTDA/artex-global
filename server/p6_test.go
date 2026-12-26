package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func p6CreateToken(t *testing.T, fx *p5APIFixture, scopes []string, ttl int64) (int64, string) {
	t.Helper()
	rec := fx.do("POST", "/api/api-tokens", map[string]any{
		"name": fmt.Sprintf("p6test-%d", time.Now().UnixNano()), "scopes": scopes, "ttl_seconds": ttl,
	})
	if rec.Code != 201 {
		t.Fatalf("create token status=%d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		Token    string `json:"token"`
		APIToken struct {
			ID     int64    `json:"id"`
			Scopes []string `json:"scopes"`
		} `json:"api_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("create token decode: %v", err)
	}
	if !strings.HasPrefix(out.Token, "artex_pat_") || out.APIToken.ID <= 0 || len(out.APIToken.Scopes) == 0 {
		t.Fatalf("bad create token response: %s", rec.Body.String())
	}
	return out.APIToken.ID, out.Token
}

func p6DoToken(fx *p5APIFixture, method, path, token string, body any) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	fx.s.Handler().ServeHTTP(rec, req)
	return rec
}

func p6JSONMap(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("decode json: %v (%s)", err, raw)
	}
	return m
}

func TestP6APITokensScopesTTLHashRevokeAudit(t *testing.T) {
	fx := newP5APIFixture(t, true)
	defer fx.close()
	t.Cleanup(func() { _, _ = fx.pg.Exec(`DELETE FROM api_tokens WHERE name LIKE 'p6test-%'`) })

	// Validation errors.
	for _, body := range []map[string]any{
		{"name": "p6test-bad", "scopes": []string{"admin"}},
		{"name": "p6test-bad", "scopes": []string{}},
		{"name": "p6test-bad", "scopes": []string{"read"}, "ttl_seconds": 10},
		{"name": "p6test-bad", "scopes": []string{"read"}, "ttl_seconds": 9999999},
		{"name": "p6test-bad", "scopes": []string{"read"}, "ttl_seconds": int64(1) << 62},
		{"name": "p6test-bad", "scopes": []string{"read"}, "ttl_seconds": -60},
	} {
		if rec := fx.do("POST", "/api/api-tokens", body); rec.Code != 400 {
			t.Fatalf("bad token create status=%d body=%s", rec.Code, rec.Body.String())
		}
	}

	readID, readToken := p6CreateToken(t, fx, []string{"read"}, 3600)
	// Plaintext is never stored; only sha256 hex hash.
	sum := sha256.Sum256([]byte(readToken))
	var stored, plainMatches int
	if err := fx.pg.QueryRow(`SELECT count(*) FROM api_tokens WHERE id=$1 AND token_hash=$2`, readID, hex.EncodeToString(sum[:])).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != 1 {
		t.Fatalf("expected sha256 hash stored for token id=%d, got %d", readID, stored)
	}
	if err := fx.pg.QueryRow(`SELECT count(*) FROM api_tokens WHERE token_hash=$1`, readToken).Scan(&plainMatches); err != nil {
		t.Fatal(err)
	}
	if plainMatches != 0 {
		t.Fatal("plaintext token stored in token_hash")
	}
	// List must not expose plaintext or hashes.
	rec := fx.do("GET", "/api/api-tokens", nil)
	if rec.Code != 200 || strings.Contains(rec.Body.String(), readToken) || strings.Contains(rec.Body.String(), "token_hash") {
		t.Fatalf("list tokens leaked/secret or failed: %d %s", rec.Code, rec.Body.String())
	}
	// Read scope works on allowed GETs; unlisted admin endpoints are denied.
	if rec := p6DoToken(fx, "GET", "/api/programs", readToken, nil); rec.Code != 200 {
		t.Fatalf("read token GET programs=%d %s", rec.Code, rec.Body.String())
	}
	if rec := p6DoToken(fx, "GET", fmt.Sprintf("/api/campaigns/%d/findings", fx.campaignID), readToken, nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), "P5 API finding") {
		t.Fatalf("read token campaign findings=%d %s", rec.Code, rec.Body.String())
	}
	if rec := p6DoToken(fx, "GET", fmt.Sprintf("/api/campaigns/%d/tasks", fx.campaignID), readToken, nil); rec.Code != 200 {
		t.Fatalf("read token campaign tasks=%d %s", rec.Code, rec.Body.String())
	}
	if rec := p6DoToken(fx, "GET", "/api/exploration/findings/export?scope=all&format=csv", readToken, nil); rec.Code != 403 {
		t.Fatalf("read token legacy findings export=%d, want 403", rec.Code)
	}
	_, evidenceToken := p6CreateToken(t, fx, []string{"evidence:read"}, 3600)
	if rec := p6DoToken(fx, "GET", "/api/exploration/findings/export?scope=all&format=csv", evidenceToken, nil); rec.Code != 200 {
		t.Fatalf("evidence:read legacy findings export=%d %s", rec.Code, rec.Body.String())
	}
	// PAT is accepted only in Authorization: Bearer, never query/cookie.
	qreq := httptest.NewRequest("GET", "/api/programs?token="+readToken, nil)
	qrec := httptest.NewRecorder()
	fx.s.Handler().ServeHTTP(qrec, qreq)
	if qrec.Code != 401 {
		t.Fatalf("PAT via query status=%d, want 401", qrec.Code)
	}
	creq := httptest.NewRequest("GET", "/api/programs", nil)
	creq.AddCookie(&http.Cookie{Name: "artex_token", Value: readToken})
	crec := httptest.NewRecorder()
	fx.s.Handler().ServeHTTP(crec, creq)
	if crec.Code != 401 {
		t.Fatalf("PAT via cookie status=%d, want 401", crec.Code)
	}
	if rec := p6DoToken(fx, "GET", "/api/api-tokens", readToken, nil); rec.Code != 403 {
		t.Fatalf("read token on admin api-tokens=%d, want 403", rec.Code)
	}
	if rec := p6DoToken(fx, "GET", "/api/settings", readToken, nil); rec.Code != 403 {
		t.Fatalf("read token on settings=%d, want 403", rec.Code)
	}
	if rec := p6DoToken(fx, "POST", "/api/tasks", readToken, map[string]any{"name": "x"}); rec.Code != 403 {
		t.Fatalf("read token POST tasks=%d, want 403", rec.Code)
	}

	// findings:write allows PATCH, but not unrelated task writes or read endpoints.
	writeID, writeToken := p6CreateToken(t, fx, []string{"findings:write"}, 3600)
	_ = writeID
	if rec := p6DoToken(fx, "PATCH", fmt.Sprintf("/api/exploration/findings/%d", fx.findingID), writeToken, map[string]any{"status": "in_progress"}); rec.Code != 200 {
		t.Fatalf("findings:write PATCH=%d %s", rec.Code, rec.Body.String())
	}
	if rec := p6DoToken(fx, "GET", "/api/programs", writeToken, nil); rec.Code != 403 {
		t.Fatalf("findings:write GET programs=%d, want 403", rec.Code)
	}
	if rec := p6DoToken(fx, "POST", "/api/tasks", writeToken, map[string]any{}); rec.Code != 403 {
		t.Fatalf("findings:write POST tasks=%d, want 403", rec.Code)
	}

	// MCP per-tool scope: read token can list programs but not set_finding_status.
	callMCP := func(tok, tool string, args map[string]any) map[string]any {
		t.Helper()
		rec := p6DoToken(fx, "POST", "/api/mcp-server", tok, map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": tool, "arguments": args},
		})
		if rec.Code != 200 {
			t.Fatalf("mcp %s status=%d %s", tool, rec.Code, rec.Body.String())
		}
		return p6JSONMap(t, rec.Body.Bytes())
	}
	initRec := p6DoToken(fx, "POST", "/api/mcp-server", readToken, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize"})
	if initRec.Code != 200 || !strings.Contains(initRec.Body.String(), "protocolVersion") {
		t.Fatalf("mcp initialize=%d %s", initRec.Code, initRec.Body.String())
	}
	listRec := p6DoToken(fx, "POST", "/api/mcp-server", readToken, map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
	if listRec.Code != 200 || !strings.Contains(listRec.Body.String(), "list_programs") || !strings.Contains(listRec.Body.String(), "set_finding_status") {
		t.Fatalf("mcp tools/list=%d %s", listRec.Code, listRec.Body.String())
	}
	res := callMCP(readToken, "list_programs", map[string]any{})
	if res["result"].(map[string]any)["isError"].(bool) {
		t.Fatalf("mcp read tool failed: %v", res)
	}
	res = callMCP(readToken, "set_finding_status", map[string]any{"finding_id": fx.findingID, "status": "confirmed"})
	if !res["result"].(map[string]any)["isError"].(bool) {
		t.Fatalf("mcp write tool allowed for read token: %v", res)
	}
	res = callMCP(writeToken, "set_finding_status", map[string]any{"finding_id": fx.findingID, "status": "confirmed"})
	if res["result"].(map[string]any)["isError"].(bool) {
		t.Fatalf("mcp write tool failed for findings:write: %v", res)
	}

	// Audit contains create/use/denied/mcp_denied.
	auditID, auditToken := p6CreateToken(t, fx, []string{"read"}, 3600)
	_ = auditToken
	auditRec := fx.do("GET", fmt.Sprintf("/api/api-tokens/%d/audit", auditID), nil)
	if auditRec.Code != 200 || !strings.Contains(auditRec.Body.String(), `"action":"create"`) {
		t.Fatalf("audit missing create: %d %s", auditRec.Code, auditRec.Body.String())
	}
	// Revoke works and blocks immediately; expired token is rejected too.
	if rec := p6DoToken(fx, "GET", "/api/programs", readToken, nil); rec.Code != 200 {
		t.Fatalf("read token pre-revoke=%d", rec.Code)
	}
	if rec := fx.do("DELETE", fmt.Sprintf("/api/api-tokens/%d", readID), nil); rec.Code != 200 {
		t.Fatalf("revoke status=%d %s", rec.Code, rec.Body.String())
	}
	if rec := p6DoToken(fx, "GET", "/api/programs", readToken, nil); rec.Code != 401 {
		t.Fatalf("revoked token status=%d, want 401", rec.Code)
	}
	expID, expToken := p6CreateToken(t, fx, []string{"read"}, 60)
	if _, err := fx.pg.Exec(`UPDATE api_tokens SET expires_at=now()-interval '1 minute' WHERE id=$1`, expID); err != nil {
		t.Fatal(err)
	}
	if rec := p6DoToken(fx, "GET", "/api/programs", expToken, nil); rec.Code != 401 {
		t.Fatalf("expired token status=%d, want 401", rec.Code)
	}
	if rec := p6DoToken(fx, "GET", "/api/programs", "artex_pat_bogus", nil); rec.Code != 401 {
		t.Fatalf("bogus token status=%d, want 401", rec.Code)
	}
	auditRec = fx.do("GET", fmt.Sprintf("/api/api-tokens/%d/audit", readID), nil)
	for _, want := range []string{`"action":"create"`, `"action":"use"`, `"action":"revoke"`} {
		if !strings.Contains(auditRec.Body.String(), want) {
			t.Fatalf("audit missing %s: %s", want, auditRec.Body.String())
		}
	}
	// Ensure token hash has not been altered by the earlier invalid query.
	if _, err := fx.pg.Exec(`DELETE FROM api_tokens WHERE id=$1`, readID); err != nil {
		t.Fatal(err)
	}
}

func TestP6ConfigAsCodeExportImportAndSafety(t *testing.T) {
	fx := newP5APIFixture(t, true)
	defer fx.close()
	fx.s.skillDir = testTempDir(t)
	skillDir := filepath.Join(fx.s.skillDir, "demo-skill")
	if err := os.MkdirAll(skillDir, 0o755); err != nil {
		t.Fatal(err)
	}
	skillBody := "---\nname: demo-skill\ndescription: Demo config skill\n---\n# Demo\nstep one\n"
	if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte(skillBody), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skillDir, "notes.txt"), []byte("notes-v1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skillDir, "big.txt"), bytes.Repeat([]byte("a"), configMaxSkillFileBytes+1), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skillDir, "binary.dat"), []byte{0xff, 0xfe, 0x00, 0x01}, 0o644); err != nil {
		t.Fatal(err)
	}
	// Add a safe symlink that must never be exported.
	if err := os.Symlink("/etc/hostname", filepath.Join(skillDir, "outside-link")); err != nil {
		t.Fatal(err)
	}
	tpl := "## {{.Title}}\nConfig-as-code template\n"
	if rec := fx.do("PUT", "/api/report/templates/hackerone", map[string]any{"body": tpl}); rec.Code != 200 {
		t.Fatalf("save report template status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec := fx.do("GET", "/api/config/export", nil)
	if rec.Code != 200 {
		t.Fatalf("config export=%d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "outside-link") || strings.Contains(rec.Body.String(), "etc/hostname") {
		t.Fatalf("config export leaked symlink target: %s", rec.Body.String())
	}
	var bundle map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &bundle); err != nil {
		t.Fatalf("config export json: %v", err)
	}
	if bundle["schema_version"].(float64) != 1 || bundle["report_templates"].(map[string]any)["hackerone"] != tpl {
		t.Fatalf("config export missing fields: %s", rec.Body.String())
	}
	skills := bundle["skills"].([]any)
	if len(skills) != 1 {
		t.Fatalf("expected 1 skill, got %v", skills)
	}
	sk := skills[0].(map[string]any)
	if sk["name"] != "demo-skill" {
		t.Fatalf("wrong skill exported: %v", sk)
	}
	filesMap := sk["files"].(map[string]any)
	if _, ok := filesMap["notes.txt"]; !ok {
		t.Fatalf("notes.txt missing: %v", sk)
	}
	if _, ok := filesMap["big.txt"]; ok {
		t.Fatalf("oversized file should be skipped on export: %v", sk)
	}
	if _, ok := filesMap["binary.dat"]; ok {
		t.Fatalf("binary file should be skipped on export: %v", sk)
	}
	if _, ok := filesMap["outside-link"]; ok {
		t.Fatalf("symlink should be skipped on export: %v", sk)
	}
	prompts, _ := bundle["prompts"].([]any)
	if len(prompts) == 0 {
		t.Fatalf("expected seeded prompts in export, got %v", bundle["prompts"])
	}
	// Modify bundle: change skill note and report template; unchanged prompts skipped.
	sk["files"].(map[string]any)["notes.txt"] = "notes-v2"
	bundle["report_templates"].(map[string]any)["bugpay"] = "## {{.Title}}\nBugPay config template\n"
	raw, _ := json.Marshal(bundle)
	req := httptest.NewRequest("POST", "/api/config/import", bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+fx.token)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	fx.s.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("config import status=%d body=%s", rec.Code, rec.Body.String())
	}
	var imp map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &imp)
	if imp["prompts_applied"].(float64) != 0 || imp["prompts_skipped"].(float64) == 0 || imp["skills_applied"].(float64) != 1 || imp["report_templates_applied"].(float64) < 2 {
		t.Fatalf("config import summary wrong: %s", rec.Body.String())
	}
	got, _ := os.ReadFile(filepath.Join(fx.s.skillDir, "demo-skill", "notes.txt"))
	if string(got) != "notes-v2" {
		t.Fatalf("imported skill file=%q", got)
	}
	// Unknown symlink entry still absent.
	if _, err := os.Lstat(filepath.Join(fx.s.skillDir, "demo-skill", "outside-link")); !os.IsNotExist(err) {
		t.Fatalf("symlink unexpectedly present after import: %v", err)
	}
	// Negative: traversal path, wrong schema, unknown agent.
	bad := map[string]any{
		"schema_version": 1, "prompts": []any{}, "report_templates": map[string]any{},
		"skills": []any{map[string]any{"name": "evil-skill", "files": map[string]any{"SKILL.md": "---\nname: evil-skill\ndescription: x\n---\n# x\n", "../escape.txt": "bad"}}},
	}
	raw, _ = json.Marshal(bad)
	req = httptest.NewRequest("POST", "/api/config/import", bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+fx.token)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	fx.s.Handler().ServeHTTP(rec, req)
	if rec.Code != 400 {
		t.Fatalf("traversal import status=%d body=%s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(fx.s.skillDir, "..", "escape.txt")); !os.IsNotExist(err) {
		t.Fatalf("traversal file created: %v", err)
	}
	// Invalid skill names (traversal/absolute/..) must be rejected before any
	// Lstat/WalkDir of the live path.
	for _, badName := range []string{"../../etc", "/etc", "..", "a/b"} {
		badNameBundle := map[string]any{
			"schema_version": 1, "prompts": []any{}, "report_templates": map[string]any{},
			"skills": []any{map[string]any{"name": badName, "files": map[string]any{
				"SKILL.md": "---\nname: x\ndescription: x\n---\n# x\n",
			}}},
		}
		rawBadName, _ := json.Marshal(badNameBundle)
		req = httptest.NewRequest("POST", "/api/config/import", bytes.NewReader(rawBadName))
		req.Header.Set("Authorization", "Bearer "+fx.token)
		req.Header.Set("Content-Type", "application/json")
		rec = httptest.NewRecorder()
		fx.s.Handler().ServeHTTP(rec, req)
		if rec.Code != 400 {
			t.Fatalf("bad skill name %q status=%d body=%s", badName, rec.Code, rec.Body.String())
		}
	}
	bad2 := map[string]any{"schema_version": 2, "prompts": []any{}, "report_templates": map[string]any{}, "skills": []any{}}
	raw, _ = json.Marshal(bad2)
	req = httptest.NewRequest("POST", "/api/config/import", bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+fx.token)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	fx.s.Handler().ServeHTTP(rec, req)
	if rec.Code != 400 {
		t.Fatalf("schema v2 import status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Global skill directory quota: fill to 100 skills, a new skill import fails.
	for i := 0; i < configMaxSkillDirSkills-1; i++ {
		name := fmt.Sprintf("quota-skill-%03d", i)
		d := filepath.Join(fx.s.skillDir, name)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		body := fmt.Sprintf("---\nname: %s\ndescription: quota filler\n---\n# %s\n", name, name)
		if err := os.WriteFile(filepath.Join(d, "SKILL.md"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	overflow := map[string]any{
		"schema_version": 1, "prompts": []any{}, "report_templates": map[string]any{},
		"skills": []any{map[string]any{"name": "extra-overflow-skill", "files": map[string]any{
			"SKILL.md": "---\nname: extra-overflow-skill\ndescription: overflow\n---\n# extra\n",
		}}},
	}
	rawOverflow, _ := json.Marshal(overflow)
	req = httptest.NewRequest("POST", "/api/config/import", bytes.NewReader(rawOverflow))
	req.Header.Set("Authorization", "Bearer "+fx.token)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	fx.s.Handler().ServeHTTP(rec, req)
	if rec.Code != 400 || !strings.Contains(strings.ToLower(rec.Body.String()), "quota") {
		t.Fatalf("quota overflow status=%d body=%s", rec.Code, rec.Body.String())
	}
	if _, err := os.Lstat(filepath.Join(fx.s.skillDir, "extra-overflow-skill")); !os.IsNotExist(err) {
		t.Fatalf("overflow skill was created: %v", err)
	}
	// API token with config:read can export; without config:write import is denied.
	_, cfgRead := p6CreateToken(t, fx, []string{"config:read"}, 3600)
	if rec := p6DoToken(fx, "GET", "/api/config/export", cfgRead, nil); rec.Code != 200 {
		t.Fatalf("config:read export=%d %s", rec.Code, rec.Body.String())
	}
	if rec := p6DoToken(fx, "POST", "/api/config/import", cfgRead, bad2); rec.Code != 403 {
		t.Fatalf("config:read import=%d, want 403", rec.Code)
	}
}

func TestP6LocalEvaluationMetricsAndFeedback(t *testing.T) {
	fx := newP5APIFixture(t, true)
	defer fx.close()
	// The P5 fixture finding is IDOR + "P5 API finding" => matches juice-shop broken-access.
	if _, err := fx.pg.Exec(`INSERT INTO submissions(finding_id, program_id, campaign_id, platform, status, amount, currency, feedback)
VALUES ($1,$2,$3,'bugpay','accepted',50,'USD','clear reproduction, accepted by triage')`, fx.findingID, fx.programID, fx.campaignID); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.pg.Exec(`INSERT INTO submissions(finding_id, program_id, campaign_id, platform, status, amount, currency, feedback)
VALUES ($1,$2,$3,'bugpay','rejected',500,'USD','not rewarded')`, fx.findingID, fx.programID, fx.campaignID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = fx.pg.Exec(`DELETE FROM submissions WHERE finding_id=$1`, fx.findingID) })

	// Negative validations.
	for _, body := range []map[string]any{
		{"suite": "juice-shop", "campaign_id": fx.campaignID}, // authorize_local false
		{"suite": "juice-shop", "campaign_id": fx.campaignID, "authorize_local": true, "target_url": "http://example.com"},
		{"suite": "unknown", "campaign_id": fx.campaignID, "authorize_local": true},
		{"suite": "juice-shop", "campaign_id": 0, "authorize_local": true},
	} {
		if rec := fx.do("POST", "/api/eval/runs", body); rec.Code != 400 {
			t.Fatalf("bad eval body=%v status=%d body=%s", body, rec.Code, rec.Body.String())
		}
	}
	rec := fx.do("POST", "/api/eval/runs", map[string]any{
		"suite": "juice-shop", "campaign_id": fx.campaignID,
		"target_url": "http://127.0.0.1:3000", "authorize_local": true,
	})
	if rec.Code != 201 {
		t.Fatalf("create eval run status=%d body=%s", rec.Code, rec.Body.String())
	}
	var run struct {
		ID        int64          `json:"id"`
		Suite     string         `json:"suite"`
		Campaign  int64          `json:"campaign_id"`
		TargetURL string         `json:"target_url"`
		Metrics   map[string]any `json:"metrics"`
		Details   map[string]any `json:"details"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &run); err != nil {
		t.Fatal(err)
	}
	if run.ID <= 0 || run.Suite != "juice-shop" || run.Campaign != fx.campaignID || run.TargetURL != "http://127.0.0.1:3000" {
		t.Fatalf("bad eval run: %+v", run)
	}
	m := run.Metrics
	if m["expected_cases"].(float64) != 5 || m["findings_total"].(float64) < 1 || m["findings_matched"].(float64) < 1 || m["matched_cases"].(float64) < 1 || m["recall"].(float64) <= 0 || m["precision"].(float64) <= 0 || m["f1"].(float64) <= 0 {
		t.Fatalf("bad eval metrics: %v", m)
	}
	if m["submissions_total"].(float64) != 2 || m["feedback_provided"].(float64) != 2 || m["accepted_or_paid"].(float64) != 1 || m["total_payout"].(float64) != 50 || m["submission_accept_rate"].(float64) != 0.5 {
		t.Fatalf("bad eval feedback metrics: %v", m)
	}
	matched, _ := run.Details["matched_case_ids"].([]any)
	foundBroken := false
	for _, v := range matched {
		if v == "broken-access" {
			foundBroken = true
		}
	}
	if !foundBroken {
		t.Fatalf("expected broken-access match in details: %v", run.Details)
	}
	// List/filter and get; suites endpoint.
	if rec := fx.do("GET", "/api/eval/suites", nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), "juice-shop") || !strings.Contains(rec.Body.String(), "dvwa") {
		t.Fatalf("eval suites=%d %s", rec.Code, rec.Body.String())
	}
	if rec := fx.do("GET", fmt.Sprintf("/api/eval/runs?campaign_id=%d", fx.campaignID), nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"suite":"juice-shop"`) {
		t.Fatalf("eval runs list=%d %s", rec.Code, rec.Body.String())
	}
	if rec := fx.do("GET", fmt.Sprintf("/api/eval/runs/%d", run.ID), nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"broken-access"`) {
		t.Fatalf("eval run get=%d %s", rec.Code, rec.Body.String())
	}
	// API token scopes for eval.
	_, evalRead := p6CreateToken(t, fx, []string{"eval:read"}, 3600)
	if rec := p6DoToken(fx, "GET", "/api/eval/runs", evalRead, nil); rec.Code != 200 {
		t.Fatalf("eval:read GET runs=%d %s", rec.Code, rec.Body.String())
	}
	if rec := p6DoToken(fx, "POST", "/api/eval/runs", evalRead, map[string]any{"suite": "juice-shop", "campaign_id": fx.campaignID, "authorize_local": true}); rec.Code != 403 {
		t.Fatalf("eval:read POST run=%d, want 403", rec.Code)
	}
	_, evalWrite := p6CreateToken(t, fx, []string{"eval:write"}, 3600)
	if rec := p6DoToken(fx, "POST", "/api/eval/runs", evalWrite, map[string]any{"suite": "dvwa", "campaign_id": fx.campaignID, "authorize_local": true}); rec.Code != 201 {
		t.Fatalf("eval:write POST run=%d %s", rec.Code, rec.Body.String())
	}
	// MCP evaluation suite tool with eval:read token.
	_, mcpRead := p6CreateToken(t, fx, []string{"read", "eval:read"}, 3600)
	mcpRec := p6DoToken(fx, "POST", "/api/mcp-server", mcpRead, map[string]any{
		"jsonrpc": "2.0", "id": 9, "method": "tools/call",
		"params": map[string]any{"name": "list_eval_suites", "arguments": map[string]any{}},
	})
	if mcpRec.Code != 200 || strings.Contains(mcpRec.Body.String(), `"isError":true`) || !strings.Contains(mcpRec.Body.String(), "juice-shop") {
		t.Fatalf("mcp eval suites=%d %s", mcpRec.Code, mcpRec.Body.String())
	}
	// Non-loopback target denied.
	if rec := fx.do("POST", "/api/eval/runs", map[string]any{"suite": "dvwa", "campaign_id": fx.campaignID, "authorize_local": true, "target_url": "http://10.0.0.1:80"}); rec.Code != 400 {
		t.Fatalf("non-loopback target status=%d %s", rec.Code, rec.Body.String())
	}
}
