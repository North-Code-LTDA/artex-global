package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/notify"
	"github.com/Autumn-27/artex/traffic"
)

type p5APIFixture struct {
	t          *testing.T
	m          *Manager
	s          *Server
	pg         *db.DB
	token      string
	companyID  int64
	programID  int64
	campaignID int64
	policyID   int64
	taskID     int64
	findingID  int64
	assetID    int64
	host       string
	ctx        context.Context
	cancel     context.CancelFunc
	runID      int64
}

func hasCJK(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Hangul, r) || unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

func newP5APIFixture(t *testing.T, verification bool) *p5APIFixture {
	t.Helper()
	m, err := NewManager(testTempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	pg := m.pg
	// Save/restore settings that affect shared DB state.
	keys := []string{"campaign_enabled", db.SettingFindingVerificationEnabled, settingOutputLanguage, settingReportTemplates}
	prev := map[string]string{}
	had := map[string]bool{}
	for _, k := range keys {
		v, ok, _ := pg.GetSetting(k)
		prev[k], had[k] = v, ok
	}
	prevConfig := config.CurrentLanguage
	prevAgent := agent.OutputLanguage
	prevNotify := notify.Lang
	t.Cleanup(func() {
		config.CurrentLanguage = prevConfig
		agent.OutputLanguage = prevAgent
		notify.Lang = prevNotify
		for _, k := range keys {
			if had[k] {
				_ = pg.SetSetting(k, prev[k])
			} else {
				_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, k)
			}
		}
		_ = m.Close()
	})
	if err := pg.SetSetting("campaign_enabled", "true"); err != nil {
		t.Fatal(err)
	}
	verFlag := "false"
	if verification {
		verFlag = "true"
	}
	_ = pg.SetSetting(db.SettingFindingVerificationEnabled, verFlag)
	_ = pg.SetSetting(settingOutputLanguage, "pt-BR")
	_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, settingReportTemplates)

	suffix := time.Now().UnixNano()
	coID, _, err := pg.Companies().UpsertCompany(fmt.Sprintf("P5 API Co %d", suffix), "")
	if err != nil {
		t.Fatal(err)
	}
	prog, err := pg.CreateProgram(db.ProgramCreateInput{CompanyID: coID, Name: fmt.Sprintf("P5 API Prog %d", suffix)})
	if err != nil {
		t.Fatal(err)
	}
	pol, err := pg.CreatePolicy(prog.ID, db.PolicyInput{
		Name:         "P5 API Policy",
		TestAccounts: []db.TestAccount{{Label: "Tester", Identifier: "tester@example.test", Role: "test"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	camp, err := pg.CreateCampaign(db.CampaignCreateInput{
		ProgramID: prog.ID, PolicyID: pol.ID, Name: fmt.Sprintf("P5 API Camp %d", suffix),
		Budget: db.Budget{TimeSeconds: 3600, MaxTokens: 100000},
	})
	if err != nil {
		t.Fatal(err)
	}
	task, err := m.CreateTaskWithOptions("P5 API task", "local fixtures only", db.TaskCreateOptions{
		Name: "P5 API task", EngagementMode: db.EngagementModeBounty, CampaignID: &camp.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	var expID int64
	if err := pg.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&expID); err != nil {
		t.Fatal(err)
	}
	host := fmt.Sprintf("p5api-%d.example", suffix)
	var assetID int64
	if err := pg.QueryRow(`INSERT INTO assets(type, domain, task_ids) VALUES('subdomain', $1, ARRAY[$2::bigint]) RETURNING id`, host, taskID).Scan(&assetID); err != nil {
		t.Fatal(err)
	}
	rec, err := m.pg.Exploration(expID).RecordFinding(context.Background(), db.RecordFindingInput{
		TaskID: taskID, ExplorationID: expID, Worker: "test", VulnClass: "IDOR", Name: "P5 API finding",
		Severity: "high",
		Summary:  "Tenant isolation issue; contact alice@example.com cpf 123.456.789-09.",
		Evidence: "GET /api/users/2 Authorization: Bearer rawEvidenceSecret\ntoken=evidenceToken999",
		AssetIDs: []int64{assetID}, Endpoint: "/api/users/2", Parameter: "id", RootCause: "missing tenant check",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`UPDATE findings SET program_id=$1, campaign_id=$2, fp_endpoint='/api/users/2', fp_param='id', fp_root_cause='missing tenant check',
 name='P5 API finding', summary=$3, evidence=$4, report=$5 WHERE id=$6`,
		prog.ID, camp.ID,
		"Tenant isolation issue; contact alice@example.com cpf 123.456.789-09 tokens bodySecret777",
		"GET /api/users/2 Authorization: Bearer rawEvidenceSecret\npassword=evidencePass123",
		"Detailed report body with Authorization: Bearer reportSecret123 and email bob@example.com",
		rec.FindingID); err != nil {
		t.Fatal(err)
	}
	// Open a local traffic store without starting a proxy so tests can seed
	// exchanges through the normal evidence/import path.
	tr, terr := traffic.Open(filepath.Join(testTempDir(t), "traffic"), ":0")
	if terr != nil {
		t.Fatalf("traffic.Open: %v", terr)
	}
	m.traffic = tr
	ctx, cancel := context.WithCancel(context.Background())
	dataDir := testTempDir(t)
	saveSettingForTest(t, pg, authPassKey)
	_ = pg.SetSetting(authPassKey, "p5-test-hash")
	s := New(ctx, m, dataDir, dataDir, dataDir)
	s.setPassHash("p5-test-hash")
	token, err := signJWT(s.signingKey("p5-test-hash"))
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	fx := &p5APIFixture{t: t, m: m, s: s, pg: pg, token: token, companyID: coID, programID: prog.ID,
		campaignID: camp.ID, policyID: pol.ID, taskID: taskID, findingID: rec.FindingID, assetID: assetID,
		host: host, ctx: ctx, cancel: cancel}
	fx.runID = suffix
	t.Cleanup(func() {
		// Registered after the manager cleanup above, so it runs first (LIFO).
		_, _ = pg.Exec(`DELETE FROM findings WHERE program_id=$1 OR campaign_id=$2`, prog.ID, camp.ID)
		_, _ = pg.Exec(`DELETE FROM tasks WHERE id=$1`, taskID)
		_, _ = pg.Exec(`DELETE FROM assets WHERE id=$1`, assetID)
		_, _ = pg.Exec(`DELETE FROM campaigns WHERE id=$1`, camp.ID)
		_, _ = pg.Exec(`DELETE FROM policies WHERE id=$1`, pol.ID)
		_, _ = pg.Exec(`DELETE FROM programs WHERE id=$1`, prog.ID)
		_, _ = pg.Exec(`DELETE FROM companies WHERE id=$1`, coID)
	})
	return fx
}

func (fx *p5APIFixture) close() {
	fx.cancel()
}

func (fx *p5APIFixture) do(method, path string, body any) *httptest.ResponseRecorder {
	fx.t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Authorization", "Bearer "+fx.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	fx.s.Handler().ServeHTTP(rec, req)
	return rec
}

func (fx *p5APIFixture) doNoAuth(method, path string) *httptest.ResponseRecorder {
	fx.t.Helper()
	req := httptest.NewRequest(method, path, nil)
	rec := httptest.NewRecorder()
	fx.s.Handler().ServeHTTP(rec, req)
	return rec
}

func errString(rec *httptest.ResponseRecorder) string {
	var v struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &v)
	return v.Error
}

func (fx *p5APIFixture) seedTraffic(id string, ts time.Time, reqBody, respBody []byte) {
	fx.t.Helper()
	tr := fx.m.Traffic()
	if tr == nil {
		fx.t.Skip("traffic store unavailable")
		return
	}
	rawURL := "https://" + fx.host + "/api/users/2?access_token=urlSecret777"
	reqHead := "GET /api/users/2?access_token=urlSecret777 HTTP/1.1\r\nHost: " + fx.host + "\r\nAuthorization: Bearer bearerSecret123\r\nCookie: session=cookieSecret456\r\nX-Safe: ok\r\n"
	respHead := "HTTP/1.1 200 OK\r\nSet-Cookie: sid=setcookieSecret789\r\nContent-Type: application/json\r\n"
	if _, err := tr.DB().Exec(`INSERT OR REPLACE INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,'')`, id, ts.Unix(), fx.host, "GET", fx.host+"/api/users/2", rawURL, 200, "application/json", len(reqBody), len(respBody)); err != nil {
		fx.t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT OR REPLACE INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body) VALUES(?,?,?,?,?)`,
		id, reqHead, reqBody, respHead, respBody); err != nil {
		fx.t.Fatal(err)
	}
}

func (fx *p5APIFixture) markVerified() {
	fx.t.Helper()
	// RecordFinding auto-queues a verification while the feature flag is on;
	// the server's background dispatcher may claim it and reset the finding to
	// 'verifying' concurrently with this test's synthetic verdict. Cancel any
	// queued/running row first so only the completed row below is the latest.
	if _, err := fx.pg.Exec(`DELETE FROM finding_verifications WHERE finding_id=$1 AND status IN ('queued','running')`, fx.findingID); err != nil {
		fx.t.Fatal(err)
	}
	now := time.Now().UTC()
	if _, err := fx.pg.Exec(`UPDATE findings SET verification_status='verified', verified_at=now(), report_final=true WHERE id=$1`, fx.findingID); err != nil {
		fx.t.Fatal(err)
	}
	if _, err := fx.pg.Exec(`INSERT INTO finding_verifications
(finding_id, task_id, program_id, campaign_id, kind, status, verdict, summary, rationale, evidence, checks, severity_verdict, started_at, finished_at)
VALUES($1,$2,$3,$4,'auto','completed','verified',$5,$6,$7,'{"scope_ok":true,"reproducible":true,"evidence_ok":true,"impact_ok":true,"severity_ok":true,"duplicate_checked":true,"pii_checked":true}'::jsonb,'high',$8,$9)`,
		fx.findingID, fx.taskID, fx.programID, fx.campaignID,
		"verified tenant isolation", "impact: cross-tenant read bob@example.com", "reproduced with test account",
		now.Add(-5*time.Minute), now); err != nil {
		fx.t.Fatal(err)
	}
}

func TestP5APILocalizationTemplatesAndReports(t *testing.T) {
	fx := newP5APIFixture(t, true)
	defer fx.close()
	var promptsBefore int
	if err := fx.pg.QueryRow(`SELECT count(*) FROM agent_prompts`).Scan(&promptsBefore); err != nil {
		t.Fatal(err)
	}
	// Auth + campaign gate.
	if rec := fx.doNoAuth("GET", "/api/report/templates"); rec.Code != 401 {
		t.Fatalf("unauth templates=%d body=%s, want 401", rec.Code, rec.Body.String())
	}
	fx.s.campaignEnabledFlag.Store(false)
	if rec := fx.do("GET", "/api/report/templates", nil); rec.Code != 404 {
		t.Fatalf("campaign-disabled templates=%d, want 404", rec.Code)
	}
	fx.s.campaignEnabledFlag.Store(true)

	// pt alias canonicalizes and invalid locale error is localized pt-BR.
	if rec := fx.do("PUT", "/api/settings", map[string]any{"output_language": "pt"}); rec.Code != 200 {
		t.Fatalf("set output_language pt status=%d body=%s", rec.Code, rec.Body.String())
	}
	var st struct {
		OutputLanguage string `json:"output_language"`
	}
	rec := fx.do("GET", "/api/settings", nil)
	_ = json.Unmarshal(rec.Body.Bytes(), &st)
	if st.OutputLanguage != "pt-BR" {
		t.Fatalf("output_language=%q, want canonical pt-BR", st.OutputLanguage)
	}
	rec = fx.do("PUT", "/api/settings", map[string]any{"output_language": "fr"})
	if rec.Code != 400 {
		t.Fatalf("invalid locale status=%d", rec.Code)
	}
	if got := errString(rec); !strings.Contains(got, "Idioma não suportado") || hasCJK(got) {
		t.Fatalf("invalid locale error not pt-BR localized: %q", got)
	}

	// Templates list/defaults + custom override + validation + reset.
	rec = fx.do("GET", "/api/report/templates", nil)
	if rec.Code != 200 {
		t.Fatalf("GET templates=%d body=%s", rec.Code, rec.Body.String())
	}
	var tplResp struct {
		Templates []struct {
			Platform    string `json:"platform"`
			Label       string `json:"label"`
			Custom      bool   `json:"custom"`
			Body        string `json:"body"`
			DefaultBody string `json:"default_body"`
		} `json:"templates"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &tplResp); err != nil {
		t.Fatal(err)
	}
	if len(tplResp.Templates) != 6 {
		t.Fatalf("templates=%d, want 6", len(tplResp.Templates))
	}
	for _, tp := range tplResp.Templates {
		if tp.Custom || !strings.Contains(tp.DefaultBody, "{{.Title}}") {
			t.Errorf("unexpected default template %s: custom=%v body=%q", tp.Platform, tp.Custom, tp.DefaultBody[:min(len(tp.DefaultBody), 50)])
		}
		if tp.Platform == "generic" && !strings.Contains(tp.Label, "Genérico") {
			t.Errorf("generic label not pt-BR: %q", tp.Label)
		}
	}
	custom := "# {{.Title}} — v{{.BundleVersion}}\n\n## Descrição\n{{.Description}}\n\n## Impacto\n{{.Impact}}\n\n{{.Video}}"
	rec = fx.do("PUT", "/api/report/templates/generic", map[string]any{"body": custom})
	if rec.Code != 200 {
		t.Fatalf("PUT template=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = fx.do("PUT", "/api/report/templates/generic", map[string]any{"body": "# {{.Bogus}}"})
	if rec.Code != 400 {
		t.Fatalf("unknown placeholder status=%d", rec.Code)
	}
	if got := errString(rec); !strings.Contains(got, "placeholder desconhecido") || hasCJK(got) {
		t.Fatalf("template placeholder error not pt-BR: %q", got)
	}
	rec = fx.do("PUT", "/api/report/templates/generic", map[string]any{"body": strings.Repeat("a", 20001)})
	if rec.Code != 400 || !strings.Contains(errString(rec), "muito grande") {
		t.Fatalf("oversize template status=%d err=%q", rec.Code, errString(rec))
	}
	// Unverified finding -> draft report (template overrides still keep draft watermark).
	rec = fx.do("GET", fmt.Sprintf("/api/findings/%d/report?platform=generic", fx.findingID), nil)
	if rec.Code != 200 {
		t.Fatalf("finding report draft=%d body=%s", rec.Code, rec.Body.String())
	}
	var rep struct {
		Final    bool   `json:"final"`
		Draft    bool   `json:"draft"`
		Markdown string `json:"markdown"`
		Language string `json:"language"`
		Platform string `json:"platform"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Final || !rep.Draft || !strings.Contains(rep.Markdown, "RASCUNHO") || rep.Language != "pt-BR" || !strings.Contains(rep.Markdown, "v1") {
		t.Fatalf("draft report wrong: %+v", rep)
	}
	if hasCJK(rep.Markdown) {
		t.Fatalf("pt-BR report leaked CJK:\n%s", rep.Markdown)
	}
	// Reset generic template -> default BugPay template, video field optional.
	rec = fx.do("DELETE", "/api/report/templates/generic", nil)
	if rec.Code != 200 {
		t.Fatalf("reset template status=%d", rec.Code)
	}
	video := "https://video.example.test/private/abc"
	rec = fx.do("GET", fmt.Sprintf("/api/findings/%d/report?platform=bugpay&video_url=%s", fx.findingID, video), nil)
	if rec.Code != 200 {
		t.Fatalf("bugpay draft report=%d body=%s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &rep)
	for _, want := range []string{"## Descrição", "## Etapas de Reprodução", "## Impacto", "## Conclusão", "## Vídeo (privado/não listado)", video, "RASCUNHO", "Tester"} {
		if !strings.Contains(rep.Markdown, want) {
			t.Errorf("BugPay draft missing %q:\n%s", want, rep.Markdown)
		}
	}
	if rep.Final || !rep.Draft || hasCJK(rep.Markdown) {
		t.Fatalf("BugPay draft final/language wrong: final=%v draft=%v", rep.Final, rep.Draft)
	}
	if rec := fx.do("GET", fmt.Sprintf("/api/findings/%d/report?platform=bugpay&video_url=javascript:alert(1)", fx.findingID), nil); rec.Code != 400 {
		t.Fatalf("javascript video status=%d", rec.Code)
	} else if got := errString(rec); !strings.Contains(got, "URL http(s)") || hasCJK(got) {
		t.Fatalf("video error not pt-BR: %q", got)
	}
	if rec := fx.do("GET", fmt.Sprintf("/api/findings/%d/report?platform=nope", fx.findingID), nil); rec.Code != 400 {
		t.Fatalf("bad platform status=%d", rec.Code)
	} else if got := errString(rec); !strings.Contains(got, "Plataforma") || hasCJK(got) {
		t.Fatalf("bad platform error not pt-BR: %q", got)
	}
	// Aggregate task/campaign reports: draft while unverified.
	for _, path := range []string{fmt.Sprintf("/api/tasks/%d/report?platform=generic", fx.taskID), fmt.Sprintf("/api/campaigns/%d/report?platform=generic", fx.campaignID)} {
		rec := fx.do("GET", path, nil)
		if rec.Code != 200 {
			t.Fatalf("%s status=%d body=%s", path, rec.Code, rec.Body.String())
		}
		var agg struct {
			Final      bool   `json:"final"`
			DraftCount int    `json:"draft_count"`
			Findings   int    `json:"findings"`
			Markdown   string `json:"markdown"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &agg)
		if agg.Final || agg.DraftCount != 1 || agg.Findings != 1 || !strings.Contains(agg.Markdown, "RASCUNHO") || hasCJK(agg.Markdown) {
			t.Fatalf("draft aggregate %s wrong: %+v", path, agg)
		}
	}
	// Markdown download header.
	rec = fx.do("GET", fmt.Sprintf("/api/findings/%d/report?platform=bugpay&format=md", fx.findingID), nil)
	if rec.Code != 200 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/markdown") || !strings.Contains(rec.Header().Get("Content-Disposition"), "attachment") {
		t.Fatalf("markdown download wrong status=%d headers=%v", rec.Code, rec.Header())
	}
	// Verified finding -> final reports (no draft notice).
	fx.markVerified()
	rec = fx.do("GET", fmt.Sprintf("/api/findings/%d/report?platform=bugpay", fx.findingID), nil)
	_ = json.Unmarshal(rec.Body.Bytes(), &rep)
	if !rep.Final || rep.Draft || strings.Contains(rep.Markdown, "RASCUNHO") || !strings.Contains(rep.Markdown, "Relatório final") || hasCJK(rep.Markdown) {
		t.Fatalf("verified report not final:\n%s", rep.Markdown)
	}
	for _, path := range []string{fmt.Sprintf("/api/tasks/%d/report?platform=generic", fx.taskID), fmt.Sprintf("/api/campaigns/%d/report?platform=generic", fx.campaignID)} {
		rec := fx.do("GET", path, nil)
		var agg struct {
			Final      bool   `json:"final"`
			DraftCount int    `json:"draft_count"`
			Markdown   string `json:"markdown"`
			Title      string `json:"title"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &agg)
		if !agg.Final || agg.DraftCount != 0 || strings.Contains(agg.Markdown, "RASCUNHO") || hasCJK(agg.Markdown) || agg.Title == "" {
			t.Fatalf("verified aggregate %s wrong: %+v", path, agg)
		}
	}
	// Existing prompts/config untouched by P5 settings/template changes.
	var promptsAfter int
	_ = fx.pg.QueryRow(`SELECT count(*) FROM agent_prompts`).Scan(&promptsAfter)
	if promptsAfter != promptsBefore {
		t.Fatalf("agent prompts mutated: %d -> %d", promptsBefore, promptsAfter)
	}
	var outLang string
	_ = fx.pg.QueryRow(`SELECT value FROM settings WHERE key=$1`, settingOutputLanguage).Scan(&outLang)
	if outLang != "pt-BR" {
		t.Fatalf("output_language not preserved: %q", outLang)
	}
}

func (fx *p5APIFixture) uploadAttachment(filename string, data []byte, note string) *httptest.ResponseRecorder {
	fx.t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	part, err := mw.CreateFormFile("file", filename)
	if err != nil {
		fx.t.Fatal(err)
	}
	_, _ = part.Write(data)
	_ = mw.WriteField("note", note)
	_ = mw.Close()
	req := httptest.NewRequest("POST", fmt.Sprintf("/api/findings/%d/attachments", fx.findingID), &buf)
	req.Header.Set("Authorization", "Bearer "+fx.token)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	fx.s.Handler().ServeHTTP(rec, req)
	return rec
}

func TestP5APIEvidenceLedgerAndDownload(t *testing.T) {
	fx := newP5APIFixture(t, true)
	defer fx.close()
	// Ledger server gate: unverified finding cannot become ready; error localized pt-BR.
	rec := fx.do("POST", fmt.Sprintf("/api/findings/%d/submissions", fx.findingID), map[string]any{"platform": "bugpay", "status": "draft"})
	if rec.Code != 201 {
		t.Fatalf("create draft submission status=%d body=%s", rec.Code, rec.Body.String())
	}
	var sub struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &sub)
	rec = fx.do("PATCH", fmt.Sprintf("/api/submissions/%d", sub.ID), map[string]any{"status": "ready"})
	if rec.Code != 409 {
		t.Fatalf("unverified ready status=%d body=%s, want 409", rec.Code, rec.Body.String())
	}
	if got := errString(rec); !strings.Contains(got, "verificada") || hasCJK(got) {
		t.Fatalf("verified gate error not pt-BR: %q", got)
	}
	now := time.Now().UTC()
	fx.seedTraffic("p5-e1", now.Add(-time.Minute),
		[]byte("id=2&password=passSecret111"), []byte(`{"email":"alice@example.com","cpf":"123.456.789-09","card":"4111 1111 1111 1111","note":"token=bodyToken999"}`))
	// Explicit bind so bundle includes the traffic (auto-bind would also link it).
	if _, err := fx.s.evidenceStore().Bind(fx.ctx, fx.findingID, []db.TrafficRef{{TrafficID: "p5-e1", Role: "proof", Note: "repro note"}}); err != nil {
		t.Fatalf("bind traffic: %v", err)
	}
	// Attachments: reject traversal/html, accept PNG, list/delete.
	if rec := fx.uploadAttachment("../evil.png", []byte("\x89PNG\r\n\x1a\nxx"), "bad"); rec.Code != 400 {
		t.Fatalf("traversal attachment status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := fx.uploadAttachment("evil.html", []byte("<html><script>x</script></html>"), "bad"); rec.Code != 400 {
		t.Fatalf("html attachment status=%d body=%s", rec.Code, rec.Body.String())
	} else if got := errString(rec); !strings.Contains(got, "anexo") || hasCJK(got) {
		t.Fatalf("attachment error not pt-BR: %q", got)
	}
	pngData := append([]byte("\x89PNG\r\n\x1a\n"), bytes.Repeat([]byte{0x42}, 128)...)
	rec = fx.uploadAttachment("proof.png", pngData, "screenshot")
	if rec.Code != 201 {
		t.Fatalf("upload attachment status=%d body=%s", rec.Code, rec.Body.String())
	}
	var att struct {
		ID          int64  `json:"id"`
		Filename    string `json:"filename"`
		ContentType string `json:"content_type"`
		SHA256      string `json:"sha256"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &att)
	if att.ID <= 0 || att.Filename != "proof.png" || att.ContentType != "image/png" || att.SHA256 == "" {
		t.Fatalf("attachment response wrong: %+v", att)
	}
	// Auth / campaign gate for evidence endpoints.
	if rec := fx.doNoAuth("GET", fmt.Sprintf("/api/findings/%d/evidence/preview", fx.findingID)); rec.Code != 401 {
		t.Fatalf("unauth preview=%d", rec.Code)
	}
	// Preview draft: redacted, no raw secret, bindings/attachments/redaction present.
	rec = fx.do("GET", fmt.Sprintf("/api/findings/%d/evidence/preview?platform=bugpay&video_url=https://video.example.test/v/1", fx.findingID), nil)
	if rec.Code != 200 {
		t.Fatalf("preview status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("preview missing no-store/nosniff headers: %v", rec.Header())
	}
	var preview struct {
		Final    bool   `json:"final"`
		Draft    bool   `json:"draft"`
		Platform string `json:"platform"`
		Report   string `json:"report_markdown"`
		Bindings []struct {
			ID      int64  `json:"id"`
			URL     string `json:"url"`
			Curl    string `json:"curl"`
			Role    string `json:"role"`
			Request struct {
				Head string `json:"head"`
				Body string `json:"body"`
			} `json:"request"`
			Response struct {
				Head string `json:"head"`
				Body string `json:"body"`
			} `json:"response"`
		} `json:"bindings"`
		Attachments []struct {
			ID       int64  `json:"id"`
			Filename string `json:"filename"`
		} `json:"attachments"`
		Redaction struct {
			Count int `json:"count"`
		} `json:"redaction"`
		TestAccounts []map[string]any `json:"test_accounts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &preview); err != nil {
		t.Fatal(err)
	}
	if preview.Final || !preview.Draft || preview.Platform != "bugpay" || len(preview.Bindings) != 1 || len(preview.Attachments) != 1 || preview.Redaction.Count == 0 || len(preview.TestAccounts) != 1 {
		t.Fatalf("preview wrong: %+v", preview)
	}
	if !strings.Contains(preview.Report, "RASCUNHO") || !strings.Contains(preview.Report, "## Descrição") || !strings.Contains(preview.Report, "## Vídeo (privado/não listado)") || hasCJK(preview.Report) {
		t.Fatalf("preview report wrong:\n%s", preview.Report)
	}
	rawPreview := rec.Body.String()
	for _, leaked := range []string{"bearerSecret123", "cookieSecret456", "setcookieSecret789", "urlSecret777", "bodyToken999", "passSecret111", "alice@example.com", "123.456.789-09", "4111 1111 1111 1111", "rawEvidenceSecret", "evidencePass123", "reportSecret123", "bob@example.com"} {
		if strings.Contains(rawPreview, leaked) {
			t.Fatalf("preview leaked %q", leaked)
		}
	}
	b := preview.Bindings[0]
	if strings.Contains(b.Curl, "Authorization") || strings.Contains(b.Curl, "Cookie") || !strings.Contains(b.Curl, "X-Safe: ok") {
		t.Fatalf("preview curl wrong: %s", b.Curl)
	}
	// Export bundle: confirm_redaction gate, invalid video/platform, then success.
	rec = fx.do("POST", fmt.Sprintf("/api/findings/%d/evidence/bundles", fx.findingID), map[string]any{"platform": "bugpay", "video_url": "https://video.example.test/v/1"})
	if rec.Code != 400 {
		t.Fatalf("export without confirm status=%d body=%s", rec.Code, rec.Body.String())
	}
	if got := errString(rec); !strings.Contains(got, "confirmar a revisão de redação") || hasCJK(got) {
		t.Fatalf("confirm error not pt-BR: %q", got)
	}
	rec = fx.do("POST", fmt.Sprintf("/api/findings/%d/evidence/bundles", fx.findingID), map[string]any{"platform": "bugpay", "video_url": "javascript:1", "confirm_redaction": true})
	if rec.Code != 400 || !strings.Contains(errString(rec), "URL http(s)") {
		t.Fatalf("invalid video bundle status=%d err=%q", rec.Code, errString(rec))
	}
	rec = fx.do("POST", fmt.Sprintf("/api/findings/%d/evidence/bundles", fx.findingID), map[string]any{"platform": "bugpay", "video_url": "https://video.example.test/v/1", "confirm_redaction": true})
	if rec.Code != 201 {
		t.Fatalf("create bundle status=%d body=%s", rec.Code, rec.Body.String())
	}
	var bundleResp struct {
		Bundle struct {
			Version           int    `json:"version"`
			Final             bool   `json:"final"`
			Draft             bool   `json:"draft"`
			SHA256            string `json:"sha256"`
			SizeBytes         int64  `json:"size_bytes"`
			DownloadURL       string `json:"download_url"`
			RedactionReviewed bool   `json:"redaction_reviewed"`
		} `json:"bundle"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &bundleResp)
	if bundleResp.Bundle.Version != 1 || bundleResp.Bundle.Final || !bundleResp.Bundle.Draft || bundleResp.Bundle.SHA256 == "" || bundleResp.Bundle.DownloadURL == "" || !bundleResp.Bundle.RedactionReviewed {
		t.Fatalf("bundle response wrong: %+v", bundleResp)
	}
	// Auth-protected download.
	if rec := fx.doNoAuth("GET", bundleResp.Bundle.DownloadURL); rec.Code != 401 {
		t.Fatalf("unauth bundle download=%d", rec.Code)
	}
	rec = fx.do("GET", bundleResp.Bundle.DownloadURL, nil)
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "application/zip" || !strings.HasPrefix(rec.Header().Get("Content-Disposition"), "attachment") {
		t.Fatalf("bundle download status=%d headers=%v", rec.Code, rec.Header())
	}
	zipData := rec.Body.Bytes()
	if int64(len(zipData)) != bundleResp.Bundle.SizeBytes {
		t.Fatalf("download size=%d, want %d", len(zipData), bundleResp.Bundle.SizeBytes)
	}
	zr, err := zip.NewReader(bytes.NewReader(zipData), int64(len(zipData)))
	if err != nil {
		t.Fatal(err)
	}
	entries := map[string][]byte{}
	for _, e := range zr.File {
		if strings.Contains(e.Name, "..") || strings.HasPrefix(e.Name, "/") || strings.Contains(e.Name, "\\") {
			t.Fatalf("unsafe zip path %q", e.Name)
		}
		rc, _ := e.Open()
		data, _ := io.ReadAll(rc)
		rc.Close()
		entries[e.Name] = data
	}
	if _, ok := entries["manifest.json"]; !ok {
		t.Fatalf("zip missing manifest: %v", entries)
	}
	var manifest map[string]any
	_ = json.Unmarshal(entries["manifest.json"], &manifest)
	if manifest["draft"] != true || manifest["platform"] != "bugpay" || manifest["language"] != "pt-BR" {
		t.Fatalf("manifest wrong: %+v", manifest)
	}
	if !strings.Contains(string(entries["report.md"]), "RASCUNHO") || !strings.Contains(string(entries["report.md"]), "https://video.example.test/v/1") {
		t.Fatalf("zip report draft/video missing")
	}
	if _, ok := entries[fmt.Sprintf("attachments/%d-proof.png", att.ID)]; !ok {
		t.Fatalf("zip missing attachment: %v", mapKeysBytes(entries))
	}
	joined := ""
	for name, data := range entries {
		if name != fmt.Sprintf("attachments/%d-proof.png", att.ID) {
			joined += string(data)
		}
	}
	for _, leaked := range []string{"bearerSecret123", "cookieSecret456", "setcookieSecret789", "urlSecret777", "bodyToken999", "passSecret111", "alice@example.com", "123.456.789-09", "4111 1111 1111 1111", "rawEvidenceSecret", "evidencePass123", "reportSecret123", "bob@example.com"} {
		if strings.Contains(joined, leaked) {
			t.Fatalf("bundle leaked %q", leaked)
		}
	}
	// List bundles; second export after verified is final/version 2.
	rec = fx.do("GET", fmt.Sprintf("/api/findings/%d/evidence/bundles", fx.findingID), nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"total":1`) {
		t.Fatalf("list bundles=%d body=%s", rec.Code, rec.Body.String())
	}
	fx.markVerified()
	rec = fx.do("POST", fmt.Sprintf("/api/findings/%d/evidence/bundles", fx.findingID), map[string]any{"platform": "bugpay", "confirm_redaction": true})
	if rec.Code != 201 {
		t.Fatalf("verified bundle status=%d body=%s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &bundleResp)
	if bundleResp.Bundle.Version != 2 || !bundleResp.Bundle.Final || bundleResp.Bundle.Draft {
		t.Fatalf("verified bundle wrong: %+v", bundleResp)
	}
	if rec := fx.do("GET", fmt.Sprintf("/api/findings/%d/evidence/bundles/99/download", fx.findingID), nil); rec.Code != 404 {
		t.Fatalf("missing bundle download=%d", rec.Code)
	} else if got := errString(rec); !strings.Contains(strings.ToLower(got), "bundle não encontrado") || hasCJK(got) {
		t.Fatalf("missing bundle error not pt-BR: %q", got)
	}
	// Auto-bind endpoint (already bound exact exchange -> no duplicate).
	rec = fx.do("POST", fmt.Sprintf("/api/findings/%d/traffic/auto-bind", fx.findingID), map[string]any{})
	if rec.Code != 200 {
		t.Fatalf("auto-bind status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Ledger transitions/audit after verification.
	rec = fx.do("PATCH", fmt.Sprintf("/api/submissions/%d", sub.ID), map[string]any{"status": "ready"})
	if rec.Code != 200 {
		t.Fatalf("ready status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = fx.do("PATCH", fmt.Sprintf("/api/submissions/%d", sub.ID), map[string]any{"status": "submitted", "external_id": "BP-1", "external_url": "https://bugpay.example/sub/1"})
	if rec.Code != 200 {
		t.Fatalf("submitted status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = fx.do("PATCH", fmt.Sprintf("/api/submissions/%d", sub.ID), map[string]any{"status": "accepted", "amount": 120.5, "currency": "usd", "feedback": "accepted by triage"})
	if rec.Code != 200 {
		t.Fatalf("accepted status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = fx.do("PATCH", fmt.Sprintf("/api/submissions/%d", sub.ID), map[string]any{"status": "paid", "feedback": "paid"})
	if rec.Code != 200 {
		t.Fatalf("paid status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := fx.do("PATCH", fmt.Sprintf("/api/submissions/%d", sub.ID), map[string]any{"status": "withdrawn"}); rec.Code != 409 {
		t.Fatalf("invalid paid->withdrawn status=%d", rec.Code)
	}
	rec = fx.do("GET", fmt.Sprintf("/api/findings/%d/submissions/audit", fx.findingID), nil)
	if rec.Code != 200 {
		t.Fatalf("submission audit status=%d", rec.Code)
	}
	for _, want := range []string{`"action":"create"`, `"from_status":"draft"`, `"to_status":"ready"`, `"to_status":"submitted"`, `"to_status":"accepted"`, `"to_status":"paid"`, `"actor":"manual"`} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("submission audit missing %s: %s", want, rec.Body.String())
		}
	}
	rec = fx.do("GET", fmt.Sprintf("/api/campaigns/%d/submissions", fx.campaignID), nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"finding_title":"P5 API finding"`) || !strings.Contains(rec.Body.String(), `"external_id":"BP-1"`) || !strings.Contains(rec.Body.String(), `"amount":120.5`) || !strings.Contains(rec.Body.String(), `"verification_status":"verified"`) {
		t.Fatalf("campaign submissions wrong status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Presence-based API patch can clear manual fields and payout amount.
	rec = fx.do("POST", fmt.Sprintf("/api/findings/%d/submissions", fx.findingID), map[string]any{
		"platform": "bugcrowd", "status": "draft", "external_id": "BC-1", "external_url": "https://bugcrowd.example/sub/1",
		"feedback": "temp", "amount": 10, "currency": "usd",
	})
	if rec.Code != 201 {
		t.Fatalf("create clear submission status=%d body=%s", rec.Code, rec.Body.String())
	}
	var sub2 struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &sub2)
	rec = fx.do("PATCH", fmt.Sprintf("/api/submissions/%d", sub2.ID), map[string]any{
		"external_id": "", "external_url": "", "feedback": "", "currency": "", "clear_amount": true,
	})
	if rec.Code != 200 {
		t.Fatalf("clear patch status=%d body=%s", rec.Code, rec.Body.String())
	}
	var cleared struct {
		ExternalID  string   `json:"external_id"`
		ExternalURL string   `json:"external_url"`
		Feedback    string   `json:"feedback"`
		Currency    string   `json:"currency"`
		Amount      *float64 `json:"amount"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &cleared)
	if cleared.ExternalID != "" || cleared.ExternalURL != "" || cleared.Feedback != "" || cleared.Currency != "" || cleared.Amount != nil {
		t.Fatalf("clear patch did not clear fields: %+v", cleared)
	}
	// Delete attachment endpoint.
	if rec := fx.do("DELETE", fmt.Sprintf("/api/findings/%d/attachments/%d", fx.findingID, att.ID), nil); rec.Code != 200 {
		t.Fatalf("delete attachment status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := fx.do("DELETE", fmt.Sprintf("/api/findings/%d/attachments/%d", fx.findingID, att.ID), nil); rec.Code != 404 {
		t.Fatalf("delete missing attachment status=%d", rec.Code)
	}
}

func mapKeysBytes(m map[string][]byte) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
