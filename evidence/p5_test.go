package evidence

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

type p5Fixture struct {
	store      *Store
	pg         *db.DB
	tr         *traffic.Traffic
	task       *db.Task
	findingID  int64
	assetID    int64
	programID  int64
	campaignID int64
	dir        string
	host       string
}

func newP5Fixture(t *testing.T, path string) *p5Fixture {
	t.Helper()
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN is required for evidence integration tests")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { pg.Close() })
	suffix := time.Now().UnixNano()
	coID, _, err := pg.Companies().UpsertCompany(fmt.Sprintf("P5 Evidence Co %d", suffix), "")
	if err != nil {
		t.Fatalf("UpsertCompany: %v", err)
	}
	t.Cleanup(func() { _, _ = pg.Companies().DeleteCompanyWithAssets(coID, true) })
	prog, err := pg.CreateProgram(db.ProgramCreateInput{CompanyID: coID, Name: fmt.Sprintf("P5 Evidence Prog %d", suffix)})
	if err != nil {
		t.Fatalf("CreateProgram: %v", err)
	}
	pol, err := pg.CreatePolicy(prog.ID, db.PolicyInput{
		Name:         "P5 Policy",
		TestAccounts: []db.TestAccount{{Label: "Tester", Identifier: "tester@example.test", Role: "test"}},
	})
	if err != nil {
		t.Fatalf("CreatePolicy: %v", err)
	}
	camp, err := pg.CreateCampaign(db.CampaignCreateInput{
		ProgramID: prog.ID, PolicyID: pol.ID, Name: fmt.Sprintf("P5 Evidence Camp %d", suffix),
		Budget: db.Budget{TimeSeconds: 3600},
	})
	if err != nil {
		t.Fatalf("CreateCampaign: %v", err)
	}
	task, err := pg.CreateTaskWithOptions("P5 evidence task", "local fixtures only", db.TaskCreateOptions{
		Name: "P5 evidence task", EngagementMode: db.EngagementModeBounty, CampaignID: &camp.ID,
	})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	host := fmt.Sprintf("api-%d.fixture.local", suffix)
	var assetID int64
	if err := pg.QueryRow(`INSERT INTO assets(type, domain, task_ids) VALUES('subdomain', $1, ARRAY[$2::bigint]) RETURNING id`, host, task.ID).Scan(&assetID); err != nil {
		t.Fatalf("insert asset: %v", err)
	}
	dir := t.TempDir()
	tr, err := traffic.Open(filepath.Join(dir, "traffic"), ":0")
	if err != nil {
		t.Fatalf("traffic.Open: %v", err)
	}
	t.Cleanup(func() { tr.Close() })
	store := New(pg, tr, filepath.Join(dir, "evidence"))
	in := db.RecordFindingInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, Worker: "test",
		VulnClass: "IDOR", Name: "P5 evidence finding", Severity: "high",
		Summary:  "Tenant isolation issue; contact alice@example.com cpf 123.456.789-09.",
		Evidence: "GET /api/users/1 Authorization: Bearer rawEvidenceBearerSecret\ntoken=evidenceToken123",
		AssetIDs: []int64{assetID}, Endpoint: "/api/users/1", Parameter: "id", RootCause: "missing tenant check",
	}
	rec, err := store.Record(context.Background(), in, nil)
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	if _, err := pg.Exec(`UPDATE findings SET program_id=$1, campaign_id=$2, fp_endpoint='/api/users/1', fp_param='id', fp_root_cause='missing tenant check', created_at=now() WHERE id=$3`, prog.ID, camp.ID, rec.FindingID); err != nil {
		t.Fatalf("link finding: %v", err)
	}
	fx := &p5Fixture{store: store, pg: pg, tr: tr, task: task, findingID: rec.FindingID, assetID: assetID, programID: prog.ID, campaignID: camp.ID, dir: dir, host: host}
	return fx
}

func seedP5Exchange(t *testing.T, tr *traffic.Traffic, id string, ts time.Time, host, method, rawURL, reqHead, respHead string, reqBody, respBody []byte) {
	t.Helper()
	urlTemplate := host + "/api/users/1"
	if u := strings.SplitN(rawURL, "?", 2); len(u) == 2 {
		urlTemplate = strings.TrimPrefix(u[0], "https://")
	}
	_, err := tr.DB().Exec(`INSERT OR REPLACE INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,?,?,?,?,?,?,?,?,?,'')`,
		id, ts.Unix(), host, method, urlTemplate, rawURL, 200, "application/json", len(reqBody), len(respBody))
	if err != nil {
		t.Fatalf("seed exchange: %v", err)
	}
	_, err = tr.DB().Exec(`INSERT OR REPLACE INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body) VALUES(?,?,?,?,?)`,
		id, reqHead, reqBody, respHead, respBody)
	if err != nil {
		t.Fatalf("seed exchange body: %v", err)
	}
}

func addVerifiedVerification(t *testing.T, pg *db.DB, fx *p5Fixture, started, finished time.Time) int64 {
	t.Helper()
	var id int64
	err := pg.QueryRow(`INSERT INTO finding_verifications
(finding_id, task_id, program_id, campaign_id, kind, status, verdict, summary, rationale, evidence, checks, severity_verdict, started_at, finished_at)
VALUES($1,$2,$3,$4,'auto','completed','verified',$5,$6,$7,'{"scope_ok":true,"reproducible":true,"evidence_ok":true,"impact_ok":true,"severity_ok":true,"duplicate_checked":true,"pii_checked":true}'::jsonb,'high',$8,$9) RETURNING id`,
		fx.findingID, fx.task.ID, fx.programID, fx.campaignID,
		"verified tenant isolation issue", "impact: cross-tenant read; user bob@example.com", "reproduced with test account",
		started, finished).Scan(&id)
	if err != nil {
		t.Fatalf("insert verification: %v", err)
	}
	return id
}

func TestRedactionCurlAndValidation(t *testing.T) {
	head := "GET /api/users/1?access_token=urlSecret777 HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer bearerSecret\r\nCookie: sid=cookieSecret; csrf=csrfSecret\r\nX-Api-Key: apiSecret\r\nX-Safe: keep\r\n"
	res := RedactHTTPHead(head, 1<<20)
	for _, leaked := range []string{"urlSecret777", "bearerSecret", "cookieSecret", "csrfSecret", "apiSecret"} {
		if strings.Contains(res.Text, leaked) {
			t.Fatalf("header redaction leaked %q: %s", leaked, res.Text)
		}
	}
	if !strings.Contains(res.Text, "X-Safe: keep") {
		t.Fatalf("safe header removed: %s", res.Text)
	}
	body := "email=alice@example.com cpf=123.456.789-09 card=4111 1111 1111 1111 phone=(11) 99999-8888 password=bodyPass123 Authorization: Bearer bodyBearer"
	rb := RedactText(body, 4000)
	for _, leaked := range []string{"alice@example.com", "123.456.789-09", "4111 1111 1111 1111", "99999-8888", "bodyPass123", "bodyBearer"} {
		if strings.Contains(rb, leaked) {
			t.Fatalf("body redaction leaked %q: %s", leaked, rb)
		}
	}
	if !strings.Contains(rb, "[REDACTED") {
		t.Fatalf("body redaction produced no markers: %s", rb)
	}
	u := RedactURL("https://user:passSecret@api.example.com/a?token=urlTokenSec&x=1")
	for _, leaked := range []string{"passSecret", "urlTokenSec"} {
		if strings.Contains(u, leaked) {
			t.Fatalf("URL redaction leaked %q: %s", leaked, u)
		}
	}
	curl := CurlCommand("POST", "https://user:passSecret@api.example.com/a?token=urlTokenSec&x=1",
		"POST /a HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer bearerSecret\r\nCookie: sid=cookieSecret\r\nContent-Type: application/json\r\n",
		[]byte(`{"password":"bodyPass123","name":"O'Brien"}`), false)
	for _, leaked := range []string{"passSecret", "urlTokenSec", "bearerSecret", "cookieSecret", "bodyPass123"} {
		if strings.Contains(curl, leaked) {
			t.Fatalf("curl leaked %q: %s", leaked, curl)
		}
	}
	if !strings.Contains(curl, "--data-raw") || !strings.Contains(curl, "O'\\''Brien") {
		t.Fatalf("curl not shell-quoted/reproducible: %s", curl)
	}
	if !isBinaryBody([]byte{0, 1, 2, 3}) || isBinaryBody([]byte("hello world")) {
		t.Fatal("binary detection wrong")
	}
	for _, bad := range []string{"../evil.png", "a/b.png", `a\b.png`, "x\x00.png", ".", ""} {
		if got := sanitizeFilename(bad); got != "" {
			t.Fatalf("unsafe filename %q accepted as %q", bad, got)
		}
	}
	if got := sanitizeFilename("proof.png"); got != "proof.png" {
		t.Fatalf("safe filename rejected: %q", got)
	}
}

func TestAutoBindVerificationAndDiscoveryTraffic(t *testing.T) {
	fx := newP5Fixture(t, "autobind")
	ctx := context.Background()
	now := time.Now().UTC()
	addVerifiedVerification(t, fx.pg, fx, now.Add(-5*time.Minute), now)
	reqHead := "GET /api/users/1 HTTP/1.1\r\nHost: " + fx.host + "\r\nAuthorization: Bearer rawAutoSecret\r\n"
	respHead := "HTTP/1.1 200 OK\r\nSet-Cookie: sid=rawCookieSecret\r\nContent-Type: application/json\r\n"
	// 7 exact matching exchanges in the verification window -> capped at 5.
	for i := 0; i < 7; i++ {
		seedP5Exchange(t, fx.tr, fmt.Sprintf("match-%d", i), now.Add(-time.Duration(30+i)*time.Second),
			fx.host, "GET", fmt.Sprintf("https://%s/api/users/1?access_token=urlSecret%d", fx.host, i),
			reqHead, respHead, []byte("id=1"), []byte(fmt.Sprintf(`{"email":"u%d@example.com","token":"bodySecret%d"}`, i, i)))
	}
	// Unrelated path, unrelated host, and out-of-window exact match must be ignored.
	seedP5Exchange(t, fx.tr, "wrong-path", now.Add(-time.Minute), fx.host, "GET", "https://"+fx.host+"/api/other", reqHead, respHead, nil, []byte("other"))
	seedP5Exchange(t, fx.tr, "wrong-host", now.Add(-time.Minute), "other.fixture.local", "GET", "https://other.fixture.local/api/users/1", reqHead, respHead, nil, []byte("other"))
	seedP5Exchange(t, fx.tr, "old", now.Add(-48*time.Hour), fx.host, "GET", "https://"+fx.host+"/api/users/1", reqHead, respHead, nil, []byte("old"))

	added, err := fx.store.AutoBindFindingTraffic(ctx, fx.findingID)
	if err != nil {
		t.Fatal(err)
	}
	if added != MaxAutoBindPerFinding {
		t.Fatalf("auto-bind added=%d, want cap %d", added, MaxAutoBindPerFinding)
	}
	list, err := fx.pg.GetFindingTraffic(ctx, fx.findingID)
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Bindings) != MaxAutoBindPerFinding {
		t.Fatalf("bindings=%d, want %d", len(list.Bindings), MaxAutoBindPerFinding)
	}
	seen := map[string]bool{}
	for _, b := range list.Bindings {
		if b.Role != "verification" {
			t.Fatalf("role=%q, want verification", b.Role)
		}
		if !strings.HasPrefix(b.Note, "[auto:verification]") {
			t.Fatalf("note missing provenance: %q", b.Note)
		}
		if strings.Contains(b.Snapshot.SourceTrafficID, "wrong") || strings.Contains(b.Snapshot.SourceTrafficID, "old") {
			t.Fatalf("unrelated exchange linked: %+v", b)
		}
		if seen[b.Snapshot.SourceTrafficID] {
			t.Fatal("duplicate linked")
		}
		seen[b.Snapshot.SourceTrafficID] = true
	}
	if again, err := fx.store.AutoBindFindingTraffic(ctx, fx.findingID); err != nil || again != 0 {
		t.Fatalf("second auto-bind added=%d err=%v, want 0/nil", again, err)
	}
	// Bindings remain editable/removable/orderable through the normal evidence API.
	first := list.Bindings[0]
	role, note := "proof", "manually reviewed"
	if err := fx.pg.EditFindingTraffic(ctx, fx.findingID, first.ID, list.Version, &role, &note, false, nil); err != nil {
		t.Fatalf("edit binding: %v", err)
	}
	list2, _ := fx.pg.GetFindingTraffic(ctx, fx.findingID)
	if list2.Bindings[0].Role != "proof" || list2.Bindings[0].Note != "manually reviewed" {
		t.Fatalf("binding edit not persisted: %+v", list2.Bindings[0])
	}
	reverse := make([]int64, len(list2.Bindings))
	for i := range list2.Bindings {
		reverse[i] = list2.Bindings[len(list2.Bindings)-1-i].ID
	}
	if err := fx.pg.EditFindingTraffic(ctx, fx.findingID, 0, list2.Version, nil, nil, false, reverse); err != nil {
		t.Fatalf("reorder binding: %v", err)
	}
	// Discovery-only finding (no verification record): exact match in task/finding window -> supporting.
	fx2 := newP5Fixture(t, "discovery")
	addVerifiedVerification(t, fx2.pg, fx2, now.Add(-10*time.Minute), now.Add(-9*time.Minute))
	seedP5Exchange(t, fx2.tr, "disc", now.Add(-30*time.Second), fx2.host, "GET", "https://"+fx2.host+"/api/users/1", reqHead, respHead, nil, []byte("ok"))
	added2, err := fx2.store.AutoBindFindingTraffic(ctx, fx2.findingID)
	if err != nil {
		t.Fatal(err)
	}
	list3, _ := fx2.pg.GetFindingTraffic(ctx, fx2.findingID)
	if added2 != 1 || len(list3.Bindings) != 1 || list3.Bindings[0].Role != "supporting" || !strings.HasPrefix(list3.Bindings[0].Note, "[auto:discovery]") {
		t.Fatalf("discovery auto-bind added=%d list=%+v", added2, list3.Bindings)
	}
}

func TestEvidenceBundlePreviewExportDownloadAndAttachments(t *testing.T) {
	fx := newP5Fixture(t, "bundle")
	ctx := context.Background()
	now := time.Now().UTC()
	addVerifiedVerification(t, fx.pg, fx, now.Add(-5*time.Minute), now)
	reqHead := "GET /api/users/1?access_token=urlSecret777 HTTP/1.1\r\nHost: " + fx.host + "\r\nAuthorization: Bearer bearerSecret123\r\nCookie: session=cookieSecret456\r\nX-Safe: ok\r\n"
	respHead := "HTTP/1.1 200 OK\r\nSet-Cookie: sid=setcookieSecret789\r\nContent-Type: application/json\r\n"
	respBody := []byte(`{"email":"alice@example.com","cpf":"123.456.789-09","card":"4111 1111 1111 1111","note":"token=bodyToken999"}`)
	reqBody := []byte(`id=1&password=passSecret111`)
	seedP5Exchange(t, fx.tr, "ev-1", now.Add(-time.Minute), fx.host, "GET",
		"https://"+fx.host+"/api/users/1?access_token=urlSecret777", reqHead, respHead, reqBody, respBody)
	if added, err := fx.store.AutoBindFindingTraffic(ctx, fx.findingID); err != nil || added != 1 {
		t.Fatalf("auto-bind before preview added=%d err=%v", added, err)
	}
	// Attachment upload/list/delete + validation.
	if _, err := fx.store.AddAttachment(ctx, fx.findingID, "../evil.png", []byte("\x89PNG\r\n\x1a\n"+strings.Repeat("a", 64)), "bad"); err == nil {
		t.Fatal("path traversal filename accepted")
	}
	if _, err := fx.store.AddAttachment(ctx, fx.findingID, "evil.html", []byte("<html><script>alert(1)</script></html>"), "bad"); err == nil {
		t.Fatal("disallowed attachment type accepted")
	}
	big := append([]byte("\x89PNG\r\n\x1a\n"), bytes.Repeat([]byte{0}, MaxAttachmentBytes)...)
	if _, err := fx.store.AddAttachment(ctx, fx.findingID, "big.png", big, "too big"); err == nil {
		t.Fatal("oversized attachment accepted")
	}
	pngData := append([]byte("\x89PNG\r\n\x1a\n"), bytes.Repeat([]byte{0x41}, 1024)...)
	att, err := fx.store.AddAttachment(ctx, fx.findingID, "proof.png", pngData, "screenshot of response")
	if err != nil {
		t.Fatalf("add attachment: %v", err)
	}
	if att.ContentType != "image/png" || att.SHA256 != sha256Hex(pngData) {
		t.Fatalf("attachment metadata wrong: %+v", att)
	}
	txtAtt, err := fx.store.AddAttachment(ctx, fx.findingID, "notes.txt", []byte("password=attachmentSecret123 email=carol@example.com"), "notes")
	if err != nil {
		t.Fatalf("add text attachment: %v", err)
	}
	var storedTxt []byte
	if err := fx.pg.QueryRow(`SELECT data FROM finding_attachments WHERE id=$1`, txtAtt.ID).Scan(&storedTxt); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(storedTxt), "attachmentSecret123") || strings.Contains(string(storedTxt), "carol@example.com") {
		t.Fatalf("text attachment stored raw secrets: %s", storedTxt)
	}
	atts, err := fx.store.ListAttachments(ctx, fx.findingID)
	if err != nil || len(atts) != 2 {
		t.Fatalf("list attachments=%+v err=%v", atts, err)
	}

	opts := BundleOptions{Platform: "bugpay", Language: "pt-BR", Final: false,
		VideoURL: "https://video.example.test/private/abc", Impact: "Leitura cross-tenant", Conclusion: "Confirmado"}
	preview, err := fx.store.FindingBundlePreview(ctx, fx.findingID, opts)
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	if preview.Final || !preview.Draft || !strings.Contains(preview.ReportMarkdown, "RASCUNHO") {
		t.Fatalf("draft state not marked: final=%v draft=%v md=%s", preview.Final, preview.Draft, preview.ReportMarkdown)
	}
	for _, want := range []string{"## Descrição", "## Etapas de Reprodução", "## Impacto", "## Conclusão", "## Vídeo (privado/não listado)", "https://video.example.test/private/abc", "Tester"} {
		if !strings.Contains(preview.ReportMarkdown, want) {
			t.Errorf("BugPay report missing %q:\n%s", want, preview.ReportMarkdown)
		}
	}
	if strings.Contains(preview.ReportMarkdown, "RASCUNHO") == false || strings.Contains(preview.ReportMarkdown, "final") && strings.Contains(preview.ReportMarkdown, "Relatório final") {
		t.Errorf("unexpected draft/final wording:\n%s", preview.ReportMarkdown)
	}
	if len(preview.Bindings) != 1 || len(preview.Attachments) != 2 || preview.Redaction.Count == 0 {
		t.Fatalf("preview missing data: bindings=%d attachments=%d redaction=%d", len(preview.Bindings), len(preview.Attachments), preview.Redaction.Count)
	}
	rawPreview, _ := json.Marshal(preview)
	for _, leaked := range []string{"bearerSecret123", "cookieSecret456", "setcookieSecret789", "urlSecret777", "bodyToken999", "passSecret111", "alice@example.com", "123.456.789-09", "4111 1111 1111 1111", "rawEvidenceBearerSecret", "evidenceToken123"} {
		if strings.Contains(string(rawPreview), leaked) || strings.Contains(preview.ReportMarkdown, leaked) {
			t.Fatalf("preview leaked %q", leaked)
		}
	}
	b := preview.Bindings[0]
	if strings.Contains(b.Curl, "bearerSecret123") || strings.Contains(b.Curl, "cookieSecret456") || strings.Contains(b.Curl, "Authorization") || strings.Contains(b.Curl, "Cookie") {
		t.Fatalf("curl leaked auth/cookie: %s", b.Curl)
	}
	if !strings.Contains(b.Curl, "X-Safe: ok") || !strings.Contains(b.Curl, "curl -i -sS") {
		t.Fatalf("curl not reproducible: %s", b.Curl)
	}
	if b.Request.Binary || b.Response.Binary || !strings.Contains(b.Response.Body, "[REDACTED") {
		t.Fatalf("body redaction/preview wrong: %+v", b.Response)
	}
	// Confirm gate.
	if _, err := fx.store.CreateFindingBundle(ctx, fx.findingID, opts, false); err == nil {
		t.Fatal("bundle export without redaction confirmation succeeded")
	}
	// Custom template with unknown placeholder is rejected.
	badOpts := opts
	badOpts.TemplateBody = "# {{.DoesNotExist}}"
	if _, err := fx.store.CreateFindingBundle(ctx, fx.findingID, badOpts, true); err == nil {
		t.Fatal("unknown template placeholder accepted")
	}
	// Export draft bundle v1.
	sum1, err := fx.store.CreateFindingBundle(ctx, fx.findingID, opts, true)
	if err != nil {
		t.Fatalf("create bundle v1: %v", err)
	}
	if sum1.Version != 1 || sum1.Final || sum1.SHA256 == "" || sum1.SizeBytes <= 0 || sum1.ReportSHA256 == "" || !sum1.RedactionReviewed {
		t.Fatalf("bad bundle summary: %+v", sum1)
	}
	// Export final bundle v2 after verification/final flag.
	optsFinal := opts
	optsFinal.Final = true
	sum2, err := fx.store.CreateFindingBundle(ctx, fx.findingID, optsFinal, true)
	if err != nil {
		t.Fatalf("create bundle v2: %v", err)
	}
	if sum2.Version != 2 || !sum2.Final || sum2.SHA256 == sum1.SHA256 {
		t.Fatalf("bad bundle v2: %+v", sum2)
	}
	list, err := fx.store.ListFindingBundles(ctx, fx.findingID)
	if err != nil || len(list) != 2 || list[0].Version != 2 {
		t.Fatalf("list bundles=%+v err=%v", list, err)
	}
	file, opened, err := fx.store.OpenFindingBundle(ctx, fx.findingID, 1)
	if err != nil {
		t.Fatalf("open bundle: %v", err)
	}
	zipData, err := io.ReadAll(file)
	file.Close()
	if err != nil {
		t.Fatal(err)
	}
	if sha256Hex(zipData) != sum1.SHA256 || int64(len(zipData)) != sum1.SizeBytes || opened.Version != 1 {
		t.Fatalf("bundle hash/size mismatch")
	}
	zr, err := zip.NewReader(bytes.NewReader(zipData), int64(len(zipData)))
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}
	entries := map[string][]byte{}
	for _, e := range zr.File {
		if strings.Contains(e.Name, "..") || strings.HasPrefix(e.Name, "/") || strings.Contains(e.Name, "\\") {
			t.Fatalf("unsafe zip entry %q", e.Name)
		}
		rc, err := e.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		entries[e.Name] = data
	}
	for _, required := range []string{"manifest.json", "report.md", "finding.json", "evidence/README.md"} {
		if _, ok := entries[required]; !ok {
			t.Errorf("zip missing %s (entries: %v)", required, mapKeys(entries))
		}
	}
	for _, suffix := range []string{"request.head", "response.head", "request.body", "response.body", "curl.sh", "metadata.json"} {
		found := false
		for name := range entries {
			if strings.HasPrefix(name, "evidence/") && strings.HasSuffix(name, suffix) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("zip missing evidence/*/%s (entries: %v)", suffix, mapKeys(entries))
		}
	}
	foundAtt := false
	for name := range entries {
		if strings.HasPrefix(name, "attachments/") && strings.HasSuffix(name, "-proof.png") {
			foundAtt = true
		}
	}
	if !foundAtt {
		t.Errorf("zip missing attachment (entries: %v)", mapKeys(entries))
	}
	if data, ok := entries[fmt.Sprintf("attachments/%d-notes.txt", txtAtt.ID)]; !ok || strings.Contains(string(data), "attachmentSecret123") || strings.Contains(string(data), "carol@example.com") || !strings.Contains(string(data), "[REDACTED") {
		t.Fatalf("text attachment bundle redaction wrong: ok=%v data=%q", ok, data)
	}
	// Verify manifest file hashes match zip entries.
	var manifest map[string]any
	if err := json.Unmarshal(entries["manifest.json"], &manifest); err != nil {
		t.Fatalf("manifest json: %v", err)
	}
	files, _ := manifest["files"].([]any)
	if len(files) == 0 {
		t.Fatal("manifest files list empty")
	}
	for _, raw := range files {
		m := raw.(map[string]any)
		name := m["path"].(string)
		data, ok := entries[name]
		if !ok {
			t.Fatalf("manifest lists missing file %q", name)
		}
		if sha256Hex(data) != m["sha256"].(string) || int64(len(data)) != int64(m["size_bytes"].(float64)) {
			t.Fatalf("manifest hash/size mismatch for %q", name)
		}
	}
	// No secrets anywhere in the ZIP.
	joined := ""
	for name, data := range entries {
		if name == "manifest.json" || name == "report.md" || name == "finding.json" || strings.HasSuffix(name, ".md") || strings.HasSuffix(name, ".json") || strings.HasSuffix(name, ".head") || strings.HasSuffix(name, ".body") || strings.HasSuffix(name, ".sh") {
			joined += "\n--" + name + "--\n" + string(data)
		}
	}
	for _, leaked := range []string{"bearerSecret123", "cookieSecret456", "setcookieSecret789", "urlSecret777", "bodyToken999", "passSecret111", "alice@example.com", "123.456.789-09", "4111 1111 1111 1111", "rawEvidenceBearerSecret", "evidenceToken123"} {
		if strings.Contains(joined, leaked) {
			t.Fatalf("bundle leaked %q", leaked)
		}
	}
	if string(entries["attachments/"+fmt.Sprintf("%d-proof.png", att.ID)]) != string(pngData) {
		t.Fatal("attachment bytes missing/changed in bundle")
	}
	if !strings.Contains(string(entries["report.md"]), "RASCUNHO") {
		t.Fatal("draft bundle report lacks draft notice")
	}
	// Unverified merge check: report.json says draft
	if !strings.Contains(string(entries["manifest.json"]), `"draft": true`) {
		t.Fatal("manifest missing draft=true")
	}
	if err := fx.store.DeleteAttachment(ctx, fx.findingID, att.ID); err != nil {
		t.Fatal(err)
	}
	if err := fx.store.DeleteAttachment(ctx, fx.findingID, att.ID); err == nil {
		t.Fatal("deleting missing attachment succeeded")
	}
	// Open missing bundle / invalid version.
	if _, _, err := fx.store.OpenFindingBundle(ctx, fx.findingID, 99); err == nil {
		t.Fatal("missing bundle opened")
	}
}

func mapKeys(m map[string][]byte) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestEvidenceTextRedactionDoesNotLeakKnownSecretFormats(t *testing.T) {
	cases := []string{
		"Cookie: session=abc123; csrf=def456",
		"Set-Cookie: sid=topsecret; HttpOnly",
		`{"access_token":"tok_ABCDEF123456","refresh_token":"ref_XYZ987654"}`,
		"client_secret=verysecretclientvalue",
		"https://user:supersecretpass@example.com/path",
		"AKIAIOSFODNN7EXAMPLE",
		"ghp_abcdefghijklmnopqrstuvwxyz123456",
		"Authorization: Bearer supersecretbearer",
		"email user@example.com cpf 123.456.789-09 card 4111 1111 1111 1111 fone (11) 99999-8888",
	}
	for _, in := range cases {
		out := RedactText(in, 2000)
		for _, marker := range []string{"abc123", "def456", "topsecret", "tok_ABCDEF123456", "ref_XYZ987654", "verysecretclientvalue", "supersecretpass", "AKIAIOSFODNN7EXAMPLE", "ghp_abcdefghijklmnopqrstuvwxyz123456", "supersecretbearer", "user@example.com", "123.456.789-09", "4111 1111 1111 1111", "99999-8888"} {
			if strings.Contains(out, marker) {
				t.Fatalf("RedactText leaked %q from %q -> %q", marker, in, out)
			}
		}
	}
}
