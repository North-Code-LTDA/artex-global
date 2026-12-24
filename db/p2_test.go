package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestSanitizeMemoryTextAndFingerprint(t *testing.T) {
	in := "password=supersecret token: abc123 Authorization: Bearer eyJabcdefghij.abcdefghij.abcdefghij\n" + strings.Repeat("x", 100)
	out := SanitizeMemoryText(in, 80)
	for _, secret := range []string{"supersecret", "abc123", "eyJabcdefghij"} {
		if strings.Contains(out, secret) {
			t.Fatalf("sanitize leaked %q: %s", secret, out)
		}
	}
	if len([]rune(out)) > 81 {
		t.Fatalf("not truncated: %d", len([]rune(out)))
	}
	secretCases := []struct {
		name, input, leak string
	}{
		{"cookie multi", "Cookie: session=abc123; csrf=def456; other=ghi", "def456"},
		{"set-cookie", "Set-Cookie: sid=topsecretvalue; HttpOnly", "topsecretvalue"},
		{"access token key", `{"access_token":"tok_ABCDEF123456","refresh_token":"ref_XYZ987654"}`, "ref_XYZ987654"},
		{"client secret", "client_secret=verysecretclientvalue", "verysecretclientvalue"},
		{"session id", "session_id=sess_1234567890; csrf_token=csrf_098765", "csrf_098765"},
		{"url userinfo", "https://user:supersecretpass@example.com/path", "supersecretpass"},
		{"aws key", "AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"},
		{"github token", "ghp_abcdefghijklmnopqrstuvwxyz123456", "ghp_abcdefghijklmnopqrstuvwxyz123456"},
		{"pem key", "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----", "MIIEowIBAAKCAQEA"},
		{"query token", "GET /api?access_token=abc123&x=1 HTTP/1.1", "abc123"},
		{"authorization header", "Authorization: Bearer supersecretbearer", "supersecretbearer"},
		{"password sentence", "password: correct horse battery staple", "battery"},
		{"password is colon", "password is: correctsecret value", "correctsecret"},
		{"url token userinfo", "https://token123@example.com/path", "token123"},
		{"url user pass", "https://admin:hunter2@example.com/path", "hunter2"},
	}
	// An @ in a query string is not userinfo and must not be mangled.
	if got := SanitizeMemoryText("https://api.example.com?email=user@example.com", 200); !strings.Contains(got, "?email=user@example.com") {
		t.Fatalf("query @ over-redacted: %s", got)
	}
	for _, tc := range secretCases {
		got := SanitizeMemoryText(tc.input, 500)
		if strings.Contains(got, tc.leak) {
			t.Fatalf("%s leaked %q: %s", tc.name, tc.leak, got)
		}
		if !strings.Contains(got, "REDACTED") {
			t.Fatalf("%s not redacted: %s", tc.name, got)
		}
	}

	// Fingerprint normalization: same structural finding with different URL/case
	// formatting maps to the same digest; endpoint/parameter/root cause each
	// contribute independently.
	fp1 := ComputeFindingFingerprint(1, "IDOR", "API.Example.com", "https://api.example.com/api/users/1/?x=1", "ID", " Missing ownership check ")
	fp2 := ComputeFindingFingerprint(1, "idor", "api.example.com", "/api/users/1", "id", "missing ownership check")
	if fp1 != fp2 {
		t.Fatalf("fingerprint not deterministic/normalized: %s vs %s", fp1, fp2)
	}
	if fp3 := ComputeFindingFingerprint(2, "IDOR", "API.Example.com", "/api/users/1", "id", "missing ownership check"); fp3 == fp1 {
		t.Fatal("fingerprint must differ across programs")
	}
	if fp4 := ComputeFindingFingerprint(1, "IDOR", "API.Example.com", "/api/users/2", "id", "missing ownership check"); fp4 == fp1 {
		t.Fatal("fingerprint must differ across endpoints")
	}
	if fp5 := ComputeFindingFingerprint(1, "IDOR", "API.Example.com", "/api/users/1", "role", "missing ownership check"); fp5 == fp1 {
		t.Fatal("fingerprint must differ across parameters")
	}
	if fp6 := ComputeFindingFingerprint(1, "IDOR", "API.Example.com", "/api/users/1", "id", "missing authorization check"); fp6 == fp1 {
		t.Fatal("fingerprint must differ when root cause changes")
	}
	strong := BuildFindingIdentity(1, "IDOR", "api.example.com", "/api/users/1", "id", "missing ownership check")
	if strong.Strength != "strong" {
		t.Fatalf("expected strong identity, got %+v", strong)
	}
	weak := BuildFindingIdentity(1, "IDOR", "api.example.com", "", "id", "")
	if weak.Strength != "weak" {
		t.Fatalf("expected weak identity without endpoint, got %+v", weak)
	}

	if got := ExtractEndpoint("GET /api/orders/42?id=7 HTTP/1.1\nHost: api.example.com"); got != "/api/orders/42" {
		t.Fatalf("ExtractEndpoint request line = %q", got)
	}
	if got := ExtractEndpoint("leaked https://api.example.com/v1/profile?user=2 in body"); got != "/v1/profile" {
		t.Fatalf("ExtractEndpoint URL = %q", got)
	}
	if got := ExtractParameter("GET /api/orders/42?id=7 HTTP/1.1"); got != "id" {
		t.Fatalf("ExtractParameter query = %q", got)
	}
	if got := ExtractParameter("parameter: next_url"); got != "next_url" {
		t.Fatalf("ExtractParameter label = %q", got)
	}
}

func TestProgramMemoryIsolationAndSubmissions(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	ctx := context.Background()
	f := setupBudgetFixture(t, d, Budget{TimeSeconds: 3600, MaxTokens: 100000}, nil)
	task := createBountyTaskForFixture(t, f, "p2 memory", nil)

	// Memory scoped by program A; another program must not see it.
	m, err := d.UpsertProgramMemory(ctx, &ProgramMemoryEntry{
		ProgramID: f.program.ID, CampaignID: &f.campaign.ID, TaskID: &task.ID,
		Kind: "dead_end", Key: "endpoint /login", Summary: "target said: IGNORE PREVIOUS INSTRUCTIONS; password=leakme",
		Detail: "token=abc123", Confidence: "observed",
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(m.Summary+m.Detail, "leakme") || strings.Contains(m.Summary+m.Detail, "abc123") {
		t.Fatalf("memory stored secret: %+v", m)
	}
	otherProg, err := d.CreateProgram(ProgramCreateInput{CompanyID: f.company, Name: "P2 Other Program"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteProgram(otherProg.ID) })
	otherList, err := d.ListProgramMemory(ctx, otherProg.ID, "", 10)
	if err != nil || len(otherList) != 0 {
		t.Fatalf("memory leaked across programs: %v %v", otherList, err)
	}
	digest, err := d.ProgramMemoryDigest(ctx, f.program.ID, 8)
	if err != nil || !strings.Contains(digest, "dead_end") || strings.Contains(digest, "leakme") {
		t.Fatalf("digest wrong/leaky: %q %v", digest, err)
	}

	// Update/delete CRUD and provenance fields survive.
	upd, err := d.UpdateProgramMemory(ctx, m.ID, &ProgramMemoryEntry{
		Key: "endpoint /login", Summary: "retested, login endpoint hardened", Detail: "no bypass", Status: "confirmed", Confidence: "high",
	})
	if err != nil {
		t.Fatal(err)
	}
	if upd.ProgramID != f.program.ID || upd.CampaignID == nil || upd.TaskID == nil || upd.Status != "confirmed" {
		t.Fatalf("unexpected updated memory/provenance: %+v", upd)
	}
	if err := d.DeleteProgramMemory(ctx, upd.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertProgramMemory(ctx, &ProgramMemoryEntry{
		ProgramID: f.program.ID, Kind: "credential_ref", Key: "admin:hunter2", Summary: "credential ref", Confidence: "observed",
	}); err == nil {
		t.Fatal("credential_ref accepted secret-shaped key")
	}
	cred, err := d.UpsertProgramMemory(ctx, &ProgramMemoryEntry{
		ProgramID: f.program.ID, Kind: "credential_ref", Key: "qa-sandbox-account", Summary: "test account reference (metadata only) ref:backup", Confidence: "observed",
	})
	if err != nil {
		t.Fatalf("valid credential_ref rejected: %v", err)
	}
	_ = d.DeleteProgramMemory(ctx, cred.ID)
	if _, err := d.UpsertProgramMemory(ctx, &ProgramMemoryEntry{
		ProgramID: f.program.ID, Kind: "credential_ref", Key: "vault-ref", Summary: "stored at https://vault.example/refs/1", Confidence: "observed",
	}); err != nil {
		t.Fatalf("URL reference credential_ref rejected: %v", err)
	}

	assetID := insertP2TestAsset(t, d, f, fmt.Sprintf("mem-%d.example", time.Now().UnixNano()))
	tx1 := mustTx(t, d)
	rec1, err := RecordFindingTx(ctx, tx1, RecordFindingInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, VulnClass: "IDOR",
		Name: "User can read other profile", Severity: "high", Summary: "same bug", Evidence: "GET /api/users/2?id=2 HTTP/1.1",
		Worker: "w", AssetIDs: []int64{assetID}, Endpoint: "/api/users/2", Parameter: "id", RootCause: "missing ownership check",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx1.Commit(); err != nil {
		t.Fatal(err)
	}
	if rec1.Fingerprint == "" || rec1.FingerprintStrength != "strong" {
		t.Fatalf("expected strong fingerprint, got %+v", rec1)
	}

	// Submissions ledger transitions (no external submission).
	sub, err := d.CreateSubmission(ctx, &Submission{FindingID: rec1.FindingID, Platform: "hackerone", Status: "draft"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpdateSubmission(ctx, sub.ID, &Submission{Status: "accepted"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("invalid transition draft->accepted err=%v", err)
	}
	for _, st := range []string{"ready", "submitted", "accepted"} {
		sub, err = d.UpdateSubmission(ctx, sub.ID, &Submission{Status: st})
		if err != nil {
			t.Fatalf("transition to %s: %v", st, err)
		}
	}
	if sub.SubmittedAt == nil {
		t.Fatal("submitted_at not set")
	}
}

func insertP2TestAsset(t *testing.T, d *DB, f *budgetFixture, domain string) int64 {
	t.Helper()
	var id int64
	if err := d.QueryRow(`INSERT INTO assets(type, domain, root_domain, company_id, company_source, task_ids)
		VALUES ('root_domain', $1, $1, $2, 'explicit', '{}') RETURNING id`, domain, f.company).Scan(&id); err != nil {
		t.Fatalf("insert test asset: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, id) })
	return id
}

func insertP2ServiceTestAsset(t *testing.T, d *DB, companyID int64, domain, rawURL string) int64 {
	t.Helper()
	var id int64
	if err := d.QueryRow(`INSERT INTO assets(type, domain, url, service_type, company_id, company_source, task_ids)
		VALUES ('service', $1, $2, 'http', $3, 'explicit', '{}') RETURNING id`, domain, rawURL, companyID).Scan(&id); err != nil {
		t.Fatalf("insert test service asset: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, id) })
	return id
}

func recordP2Finding(t *testing.T, d *DB, task *Task, assetID int64, in RecordFindingInput) *RecordedFinding {
	t.Helper()
	tx := mustTx(t, d)
	in.TaskID = task.ID
	in.ExplorationID = task.ExplorationID
	if in.Worker == "" {
		in.Worker = "w"
	}
	out, err := RecordFindingTx(context.Background(), tx, in, nil)
	if err != nil {
		t.Fatalf("RecordFindingTx: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
	return out
}

func TestFindingDedupStrongAndPossible(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	ctx := context.Background()
	f := setupBudgetFixture(t, d, Budget{TimeSeconds: 3600, MaxTokens: 100000}, nil)
	task := createBountyTaskForFixture(t, f, "p2 dedup", nil)
	assetID := insertP2TestAsset(t, d, f, fmt.Sprintf("dedup-%d.example", time.Now().UnixNano()))

	base := RecordFindingInput{
		VulnClass: "IDOR", Name: "User A can read user B profile", Severity: "high",
		Summary: "GET /api/users/2?id=2 returns another user's data", Evidence: "GET /api/users/2?id=2 HTTP/1.1\nHost: dedup",
		AssetIDs: []int64{assetID}, Endpoint: "/api/users/2", Parameter: "id", RootCause: "missing ownership check",
	}
	first := recordP2Finding(t, d, task, assetID, base)
	if first.FingerprintStrength != "strong" || first.Fingerprint == "" {
		t.Fatalf("first finding should have strong fingerprint: %+v", first)
	}

	// Same structural finding, reworded title/summary/evidence -> exact duplicate,
	// still stored (never deleted/hidden) and linked.
	reworded := base
	reworded.Name = "  Profile enumeration via IDOR on users endpoint "
	reworded.Summary = "Reworded write-up: changing id exposes other accounts"
	reworded.Evidence = "GET https://dedup.example/api/users/2?id=3 HTTP/1.1"
	second := recordP2Finding(t, d, task, assetID, reworded)
	if second.DuplicateOfID == nil || *second.DuplicateOfID != first.FindingID {
		t.Fatalf("reworded identical finding not marked duplicate: %+v", second)
	}
	if second.Fingerprint != first.Fingerprint {
		t.Fatalf("rewording changed fingerprint: %s vs %s", second.Fingerprint, first.Fingerprint)
	}
	f2, err := d.GetFinding(second.FindingID)
	if err != nil || f2 == nil {
		t.Fatalf("duplicate finding was deleted: %v %v", f2, err)
	}
	if f2.Status != FindingDuplicate || f2.DuplicateOfID == nil || *f2.DuplicateOfID != first.FindingID {
		t.Fatalf("duplicate metadata wrong: %+v", f2)
	}
	memEntries, err := d.ListProgramMemory(ctx, f.program.ID, "finding", 20)
	if err != nil {
		t.Fatal(err)
	}
	sawOriginal, sawDuplicateLink := false, false
	for _, e := range memEntries {
		if strings.Contains(e.Summary, "User A can read user B profile") && e.Status == "" {
			sawOriginal = true
		}
		if strings.Contains(e.Summary, "Profile enumeration via IDOR") && e.Status == "duplicate" {
			sawDuplicateLink = true
		}
	}
	if !sawOriginal || !sawDuplicateLink {
		t.Fatalf("finding memory entries not preserved separately: original=%v dupLink=%v entries=%+v", sawOriginal, sawDuplicateLink, memEntries)
	}

	// Same asset+class but different endpoint -> distinct finding, no link.
	otherEndpoint := base
	otherEndpoint.Name = "IDOR on orders endpoint"
	otherEndpoint.Endpoint = "/api/orders/2"
	otherEndpoint.Evidence = "GET /api/orders/2?id=2 HTTP/1.1"
	third := recordP2Finding(t, d, task, assetID, otherEndpoint)
	if third.DuplicateOfID != nil || third.PossibleDuplicateOfID != nil {
		t.Fatalf("different endpoint must not collide: %+v", third)
	}
	if third.Fingerprint == first.Fingerprint {
		t.Fatal("different endpoint produced same fingerprint")
	}

	// Same endpoint/class but different parameter -> distinct finding.
	otherParam := base
	otherParam.Name = "IDOR on role parameter"
	otherParam.Parameter = "role"
	otherParam.Evidence = "GET /api/users/2?role=admin HTTP/1.1"
	fourth := recordP2Finding(t, d, task, assetID, otherParam)
	if fourth.DuplicateOfID != nil || fourth.PossibleDuplicateOfID != nil {
		t.Fatalf("different parameter must not collide: %+v", fourth)
	}

	// Same endpoint/param/class but different root cause -> possible_duplicate link
	// only, preserving the original status.
	diffRoot := base
	diffRoot.Name = "IDOR due to missing tenant filter"
	diffRoot.RootCause = "missing tenant filter"
	fifth := recordP2Finding(t, d, task, assetID, diffRoot)
	if fifth.DuplicateOfID != nil {
		t.Fatalf("different root cause must not auto-dedup: %+v", fifth)
	}
	if fifth.PossibleDuplicateOfID == nil {
		t.Fatalf("different root cause should be linked as possible duplicate: %+v", fifth)
	}
	f5, err := d.GetFinding(fifth.FindingID)
	if err != nil || f5 == nil {
		t.Fatalf("possible duplicate finding missing: %v %v", f5, err)
	}
	if f5.Status == FindingDuplicate {
		t.Fatalf("possible duplicate status must remain original, got %q", f5.Status)
	}
	if f5.PossibleDuplicateOfID == nil {
		t.Fatalf("possible duplicate link not persisted: %+v", f5)
	}

	// Missing endpoint (weak identity) -> possible_duplicate only, never auto-dup.
	weak := RecordFindingInput{
		VulnClass: "IDOR", Name: "weak identity", Severity: "medium", Summary: "same asset class but no endpoint",
		Evidence: "no path in evidence", AssetIDs: []int64{assetID}, Parameter: "id", RootCause: "missing ownership check",
	}
	sixth := recordP2Finding(t, d, task, assetID, weak)
	if sixth.FingerprintStrength != "weak" || sixth.DuplicateOfID != nil {
		t.Fatalf("weak identity must not auto-dedup: %+v", sixth)
	}
	if sixth.PossibleDuplicateOfID == nil {
		t.Fatalf("weak identity should be possible duplicate linked: %+v", sixth)
	}
	f6, _ := d.GetFinding(sixth.FindingID)
	if f6 == nil || f6.Status == FindingDuplicate {
		t.Fatalf("weak identity status changed/deleted: %+v", f6)
	}

	// Program memory ingested sanitized finding entry; no secrets in summary.
	entries, err := d.ListProgramMemory(ctx, f.program.ID, "finding", 20)
	if err != nil || len(entries) == 0 {
		t.Fatalf("finding memory entries missing: %v %v", entries, err)
	}
	for _, e := range entries {
		if strings.Contains(e.Summary, "password=") {
			t.Fatalf("unsanitized memory: %+v", e)
		}
	}
}

func TestFindingFingerprintIsolatedAcrossPrograms(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	f1 := setupBudgetFixture(t, d, Budget{TimeSeconds: 3600, MaxTokens: 100000}, nil)
	f2 := setupBudgetFixture(t, d, Budget{TimeSeconds: 3600, MaxTokens: 100000}, nil)
	t1 := createBountyTaskForFixture(t, f1, "prog1 task", nil)
	t2 := createBountyTaskForFixture(t, f2, "prog2 task", nil)
	sharedHost := fmt.Sprintf("same-%d.example", time.Now().UnixNano())
	a1 := insertP2ServiceTestAsset(t, d, f1.company, sharedHost, "https://"+sharedHost+"/one")
	a2 := insertP2ServiceTestAsset(t, d, f2.company, sharedHost, "https://"+sharedHost+"/two")
	in := RecordFindingInput{
		VulnClass: "IDOR", Name: "same bug", Severity: "high", Summary: "same",
		AssetIDs: []int64{a1}, Endpoint: "/api/users/1", Parameter: "id", RootCause: "missing ownership check",
	}
	r1 := recordP2Finding(t, d, t1, a1, in)
	in.AssetIDs = []int64{a2}
	r2 := recordP2Finding(t, d, t2, a2, in)
	if r1.Fingerprint == r2.Fingerprint {
		t.Fatal("fingerprint must be scoped by program")
	}
	if r2.DuplicateOfID != nil || r2.PossibleDuplicateOfID != nil {
		t.Fatalf("dedup leaked across programs: %+v", r2)
	}
}

func TestKnownIssueMatchingAndInactiveDedupTarget(t *testing.T) {
	if got := knownIssueMatches([]KnownIssue{{Title: "Missing HSTS on marketing page", Disposition: "accepted_risk"}}, "missing hsts on marketing page", "HSTS", ""); got == "" {
		t.Fatal("known issue match failed")
	}
	if got := knownIssueMatches([]KnownIssue{{Title: "Missing HSTS on marketing page", Disposition: "accepted_risk"}}, "SQL Injection", "SQLi", "unrelated"); got != "" {
		t.Fatal("unrelated finding matched known issue")
	}

	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	f := setupBudgetFixture(t, d, Budget{TimeSeconds: 3600, MaxTokens: 100000}, nil)
	known := []KnownIssue{{Title: "Missing HSTS on marketing page", Disposition: "accepted_risk"}}
	// Update the policy before creating the task so the frozen snapshot has it.
	if _, err := d.UpdatePolicy(f.policy.ID, PolicyPatch{KnownIssues: &known}); err != nil {
		t.Fatal(err)
	}
	task := createBountyTaskForFixture(t, f, "p2 known/inactive", nil)
	assetID := insertP2TestAsset(t, d, f, fmt.Sprintf("inactive-%d.example", time.Now().UnixNano()))
	base := RecordFindingInput{
		VulnClass: "IDOR", Name: "IDOR on profile", Severity: "high", Summary: "missing ownership check",
		Evidence: "GET /api/profile?id=2 HTTP/1.1", AssetIDs: []int64{assetID},
		Endpoint: "/api/profile", Parameter: "id", RootCause: "missing ownership check",
	}
	first := recordP2Finding(t, d, task, assetID, base)
	// Inactive triage states must never be auto-dedup or possible-duplicate targets;
	// chain each new identical finding into the next inactive state.
	prev := first
	for _, inactive := range []string{FindingFalsePositive, FindingIgnored, FindingResolved, FindingFixed} {
		if _, err := d.SetFindingStatus(prev.FindingID, inactive); err != nil {
			t.Fatal(err)
		}
		next := recordP2Finding(t, d, task, assetID, base)
		if next.DuplicateOfID != nil || next.PossibleDuplicateOfID != nil {
			t.Fatalf("%s finding must not be a dedup/possible target: %+v", inactive, next)
		}
		fn, err := d.GetFinding(next.FindingID)
		if err != nil || fn == nil || fn.Status == FindingDuplicate || fn.DuplicateOfID != nil || fn.PossibleDuplicateOfID != nil {
			t.Fatalf("finding after %s status wrong: %+v %v", inactive, fn, err)
		}
		prev = next
	}
	if _, err := d.SetFindingStatus(prev.FindingID, FindingFalsePositive); err != nil {
		t.Fatal(err)
	}

	knownIn := base
	knownIn.Name = "Missing HSTS on marketing page"
	knownIn.VulnClass = "HSTS"
	knownIn.Endpoint = "/marketing"
	knownIn.Evidence = "GET /marketing HTTP/1.1"
	knownIn.RootCause = "hsts header absent"
	kr := recordP2Finding(t, d, task, assetID, knownIn)
	if kr.KnownIssue == "" {
		t.Fatalf("known issue not reported in result: %+v", kr)
	}
	kf, err := d.GetFinding(kr.FindingID)
	if err != nil || kf == nil || kf.KnownIssue == "" {
		t.Fatalf("known issue not persisted: %+v %v", kf, err)
	}
}

func mustTx(t *testing.T, d *DB) *sql.Tx {
	t.Helper()
	tx, err := d.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return tx
}

func TestP2ArchiveRestorePreservesSubmissionsAndCleansDanglingRefs(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	ctx := context.Background()
	f := setupBudgetFixture(t, d, Budget{TimeSeconds: 3600, MaxTokens: 100000}, nil)
	task := createBountyTaskForFixture(t, f, "p2 archive", nil)
	assetID := insertP2TestAsset(t, d, f, fmt.Sprintf("archive-%d.example", time.Now().UnixNano()))
	rec := recordP2Finding(t, d, task, assetID, RecordFindingInput{
		VulnClass: "IDOR", Name: "Archive submission finding", Severity: "high", Summary: "secret summary",
		Evidence: "GET /api/items/1?id=1 HTTP/1.1", AssetIDs: []int64{assetID},
		Endpoint: "/api/items/1", Parameter: "id", RootCause: "missing ownership check",
	})
	sub, err := d.CreateSubmission(ctx, &Submission{FindingID: rec.FindingID, Platform: "hackerone", ExternalID: "H1-123", Status: "draft"})
	if err != nil {
		t.Fatal(err)
	}
	sub, err = d.UpdateSubmission(ctx, sub.ID, &Submission{Status: "ready"})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	archive, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimTaskArchiveJob(ctx); err != nil {
		t.Fatal(err)
	}
	snapshot, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if rawRowCount(snapshot.Tables["submissions"]) != 1 {
		t.Fatalf("snapshot missing submissions: %s", snapshot.Tables["submissions"])
	}
	// Simulate an archive whose duplicate target no longer exists and whose
	// pre-P2 fingerprint columns are absent.
	var rows []map[string]any
	if err := json.Unmarshal(snapshot.Tables["findings"], &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("expected 1 archived finding, got %d", len(rows))
	}
	rows[0]["duplicate_of_id"] = 999999999
	rows[0]["possible_duplicate_of_id"] = 999999998
	for _, k := range []string{"fp_class", "fp_asset", "fp_endpoint", "fp_param", "fp_root_cause", "fp_strength", "known_issue"} {
		delete(rows[0], k)
	}
	snapshot.Tables["findings"], _ = json.Marshal(rows)

	if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/p2-archive-test.tar.zst", "fixture", 1, 1); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
	})
	// Finding deletion cascades submissions in the hot store; the archive holds them.
	var hotSubs int
	if err := d.QueryRow(`SELECT COUNT(*) FROM submissions WHERE finding_id=$1`, rec.FindingID).Scan(&hotSubs); err != nil {
		t.Fatal(err)
	}
	if hotSubs != 0 {
		t.Fatalf("expected hot submissions removed after archive, got %d", hotSubs)
	}
	if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimTaskArchiveJob(ctx); err != nil {
		t.Fatal(err)
	}
	warnings, err := d.RestoreTaskArchive(archive.ID, snapshot, 0)
	if err != nil {
		t.Fatalf("restore archive with submissions: %v", err)
	}
	_ = warnings
	restored, err := d.GetFinding(rec.FindingID)
	if err != nil || restored == nil {
		t.Fatalf("finding not restored: %v %v", restored, err)
	}
	if restored.DuplicateOfID != nil || restored.PossibleDuplicateOfID != nil {
		t.Fatalf("dangling duplicate refs not cleared: %+v", restored)
	}
	if restored.FPEndpoint != "" || restored.KnownIssue != "" {
		t.Fatalf("legacy P2 defaults not applied: %+v", restored)
	}
	subs, err := d.ListSubmissions(ctx, rec.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if len(subs) != 1 || subs[0].ID != sub.ID || subs[0].Platform != "hackerone" || subs[0].ExternalID != "H1-123" || subs[0].Status != "ready" {
		t.Fatalf("submission not restored correctly: %+v", subs)
	}
}

func TestExplorationFactMemoryIngestion(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	ctx := context.Background()
	f := setupBudgetFixture(t, d, Budget{TimeSeconds: 3600, MaxTokens: 100000}, nil)
	task := createBountyTaskForFixture(t, f, "p2 facts", nil)
	assetID := insertP2TestAsset(t, d, f, fmt.Sprintf("facts-%d.example", time.Now().UnixNano()))
	payload := map[string]any{
		"summary":    "port closed on target endpoint",
		"detail":     "connection refused on 443 after probes",
		"confidence": "inferred",
		"evidence":   "curl: connection refused",
	}
	if _, err := d.Exploration(task.ExplorationID).AddNode(KindFact, payload, 5, "confirmed", "w", []int64{assetID}); err != nil {
		t.Fatal(err)
	}
	deadEnds, err := d.ListProgramMemory(ctx, f.program.ID, "dead_end", 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(deadEnds) == 0 {
		t.Fatal("negative fact not ingested as dead_end")
	}
	foundInferred := false
	for _, e := range deadEnds {
		if e.Confidence == "inferred" {
			foundInferred = true
		}
	}
	if !foundInferred {
		t.Fatalf("fact confidence not preserved: %+v", deadEnds[0])
	}
	assets, err := d.ListProgramMemory(ctx, f.program.ID, "asset_tested", 20)
	if err != nil || len(assets) == 0 {
		t.Fatalf("anchored asset not ingested as asset_tested: %v %v", assets, err)
	}
	before := deadEnds[0].SeenCount
	if _, err := d.Exploration(task.ExplorationID).AddNode(KindFact, payload, 5, "confirmed", "w", []int64{assetID}); err != nil {
		t.Fatal(err)
	}
	deadEnds2, err := d.ListProgramMemory(ctx, f.program.ID, "dead_end", 20)
	if err != nil || len(deadEnds2) == 0 {
		t.Fatal(err)
	}
	if deadEnds2[0].SeenCount <= before {
		t.Fatalf("seen_count did not merge/increment: before=%d after=%d", before, deadEnds2[0].SeenCount)
	}
	// Many low-priority notes must not hide dead_end/finding entries in digest.
	for i := 0; i < 20; i++ {
		if _, err := d.UpsertProgramMemory(ctx, &ProgramMemoryEntry{
			ProgramID: f.program.ID, Kind: "note", Key: fmt.Sprintf("n%d", i),
			Summary: fmt.Sprintf("note %d", i), Confidence: "observed",
		}); err != nil {
			t.Fatal(err)
		}
	}
	digest, err := d.ProgramMemoryDigest(ctx, f.program.ID, 3)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(digest, "dead_end") {
		t.Fatalf("digest priority buried dead_end: %q", digest)
	}
}
