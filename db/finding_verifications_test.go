package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func cleanupVerificationConversations(t *testing.T, d *DB, findingID int64) {
	t.Helper()
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM conversations WHERE id IN (SELECT conversation_id FROM finding_verifications WHERE finding_id=$1)`, findingID)
	})
}

func TestFindingVerificationLifecycleSanitizationAndManualDecision(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	ctx := context.Background()

	prevFlag, hadPrev, _ := d.GetSetting(SettingFindingVerificationEnabled)
	t.Cleanup(func() {
		if hadPrev {
			_ = d.SetSetting(SettingFindingVerificationEnabled, prevFlag)
		} else {
			_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, SettingFindingVerificationEnabled)
		}
	})
	prevCampaign, hadPrevCampaign, _ := d.GetSetting("campaign_enabled")
	t.Cleanup(func() {
		if hadPrevCampaign {
			_ = d.SetSetting("campaign_enabled", prevCampaign)
		} else {
			_, _ = d.Exec(`DELETE FROM settings WHERE key='campaign_enabled'`)
		}
	})
	if err := d.SetBool("campaign_enabled", true); err != nil {
		t.Fatal(err)
	}
	if err := d.SetBool(SettingFindingVerificationEnabled, true); err != nil {
		t.Fatal(err)
	}
	f := setupBudgetFixture(t, d, Budget{TimeSeconds: 3600, MaxTokens: 100000}, nil)
	task := createBountyTaskForFixture(t, f, "p3 db lifecycle", nil)
	domain := fmt.Sprintf("verify-%d.example", time.Now().UnixNano())
	assetID := insertP2TestAsset(t, d, f, domain)

	rec := recordP2Finding(t, d, task, assetID, RecordFindingInput{
		VulnClass: "IDOR", Name: "verify user profile", Severity: "high",
		Summary: "user can read other profile alice@example.com", Evidence: "GET /api/users/2?id=2 HTTP/1.1\npassword=supersecret alice@example.com",
		AssetIDs: []int64{assetID}, Endpoint: "/api/users/2", Parameter: "id", RootCause: "missing ownership check",
	})
	cleanupVerificationConversations(t, d, rec.FindingID)

	fnd, err := d.GetFinding(rec.FindingID)
	if err != nil || fnd == nil {
		t.Fatalf("GetFinding: %v %v", fnd, err)
	}
	if fnd.VerificationStatus != VerificationQueued || fnd.ReportFinal || fnd.VerifiedAt != nil {
		t.Fatalf("auto verification did not queue safely: %+v", fnd)
	}
	rows, err := d.ListFindingVerifications(ctx, rec.FindingID)
	if err != nil || len(rows) != 1 {
		t.Fatalf("expected one queued verification, got %+v err=%v", rows, err)
	}
	v := rows[0]
	if v.Kind != "auto" || v.Status != VerificationJobQueued || v.ConversationID == nil {
		t.Fatalf("unexpected auto verification: %+v", v)
	}
	convID := *v.ConversationID
	if strings.Contains(string(v.Snapshot), "alice@example.com") || strings.Contains(string(v.Snapshot), "supersecret") {
		t.Fatalf("snapshot leaked raw PII/secret: %s", v.Snapshot)
	}
	if !strings.Contains(string(v.Snapshot), domain) || !strings.Contains(string(v.Snapshot), "/api/users/2") {
		t.Fatalf("snapshot lost structural target data: %s", v.Snapshot)
	}

	// Concurrent claim is atomic.
	started, err := d.StartFindingVerification(ctx, v.ID)
	if err != nil || !started {
		t.Fatalf("start verification: %v %v", started, err)
	}
	if again, _ := d.StartFindingVerification(ctx, v.ID); again {
		t.Fatal("verification claimed twice")
	}
	if fndRun, _ := d.GetFinding(rec.FindingID); fndRun.VerificationStatus != VerificationRunning || fndRun.VerifiedAt != nil || fndRun.ReportFinal {
		t.Fatalf("start should move finding to verifying: %+v", fndRun)
	}

	// Invalid verified shapes are rejected.
	if err := d.RecordFindingVerificationResult(ctx, convID, VerificationResultInput{
		Verdict: VerificationVerified, Summary: "ok", Rationale: "tested", Evidence: "GET /api/users/2 -> 200",
		Checks: VerificationChecks{ScopeOK: true}, SeverityVerdict: "high",
	}); !errors.Is(err, ErrValidation) {
		t.Fatalf("verified with missing checks: %v", err)
	}
	if err := d.RecordFindingVerificationResult(ctx, convID, VerificationResultInput{
		Verdict: VerificationDuplicate, Summary: "dup", Rationale: "same bug", Evidence: "GET /api/users/2",
		Checks: VerificationChecks{DuplicateChecked: true}, DuplicateOfID: &rec.FindingID,
	}); !errors.Is(err, ErrValidation) {
		t.Fatalf("self duplicate accepted: %v", err)
	}

	// A staged verified verdict with raw PII/secrets is sanitized and does not
	// confirm the finding until the turn completes successfully.
	err = d.RecordFindingVerificationResult(ctx, convID, VerificationResultInput{
		Verdict: VerificationVerified, Summary: "reproduced alice@example.com",
		Rationale: "password=supersecret shows impact", Evidence: "GET /api/users/2 -> email alice@example.com token=supersecret",
		Checks:          VerificationChecks{ScopeOK: true, Reproducible: true, EvidenceOK: true, ImpactOK: true, SeverityOK: true, DuplicateChecked: true, PIIChecked: true},
		SeverityVerdict: "high", PIISecrets: []string{"email at /api/users/2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	staged, err := d.FindingVerificationByID(ctx, v.ID)
	if err != nil || staged == nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"alice@example.com", "supersecret"} {
		if strings.Contains(staged.Summary+staged.Rationale+staged.Evidence, raw) {
			t.Fatalf("verification output leaked %q: %+v", raw, staged)
		}
	}
	joinedPII := strings.Join(staged.PIISecrets, " | ")
	if !strings.Contains(joinedPII, "email") {
		t.Fatalf("auto-detected PII category missing: %v", staged.PIISecrets)
	}
	if fnd, _ := d.GetFinding(rec.FindingID); fnd.VerificationStatus != VerificationRunning {
		t.Fatalf("staged verdict should keep finding verifying before finish: %+v", fnd)
	}

	// Failure/cancellation clears the staged verdict and keeps the finding in error.
	if err := d.FinishFindingVerification(ctx, v.ID, VerificationJobFailed, "interrupted test", VerificationUsage{LLMCalls: 1}); err != nil {
		t.Fatal(err)
	}
	sealed, _ := d.FindingVerificationByID(ctx, v.ID)
	if sealed == nil || sealed.Status != VerificationJobFailed || sealed.Verdict != "" {
		t.Fatalf("failed seal retained verdict: %+v", sealed)
	}
	fnd, _ = d.GetFinding(rec.FindingID)
	if fnd.VerificationStatus != VerificationError || fnd.ReportFinal || fnd.VerifiedAt != nil {
		t.Fatalf("failed verification confirmed finding: %+v", fnd)
	}
	// Terminal seals are immutable: a late completed callback cannot confirm.
	if err := d.FinishFindingVerification(ctx, v.ID, VerificationJobCompleted, "", VerificationUsage{}); err != nil {
		t.Fatal(err)
	}
	if fnd, _ = d.GetFinding(rec.FindingID); fnd.VerificationStatus != VerificationError {
		t.Fatalf("late finish mutated sealed verification: %+v", fnd)
	}

	// Retry in a new clean conversation; completed verified applies and promotes
	// an existing report to final.
	v2, created, err := d.CreateFindingVerification(ctx, rec.FindingID, "retry")
	if err != nil || !created || v2 == nil || v2.ConversationID == nil {
		t.Fatalf("retry create: %+v created=%v err=%v", v2, created, err)
	}
	cleanupVerificationConversations(t, d, rec.FindingID)
	if same, created2, err := d.CreateFindingVerification(ctx, rec.FindingID, "manual"); err != nil || created2 || same.ID != v2.ID {
		t.Fatalf("active retry not deduped: %+v %v %v", same, created2, err)
	}
	if _, err := d.StartFindingVerification(ctx, v2.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordFindingVerificationResult(ctx, *v2.ConversationID, VerificationResultInput{
		Verdict: VerificationVerified, Summary: "reproduced", Rationale: "live response shows other account", Evidence: "GET /api/users/2 -> 200",
		Checks:          VerificationChecks{ScopeOK: true, Reproducible: true, EvidenceOK: true, ImpactOK: true, SeverityOK: true, DuplicateChecked: true, PIIChecked: true},
		SeverityVerdict: "high",
	}); err != nil {
		t.Fatal(err)
	}
	if err := d.FinishFindingVerification(ctx, v2.ID, VerificationJobCompleted, "", VerificationUsage{InputTokens: 10, OutputTokens: 5, LLMCalls: 1, BudgetAccounted: true}); err != nil {
		t.Fatal(err)
	}
	fnd, _ = d.GetFinding(rec.FindingID)
	if fnd.VerificationStatus != VerificationVerified || fnd.VerifiedAt == nil || fnd.ReportFinal {
		t.Fatalf("completed verified wrong finding state: %+v", fnd)
	}
	if _, err := d.SetFindingReportVersionByNodeID(ctx, rec.NodeID, "## Final report", nil); err != nil {
		t.Fatal(err)
	}
	fnd, _ = d.GetFinding(rec.FindingID)
	if !fnd.ReportFinal {
		t.Fatal("verified report was not marked final")
	}

	// Manual audited decision: needs_evidence demotes final report to draft.
	if _, err := d.CreateManualVerificationDecision(ctx, rec.FindingID, VerificationNeedsEvidence, "manual review alice@example.com", "evidence insufficient, token=manualsecret", "high", nil); err != nil {
		t.Fatal(err)
	}
	fnd, _ = d.GetFinding(rec.FindingID)
	if fnd.VerificationStatus != VerificationNeedsEvidence || fnd.VerifiedAt != nil || fnd.ReportFinal {
		t.Fatalf("manual needs_evidence state wrong: %+v", fnd)
	}
	history, _ := d.ListFindingVerifications(ctx, rec.FindingID)
	if len(history) != 3 || history[0].Kind != "decision" || history[0].AgentKey != "human" || !history[0].Usage.ManualDecision {
		t.Fatalf("manual decision not audited in history: %+v", history)
	}
	if strings.Contains(history[0].Summary, "alice@example.com") || strings.Contains(history[0].Rationale, "manualsecret") {
		t.Fatalf("manual decision persisted raw PII/secret: %+v", history[0])
	}
	if !strings.Contains(strings.Join(history[0].PIISecrets, " "), "email") || !strings.Contains(strings.Join(history[0].PIISecrets, " "), "secret_kv") {
		t.Fatalf("manual decision did not record detected PII/secrets: %v", history[0].PIISecrets)
	}

	// Second finding recorded with flag off (no auto queue), then manual duplicate
	// decision links to the first finding without deleting either.
	if err := d.SetBool(SettingFindingVerificationEnabled, false); err != nil {
		t.Fatal(err)
	}
	rec2 := recordP2Finding(t, d, task, assetID, RecordFindingInput{
		VulnClass: "IDOR", Name: "different endpoint", Severity: "medium",
		Summary: "other profile endpoint", Evidence: "GET /api/other/2 HTTP/1.1",
		AssetIDs: []int64{assetID}, Endpoint: "/api/other/2", Parameter: "id", RootCause: "missing ownership check",
	})
	cleanupVerificationConversations(t, d, rec2.FindingID)
	if rows2, _ := d.ListFindingVerifications(ctx, rec2.FindingID); len(rows2) != 0 {
		t.Fatalf("flag off should not auto queue: %+v", rows2)
	}
	// Flag off keeps legacy report-final semantics even for campaign findings.
	if _, err := d.SetFindingReportVersionByNodeID(ctx, rec2.NodeID, "## legacy flag-off report", nil); err != nil {
		t.Fatal(err)
	}
	if f2Legacy, _ := d.GetFinding(rec2.FindingID); !f2Legacy.ReportFinal {
		t.Fatalf("flag-off report must remain final legacy: %+v", f2Legacy)
	}
	if err := d.SyncFindingReportFinal(ctx, false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.CreateFindingVerification(ctx, rec2.FindingID, "manual"); !errors.Is(err, ErrValidation) {
		t.Fatalf("manual queue with flag off: %v", err)
	}
	if err := d.SetBool(SettingFindingVerificationEnabled, true); err != nil {
		t.Fatal(err)
	}
	dupTarget := rec.FindingID
	dupRow, err := d.CreateManualVerificationDecision(ctx, rec2.FindingID, VerificationDuplicate, "same root cause", "fingerprint/endpoint evidence matches verified finding", "", &dupTarget)
	if err != nil || dupRow == nil || dupRow.DuplicateOfID == nil || *dupRow.DuplicateOfID != dupTarget {
		t.Fatalf("manual duplicate decision: %+v err=%v", dupRow, err)
	}
	f2, _ := d.GetFinding(rec2.FindingID)
	if f2.VerificationStatus != VerificationDuplicate || f2.Status != FindingDuplicate || f2.DuplicateOfID == nil || *f2.DuplicateOfID != dupTarget {
		t.Fatalf("duplicate link wrong: %+v", f2)
	}
	if _, err := d.GetFinding(rec.FindingID); err != nil {
		t.Fatal("duplicate decision deleted target")
	}

	// Duplicate across programs is rejected.
	fOther := setupBudgetFixture(t, d, Budget{TimeSeconds: 3600, MaxTokens: 100000}, nil)
	taskOther := createBountyTaskForFixture(t, fOther, "p3 other program", nil)
	assetOther := insertP2TestAsset(t, d, fOther, fmt.Sprintf("other-%d.example", time.Now().UnixNano()))
	if err := d.SetBool(SettingFindingVerificationEnabled, false); err != nil {
		t.Fatal(err)
	}
	recOther := recordP2Finding(t, d, taskOther, assetOther, RecordFindingInput{
		VulnClass: "IDOR", Name: "other program", Severity: "low", Summary: "other", Evidence: "GET /x",
		AssetIDs: []int64{assetOther}, Endpoint: "/x", Parameter: "id", RootCause: "other",
	})
	cleanupVerificationConversations(t, d, recOther.FindingID)
	if err := d.SetBool(SettingFindingVerificationEnabled, true); err != nil {
		t.Fatal(err)
	}
	badTarget := rec.FindingID
	if _, err := d.CreateManualVerificationDecision(ctx, recOther.FindingID, VerificationDuplicate, "dup", "cross-program", "", &badTarget); !errors.Is(err, ErrConflict) {
		t.Fatalf("cross-program duplicate should conflict: %v", err)
	}
	missingTarget := int64(999999999)
	if _, err := d.CreateManualVerificationDecision(ctx, rec2.FindingID, VerificationDuplicate, "dup", "missing target", "", &missingTarget); !errors.Is(err, ErrConflict) {
		t.Fatalf("missing duplicate target should conflict: %v", err)
	}
}

func TestFindingVerificationRecoverAndPIIHelpers(t *testing.T) {
	if got := DetectVerificationSensitive("contact bob@example.org cpf 123.456.789-09 token=secretvalue"); !containsAll(got, "email", "cpf", "secret_kv") {
		t.Fatalf("PII categories missing: %v", got)
	}
	redacted := sanitizeVerificationText("email bob@example.org password=secretvalue", 300)
	if strings.Contains(redacted, "bob@example.org") || strings.Contains(redacted, "secretvalue") {
		t.Fatalf("PII not redacted: %s", redacted)
	}
	// 15-digit Amex and 16-digit Visa cards are both detected and redacted.
	if got := DetectVerificationSensitive("amex 378282246310005 visa 4111111111111111"); !containsAll(got, "credit_card") {
		t.Fatalf("card detection missing: %v", got)
	}
	cardsRedacted := sanitizeVerificationText("amex 378282246310005 visa 4111111111111111", 300)
	if strings.Contains(cardsRedacted, "378282246310005") || strings.Contains(cardsRedacted, "4111111111111111") || !strings.Contains(cardsRedacted, "[REDACTED_CARD]") {
		t.Fatalf("cards not redacted: %s", cardsRedacted)
	}

	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	ctx := context.Background()
	prevFlag, hadPrev, _ := d.GetSetting(SettingFindingVerificationEnabled)
	t.Cleanup(func() {
		if hadPrev {
			_ = d.SetSetting(SettingFindingVerificationEnabled, prevFlag)
		} else {
			_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, SettingFindingVerificationEnabled)
		}
	})
	prevCampaign, hadPrevCampaign, _ := d.GetSetting("campaign_enabled")
	t.Cleanup(func() {
		if hadPrevCampaign {
			_ = d.SetSetting("campaign_enabled", prevCampaign)
		} else {
			_, _ = d.Exec(`DELETE FROM settings WHERE key='campaign_enabled'`)
		}
	})
	_ = d.SetBool("campaign_enabled", true)
	_ = d.SetBool(SettingFindingVerificationEnabled, true)
	f := setupBudgetFixture(t, d, Budget{TimeSeconds: 3600, MaxTokens: 100000}, nil)
	task := createBountyTaskForFixture(t, f, "p3 db recover", nil)
	assetID := insertP2TestAsset(t, d, f, fmt.Sprintf("recover-%d.example", time.Now().UnixNano()))
	rec := recordP2Finding(t, d, task, assetID, RecordFindingInput{
		VulnClass: "XSS", Name: "recover test", Severity: "medium", Summary: "recover",
		Evidence: "GET /r", AssetIDs: []int64{assetID}, Endpoint: "/r", Parameter: "q", RootCause: "unsafe output",
	})
	cleanupVerificationConversations(t, d, rec.FindingID)
	rows, err := d.ListFindingVerifications(ctx, rec.FindingID)
	if err != nil || len(rows) != 1 || rows[0].ConversationID == nil {
		t.Fatalf("rows=%+v err=%v", rows, err)
	}
	v := rows[0]
	if _, err := d.StartFindingVerification(ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordFindingVerificationResult(ctx, *v.ConversationID, VerificationResultInput{
		Verdict: VerificationVerified, Summary: "staged before crash", Rationale: "staged", Evidence: "GET /r -> 200",
		Checks:          VerificationChecks{ScopeOK: true, Reproducible: true, EvidenceOK: true, ImpactOK: true, SeverityOK: true, DuplicateChecked: true, PIIChecked: true},
		SeverityVerdict: "medium",
	}); err != nil {
		t.Fatal(err)
	}
	if err := d.RecoverFindingVerifications(ctx); err != nil {
		t.Fatal(err)
	}
	got, _ := d.FindingVerificationByID(ctx, v.ID)
	if got == nil || got.Status != VerificationJobFailed || got.Verdict != "" || got.Summary != "" || got.Evidence != "" || !strings.Contains(got.Error, "restart") {
		t.Fatalf("running job staged data not sealed/cleared on recovery: %+v", got)
	}
	if fnd, _ := d.GetFinding(rec.FindingID); fnd.VerificationStatus != VerificationError {
		t.Fatalf("recovered job left finding non-error: %+v", fnd)
	}

	// Queued work survives recovery and is returned to the dispatcher.
	recQ := recordP2Finding(t, d, task, assetID, RecordFindingInput{
		VulnClass: "XSS", Name: "queued recover", Severity: "medium", Summary: "queued",
		Evidence: "GET /q", AssetIDs: []int64{assetID}, Endpoint: "/q", Parameter: "q", RootCause: "unsafe output 2",
	})
	cleanupVerificationConversations(t, d, recQ.FindingID)
	if err := d.RecoverFindingVerifications(ctx); err != nil {
		t.Fatal(err)
	}
	queued, err := d.ListQueuedFindingVerifications(ctx, 50)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, q := range queued {
		if q.FindingID == recQ.FindingID && q.Status == VerificationJobQueued {
			found = true
		}
	}
	if !found {
		t.Fatalf("queued verification lost on recovery: %+v", queued)
	}
	// Snapshot sanitizer preserves JSON validity and removes secret patterns.
	snap := sanitizeVerificationSnapshot([]byte(`{"finding":{"summary":"email a@b.co token=topsecret"},"policy":{"exclusions":["evil.example"]}}`))
	var parsed map[string]any
	if err := json.Unmarshal([]byte(snap), &parsed); err != nil {
		t.Fatalf("snapshot invalid JSON: %v %s", err, snap)
	}
	if strings.Contains(snap, "a@b.co") || strings.Contains(snap, "topsecret") || !strings.Contains(snap, "evil.example") {
		t.Fatalf("snapshot sanitization wrong: %s", snap)
	}
}

func containsAll(got []string, wants ...string) bool {
	for _, w := range wants {
		ok := false
		for _, g := range got {
			if g == w {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

func TestFindingVerificationConversationDeleteSealsActiveJob(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	ctx := context.Background()
	prevFlag, hadPrev, _ := d.GetSetting(SettingFindingVerificationEnabled)
	prevCampaign, hadPrevCampaign, _ := d.GetSetting("campaign_enabled")
	t.Cleanup(func() {
		if hadPrev {
			_ = d.SetSetting(SettingFindingVerificationEnabled, prevFlag)
		} else {
			_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, SettingFindingVerificationEnabled)
		}
		if hadPrevCampaign {
			_ = d.SetSetting("campaign_enabled", prevCampaign)
		} else {
			_, _ = d.Exec(`DELETE FROM settings WHERE key='campaign_enabled'`)
		}
	})
	_ = d.SetBool("campaign_enabled", true)
	_ = d.SetBool(SettingFindingVerificationEnabled, true)
	f := setupBudgetFixture(t, d, Budget{TimeSeconds: 3600, MaxTokens: 100000}, nil)
	task := createBountyTaskForFixture(t, f, "p3 db delete conv", nil)
	assetID := insertP2TestAsset(t, d, f, fmt.Sprintf("del-%d.example", time.Now().UnixNano()))
	rec := recordP2Finding(t, d, task, assetID, RecordFindingInput{
		VulnClass: "IDOR", Name: "delete conv", Severity: "high", Summary: "delete conv",
		Evidence: "GET /d", AssetIDs: []int64{assetID}, Endpoint: "/d", Parameter: "id", RootCause: "missing ownership check",
	})
	cleanupVerificationConversations(t, d, rec.FindingID)
	rows, err := d.ListFindingVerifications(ctx, rec.FindingID)
	if err != nil || len(rows) != 1 || rows[0].ConversationID == nil {
		t.Fatalf("rows=%+v err=%v", rows, err)
	}
	v := rows[0]
	if _, err := d.StartFindingVerification(ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	// Stage a verified verdict first; deleting the conversation must clear it and
	// never leave a "verified" verdict on a stopped job.
	if err := d.RecordFindingVerificationResult(ctx, *v.ConversationID, VerificationResultInput{
		Verdict: VerificationVerified, Summary: "staged", Rationale: "staged verified", Evidence: "GET /d -> 200",
		Checks:          VerificationChecks{ScopeOK: true, Reproducible: true, EvidenceOK: true, ImpactOK: true, SeverityOK: true, DuplicateChecked: true, PIIChecked: true},
		SeverityVerdict: "high",
	}); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteConversation(*v.ConversationID); err != nil {
		t.Fatal(err)
	}
	got, err := d.FindingVerificationByID(ctx, v.ID)
	if err != nil || got == nil || got.Status != VerificationJobStopped || got.Verdict != "" || got.ConversationID != nil || !strings.Contains(got.Error, "conversation deleted") {
		t.Fatalf("deleted conversation job not sealed/cleared: %+v err=%v", got, err)
	}
	if fnd, _ := d.GetFinding(rec.FindingID); fnd.VerificationStatus != VerificationError || fnd.ReportFinal || fnd.VerifiedAt != nil {
		t.Fatalf("deleted conversation left finding unsafe: %+v", fnd)
	}
}

func TestFindingReportFinalLegacyFlagSyncAndManualLinkage(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	ctx := context.Background()
	prevFlag, hadPrev, _ := d.GetSetting(SettingFindingVerificationEnabled)
	prevCampaign, hadPrevCampaign, _ := d.GetSetting("campaign_enabled")
	t.Cleanup(func() {
		if hadPrev {
			_ = d.SetSetting(SettingFindingVerificationEnabled, prevFlag)
		} else {
			_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, SettingFindingVerificationEnabled)
		}
		if hadPrevCampaign {
			_ = d.SetSetting("campaign_enabled", prevCampaign)
		} else {
			_, _ = d.Exec(`DELETE FROM settings WHERE key='campaign_enabled'`)
		}
	})
	_ = d.SetBool("campaign_enabled", true)
	_ = d.SetBool(SettingFindingVerificationEnabled, true)

	// Pentest finding (not linked to campaign) keeps legacy final reports even
	// with verification flags enabled; manual verification decision is rejected.
	ptask, err := d.CreateTaskWithOptions("p3 pentest legacy", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(ptask.ID) })
	ptx := mustTx(t, d)
	recP, err := RecordFindingTx(ctx, ptx, RecordFindingInput{TaskID: ptask.ID, ExplorationID: ptask.ExplorationID, Worker: "w", VulnClass: "XSS", Name: "legacy", Severity: "low", Summary: "s", Evidence: "e"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := ptx.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingReportVersionByNodeID(ctx, recP.NodeID, "## legacy pentest report", nil); err != nil {
		t.Fatal(err)
	}
	fp, _ := d.GetFinding(recP.FindingID)
	if !fp.ReportFinal || fp.Report != "## legacy pentest report" {
		t.Fatalf("pentest report must remain final legacy: %+v", fp)
	}
	if _, err := d.CreateManualVerificationDecision(ctx, recP.FindingID, VerificationNeedsEvidence, "manual", "not bounty", "", nil); !errors.Is(err, ErrValidation) {
		t.Fatalf("manual decision on pentest finding should be rejected: %v", err)
	}

	// Campaign finding: report is draft while verification enabled; flag off sync
	// promotes it to legacy final; re-enabling demotes it again until verified.
	f := setupBudgetFixture(t, d, Budget{TimeSeconds: 3600, MaxTokens: 100000}, nil)
	task := createBountyTaskForFixture(t, f, "p3 report sync", nil)
	assetID := insertP2TestAsset(t, d, f, fmt.Sprintf("sync-%d.example", time.Now().UnixNano()))
	rec := recordP2Finding(t, d, task, assetID, RecordFindingInput{
		VulnClass: "IDOR", Name: "sync report", Severity: "high", Summary: "sync", Evidence: "GET /sync",
		AssetIDs: []int64{assetID}, Endpoint: "/sync", Parameter: "id", RootCause: "missing ownership check",
	})
	cleanupVerificationConversations(t, d, rec.FindingID)
	if _, err := d.SetFindingReportVersionByNodeID(ctx, rec.NodeID, "## campaign draft", nil); err != nil {
		t.Fatal(err)
	}
	if fnd, _ := d.GetFinding(rec.FindingID); fnd.ReportFinal {
		t.Fatalf("campaign report should be draft while verification enabled: %+v", fnd)
	}
	if err := d.SetBool(SettingFindingVerificationEnabled, false); err != nil {
		t.Fatal(err)
	}
	if err := d.SyncFindingReportFinal(ctx, false); err != nil {
		t.Fatal(err)
	}
	if fnd, _ := d.GetFinding(rec.FindingID); !fnd.ReportFinal {
		t.Fatalf("flag off sync should keep report final legacy: %+v", fnd)
	}
	if err := d.SetBool(SettingFindingVerificationEnabled, true); err != nil {
		t.Fatal(err)
	}
	if err := d.SyncFindingReportFinal(ctx, true); err != nil {
		t.Fatal(err)
	}
	if fnd, _ := d.GetFinding(rec.FindingID); fnd.ReportFinal {
		t.Fatalf("re-enabling verification should demote unverified campaign report: %+v", fnd)
	}
}

func TestFinishVerificationRejectsVerifiedWhenFeatureDisabled(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	ctx := context.Background()
	prevFlag, hadPrev, _ := d.GetSetting(SettingFindingVerificationEnabled)
	prevCampaign, hadPrevCampaign, _ := d.GetSetting("campaign_enabled")
	t.Cleanup(func() {
		if hadPrev {
			_ = d.SetSetting(SettingFindingVerificationEnabled, prevFlag)
		} else {
			_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, SettingFindingVerificationEnabled)
		}
		if hadPrevCampaign {
			_ = d.SetSetting("campaign_enabled", prevCampaign)
		} else {
			_, _ = d.Exec(`DELETE FROM settings WHERE key='campaign_enabled'`)
		}
	})
	_ = d.SetBool("campaign_enabled", true)
	_ = d.SetBool(SettingFindingVerificationEnabled, true)
	f := setupBudgetFixture(t, d, Budget{TimeSeconds: 3600, MaxTokens: 100000}, nil)
	task := createBountyTaskForFixture(t, f, "p3 finish flag race", nil)
	assetID := insertP2TestAsset(t, d, f, fmt.Sprintf("finish-race-%d.example", time.Now().UnixNano()))
	rec := recordP2Finding(t, d, task, assetID, RecordFindingInput{
		VulnClass: "IDOR", Name: "finish race", Severity: "high", Summary: "finish race", Evidence: "GET /fr",
		AssetIDs: []int64{assetID}, Endpoint: "/fr", Parameter: "id", RootCause: "missing ownership check",
	})
	cleanupVerificationConversations(t, d, rec.FindingID)
	rows, err := d.ListFindingVerifications(ctx, rec.FindingID)
	if err != nil || len(rows) != 1 || rows[0].ConversationID == nil {
		t.Fatalf("rows=%+v err=%v", rows, err)
	}
	v := rows[0]
	if _, err := d.StartFindingVerification(ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordFindingVerificationResult(ctx, *v.ConversationID, VerificationResultInput{
		Verdict: VerificationVerified, Summary: "staged", Rationale: "staged", Evidence: "GET /fr -> 200",
		Checks:          VerificationChecks{ScopeOK: true, Reproducible: true, EvidenceOK: true, ImpactOK: true, SeverityOK: true, DuplicateChecked: true, PIIChecked: true},
		SeverityVerdict: "high",
	}); err != nil {
		t.Fatal(err)
	}
	// Disable the flag right before sealing; Finish must not confirm.
	if err := d.SetBool(SettingFindingVerificationEnabled, false); err != nil {
		t.Fatal(err)
	}
	if err := d.FinishFindingVerification(ctx, v.ID, VerificationJobCompleted, "", VerificationUsage{LLMCalls: 1}); err != nil {
		t.Fatal(err)
	}
	got, _ := d.FindingVerificationByID(ctx, v.ID)
	if got == nil || got.Status != VerificationJobFailed || got.Verdict != "" || !strings.Contains(got.Error, "disabled") {
		t.Fatalf("Finish confirmed with flag disabled: %+v", got)
	}
	fnd, _ := d.GetFinding(rec.FindingID)
	if fnd.VerificationStatus != VerificationError || fnd.VerifiedAt != nil || fnd.ReportFinal {
		t.Fatalf("finding confirmed with flag disabled at seal: %+v", fnd)
	}
}
