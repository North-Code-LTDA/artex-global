package db

import (
	"context"
	"errors"
	"testing"
)

func TestSubmissionAuditAndVerifiedGate(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	ctx := context.Background()
	f := setupBudgetFixture(t, d, Budget{TimeSeconds: 3600, MaxTokens: 100000}, nil)
	task := createBountyTaskForFixture(t, f, "p5 ledger task", nil)

	prevCamp, hadCamp, _ := d.GetSetting("campaign_enabled")
	prevVer, hadVer, _ := d.GetSetting(SettingFindingVerificationEnabled)
	t.Cleanup(func() {
		if hadCamp {
			_ = d.SetSetting("campaign_enabled", prevCamp)
		} else {
			_, _ = d.Exec(`DELETE FROM settings WHERE key='campaign_enabled'`)
		}
		if hadVer {
			_ = d.SetSetting(SettingFindingVerificationEnabled, prevVer)
		} else {
			_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, SettingFindingVerificationEnabled)
		}
	})
	if err := d.SetSetting("campaign_enabled", "true"); err != nil {
		t.Fatal(err)
	}
	if err := d.SetSetting(SettingFindingVerificationEnabled, "true"); err != nil {
		t.Fatal(err)
	}

	var fid int64
	if err := d.QueryRow(`INSERT INTO findings(task_id, program_id, campaign_id, vulnclass, name, severity, status, summary, verification_status)
VALUES($1,$2,$3,'IDOR','P5 ledger finding','high','confirmed','summary','unverified') RETURNING id`,
		task.ID, f.program.ID, f.campaign.ID).Scan(&fid); err != nil {
		t.Fatalf("insert finding: %v", err)
	}

	sub, err := d.CreateSubmission(ctx, &Submission{FindingID: fid, Platform: "bugpay", Status: "draft", Feedback: "initial feedback"})
	if err != nil {
		t.Fatalf("create draft: %v", err)
	}
	audit, err := d.ListSubmissionAudit(ctx, fid)
	if err != nil || len(audit) != 1 || audit[0].Action != "create" || audit[0].ToStatus != "draft" || audit[0].Actor != "manual" {
		t.Fatalf("create audit = %+v err=%v", audit, err)
	}
	// Direct ready while unverified must be rejected at the DB layer and leave no audit.
	if _, err := d.UpdateSubmission(ctx, sub.ID, &Submission{Status: "ready"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("unverified ready err=%v, want ErrConflict", err)
	}
	if got, _ := d.GetSubmission(ctx, sub.ID); got.Status != "draft" {
		t.Fatalf("status changed after rejected gate: %q", got.Status)
	}
	if audit, _ := d.ListSubmissionAudit(ctx, fid); len(audit) != 1 {
		t.Fatalf("rejected update wrote audit: %+v", audit)
	}
	// Creating directly as ready while unverified is also rejected.
	if _, err := d.CreateSubmission(ctx, &Submission{FindingID: fid, Platform: "hackerone", Status: "ready"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("unverified create ready err=%v, want ErrConflict", err)
	}
	// Verify the finding -> transitions work and are audited.
	if _, err := d.Exec(`UPDATE findings SET verification_status='verified', verified_at=now(), report_final=true WHERE id=$1`, fid); err != nil {
		t.Fatal(err)
	}
	sub, err = d.UpdateSubmission(ctx, sub.ID, &Submission{Status: "ready"})
	if err != nil || sub.Status != "ready" {
		t.Fatalf("verified ready: %+v err=%v", sub, err)
	}
	sub, err = d.UpdateSubmission(ctx, sub.ID, &Submission{Status: "submitted", ExternalID: "BP-123", ExternalURL: "https://bugpay.example/sub/123", Severity: "high"})
	if err != nil || sub.Status != "submitted" || sub.SubmittedAt == nil || sub.ExternalID != "BP-123" {
		t.Fatalf("submitted: %+v err=%v", sub, err)
	}
	amount := 150.5
	sub, err = d.UpdateSubmission(ctx, sub.ID, &Submission{Status: "accepted", Amount: &amount, Currency: "usd", Feedback: "triaged accepted"})
	if err != nil || sub.Status != "accepted" || sub.Amount == nil || *sub.Amount != 150.5 || sub.Currency != "USD" {
		t.Fatalf("accepted payout fields: %+v err=%v", sub, err)
	}
	sub, err = d.UpdateSubmission(ctx, sub.ID, &Submission{Status: "paid", Feedback: "paid out"})
	if err != nil || sub.Status != "paid" {
		t.Fatalf("paid: %+v err=%v", sub, err)
	}
	if _, err := d.UpdateSubmission(ctx, sub.ID, &Submission{Status: "draft"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("paid->draft err=%v, want ErrConflict", err)
	}
	audit, err = d.ListSubmissionAudit(ctx, fid)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, a := range audit {
		seen[a.Action+":"+a.FromStatus+">"+a.ToStatus] = true
	}
	for _, want := range []string{"create:>draft", "transition:draft>ready", "transition:ready>submitted", "transition:submitted>accepted", "transition:accepted>paid"} {
		if !seen[want] {
			t.Errorf("audit missing %s: %+v", want, audit)
		}
	}
	// Payout fields and external identifiers survive reads and campaign listing.
	cs, err := d.ListCampaignSubmissions(ctx, f.campaign.ID)
	if err != nil || len(cs) != 1 || cs[0].FindingTitle != "P5 ledger finding" || cs[0].ExternalID != "BP-123" || cs[0].Amount == nil || cs[0].VerificationStatus != "verified" {
		t.Fatalf("campaign submissions = %+v err=%v", cs, err)
	}
	// Terminal paid row cannot be deleted; a second draft can, preserving audit.
	if err := d.DeleteSubmission(ctx, sub.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("delete paid err=%v, want ErrConflict", err)
	}
	draft2, err := d.CreateSubmission(ctx, &Submission{FindingID: fid, Platform: "intigriti", Status: "draft"})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteSubmission(ctx, draft2.ID); err != nil {
		t.Fatalf("delete draft: %v", err)
	}
	audit, _ = d.ListSubmissionAudit(ctx, fid)
	foundDelete := false
	for _, a := range audit {
		if a.Action == "delete" && a.FromStatus == "draft" && a.Platform == "intigriti" {
			foundDelete = true
		}
	}
	if !foundDelete {
		t.Fatalf("delete audit missing: %+v", audit)
	}
	// Presence-based patch allows clearing manual fields/payout amount and audits it.
	clearSub, err := d.CreateSubmission(ctx, &Submission{FindingID: fid, Platform: "bugcrowd", Status: "draft",
		ExternalID: "BC-1", ExternalURL: "https://bugcrowd.example/1", Amount: &amount, Currency: "usd", Feedback: "temp"})
	if err != nil {
		t.Fatal(err)
	}
	empty := ""
	if cleared, err := d.UpdateSubmissionPatch(ctx, clearSub.ID, &SubmissionPatch{
		ExternalID: &empty, ExternalURL: &empty, Feedback: &empty, ClearAmount: true, Currency: &empty,
	}); err != nil {
		t.Fatal(err)
	} else if cleared.ExternalID != "" || cleared.ExternalURL != "" || cleared.Feedback != "" || cleared.Amount != nil || cleared.Currency != "" {
		t.Fatalf("clear patch did not clear fields: %+v", cleared)
	}
	audit, _ = d.ListSubmissionAudit(ctx, fid)
	foundClear := false
	for _, a := range audit {
		if a.SubmissionID != nil && *a.SubmissionID == clearSub.ID && a.Action == "update" {
			foundClear = true
		}
	}
	if !foundClear {
		t.Fatalf("clear update missing audit: %+v", audit)
	}
	// With verification feature disabled, legacy unverified ready remains allowed.
	if err := d.SetSetting(SettingFindingVerificationEnabled, "false"); err != nil {
		t.Fatal(err)
	}
	legacy, err := d.CreateSubmission(ctx, &Submission{FindingID: fid, Platform: "yeswehack", Status: "draft"})
	if err != nil {
		t.Fatal(err)
	}
	if legacy, err = d.UpdateSubmission(ctx, legacy.ID, &Submission{Status: "ready"}); err != nil || legacy.Status != "ready" {
		t.Fatalf("legacy flag-off ready: %+v err=%v", legacy, err)
	}
}
