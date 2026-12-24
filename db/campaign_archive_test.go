package db

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestCampaignTaskArchiveRestoreRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	f := setupBudgetFixture(t, d, Budget{TimeSeconds: 3600, MaxTokens: 100000}, &TaskBudget{MaxTokens: 500})
	task := createBountyTaskForFixture(t, f, "t10 archive bounty", nil)
	ctx := context.Background()
	if _, err := d.Exec(`UPDATE task_campaign_state SET tokens_consumed=12, last_progress_at=now() WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	archive, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := d.ClaimTaskArchiveJob(ctx)
	if err != nil || claimed == nil || claimed.ID != archive.ID {
		t.Fatalf("claim=%+v err=%v", claimed, err)
	}
	snap, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.CompleteTaskArchive(archive.ID, snap, "/tmp/t10.tar.zst", "sha", 10, 5); err != nil {
		t.Fatal(err)
	}
	var stubMode string
	var stubCampaign *int64
	if err := d.QueryRow(`SELECT engagement_mode, campaign_id FROM tasks WHERE id=$1`, task.ID).Scan(&stubMode, &stubCampaign); err != nil {
		t.Fatal(err)
	}
	if stubMode != EngagementModePentest || stubCampaign != nil {
		t.Fatalf("compact stub mode=%q campaign=%v", stubMode, stubCampaign)
	}
	var stateRows int
	if err := d.QueryRow(`SELECT count(*) FROM task_campaign_state WHERE task_id=$1`, task.ID).Scan(&stateRows); err != nil || stateRows != 0 {
		t.Fatalf("state rows after compact=%d err=%v", stateRows, err)
	}
	if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	claimed, err = d.ClaimTaskArchiveJob(ctx)
	if err != nil || claimed == nil || claimed.State != Restoring {
		t.Fatalf("restore claim=%+v err=%v", claimed, err)
	}
	if _, err := d.RestoreTaskArchive(archive.ID, snap, int64((10 * time.Minute).Seconds())); err != nil {
		t.Fatalf("restore bounty: %v", err)
	}
	restored, err := d.GetTask(task.ID)
	if err != nil || restored == nil {
		t.Fatalf("restored task: %+v %v", restored, err)
	}
	if restored.EngagementMode != EngagementModeBounty || restored.CampaignID == nil || *restored.CampaignID != f.campaign.ID {
		t.Fatalf("restored engagement mismatch: %+v", restored)
	}
	st, err := d.GetTaskCampaignState(task.ID)
	if err != nil || st == nil || st.TokensConsumed != 12 || st.LastProgressAt == nil {
		t.Fatalf("restored state mismatch: %+v %v", st, err)
	}
	if err := d.CompleteTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
}

func TestCampaignTaskRestoreFailsIfCampaignRemoved(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	f := setupBudgetFixture(t, d, Budget{TimeSeconds: 3600, MaxTokens: 100000}, nil)
	task := createBountyTaskForFixture(t, f, "t10 archive missing campaign", nil)
	ctx := context.Background()
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	archive, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if claimed, err := d.ClaimTaskArchiveJob(ctx); err != nil || claimed == nil {
		t.Fatalf("claim=%+v err=%v", claimed, err)
	}
	snap, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.CompleteTaskArchive(archive.ID, snap, "/tmp/t10b.tar.zst", "sha", 10, 5); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteCampaign(f.campaign.ID); err != nil {
		t.Fatalf("delete campaign after archive: %v", err)
	}
	if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	if claimed, err := d.ClaimTaskArchiveJob(ctx); err != nil || claimed == nil || claimed.State != Restoring {
		t.Fatalf("restore claim=%+v err=%v", claimed, err)
	}
	_, err = d.RestoreTaskArchive(archive.ID, snap, 600)
	if err == nil || !strings.Contains(err.Error(), "no longer exists") {
		t.Fatalf("restore with missing campaign err=%v, want clear no longer exists", err)
	}
	if live, _ := d.GetTask(task.ID); live != nil {
		t.Fatalf("failed restore revived task: %+v", live)
	}
	// Cleanup archived stub/archive row (task is logically deleted).
	_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
	_, _ = d.Exec(`DELETE FROM task_relations WHERE task_id=$1 OR source_task_id=$1`, task.ID)
	_, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
}
