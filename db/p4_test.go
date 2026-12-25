package db

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestHunterStatePersistSanitizeAndResume(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	expID, err := d.CreateExploration("hunter state test", "goal")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	ts := d.Exploration(expID)
	intentID, err := ts.AddIntent(map[string]any{"summary": "deep dive hypothesis", "deep_dive": true}, 7, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if s, err := ts.GetHunterState(intentID); err != nil || s != nil {
		t.Fatalf("expected nil initial state, got %+v err=%v", s, err)
	}
	scratch := "hypothesis: alice@example.com password=SUPERSECRET; next: verify token='abc'"
	todos := []HunterTodo{{Content: "fase 1: alice@example.com", Status: "completed"}, {Content: "fase 2", Status: "bogus"}}
	saved, err := ts.SaveHunterState(context.Background(), intentID, &scratch, &todos, true, "step note token=SUPERSECRET")
	if err != nil {
		t.Fatal(err)
	}
	if saved.Steps != 1 || len(saved.Subtodos) != 2 || saved.Subtodos[1].Status != "pending" {
		t.Fatalf("unexpected saved state: %+v", saved)
	}
	if strings.Contains(saved.Scratchpad, "SUPERSECRET") || strings.Contains(saved.Scratchpad, "alice@example.com") {
		t.Fatalf("scratchpad not sanitized: %q", saved.Scratchpad)
	}
	if strings.Contains(saved.Subtodos[0].Content, "alice@example.com") {
		t.Fatalf("todo not sanitized: %+v", saved.Subtodos[0])
	}
	// Nil fields preserve stored values while incrementing the step count.
	loaded, err := ts.SaveHunterState(context.Background(), intentID, nil, nil, true, "second step")
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Steps != 2 || loaded.Scratchpad != saved.Scratchpad || len(loaded.Subtodos) != 2 {
		t.Fatalf("nil merge failed: %+v", loaded)
	}
	// Too many todos are capped and scratchpad truncated.
	many := make([]HunterTodo, 0, 20)
	for i := 0; i < 20; i++ {
		many = append(many, HunterTodo{Content: fmt.Sprintf("todo %d", i), Status: "pending"})
	}
	long := strings.Repeat("x", HunterMaxScratchpadRunes+500)
	capped, err := ts.SaveHunterState(context.Background(), intentID, &long, &many, false, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(capped.Subtodos) != HunterMaxTodos || len([]rune(capped.Scratchpad)) > HunterMaxScratchpadRunes+1 {
		t.Fatalf("cap failed: todos=%d scratch=%d", len(capped.Subtodos), len([]rune(capped.Scratchpad)))
	}
	got, err := d.GetHunterState(intentID)
	if err != nil || got == nil || got.Steps != 2 || len(got.Subtodos) != HunterMaxTodos {
		t.Fatalf("GetHunterState mismatch: %+v err=%v", got, err)
	}
}

func TestReconCommitImportDedupScopeAndQueue(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	ctx := context.Background()
	suffix := time.Now().UnixNano()
	task, err := d.CreateTask(fmt.Sprintf("recon db %d", suffix), "ingest test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	items := []ReconCommitItem{
		{Candidate: &ReconCommitCandidate{Kind: "subdomain", DedupKey: "k-sub", Value: "a.example.com", Priority: 40, SourceType: "text", Provenance: map[string]any{"source_ref": "line:1"}}},
		{Candidate: &ReconCommitCandidate{Kind: "endpoint", DedupKey: "k-ep", Value: "https://a.example.com/login?id=1", Priority: 90, SourceType: "text", Provenance: map[string]any{"source_ref": "line:2"}}},
		{NonTarget: &ReconCommitNonTarget{Kind: "subdomain", Value: "evil.other", Status: "out_of_scope", Reason: "outside scope", Priority: 40}},
		{NonTarget: &ReconCommitNonTarget{Kind: "invalid", Value: "junk", Status: "invalid", Reason: "unrecognized line"}},
	}
	header := ReconCommitHeader{TaskID: task.ID, SourceType: "text", Filename: "recon.txt", Bytes: 100, Actor: "test", WithinDuplicates: 1}
	imp, err := d.CommitReconImport(ctx, header, items)
	if err != nil {
		t.Fatal(err)
	}
	if imp.NewCount != 2 || imp.DuplicateCount != 1 || imp.OutOfScopeCount != 1 || imp.InvalidCount != 1 || imp.RejectedCount != 0 || imp.TotalItems != 5 {
		t.Fatalf("unexpected first import counts: %+v", imp)
	}
	counts, err := d.ReconQueueCounts(ctx, task.ID)
	if err != nil || counts.Queued != 2 || counts.Total != 2 {
		t.Fatalf("queue counts after first commit: %+v err=%v", counts, err)
	}
	queue, total, err := d.ListReconQueue(ctx, task.ID, "queued", 10, 0)
	if err != nil || total != 2 || len(queue) != 2 {
		t.Fatalf("list queue: total=%d len=%d err=%v", total, len(queue), err)
	}
	if queue[0].Value != "https://a.example.com/login?id=1" || queue[0].Priority != 90 || queue[0].Status != "queued" {
		t.Fatalf("queue should be priority ordered: %+v", queue[0])
	}
	if queue[1].Value != "a.example.com" || queue[1].Provenance == nil {
		t.Fatalf("queue item/provenance mismatch: %+v", queue[1])
	}
	// Out-of-scope/invalid entries never created targets.
	if keys, err := d.ExistingReconTargetKeys(ctx, task.ID, []string{"k-sub", "k-ep"}); err != nil || len(keys) != 2 {
		t.Fatalf("existing keys: %v err=%v", keys, err)
	}

	imp2, err := d.CommitReconImport(ctx, header, items)
	if err != nil {
		t.Fatal(err)
	}
	if imp2.NewCount != 0 || imp2.DuplicateCount != 3 || imp2.OutOfScopeCount != 1 || imp2.InvalidCount != 1 {
		t.Fatalf("second import should dedup: %+v", imp2)
	}
	counts, _ = d.ReconQueueCounts(ctx, task.ID)
	if counts.Total != 2 || counts.Queued != 2 {
		t.Fatalf("duplicates must not add queue rows: %+v", counts)
	}
	var seen int64
	if err := d.QueryRow(`SELECT seen_count FROM recon_targets WHERE task_id=$1 AND dedup_key='k-sub'`, task.ID).Scan(&seen); err != nil || seen != 2 {
		t.Fatalf("seen_count should be 2, got %d err=%v", seen, err)
	}
	ok, err := d.UpdateReconTargetStatus(ctx, task.ID, queue[1].ID, "tested")
	if err != nil || !ok {
		t.Fatalf("update status: %v %v", ok, err)
	}
	if ok, _ := d.UpdateReconTargetStatus(ctx, task.ID, queue[1].ID, "bogus"); ok {
		t.Fatal("invalid status accepted")
	}
	counts, _ = d.ReconQueueCounts(ctx, task.ID)
	if counts.Queued != 1 || counts.Tested != 1 {
		t.Fatalf("status counts: %+v", counts)
	}
	imports, err := d.ListReconImports(ctx, task.ID, 10)
	if err != nil || len(imports) != 2 || imports[0].ID != imp2.ID {
		t.Fatalf("imports list: %+v err=%v", imports, err)
	}
}

func TestCommitReconImportWithAssetsRollsBackOrphans(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	ctx := context.Background()
	suffix := time.Now().UnixNano()
	task, err := d.CreateTask(fmt.Sprintf("recon atomic %d", suffix), "atomic test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	domain := fmt.Sprintf("atomic-%d.example", suffix)
	items := []ReconCommitItem{
		{Candidate: &ReconCommitCandidate{Kind: "subdomain", DedupKey: "atomic-sub-1", Value: domain, Priority: 40, SourceType: "text"}},
		{Candidate: &ReconCommitCandidate{Kind: "subdomain", DedupKey: "atomic-sub-2", Value: "two." + domain, Priority: 40, SourceType: "text"}},
	}
	calls := 0
	_, err = d.CommitReconImportWithAssets(ctx, ReconCommitHeader{TaskID: task.ID, SourceType: "text", Filename: "atomic.txt"}, items,
		func(as *AssetStore, c *ReconCommitCandidate) (int64, error) {
			calls++
			id, uerr := as.UpsertSubdomain(UpsertSubdomainReq{Domain: c.Value, TaskID: task.ID})
			if uerr != nil {
				return 0, uerr
			}
			if err := as.SetTaskAssetSource(task.ID, id, "recon", "atomic test", nil); err != nil {
				return 0, err
			}
			if calls == 2 {
				return 0, fmt.Errorf("forced failure after first asset")
			}
			return id, nil
		})
	if err == nil || calls != 2 {
		t.Fatalf("expected forced rollback after 2nd upsert, err=%v calls=%d", err, calls)
	}
	var assets, imports, targets, links int
	_ = d.QueryRow(`SELECT count(*) FROM assets WHERE domain=$1 OR domain=$2`, domain, "two."+domain).Scan(&assets)
	_ = d.QueryRow(`SELECT count(*) FROM recon_imports WHERE task_id=$1`, task.ID).Scan(&imports)
	_ = d.QueryRow(`SELECT count(*) FROM recon_targets WHERE task_id=$1`, task.ID).Scan(&targets)
	_ = d.QueryRow(`SELECT count(*) FROM task_asset_links WHERE task_id=$1`, task.ID).Scan(&links)
	if assets != 0 || imports != 0 || targets != 0 || links != 0 {
		t.Fatalf("rollback left orphans: assets=%d imports=%d targets=%d links=%d", assets, imports, targets, links)
	}
}

func TestHunterStateStripsBidiFormatChars(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	expID, err := d.CreateExploration("hunter bidi test", "goal")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	ts := d.Exploration(expID)
	intentID, err := ts.AddIntent(map[string]any{"summary": "bidi"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	scratch := "safe\u202etext\u200b"
	todos := []HunterTodo{{Content: "todo\u2066bidi", Status: "pending"}}
	st, err := ts.SaveHunterState(context.Background(), intentID, &scratch, &todos, true, "note\u202e")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"\u202e", "\u200b", "\u2066"} {
		if strings.ContainsRune(st.Scratchpad, []rune(bad)[0]) || strings.ContainsRune(st.Subtodos[0].Content, []rune(bad)[0]) {
			t.Fatalf("format char %q persisted: %+v", bad, st)
		}
	}
}
