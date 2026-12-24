package db

import (
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestNormalizePromptMode(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		in   string
		want string
	}{
		{"", EngagementModePentest},
		{"   ", EngagementModePentest},
		{"pentest", EngagementModePentest},
		{"  pentest ", EngagementModePentest},
		{"bounty", EngagementModeBounty},
		{"  bounty ", EngagementModeBounty},
	} {
		got, err := NormalizePromptMode(tc.in)
		if err != nil {
			t.Fatalf("NormalizePromptMode(%q) unexpected err: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("NormalizePromptMode(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	for _, bad := range []string{"redteam", "invalid", "PENTEST", "BOUNTY"} {
		if _, err := NormalizePromptMode(bad); !errors.Is(err, ErrValidation) {
			t.Fatalf("NormalizePromptMode(%q) err=%v, want ErrValidation", bad, err)
		}
	}
}

func TestPromptsForModeVersioningIsolationAndBackfill(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	key := fmt.Sprintf("t6_prompt_%d", time.Now().UnixNano())
	ag, err := d.CreateAgent(key, "T6 Prompt Test", "isolated prompt test agent")
	if err != nil {
		t.Fatalf("CreateAgent: %v", err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM agents WHERE id=$1`, ag.ID)
	})

	readAgentCurPromptID := func() sql.NullInt64 {
		t.Helper()
		var cur sql.NullInt64
		if err := d.QueryRow(`SELECT current_prompt_id FROM agents WHERE id=$1`, ag.ID).Scan(&cur); err != nil {
			t.Fatalf("read agents.current_prompt_id: %v", err)
		}
		return cur
	}
	readModeCurPromptID := func(mode string) sql.NullInt64 {
		t.Helper()
		var cur sql.NullInt64
		err := d.QueryRow(`SELECT current_prompt_id FROM agent_prompt_current WHERE agent_id=$1 AND engagement_mode=$2`, ag.ID, mode).Scan(&cur)
		if errors.Is(err, sql.ErrNoRows) {
			return sql.NullInt64{}
		}
		if err != nil {
			t.Fatalf("read agent_prompt_current(%s): %v", mode, err)
		}
		return cur
	}

	// 1. Invalid mode rejected across all mode-aware methods.
	if _, err := d.CurrentPromptForMode(ag.ID, "redteam"); !errors.Is(err, ErrValidation) {
		t.Fatalf("CurrentPromptForMode(redteam) err=%v, want ErrValidation", err)
	}
	if _, err := d.SavePromptForMode(ag.ID, "invalid", "x", "", "test"); !errors.Is(err, ErrValidation) {
		t.Fatalf("SavePromptForMode(invalid) err=%v, want ErrValidation", err)
	}
	if _, err := d.ListPromptVersionsForMode(ag.ID, "redteam"); !errors.Is(err, ErrValidation) {
		t.Fatalf("ListPromptVersionsForMode(redteam) err=%v, want ErrValidation", err)
	}
	if err := d.SeedPromptForModeIfEmpty(ag.ID, "invalid", "x"); !errors.Is(err, ErrValidation) {
		t.Fatalf("SeedPromptForModeIfEmpty(invalid) err=%v, want ErrValidation", err)
	}
	if _, err := d.ResetPromptForModeToDefault(ag.ID, "redteam", "x"); !errors.Is(err, ErrValidation) {
		t.Fatalf("ResetPromptForModeToDefault(redteam) err=%v, want ErrValidation", err)
	}

	// 2. Empty state returns "" and empty version lists.
	if cur, err := d.CurrentPromptForMode(ag.ID, EngagementModePentest); err != nil || cur != "" {
		t.Fatalf("empty pentest current = (%q, %v), want (\"\", nil)", cur, err)
	}
	if cur, err := d.CurrentPromptForMode(ag.ID, EngagementModeBounty); err != nil || cur != "" {
		t.Fatalf("empty bounty current = (%q, %v), want (\"\", nil)", cur, err)
	}

	// 3. SeedPromptIfEmpty seeds pentest v1 and syncs both agents.current_prompt_id and agent_prompt_current.
	if err := d.SeedPromptIfEmpty(ag.ID, "pentest default v1"); err != nil {
		t.Fatalf("SeedPromptIfEmpty: %v", err)
	}
	pentestSeedID := readAgentCurPromptID()
	if !pentestSeedID.Valid {
		t.Fatalf("agents.current_prompt_id should be set after pentest seed")
	}
	if modeID := readModeCurPromptID(EngagementModePentest); !modeID.Valid || modeID.Int64 != pentestSeedID.Int64 {
		t.Fatalf("agent_prompt_current(pentest)=%v, want %v", modeID, pentestSeedID)
	}

	// 4. SavePrompt (pentest) creates v2 and updates both pointers; SeedPromptIfEmpty must NOT overwrite it.
	v2, err := d.SavePrompt(ag.ID, "pentest user override v2", "custom pentest", "ui")
	if err != nil || v2 != 2 {
		t.Fatalf("SavePrompt = (%d, %v), want (2, nil)", v2, err)
	}
	pentestV2ID := readAgentCurPromptID()
	if !pentestV2ID.Valid || pentestV2ID.Int64 == pentestSeedID.Int64 {
		t.Fatalf("agents.current_prompt_id did not advance on pentest save")
	}
	if modeID := readModeCurPromptID(EngagementModePentest); !modeID.Valid || modeID.Int64 != pentestV2ID.Int64 {
		t.Fatalf("agent_prompt_current(pentest)=%v, want %v", modeID, pentestV2ID)
	}
	if err := d.SeedPromptIfEmpty(ag.ID, "should not overwrite"); err != nil {
		t.Fatalf("second SeedPromptIfEmpty: %v", err)
	}
	if cur, err := d.CurrentPrompt(ag.ID); err != nil || cur != "pentest user override v2" {
		t.Fatalf("SeedPromptIfEmpty overwrote pentest override: got (%q, %v)", cur, err)
	}

	// 5. Legacy backfill: drop agent_prompt_current('pentest') only; verify CurrentPrompt and SeedPromptIfEmpty
	// backfill without inserting a new version or overwriting pentest override.
	if _, err := d.Exec(`DELETE FROM agent_prompt_current WHERE agent_id=$1 AND engagement_mode='pentest'`, ag.ID); err != nil {
		t.Fatalf("delete pentest current row: %v", err)
	}
	if err := d.SeedPromptIfEmpty(ag.ID, "should backfill not overwrite"); err != nil {
		t.Fatalf("SeedPromptIfEmpty backfill: %v", err)
	}
	if modeID := readModeCurPromptID(EngagementModePentest); !modeID.Valid || modeID.Int64 != pentestV2ID.Int64 {
		t.Fatalf("SeedPromptIfEmpty failed to backfill agent_prompt_current: got %v, want %v", modeID, pentestV2ID)
	}
	if cur, err := d.CurrentPrompt(ag.ID); err != nil || cur != "pentest user override v2" {
		t.Fatalf("after backfill CurrentPrompt = (%q, %v), want pentest user override v2", cur, err)
	}
	if vers, err := d.ListPromptVersions(ag.ID); err != nil || len(vers) != 2 {
		t.Fatalf("backfill should not add a version: len=%d err=%v", len(vers), err)
	}

	// Also verify CurrentPrompt backfill directly when agent_prompt_current is missing.
	if _, err := d.Exec(`DELETE FROM agent_prompt_current WHERE agent_id=$1 AND engagement_mode='pentest'`, ag.ID); err != nil {
		t.Fatalf("delete pentest current row #2: %v", err)
	}
	if cur, err := d.CurrentPrompt(ag.ID); err != nil || cur != "pentest user override v2" {
		t.Fatalf("CurrentPrompt legacy fallback = (%q, %v)", cur, err)
	}
	if modeID := readModeCurPromptID(EngagementModePentest); !modeID.Valid || modeID.Int64 != pentestV2ID.Int64 {
		t.Fatalf("CurrentPrompt did not backfill agent_prompt_current: got %v, want %v", modeID, pentestV2ID)
	}

	// 6. SeedPromptForModeIfEmpty for bounty starts at version 1 independently and NEVER touches agents.current_prompt_id.
	if err := d.SeedPromptForModeIfEmpty(ag.ID, EngagementModeBounty, "bounty default v1"); err != nil {
		t.Fatalf("SeedPromptForModeIfEmpty(bounty): %v", err)
	}
	if got := readAgentCurPromptID(); !got.Valid || got.Int64 != pentestV2ID.Int64 {
		t.Fatalf("bounty seed mutated agents.current_prompt_id: got %v, want %v", got, pentestV2ID)
	}
	if cur, err := d.CurrentPromptForMode(ag.ID, EngagementModeBounty); err != nil || cur != "bounty default v1" {
		t.Fatalf("bounty current after seed = (%q, %v)", cur, err)
	}

	// 7. SavePromptForMode(bounty) creates bounty v2 without touching pentest or agents.current_prompt_id.
	bv2, err := d.SavePromptForMode(ag.ID, EngagementModeBounty, "bounty user override v2", "bounty edit", "ui")
	if err != nil || bv2 != 2 {
		t.Fatalf("SavePromptForMode(bounty) = (%d, %v), want (2, nil)", bv2, err)
	}
	if got := readAgentCurPromptID(); !got.Valid || got.Int64 != pentestV2ID.Int64 {
		t.Fatalf("bounty save mutated agents.current_prompt_id: got %v, want %v", got, pentestV2ID)
	}
	// SeedPromptForModeIfEmpty must not overwrite bounty override.
	if err := d.SeedPromptForModeIfEmpty(ag.ID, EngagementModeBounty, "bounty default v1"); err != nil {
		t.Fatalf("second SeedPromptForModeIfEmpty(bounty): %v", err)
	}
	if cur, err := d.CurrentPromptForMode(ag.ID, EngagementModeBounty); err != nil || cur != "bounty user override v2" {
		t.Fatalf("SeedPromptForModeIfEmpty overwrote bounty override: (%q, %v)", cur, err)
	}

	// 8. ListPromptVersionsForMode strictly isolates pentest vs bounty versions.
	pVers, err := d.ListPromptVersionsForMode(ag.ID, EngagementModePentest)
	if err != nil || len(pVers) != 2 || pVers[0].Version != 2 || pVers[1].Version != 1 {
		t.Fatalf("pentest versions = %+v, err=%v", pVers, err)
	}
	for _, v := range pVers {
		if v.EngagementMode != EngagementModePentest {
			t.Fatalf("pentest version row has engagement_mode=%q", v.EngagementMode)
		}
	}
	bVers, err := d.ListPromptVersionsForMode(ag.ID, EngagementModeBounty)
	if err != nil || len(bVers) != 2 || bVers[0].Version != 2 || bVers[1].Version != 1 {
		t.Fatalf("bounty versions = %+v, err=%v", bVers, err)
	}
	for _, v := range bVers {
		if v.EngagementMode != EngagementModeBounty {
			t.Fatalf("bounty version row has engagement_mode=%q", v.EngagementMode)
		}
	}

	// 9. ResetPromptForModeToDefault(bounty) creates bounty v3 and leaves pentest untouched.
	bv3, err := d.ResetPromptForModeToDefault(ag.ID, EngagementModeBounty, "bounty default v1")
	if err != nil || bv3 != 3 {
		t.Fatalf("ResetPromptForModeToDefault(bounty) = (%d, %v), want (3, nil)", bv3, err)
	}
	if cur, err := d.CurrentPromptForMode(ag.ID, EngagementModeBounty); err != nil || cur != "bounty default v1" {
		t.Fatalf("bounty current after reset = (%q, %v)", cur, err)
	}
	if cur, err := d.CurrentPromptForMode(ag.ID, EngagementModePentest); err != nil || cur != "pentest user override v2" {
		t.Fatalf("bounty reset mutated pentest prompt: (%q, %v)", cur, err)
	}
	if got := readAgentCurPromptID(); !got.Valid || got.Int64 != pentestV2ID.Int64 {
		t.Fatalf("bounty reset mutated agents.current_prompt_id: got %v, want %v", got, pentestV2ID)
	}

	// 10. ResetPromptToDefault(pentest) creates pentest v3 and updates both pointers without touching bounty.
	pv3, err := d.ResetPromptToDefault(ag.ID, "pentest default v1")
	if err != nil || pv3 != 3 {
		t.Fatalf("ResetPromptToDefault(pentest) = (%d, %v), want (3, nil)", pv3, err)
	}
	pentestV3ID := readAgentCurPromptID()
	if !pentestV3ID.Valid || pentestV3ID.Int64 == pentestV2ID.Int64 {
		t.Fatalf("pentest reset did not update agents.current_prompt_id")
	}
	if modeID := readModeCurPromptID(EngagementModePentest); !modeID.Valid || modeID.Int64 != pentestV3ID.Int64 {
		t.Fatalf("pentest reset did not update agent_prompt_current(pentest): got %v, want %v", modeID, pentestV3ID)
	}
	if cur, err := d.CurrentPromptForMode(ag.ID, EngagementModeBounty); err != nil || cur != "bounty default v1" {
		t.Fatalf("pentest reset mutated bounty prompt: (%q, %v)", cur, err)
	}
}
