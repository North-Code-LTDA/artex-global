package server

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func TestPromptLegacyMigrationUpgradesExistingDBPreservesCustomAndIsIdempotent(t *testing.T) {
	f := newP4Fixture(t)
	pg := f.pg
	flags := []string{
		promptLegacyMigrationFlag,
		"goals_prompt_constraint_step_v1",
		"mainagent_prompt_goalless_intent_v1",
		"planner_prompt_compact_realistic_v2",
		"worker_prompt_compact_v4",
	}
	for _, k := range flags {
		saveSettingForTest(t, pg, k)
		if _, err := pg.Exec(`DELETE FROM settings WHERE key=$1`, k); err != nil {
			t.Fatalf("clear flag %s: %v", k, err)
		}
	}

	type target struct{ key, mode string }
	targets := []target{
		{"goals", db.EngagementModePentest}, {"goals", db.EngagementModeBounty},
		{"planner", db.EngagementModePentest}, {"planner", db.EngagementModeBounty},
		{"worker", db.EngagementModePentest}, {"worker", db.EngagementModeBounty},
		{"mainagent", db.EngagementModePentest},
		{"auto", db.EngagementModePentest}, {"pentest", db.EngagementModePentest},
		{"reporter", db.EngagementModePentest}, {"verifier", db.EngagementModePentest},
		{"retester", db.EngagementModePentest},
	}
	orig := map[string]string{}
	for _, tg := range targets {
		a, err := pg.GetAgentByKey(tg.key)
		if err != nil || a == nil {
			t.Fatalf("missing fixture agent %s: %v", tg.key, err)
		}
		cur, _ := pg.CurrentPromptForMode(a.ID, tg.mode)
		orig[tg.key+"/"+tg.mode] = cur
		id := a.ID
		mode := tg.mode
		saved := cur
		t.Cleanup(func() {
			if strings.TrimSpace(saved) != "" {
				_, _ = pg.SavePromptForMode(id, mode, saved, "test restore", "test")
			}
		})
	}
	// Custom agent (key not in the builtin catalog) holding the legacy assistant prompt.
	customKey := fmt.Sprintf("p9_custom_%d", time.Now().UnixNano())
	customAgent, err := pg.CreateAgent(customKey, "P9 Custom", "migration test")
	if err != nil {
		t.Fatalf("CreateAgent custom: %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteAgent(customKey) })
	legacyCustom, ok := agent.LegacyPromptFor(customKey, db.EngagementModePentest)
	if !ok {
		t.Fatal("legacy custom prompt missing")
	}
	if _, err := pg.SavePromptForMode(customAgent.ID, db.EngagementModePentest, legacyCustom, "legacy seed", "test"); err != nil {
		t.Fatalf("seed custom legacy: %v", err)
	}

	// Seed legacy code-owned prompts (simulating a pre-P9 DB) into existing agents.
	versionsBefore := map[string]int{}
	for _, tg := range targets {
		a, _ := pg.GetAgentByKey(tg.key)
		legacy, ok := agent.LegacyPromptFor(tg.key, tg.mode)
		if !ok {
			t.Fatalf("missing legacy prompt for %s/%s", tg.key, tg.mode)
		}
		if _, err := pg.SavePromptForMode(a.ID, tg.mode, legacy, "legacy seed", "test"); err != nil {
			t.Fatalf("seed legacy %s/%s: %v", tg.key, tg.mode, err)
		}
		vers, _ := pg.ListPromptVersionsForMode(a.ID, tg.mode)
		versionsBefore[tg.key+"/"+tg.mode] = len(vers)
	}
	// Operator override: mainagent has a custom prompt, must never be overwritten.
	mainAgent, _ := pg.GetAgentByKey("mainagent")
	const customPrompt = "CUSTOM OPERATOR PROMPT {{.Goal}} — do not touch"
	if _, err := pg.SavePromptForMode(mainAgent.ID, db.EngagementModePentest, customPrompt, "operator override", "human"); err != nil {
		t.Fatalf("save custom override: %v", err)
	}
	vers, _ := pg.ListPromptVersionsForMode(mainAgent.ID, db.EngagementModePentest)
	versionsBefore["mainagent/"+db.EngagementModePentest] = len(vers)

	runEnsure := func() {
		seedPrompts(pg)
		f.s.reseedGoalsPrompt()
		f.s.reseedMainAgentPrompt()
		f.s.reseedPlannerPrompt()
		f.s.reseedWorkerPrompt()
		f.s.migrateLegacyPrompts()
	}
	runEnsure()

	// 1. Legacy prompts upgraded to current code defaults, one new version appended, history kept.
	for _, tg := range targets {
		a, _ := pg.GetAgentByKey(tg.key)
		legacy, _ := agent.LegacyPromptFor(tg.key, tg.mode)
		cur, err := pg.CurrentPromptForMode(a.ID, tg.mode)
		if err != nil {
			t.Fatalf("current %s/%s: %v", tg.key, tg.mode, err)
		}
		if tg.key == "mainagent" && tg.mode == db.EngagementModePentest {
			if cur != customPrompt {
				t.Fatalf("custom override overwritten: %q", cur)
			}
			vers, _ := pg.ListPromptVersionsForMode(a.ID, tg.mode)
			if len(vers) != versionsBefore[tg.key+"/"+tg.mode] {
				t.Fatalf("custom override version count changed: %d -> %d", versionsBefore[tg.key+"/"+tg.mode], len(vers))
			}
			continue
		}
		want, has := agent.BuiltinPromptForMode(tg.key, tg.mode)
		if !has {
			t.Fatalf("no new default for %s/%s", tg.key, tg.mode)
		}
		if cur != want {
			t.Fatalf("%s/%s not migrated to new default: got %q want %q", tg.key, tg.mode, cur[:min(len(cur), 80)], want[:min(len(want), 80)])
		}
		vers, _ := pg.ListPromptVersionsForMode(a.ID, tg.mode)
		if len(vers) != versionsBefore[tg.key+"/"+tg.mode]+1 {
			t.Fatalf("%s/%s expected exactly +1 version: before=%d after=%d", tg.key, tg.mode, versionsBefore[tg.key+"/"+tg.mode], len(vers))
		}
		// Version history preserved: the legacy body remains in an older version.
		foundLegacy := false
		for _, v := range vers {
			if strings.TrimSpace(v.Template) == strings.TrimSpace(legacy) {
				foundLegacy = true
				break
			}
		}
		if !foundLegacy {
			t.Fatalf("%s/%s legacy version history not preserved", tg.key, tg.mode)
		}
	}

	// 2. Custom (non-builtin) agent legacy assistant prompt migrated to new default.
	curCustom, _ := pg.CurrentPromptForMode(customAgent.ID, db.EngagementModePentest)
	if curCustom != agent.DefaultAssistantPrompt() {
		t.Fatalf("custom agent legacy prompt not migrated: %q", curCustom[:min(len(curCustom), 80)])
	}

	// 3. Idempotent: run boot ensure again with flags removed; no new versions.
	counts := map[string]int{}
	curMap := map[string]string{}
	for _, tg := range targets {
		a, _ := pg.GetAgentByKey(tg.key)
		vers, _ := pg.ListPromptVersionsForMode(a.ID, tg.mode)
		counts[tg.key+"/"+tg.mode] = len(vers)
		curMap[tg.key+"/"+tg.mode], _ = pg.CurrentPromptForMode(a.ID, tg.mode)
	}
	customVersBefore, _ := pg.ListPromptVersionsForMode(customAgent.ID, db.EngagementModePentest)
	for _, k := range flags {
		_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, k)
	}
	runEnsure()
	for _, tg := range targets {
		a, _ := pg.GetAgentByKey(tg.key)
		vers, _ := pg.ListPromptVersionsForMode(a.ID, tg.mode)
		if len(vers) != counts[tg.key+"/"+tg.mode] {
			t.Fatalf("%s/%s duplicated versions on second run: %d -> %d", tg.key, tg.mode, counts[tg.key+"/"+tg.mode], len(vers))
		}
		cur, _ := pg.CurrentPromptForMode(a.ID, tg.mode)
		if cur != curMap[tg.key+"/"+tg.mode] {
			t.Fatalf("%s/%s current changed on second run", tg.key, tg.mode)
		}
	}
	customVersAfter, _ := pg.ListPromptVersionsForMode(customAgent.ID, db.EngagementModePentest)
	if len(customVersAfter) != len(customVersBefore) {
		t.Fatalf("custom agent duplicated versions on second run: %d -> %d", len(customVersBefore), len(customVersAfter))
	}
}
