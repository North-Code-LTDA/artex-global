package server

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// TestPromptLegacyMigrationRetriesAfterPartialFailure proves the migration flag
// is only set after every needed upgrade succeeds. A failed SavePromptForMode
// leaves the legacy prompt intact and the flag unset; the next run upgrades only
// the pending prompt without duplicating already-migrated versions or touching
// custom overrides.
func TestPromptLegacyMigrationRetriesAfterPartialFailure(t *testing.T) {
	f := newP4Fixture(t)
	pg := f.pg
	prevSave := savePromptForMigration
	t.Cleanup(func() { savePromptForMigration = prevSave })
	_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, promptLegacyMigrationFlag)

	plannerAg, err := pg.GetAgentByKey("planner")
	if err != nil || plannerAg == nil {
		t.Fatalf("planner agent missing: %v", err)
	}
	goalsAg, err := pg.GetAgentByKey("goals")
	if err != nil || goalsAg == nil {
		t.Fatalf("goals agent missing: %v", err)
	}

	plannerOrig, _ := pg.CurrentPromptForMode(plannerAg.ID, db.EngagementModePentest)
	goalsOrig, _ := pg.CurrentPromptForMode(goalsAg.ID, db.EngagementModePentest)
	t.Cleanup(func() {
		if strings.TrimSpace(plannerOrig) != "" {
			_, _ = pg.SavePromptForMode(plannerAg.ID, db.EngagementModePentest, plannerOrig, "test restore", "test")
		}
		if strings.TrimSpace(goalsOrig) != "" {
			_, _ = pg.SavePromptForMode(goalsAg.ID, db.EngagementModePentest, goalsOrig, "test restore", "test")
		}
		_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, promptLegacyMigrationFlag)
	})

	plannerLegacy, ok := agent.LegacyPromptFor("planner", db.EngagementModePentest)
	if !ok {
		t.Fatal("no legacy planner prompt fixture")
	}
	goalsLegacy, ok := agent.LegacyPromptFor("goals", db.EngagementModePentest)
	if !ok {
		t.Fatal("no legacy goals prompt fixture")
	}
	if _, err := pg.SavePromptForMode(plannerAg.ID, db.EngagementModePentest, plannerLegacy, "legacy seed", "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.SavePromptForMode(goalsAg.ID, db.EngagementModePentest, goalsLegacy, "legacy seed", "test"); err != nil {
		t.Fatal(err)
	}
	versionsBefore, _ := pg.ListPromptVersionsForMode(plannerAg.ID, db.EngagementModePentest)
	goalsVersionsBefore, _ := pg.ListPromptVersionsForMode(goalsAg.ID, db.EngagementModePentest)

	injected := false
	savePromptForMigration = func(pg *db.DB, agentID int64, mode, tmpl, note, by string) (int, error) {
		if !injected && agentID == plannerAg.ID && mode == db.EngagementModePentest {
			injected = true
			return 0, errors.New("injected save failure")
		}
		return pg.SavePromptForMode(agentID, mode, tmpl, note, by)
	}

	f.s.migrateLegacyPrompts()
	if !injected {
		t.Fatal("failure hook was not invoked")
	}
	if v, _, _ := pg.GetSetting(promptLegacyMigrationFlag); v == "true" {
		t.Fatal("migration flag must NOT be set after a partial failure")
	}
	if cur, _ := pg.CurrentPromptForMode(plannerAg.ID, db.EngagementModePentest); strings.TrimSpace(cur) != strings.TrimSpace(plannerLegacy) {
		t.Fatalf("failed planner prompt was modified/not legacy anymore")
	}
	plannerVers, _ := pg.ListPromptVersionsForMode(plannerAg.ID, db.EngagementModePentest)
	if len(plannerVers) != len(versionsBefore) {
		t.Fatalf("failed planner got extra version: %d -> %d", len(versionsBefore), len(plannerVers))
	}
	// The other prompt succeeded before the failure and must not be duplicated on retry.
	wantGoals, _ := agent.BuiltinPromptForMode("goals", db.EngagementModePentest)
	if cur, _ := pg.CurrentPromptForMode(goalsAg.ID, db.EngagementModePentest); cur != wantGoals {
		t.Fatalf("goals prompt not migrated on first pass")
	}
	goalsVers, _ := pg.ListPromptVersionsForMode(goalsAg.ID, db.EngagementModePentest)
	if len(goalsVers) != len(goalsVersionsBefore)+1 {
		t.Fatalf("goals expected exactly +1 version: before=%d after=%d", len(goalsVersionsBefore), len(goalsVers))
	}

	// Retry with working save: only planner is pending; flag now set.
	savePromptForMigration = func(pg *db.DB, agentID int64, mode, tmpl, note, by string) (int, error) {
		return pg.SavePromptForMode(agentID, mode, tmpl, note, by)
	}
	f.s.migrateLegacyPrompts()
	if v, _, _ := pg.GetSetting(promptLegacyMigrationFlag); v != "true" {
		t.Fatal("migration flag should be true after successful retry")
	}
	wantPlanner, _ := agent.BuiltinPromptForMode("planner", db.EngagementModePentest)
	if cur, _ := pg.CurrentPromptForMode(plannerAg.ID, db.EngagementModePentest); cur != wantPlanner {
		t.Fatalf("planner prompt not migrated on retry")
	}
	plannerVers2, _ := pg.ListPromptVersionsForMode(plannerAg.ID, db.EngagementModePentest)
	if len(plannerVers2) != len(versionsBefore)+1 {
		t.Fatalf("planner expected exactly one new version on retry: before=%d after=%d", len(versionsBefore), len(plannerVers2))
	}
	goalsVers2, _ := pg.ListPromptVersionsForMode(goalsAg.ID, db.EngagementModePentest)
	if len(goalsVers2) != len(goalsVers) {
		t.Fatalf("goals duplicated version on retry: %d -> %d", len(goalsVers), len(goalsVers2))
	}

	// Third run (flag removed to simulate content-idempotent recheck) adds nothing.
	_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, promptLegacyMigrationFlag)
	f.s.migrateLegacyPrompts()
	if cur, _ := pg.CurrentPromptForMode(plannerAg.ID, db.EngagementModePentest); cur != wantPlanner {
		t.Fatal("planner changed on idempotent third run")
	}
	if vers, _ := pg.ListPromptVersionsForMode(plannerAg.ID, db.EngagementModePentest); len(vers) != len(plannerVers2) {
		t.Fatalf("planner duplicated versions on third run: %d -> %d", len(plannerVers2), len(vers))
	}
}

// TestReporterTriggerLocalizationMigration covers V1/V2 Chinese legacy
// fingerprints, language following after output_language switch, custom message
// preservation, structure/flags preservation and idempotency.
func TestReporterTriggerLocalizationMigration(t *testing.T) {
	f := newP4Fixture(t)
	pg := f.pg
	prevLang := agent.OutputLanguage
	t.Cleanup(func() { agent.OutputLanguage = prevLang })
	curLang := "pt-BR"
	agent.OutputLanguage = func() string { return curLang }

	mk := func(msg string, enabled bool, interval int, other string) *db.AgentTrigger {
		tr := &db.AgentTrigger{
			AgentKey:           "reporter",
			Enabled:            enabled,
			IntervalSec:        interval,
			OnToolCall:         true,
			ToolNames:          []string{"report_finding", "other_tool"},
			ToolCallMessage:    msg,
			IntervalMessage:    other,
			TaskTimeoutMessage: "custom timeout msg",
		}
		created, err := pg.CreateTrigger(tr)
		if err != nil {
			t.Fatalf("CreateTrigger: %v", err)
		}
		t.Cleanup(func() { _ = pg.DeleteTrigger(created.ID) })
		return created
	}
	v1 := mk(reporterToolCallMessageV1, false, 77, "custom interval v1")
	v2 := mk(reporterToolCallMessageV2Legacy, true, 99, "custom interval v2")
	customText := "CUSTOM REPORTER TRIGGER — keep exactly"
	custom := mk(customText, true, 55, "custom interval custom")
	enOwned := mk(reporterToolCallMessageFor("en"), false, 44, "custom interval en")
	// A non-tool-call trigger carrying code-owned text must not be touched.
	nonTool := mk(reporterToolCallMessageV1, true, 33, "custom interval nontool")
	nonTool.OnToolCall = false
	if err := pg.UpdateTrigger(nonTool); err != nil {
		t.Fatal(err)
	}
	_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, reporterTriggerLocalizedFlag)

	f.s.upgradeReporterTriggerMessage()

	wantPT := reporterToolCallMessageFor("pt-BR")
	check := func(id int64, want string, enabled bool, interval int, other string) {
		triggers, err := pg.ListTriggersFor("reporter")
		if err != nil {
			t.Fatal(err)
		}
		for _, tr := range triggers {
			if tr.ID != id {
				continue
			}
			if tr.ToolCallMessage != want {
				t.Fatalf("trigger %d message=%q want %q", id, tr.ToolCallMessage, want)
			}
			if tr.Enabled != enabled || tr.IntervalSec != interval || tr.IntervalMessage != other || len(tr.ToolNames) != 2 {
				t.Fatalf("trigger %d structure/flags not preserved: %+v", id, tr)
			}
			return
		}
		t.Fatalf("trigger %d not found", id)
	}
	check(v1.ID, wantPT, false, 77, "custom interval v1")
	check(v2.ID, wantPT, true, 99, "custom interval v2")
	check(custom.ID, customText, true, 55, "custom interval custom")
	check(enOwned.ID, wantPT, false, 44, "custom interval en")
	check(nonTool.ID, reporterToolCallMessageV1, true, 33, "custom interval nontool")
	if hasHanString(wantPT) {
		t.Fatal("pt-BR trigger message contains Han")
	}
	if v, _, _ := pg.GetSetting(reporterTriggerLocalizedFlag); v != "true" {
		t.Fatal("localized trigger migration flag not set")
	}

	// Idempotent with same language.
	f.s.upgradeReporterTriggerMessage()
	check(v1.ID, wantPT, false, 77, "custom interval v1")
	check(custom.ID, customText, true, 55, "custom interval custom")

	// Switching active output language updates code-owned triggers but never custom.
	curLang = "en"
	f.s.upgradeReporterTriggerMessage()
	wantEN := reporterToolCallMessageFor("en")
	check(v1.ID, wantEN, false, 77, "custom interval v1")
	check(v2.ID, wantEN, true, 99, "custom interval v2")
	check(enOwned.ID, wantEN, false, 44, "custom interval en")
	check(custom.ID, customText, true, 55, "custom interval custom")
}

func hasHanString(s string) bool {
	for _, r := range s {
		if r >= 0x4E00 && r <= 0x9FFF {
			return true
		}
	}
	return false
}

// TestLegacyChineseToolMetadataRefreshed verifies pre-P10 Chinese code-owned
// rows in the tools table are refreshed to the active pt-BR/EN metadata while
// customized rows stay verbatim.
func TestLegacyChineseToolMetadataRefreshed(t *testing.T) {
	f := newP4Fixture(t)
	pg := f.pg
	prevLang := agent.OutputLanguage
	t.Cleanup(func() { agent.OutputLanguage = prevLang })
	agent.OutputLanguage = func() string { return "pt-BR" }

	legacyGraphDesc := "(探索链路图)探索态势蒸馏摘要：资产计数、无接口的站点、frontier、发现、hints(人类/主 agent 的战略提示，生成意图时须纳入)。规划时先调它。"
	legacySchema := []byte(`{"type":"object","properties":{}}`)
	if _, err := pg.Exec(`UPDATE tools SET description=$2, schema=$3::jsonb WHERE key=$1`, "graph_overview", legacyGraphDesc, string(legacySchema)); err != nil {
		t.Fatalf("seed legacy tool row: %v", err)
	}
	customDesc := "CUSTOM OPERATOR TOOL DESCRIPTION"
	if _, err := pg.Exec(`UPDATE tools SET description=$2 WHERE key=$1`, "list_companies", customDesc); err != nil {
		t.Fatalf("seed custom row: %v", err)
	}
	origGraph, _ := pg.GetTool("graph_overview")
	origCompanies, _ := pg.GetTool("list_companies")
	t.Cleanup(func() {
		// Restore exactly the rows that existed before this test (shared test DB).
		for _, orig := range []*db.Tool{origGraph, origCompanies} {
			if orig == nil {
				continue
			}
			if _, err := pg.Exec(`UPDATE tools SET description=$2, schema=$3::jsonb WHERE key=$1`,
				orig.Key, orig.Description, string(orig.Schema)); err != nil {
				t.Logf("restore %s: %v", orig.Key, err)
			}
		}
	})

	f.s.refreshLocalizedToolMetadata()
	row, err := pg.GetTool("graph_overview")
	if err != nil || row == nil {
		t.Fatalf("graph_overview row missing: %v", err)
	}
	if hasHanString(row.Description) || row.Description != agent.LocalizeToolText(legacyGraphDesc) {
		t.Fatalf("legacy tool desc not localized: %q", row.Description)
	}
	if hasHanString(string(row.Schema)) {
		t.Fatalf("legacy tool schema not localized: %s", string(row.Schema))
	}
	if row.Enabled != true {
		t.Fatal("refresh should preserve enabled flag")
	}
	// Customized row untouched.
	customRow, err := pg.GetTool("list_companies")
	if err != nil || customRow == nil {
		t.Fatalf("list_companies missing: %v", err)
	}
	if customRow.Description != customDesc {
		t.Fatalf("custom tool desc overwritten: %q", customRow.Description)
	}
}

// TestServerToolMetadataLocalized ensures server-seeded tool descriptions and
// JSON-schema descriptions follow the active output language (pt-BR/EN) with no
// Han, preserving tool names/param structure.
func TestServerToolMetadataLocalized(t *testing.T) {
	t.Cleanup(func() { agent.OutputLanguage = nil })
	s := &Server{}
	toolsFor := func(lang string) []string {
		agent.OutputLanguage = func() string { return lang }
		var out []string
		var tools []actool.CoreTool
		tools = append(tools, s.orchestrationTools()...)
		tools = append(tools, s.platformTools()...)
		tools = append(tools, s.findingRetestTools()...)
		tools = append(tools, s.findingVerificationTools()...)
		tools = append(tools, s.toolGetFindingTraffic(), s.toolBindFindingTraffic())
		for _, tl := range tools {
			if tl.Description() == "" || hasHanString(tl.Description()) {
				t.Fatalf("%s: tool %s desc empty/Han: %q", lang, tl.Name(), tl.Description())
			}
			b, _ := json.Marshal(tl.InputSchema())
			if hasHanString(string(b)) {
				t.Fatalf("%s: tool %s schema contains Han: %s", lang, tl.Name(), string(b))
			}
			out = append(out, tl.Name())
		}
		return out
	}
	en := toolsFor("en")
	pt := toolsFor("pt-BR")
	if strings.Join(en, ",") != strings.Join(pt, ",") {
		t.Fatalf("tool names changed across languages: EN=%v PT=%v", en, pt)
	}
	if !strings.Contains(s.toolListTasks().Description(), "Lista todas as tarefas") {
		t.Fatalf("pt-BR tool desc not applied: %q", s.toolListTasks().Description())
	}
}

func TestResolvedTriggerToolCallMessageUsesActiveLanguage(t *testing.T) {
	prev := agent.OutputLanguage
	t.Cleanup(func() { agent.OutputLanguage = prev })
	agent.OutputLanguage = func() string { return "pt-BR" }
	if got := resolvedTriggerToolCallMessage("reporter", reporterToolCallMessageV1); got != reporterToolCallMessageFor("pt-BR") {
		t.Fatalf("legacy code-owned trigger not localized at fire time: %q", got)
	}
	agent.OutputLanguage = func() string { return "en" }
	if got := resolvedTriggerToolCallMessage("reporter", reporterToolCallMessageV2Legacy); got != reporterToolCallMessageFor("en") {
		t.Fatalf("legacy V2 trigger not localized to EN at fire time: %q", got)
	}
	if got := resolvedTriggerToolCallMessage("reporter", "CUSTOM MSG"); got != "CUSTOM MSG" {
		t.Fatalf("custom trigger message altered: %q", got)
	}
	if got := resolvedTriggerToolCallMessage("planner", reporterToolCallMessageV1); got != reporterToolCallMessageV1 {
		t.Fatalf("non-reporter trigger altered: %q", got)
	}
}
