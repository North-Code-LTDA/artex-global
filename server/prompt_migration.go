package server

import (
	"log"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// promptLegacyMigrationFlag guards the one-time P9 prompt rewrite migration.
// Migration is also content-idempotent (only prompts still equal to a legacy
// default are upgraded), so even a lost flag cannot duplicate versions.
const promptLegacyMigrationFlag = "prompts_p9_rewrite_v1"

// savePromptForMigration is a test seam for the legacy prompt migration. The
// production value appends a version via db.SavePromptForMode. Tests override it
// to inject a partial failure and prove the flag is only set after every needed
// upgrade succeeds (so the next boot safely retries pending items).
var savePromptForMigration = func(pg *db.DB, agentID int64, mode, tmpl, note, by string) (int, error) {
	return pg.SavePromptForMode(agentID, mode, tmpl, note, by)
}

// migrateLegacyPrompts upgrades databases that still hold pre-P9 code-owned
// prompts (Chinese/legacy bodies, commit 3a7e7a5) to the new pt-BR/EN defaults.
//
// Safety invariants:
//   - only the currently active prompt is inspected; if it does not exactly
//     match a known legacy code-owned default it is treated as an operator
//     override and left untouched;
//   - upgrades append a new version via SavePromptForMode (history preserved);
//   - already-migrated/new prompts and custom overrides are skipped, so
//     running the migration repeatedly (or on a fresh DB) is a no-op.
func (s *Server) migrateLegacyPrompts() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	pg := s.m.pg
	if v, _, _ := pg.GetSetting(promptLegacyMigrationFlag); v == "true" {
		return
	}
	agents, err := pg.ListAgents()
	if err != nil {
		log.Printf("[prompts] P9 migration: list agents failed: %v", err)
		return
	}
	migrated := 0
	failed := 0
	for _, a := range agents {
		if a == nil {
			continue
		}
		for _, mode := range []string{db.EngagementModePentest, db.EngagementModeBounty} {
			legacy, ok := agent.LegacyPromptFor(a.Key, mode)
			if !ok {
				continue
			}
			cur, err := pg.CurrentPromptForMode(a.ID, mode)
			if err != nil || strings.TrimSpace(cur) == "" {
				continue
			}
			if strings.TrimSpace(cur) != strings.TrimSpace(legacy) {
				continue // custom override or already upgraded prompt
			}
			newDef, hasDef := agent.BuiltinPromptForMode(a.Key, mode)
			if (!hasDef || strings.TrimSpace(newDef) == "") && !a.Builtin && mode == db.EngagementModePentest {
				newDef, hasDef = agent.DefaultAssistantPrompt(), true
			}
			if !hasDef || strings.TrimSpace(newDef) == "" || cur == newDef {
				continue
			}
			ver, err := savePromptForMigration(pg, a.ID, mode, newDef, "P9 prompt rewrite (legacy default migrated)", "system")
			if err != nil {
				failed++
				log.Printf("[prompts] P9 migration failed for %s/%s (will retry on next boot): %v", a.Key, mode, err)
				continue
			}
			migrated++
			log.Printf("[prompts] P9 migration upgraded %s/%s prompt to v%d", a.Key, mode, ver)
		}
	}
	if failed > 0 {
		// Do not set the flag: already-migrated prompts no longer match a legacy
		// default, so the next boot retries only the pending/failed ones safely.
		log.Printf("[prompts] P9 legacy prompt migration incomplete: %d upgraded, %d failed; flag left unset for retry", migrated, failed)
		return
	}
	if err := pg.SetSetting(promptLegacyMigrationFlag, "true"); err != nil {
		log.Printf("[prompts] P9 migration: set flag failed: %v", err)
	}
	if migrated > 0 {
		log.Printf("[prompts] P9 legacy prompt migration complete: %d prompt(s) upgraded", migrated)
	}
}
