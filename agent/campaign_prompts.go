package agent

import (
	"strings"

	"github.com/Autumn-27/artex/db"
)

// ResolvePromptMode maps any task engagement_mode to the prompt storage and
// resolution mode. "bounty" resolves to "bounty"; "pentest", "redteam" (which
// shares pentest prompts and has no row of its own in P0), empty, and any
// unknown value resolve to "pentest".
func ResolvePromptMode(mode string) string {
	switch strings.TrimSpace(mode) {
	case db.EngagementModeBounty:
		return db.EngagementModeBounty
	case db.EngagementModePentest, db.EngagementModeRedteam, "":
		return db.EngagementModePentest
	default:
		return db.EngagementModePentest
	}
}

// goalsBountyTemplate() is the built-in EDITABLE body (段 [A]) of the goals
// decomposer for engagement_mode='bounty', seeded into agent_prompts under
// engagement_mode='bounty'. Code-owned tails (goalsScopeTail, langDirective) are
// appended after rendering by goalsSystemForMode.

// plannerBountyTemplate() is the built-in EDITABLE body (段 [A]) of the planner
// prompt for engagement_mode='bounty', seeded into agent_prompts under
// engagement_mode='bounty'. Uses only catalog-allowed vars ({{.Goal}}). Code-owned
// tails (artifactSpec, langDirective, constraintBlock) are appended after rendering.

// workerBountyTemplate() is the built-in EDITABLE body (段 [A]) of the worker
// prompt for engagement_mode='bounty', seeded into agent_prompts under
// engagement_mode='bounty'. Code-owned tails (workerTrafficBlock,
// workerArtifactSpec, langDirective, constraintBlock) are appended after rendering.

// BuiltinPromptModeSeeds returns built-in mode-specific EDITABLE prompt bodies
// keyed by agentKey -> engagementMode -> template. Currently provides bounty
// defaults for goals, planner, and worker. BuiltinPromptSeeds() remains the
// unchanged pentest default catalog.
func BuiltinPromptModeSeeds() map[string]map[string]string {
	return map[string]map[string]string{
		"goals": {
			db.EngagementModeBounty: goalsBountyTemplate(),
		},
		"planner": {
			db.EngagementModeBounty: plannerBountyTemplate(),
		},
		"worker": {
			db.EngagementModeBounty: workerBountyTemplate(),
		},
	}
}

// BuiltinPromptForMode returns the code-owned default editable prompt body for
// (agentKey, mode). "pentest" (or empty) reads BuiltinPromptSeeds(); "bounty"
// reads BuiltinPromptModeSeeds(). Other modes return ("", false).
func BuiltinPromptForMode(agentKey, mode string) (string, bool) {
	switch strings.TrimSpace(mode) {
	case "", db.EngagementModePentest, db.EngagementModeRedteam:
		tmpl, ok := BuiltinPromptSeeds()[agentKey]
		return tmpl, ok
	case db.EngagementModeBounty:
		byMode, ok := BuiltinPromptModeSeeds()[agentKey]
		if !ok {
			return "", false
		}
		tmpl, ok := byMode[db.EngagementModeBounty]
		return tmpl, ok
	default:
		return "", false
	}
}
