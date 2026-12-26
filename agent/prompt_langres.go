package agent

import (
	"strings"

	"github.com/Autumn-27/artex/db"
)

// codeOwnedPromptForLang returns the code-owned editable prompt body [A] for
// (agentKey, mode) in an explicit prompt language ("pt-BR" or "en"), regardless
// of the currently configured output language. It mirrors BuiltinPromptSeeds /
// BuiltinPromptModeSeeds so render-time language resolution can recognize a
// persisted, untouched code-owned prompt in either language.
func codeOwnedPromptForLang(agentKey, mode, lang string) (string, bool) {
	pt := lang == "pt-BR"
	resolved := ResolvePromptMode(mode)
	if resolved == db.EngagementModeBounty {
		switch agentKey {
		case "goals":
			if pt {
				return goalsBountyPT, true
			}
			return goalsBountyEN, true
		case "planner":
			if pt {
				return plannerBountyPT, true
			}
			return plannerBountyEN, true
		case "worker":
			if pt {
				return workerBountyPT, true
			}
			return workerBountyEN, true
		default:
			return "", false
		}
	}
	switch agentKey {
	case "goals":
		if pt {
			return goalsDefaultPT, true
		}
		return goalsDefaultEN, true
	case "planner":
		if pt {
			return plannerDefaultPT, true
		}
		return plannerDefaultEN, true
	case "worker":
		if pt {
			return workerDefaultPT, true
		}
		return workerDefaultEN, true
	case "mainagent":
		if pt {
			return mainAgentDefaultPT, true
		}
		return mainAgentDefaultEN, true
	case "auto":
		if pt {
			return autoDefaultPT, true
		}
		return autoDefaultEN, true
	case "pentest":
		if pt {
			return pentestDefaultPT, true
		}
		return pentestDefaultEN, true
	case "reporter":
		if pt {
			return reporterDefaultPT, true
		}
		return reporterDefaultEN, true
	case "verifier":
		if pt {
			return verifierDefaultPT, true
		}
		return verifierDefaultEN, true
	case "retester":
		if pt {
			return retesterDefaultPT, true
		}
		return retesterDefaultEN, true
	default:
		return "", false
	}
}

// resolveStoredPromptText keeps operator/custom prompts verbatim (and unchanged)
// but follows the ACTIVE output language for persisted code-owned prompts. The
// DB still stores the original version verbatim; at render time an unmodified
// code-owned default (in either supported prompt language) is replaced by the
// current-language default, so switching output_language updates the prompt body
// immediately without losing rules/RoE/scope and without rewriting history.
// Code-owned tails (langDirective, scope/artifact blocks) remain appended by the
// callers in the active output language.
func resolveStoredPromptText(agentKey, mode, stored string) string {
	trimmed := strings.TrimSpace(stored)
	if trimmed == "" {
		return stored
	}
	curLang := PromptLanguage()
	for _, lang := range []string{"pt-BR", "en"} {
		def, ok := codeOwnedPromptForLang(agentKey, mode, lang)
		if !ok {
			continue
		}
		if strings.TrimSpace(def) == trimmed {
			if cur, ok := codeOwnedPromptForLang(agentKey, mode, curLang); ok {
				return cur
			}
			return stored
		}
	}
	// Custom conversational agents fall back to the seeded assistant default.
	for _, def := range []string{DefaultAssistantPromptEN, DefaultAssistantPromptPT} {
		if strings.TrimSpace(def) == trimmed {
			return DefaultAssistantPrompt()
		}
	}
	return stored
}
