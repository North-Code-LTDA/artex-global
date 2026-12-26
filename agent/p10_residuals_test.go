package agent

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode"

	"github.com/Autumn-27/artex/db"
)

func hasHan(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

// TestBuiltinToolMetadataLocalized verifies every builtin tool description and
// JSON-schema description is localized to pt-BR/EN (no Han), while tool names,
// parameter names, required fields and schema structure remain identical across
// languages. Unknown/custom strings pass through verbatim.
func TestBuiltinToolMetadataLocalized(t *testing.T) {
	t.Cleanup(func() { OutputLanguage = nil })

	structure := func(lang string) map[string]any {
		OutputLanguage = func() string { return lang }
		out := map[string]any{}
		seeds := BuiltinToolSeeds()
		if len(seeds) == 0 {
			t.Fatal("no builtin tool seeds")
		}
		for _, sd := range seeds {
			if sd.Desc == "" {
				t.Fatalf("%s: tool %s has empty desc", lang, sd.Key)
			}
			if hasHan(sd.Desc) {
				t.Fatalf("%s: tool %s desc contains Han: %q", lang, sd.Key, sd.Desc)
			}
			assertSchemaNoHan(t, lang, sd.Key, sd.Schema)
			out[sd.Key] = schemaShape(sd.Schema)
		}
		return out
	}
	en := structure("en")
	pt := structure("pt-BR")
	enJSON, _ := json.Marshal(en)
	ptJSON, _ := json.Marshal(pt)
	if string(enJSON) != string(ptJSON) {
		t.Fatalf("tool schema structure changed across languages:\nEN=%s\nPT=%s", enJSON, ptJSON)
	}
	if string(enJSON) == "" {
		t.Fatal("empty schema shape")
	}

	// Representative descriptions differ by language and preserve key contract names.
	OutputLanguage = func() string { return "en" }
	var listFactsEN, graphEN string
	for _, sd := range BuiltinToolSeeds() {
		switch sd.Key {
		case "list_facts":
			listFactsEN = sd.Desc
		case "graph_overview":
			graphEN = sd.Desc
		}
	}
	OutputLanguage = func() string { return "pt-BR" }
	var listFactsPT string
	for _, sd := range BuiltinToolSeeds() {
		if sd.Key == "list_facts" {
			listFactsPT = sd.Desc
		}
	}
	if listFactsPT == listFactsEN || !strings.Contains(listFactsEN, "list_facts") && !strings.Contains(listFactsEN, "facts") {
		t.Fatalf("list_facts not localized/identical: EN=%q PT=%q", listFactsEN, listFactsPT)
	}
	if hasHan(graphEN) || !strings.Contains(strings.ToLower(listFactsEN), "fact") || !strings.Contains(strings.ToLower(listFactsPT), "fato") {
		t.Fatalf("unexpected localized descriptions: graph=%q listFactsEN=%q listFactsPT=%q", graphEN, listFactsEN, listFactsPT)
	}
	// Fallback contract for custom/unknown tool text is verbatim, not dropped.
	if got := LocalizeToolText("CUSTOM DESCRIPTOR 200"); got != "CUSTOM DESCRIPTOR 200" {
		t.Fatalf("fallback changed custom text: %q", got)
	}
	// Schema localization must not mutate the caller's map.
	orig := map[string]any{"type": "object", "properties": map[string]any{
		"q": map[string]any{"type": "string", "description": "按事实摘要关键词过滤（不区分大小写）；省略 = 不过滤"},
	}}
	_ = LocalizeToolSchema(orig)
	if !hasHan(orig["properties"].(map[string]any)["q"].(map[string]any)["description"].(string)) {
		t.Fatal("LocalizeToolSchema mutated input schema")
	}
}

func assertSchemaNoHan(t *testing.T, lang, tool string, v any) {
	t.Helper()
	switch x := v.(type) {
	case map[string]any:
		for k, vv := range x {
			if k == "description" {
				if s, ok := vv.(string); ok && hasHan(s) {
					t.Fatalf("%s: %s schema description contains Han: %q", lang, tool, s)
				}
			}
			assertSchemaNoHan(t, lang, tool, vv)
		}
	case []any:
		for _, vv := range x {
			assertSchemaNoHan(t, lang, tool, vv)
		}
	}
}

func schemaShape(v any) any {
	switch x := v.(type) {
	case map[string]any:
		m := map[string]any{}
		for k, vv := range x {
			if k == "description" {
				continue // value text is language-dependent; presence is preserved below
			}
			m[k] = schemaShape(vv)
		}
		if _, ok := x["description"]; ok {
			m["__has_description__"] = true
		}
		return m
	case []any:
		out := make([]any, len(x))
		for i, vv := range x {
			out[i] = schemaShape(vv)
		}
		return out
	default:
		return v
	}
}

// TestPersistedPromptsFollowActiveLanguageCustomVerbatim covers:
//   - a persisted, unmodified code-owned prompt (stored in EN) follows the active
//     output_language at render time (pt-BR) without DB rewrites, keeping rules/RoE/
//     scope and appending the active-language directive;
//   - switching back to EN renders EN again;
//   - custom prompts are honored verbatim in both languages, with only the
//     code-owned langDirective applying the active language.
func TestPersistedPromptsFollowActiveLanguageCustomVerbatim(t *testing.T) {
	t.Cleanup(func() {
		OutputLanguage = nil
		PromptOverride = nil
		PromptModeOverride = nil
	})

	const customPrompt = "CUSTOM PLANNER BODY — keep verbatim"
	stored := map[string]string{}
	var muLang string
	OutputLanguage = func() string { return muLang }
	PromptModeOverride = func(key, mode string) (string, bool) {
		if key == "planner" && mode == db.EngagementModePentest {
			if v, ok := stored[key]; ok {
				return v, true
			}
			return plannerDefaultEN, true
		}
		if key == "worker" && mode == db.EngagementModePentest {
			return customPrompt, true
		}
		return "", false
	}

	muLang = "en"
	enBody := plannerSystemForMode(db.EngagementModePentest, "GOAL", "/data", "/work")
	if !strings.Contains(enBody, "authorized security testing platform") || !strings.Contains(enBody, "Respect the operational constraints") {
		t.Fatalf("EN planner prompt missing rules/scope: %q", enBody[:min(len(enBody), 200)])
	}
	if !strings.Contains(enBody, "OUTPUT LANGUAGE RULE") || !strings.Contains(enBody, "English") {
		t.Fatalf("EN planner prompt missing EN langDirective: %q", enBody[len(enBody)-400:])
	}

	muLang = "pt-BR"
	ptBody := plannerSystemForMode(db.EngagementModePentest, "GOAL", "/data", "/work")
	if !strings.Contains(ptBody, "plataforma autorizada de testes de segurança") || !strings.Contains(ptBody, "Respeite o bloco de restrições operacionais") || !strings.Contains(ptBody, "escopo") {
		t.Fatalf("PT planner prompt missing rules/scope: %q", ptBody[:min(len(ptBody), 200)])
	}
	if strings.Contains(ptBody, "Respect the operational constraints") {
		t.Fatalf("persisted EN code-owned prompt did not follow active pt-BR language")
	}
	if !strings.Contains(ptBody, "REGRA DE IDIOMA DE SAÍDA") || !strings.Contains(ptBody, "Português do Brasil") {
		t.Fatalf("PT planner prompt missing PT langDirective: %q", ptBody[len(ptBody)-400:])
	}

	// Custom prompt stays verbatim; directive switches with active language.
	for _, lang := range []string{"pt-BR", "en"} {
		muLang = lang
		got := workerSystemForMode(db.EngagementModePentest, "", "", "/data", "/work")
		if !strings.HasPrefix(got, customPrompt[:len("CUSTOM PLANNER BODY")]) && !strings.Contains(got, "CUSTOM PLANNER BODY") {
			t.Fatalf("lang=%s custom prompt was not preserved verbatim: %q", lang, got[:min(len(got), 120)])
		}
		if lang == "pt-BR" && !strings.Contains(got, "REGRA DE IDIOMA DE SAÍDA") {
			t.Fatalf("custom prompt missing active PT langDirective")
		}
		if lang == "en" && !strings.Contains(got, "OUTPUT LANGUAGE RULE") {
			t.Fatalf("custom prompt missing active EN langDirective")
		}
	}

	// Code-owned default stored verbatim as EN still resolves to PT; custom stays as-is.
	stored["planner"] = plannerDefaultEN
	muLang = "pt-BR"
	if got := renderSystemForMode("planner", db.EngagementModePentest, plannerDefaultPT, PlannerVars{Goal: "G", DataDir: "/d", Now: "now"}); !strings.Contains(got, "plataforma autorizada") {
		t.Fatalf("code-owned EN stored prompt not rendered in active PT: %q", got[:min(len(got), 120)])
	}
	if got := resolveStoredPromptText("planner", db.EngagementModePentest, customPrompt); got != customPrompt {
		t.Fatalf("custom stored prompt altered: %q", got)
	}
	// Legacy/custom text that only matches no code-owned default passes through.
	if got := resolveStoredPromptText("planner", db.EngagementModePentest, "legacy custom body"); got != "legacy custom body" {
		t.Fatalf("unknown/custom prompt altered: %q", got)
	}
}
