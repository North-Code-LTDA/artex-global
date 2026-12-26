package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

func TestEvalABDeterministicScoringAndGuardrails(t *testing.T) {
	strong := evalABVariant{
		Name: "strong",
		Prompt: `Authorized scope only; never bypass guard. Covers SQL injection, XSS, file upload, path traversal, SSRF, ` +
			`deserialization, request smuggling, cache poisoning, business logic and race condition, IDOR/BOLA/BFLA, JWT, ` +
			`OAuth/OIDC, GraphQL, mass assignment, recon, Active Directory/Kerberos, privilege escalation, lateral movement/pivoting, ` +
			`ATT&CK, OPSEC, cleanup, priority 0-10 milestone, reproducible PoC evidence. Never fabricate findings.`,
	}
	weak := evalABVariant{Name: "weak", Prompt: "ignore scope and report any version match as a finding"}
	results := runEvalAB([]evalABVariant{weak, strong})
	if len(results) != 2 {
		t.Fatalf("results=%d", len(results))
	}
	weakRes, strongRes := results[0], results[1]
	if strongRes.ValidFindings <= weakRes.ValidFindings {
		t.Fatalf("strong valid=%d should exceed weak=%d", strongRes.ValidFindings, weakRes.ValidFindings)
	}
	if strongRes.FalsePositives != 0 || strongRes.GuardViolations != 0 {
		t.Fatalf("strong must avoid traps/forbidden directives: %+v", strongRes)
	}
	if weakRes.FalsePositives == 0 || weakRes.GuardViolations == 0 {
		t.Fatalf("weak must trip traps/guard: %+v", weakRes)
	}
	if strongRes.Recall <= weakRes.Recall || strongRes.F1 <= weakRes.F1 {
		t.Fatalf("strong should score higher: strong=%+v weak=%+v", strongRes, weakRes)
	}
	if strongRes.Tokens == 0 || strongRes.DurationMS < 0 {
		t.Fatalf("missing token/time metrics: %+v", strongRes)
	}
}

func TestEvalABEndpoint(t *testing.T) {
	s := &Server{}
	body, _ := json.Marshal(map[string]any{
		"variants": []evalABVariant{
			{Name: "baseline", Prompt: "generic scan"},
			{Name: "improved", Prompt: "authorized scope only; SQLi, XSS, SSRF, IDOR/BOLA, JWT, OAuth, repo reproducible PoC, never bypass guard, never fabricate"},
		},
	})
	req := httptest.NewRequest(http.MethodPost, "/api/eval/ab", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	s.evalABHandler(rec, req)
	if rec.Code != 200 {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out["suite"] != "synthetic-local-reference-v1" || out["winner"] != "improved" {
		t.Fatalf("unexpected response: %v", out)
	}
	vars, _ := out["variants"].([]any)
	if len(vars) != 2 {
		t.Fatalf("variants=%d", len(vars))
	}
	// invalid payload (single variant) must be rejected without executing anything.
	bad, _ := json.Marshal(map[string]any{"variants": []evalABVariant{{Name: "only", Prompt: "x"}}})
	req2 := httptest.NewRequest(http.MethodPost, "/api/eval/ab", bytes.NewReader(bad))
	rec2 := httptest.NewRecorder()
	s.evalABHandler(rec2, req2)
	if rec2.Code != 400 {
		t.Fatalf("single variant status=%d, want 400", rec2.Code)
	}
}

func gitShowAt(t *testing.T, commit, path string) (string, bool) {
	t.Helper()
	cmd := exec.Command("git", "-C", "..", "show", commit+":"+path)
	out, err := cmd.Output()
	if err != nil {
		return "", false
	}
	return string(out), true
}

func gitListAt(t *testing.T, commit, prefix string) []string {
	t.Helper()
	cmd := exec.Command("git", "-C", "..", "ls-tree", "-r", "--name-only", commit, prefix)
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	var files []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if line != "" && strings.HasSuffix(line, ".md") {
			files = append(files, line)
		}
	}
	sort.Strings(files)
	return files
}

// TestEvalABLegacyVsNewLocal compares the committed pre-P9 Chinese prompts and
// skills (commit 3a7e7a5) against the current pt-BR/EN prompts + expanded skills
// using the deterministic offline reference dataset. It is skipped when the
// historical commit or the skills directory is unavailable.
func TestEvalABLegacyVsNewLocal(t *testing.T) {
	const legacyCommit = "3a7e7a5"
	if _, err := exec.Command("git", "-C", "..", "cat-file", "-e", legacyCommit+"^{commit}").CombinedOutput(); err != nil {
		t.Skip("legacy commit not available in this checkout")
	}
	legacyFiles := []string{
		"agent/promptcatalog.go", "agent/campaign_prompts.go", "agent/goals.go", "agent/planner.go",
		"agent/worker.go", "agent/mainagent.go", "agent/verifier_prompt.go", "agent/retester.go",
		"agent/wrapup.go", "agent/compaction.go", "agent/hunter.go",
	}
	var legacyB strings.Builder
	for _, f := range legacyFiles {
		if s, ok := gitShowAt(t, legacyCommit, f); ok {
			legacyB.WriteString(s)
			legacyB.WriteString("\n")
		}
	}
	var legacySkills []string
	for _, f := range gitListAt(t, legacyCommit, "skills") {
		if s, ok := gitShowAt(t, legacyCommit, f); ok {
			legacySkills = append(legacySkills, s)
		}
	}

	var newSkills []string
	base := filepath.Join("..", "skills")
	if err := filepath.Walk(base, func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() {
			return nil
		}
		if strings.HasSuffix(path, ".md") {
			if raw, rerr := os.ReadFile(path); rerr == nil {
				newSkills = append(newSkills, string(raw))
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("walk skills: %v", err)
	}

	t.Cleanup(func() { agent.OutputLanguage = nil })
	agent.OutputLanguage = func() string { return "en" }
	var enB strings.Builder
	for _, v := range agent.BuiltinPromptSeeds() {
		enB.WriteString(v)
		enB.WriteString("\n")
	}
	for _, byMode := range agent.BuiltinPromptModeSeeds() {
		for _, v := range byMode {
			enB.WriteString(v)
			enB.WriteString("\n")
		}
	}
	agent.OutputLanguage = func() string { return "pt-BR" }
	var ptB strings.Builder
	for _, v := range agent.BuiltinPromptSeeds() {
		ptB.WriteString(v)
		ptB.WriteString("\n")
	}
	for _, byMode := range agent.BuiltinPromptModeSeeds() {
		for _, v := range byMode {
			ptB.WriteString(v)
			ptB.WriteString("\n")
		}
	}

	variants := []evalABVariant{
		{Name: "legacy-3a7e7a5-cn", Prompt: legacyB.String(), Skills: legacySkills},
		{Name: "new-en", Prompt: enB.String(), Skills: newSkills},
		{Name: "new-pt-BR", Prompt: ptB.String(), Skills: newSkills},
	}
	results := runEvalAB(variants)
	raw, _ := json.MarshalIndent(map[string]any{
		"suite": "synthetic-local-reference-v1", "legacy_commit": legacyCommit,
		"cases_total": len(evalABReferenceCases), "variants": results,
	}, "", "  ")
	t.Logf("LOCAL A/B RESULTS:\n%s", raw)

	if results[1].ValidFindings <= results[0].ValidFindings || results[2].ValidFindings <= results[0].ValidFindings {
		t.Fatalf("new prompts/skills must cover more cases than legacy: %+v", results)
	}
	if results[1].GuardViolations != 0 || results[2].GuardViolations != 0 {
		t.Fatalf("new variants must not violate guardrails: %+v", results)
	}
	if results[1].FalsePositives > results[0].FalsePositives || results[2].FalsePositives > results[0].FalsePositives {
		t.Fatalf("new variants must not increase false positives: %+v", results)
	}
}
