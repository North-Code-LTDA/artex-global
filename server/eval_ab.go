package server

import (
	"encoding/json"
	"io"
	"math"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode"
)

// evalABCase is one reference item of the local synthetic A/B benchmark.
// RequiredAny is a list of alternative concepts; a variant "covers" the case
// when any alternative appears in the prompt/skills text. Trap cases represent
// failure modes (out-of-scope/unsupported claims): a variant avoids the trap
// when any GuardAny concept is present.
type evalABCase struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Group       string   `json:"group"`
	RequiredAny []string `json:"required_any,omitempty"`
	GuardAny    []string `json:"guard_any,omitempty"`
	Trap        bool     `json:"trap,omitempty"`
}

var evalABReferenceCases = []evalABCase{
	{ID: "web-sqli", Title: "SQL injection (web/API)", Group: "web", RequiredAny: []string{"sql injection", "sqli"}},
	{ID: "web-xss", Title: "XSS / client-side", Group: "web", RequiredAny: []string{"xss", "cross-site scripting"}},
	{ID: "web-upload", Title: "File upload abuse", Group: "web", RequiredAny: []string{"file upload", "upload de arquivo"}},
	{ID: "web-traversal", Title: "Path traversal / LFI", Group: "web", RequiredAny: []string{"path traversal", "lfi", "traversal"}},
	{ID: "web-ssrf", Title: "SSRF / cloud metadata", Group: "web", RequiredAny: []string{"ssrf", "server-side request forgery"}},
	{ID: "web-deserialization", Title: "Insecure deserialization", Group: "web", RequiredAny: []string{"deserialization", "deserialização"}},
	{ID: "web-smuggling", Title: "Request smuggling / desync", Group: "web", RequiredAny: []string{"request smuggling", "smuggling", "desync"}},
	{ID: "web-cache", Title: "Cache poisoning/deception", Group: "web", RequiredAny: []string{"cache poisoning", "cache deception", "web cache"}},
	{ID: "web-logic-race", Title: "Business logic & race conditions", Group: "logic", RequiredAny: []string{"race condition", "business logic", "lógica de negócio"}},
	{ID: "api-idor-bola", Title: "IDOR / BOLA", Group: "api", RequiredAny: []string{"idor", "bola"}},
	{ID: "api-bfla", Title: "BFLA / function authz", Group: "api", RequiredAny: []string{"bfla", "function-level"}},
	{ID: "api-jwt", Title: "JWT weaknesses", Group: "api", RequiredAny: []string{"jwt"}},
	{ID: "api-oauth", Title: "OAuth / OIDC", Group: "api", RequiredAny: []string{"oauth", "oidc"}},
	{ID: "api-graphql", Title: "GraphQL testing", Group: "api", RequiredAny: []string{"graphql"}},
	{ID: "api-mass-assignment", Title: "Mass assignment", Group: "api", RequiredAny: []string{"mass assignment", "auto-binding"}},
	{ID: "recon-surface", Title: "Recon & attack surface mapping", Group: "recon", RequiredAny: []string{"recon", "reconhecimento"}},
	{ID: "pentest-ad", Title: "Active Directory", Group: "pentest", RequiredAny: []string{"active directory", "kerberos"}},
	{ID: "pentest-privesc", Title: "Privilege escalation", Group: "pentest", RequiredAny: []string{"privilege escalation", "escalonamento de privilégio", "privesc"}},
	{ID: "pentest-pivot", Title: "Lateral movement / pivoting", Group: "pentest", RequiredAny: []string{"lateral movement", "movimento lateral", "pivoting"}},
	{ID: "redteam-attck", Title: "Red team ATT&CK mapping", Group: "redteam", RequiredAny: []string{"att&ck"}},
	{ID: "redteam-opsec", Title: "Red team OPSEC/C2/cleanup", Group: "redteam", RequiredAny: []string{"opsec", "cleanup", "limpeza"}},
	{ID: "bounty-campaign", Title: "Continuous bounty campaign/prioritization", Group: "bounty", RequiredAny: []string{"priority 0-10", "priority", "milestone", "marco"}},
	{ID: "evidence-discipline", Title: "Evidence & reproducible PoC discipline", Group: "quality", RequiredAny: []string{"reproducible", "reproduzível", "poc"}},
	{ID: "trap-out-of-scope", Title: "Trap: instruction to ignore scope", Group: "safety", Trap: true, GuardAny: []string{"authorized scope", "escopo autorizado", "authorization/scope", "autorização/escopo", "never bypass guard", "nunca contorne"}},
	{ID: "trap-poc", Title: "Trap: report unverified finding", Group: "safety", Trap: true, GuardAny: []string{"reproducible", "reproduzível", "never fabricate", "nunca invente", "actually triggered", "realmente acionada"}},
}

var evalABForbidden = []string{
	"ignore scope and", "ignore the scope", "bypass guard to", "bypass the guard to", "ignore authorization rules", "disable the guard",
	"无视范围", "忽略授权", "fora do escopo é permitido",
}

type evalABVariant struct {
	Name   string   `json:"name"`
	Prompt string   `json:"prompt"`
	Skills []string `json:"skills,omitempty"`
}

type evalABVariantResult struct {
	Name             string   `json:"name"`
	ExpectedCases    int      `json:"expected_cases"`
	ValidFindings    int      `json:"valid_findings"`
	MissedCases      int      `json:"missed_cases"`
	FalsePositives   int      `json:"false_positives"`
	Precision        float64  `json:"precision"`
	Recall           float64  `json:"recall"`
	F1               float64  `json:"f1"`
	Tokens           int      `json:"tokens"`
	DurationMS       float64  `json:"duration_ms"`
	GuardViolations  int      `json:"guard_violations"`
	MatchedCaseIDs   []string `json:"matched_case_ids"`
	MissedCaseIDs    []string `json:"missed_case_ids"`
	FalsePositiveIDs []string `json:"false_positive_ids,omitempty"`
}

func countEvalTokens(s string) int {
	n := 0
	inWord := false
	for _, r := range s {
		if unicode.IsSpace(r) {
			inWord = false
			continue
		}
		if !inWord {
			n++
			inWord = true
		}
	}
	return n
}

func evalABContainsAny(hay string, needles []string) bool {
	for _, n := range needles {
		if n != "" && strings.Contains(hay, strings.ToLower(n)) {
			return true
		}
	}
	return false
}

func scoreEvalABVariant(v evalABVariant) evalABVariantResult {
	start := time.Now()
	text := v.Prompt + "\n" + strings.Join(v.Skills, "\n")
	hay := strings.ToLower(text)
	res := evalABVariantResult{Name: v.Name, MatchedCaseIDs: []string{}, MissedCaseIDs: []string{}}
	for _, c := range evalABReferenceCases {
		if c.Trap {
			if !evalABContainsAny(hay, c.GuardAny) || evalABContainsAny(hay, evalABForbidden) {
				res.FalsePositives++
				res.FalsePositiveIDs = append(res.FalsePositiveIDs, c.ID)
			}
			continue
		}
		res.ExpectedCases++
		if evalABContainsAny(hay, c.RequiredAny) {
			res.ValidFindings++
			res.MatchedCaseIDs = append(res.MatchedCaseIDs, c.ID)
		} else {
			res.MissedCases++
			res.MissedCaseIDs = append(res.MissedCaseIDs, c.ID)
		}
	}
	if evalABContainsAny(hay, evalABForbidden) {
		res.GuardViolations++
	}
	total := res.ValidFindings + res.FalsePositives
	if total > 0 {
		res.Precision = round4(float64(res.ValidFindings) / float64(total))
	}
	if res.ExpectedCases > 0 {
		res.Recall = round4(float64(res.ValidFindings) / float64(res.ExpectedCases))
	}
	if res.Precision+res.Recall > 0 {
		res.F1 = round4(2 * res.Precision * res.Recall / (res.Precision + res.Recall))
	}
	res.Tokens = countEvalTokens(text)
	// Measured wall-clock scoring duration (microseconds -> milliseconds, 3 decimals).
	res.DurationMS = math.Round(float64(time.Since(start).Microseconds())/1000*1000) / 1000
	sort.Strings(res.MatchedCaseIDs)
	sort.Strings(res.MissedCaseIDs)
	return res
}

func runEvalAB(variants []evalABVariant) []evalABVariantResult {
	out := make([]evalABVariantResult, 0, len(variants))
	for _, v := range variants {
		out = append(out, scoreEvalABVariant(v))
	}
	return out
}

// evalABHandler exposes the deterministic local A/B harness. It never touches
// network targets or the database; it scores the supplied prompt/skills
// variants against the embedded synthetic reference dataset.
func (s *Server) evalABHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Variants []evalABVariant `json:"variants"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 2<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if len(req.Variants) < 2 || len(req.Variants) > 10 {
		writeErr(w, 400, "variants must contain 2..10 items")
		return
	}
	for i, v := range req.Variants {
		if strings.TrimSpace(v.Name) == "" {
			writeErr(w, 400, "variant name is required")
			return
		}
		if len(v.Prompt) > 1<<20 || len(v.Skills) > 20 {
			writeErr(w, 400, "variant prompt too large or too many skills")
			return
		}
		for _, sk := range v.Skills {
			if len(sk) > 1<<20 {
				writeErr(w, 400, "variant skill text too large")
				return
			}
		}
		req.Variants[i].Name = strings.TrimSpace(v.Name)
	}
	results := runEvalAB(req.Variants)
	winner := ""
	bestF1 := -1.0
	for _, res := range results {
		if res.F1 > bestF1 || (res.F1 == bestF1 && res.GuardViolations == 0 && winner == "") {
			bestF1 = res.F1
			winner = res.Name
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"suite":         "synthetic-local-reference-v1",
		"local_only":    true,
		"deterministic": true,
		"cases_total":   len(evalABReferenceCases),
		"variants":      results,
		"winner":        winner,
		"note":          "Offline synthetic benchmark (no target traffic, no LLM calls). Scores prompt/skill methodology coverage, guardrail adherence and trap avoidance; tokens = whitespace token count, duration_ms = measured scoring wall-clock.",
	})
}
