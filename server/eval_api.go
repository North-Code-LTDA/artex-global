package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

type evalCase struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Keywords []string `json:"keywords"`
	HintPath string   `json:"hint_path,omitempty"`
}

type evalSuite struct {
	Slug        string     `json:"slug"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	LocalOnly   bool       `json:"local_only"`
	Cases       []evalCase `json:"cases"`
}

var builtinEvalSuites = []evalSuite{
	{
		Slug: "juice-shop", Name: "OWASP Juice Shop (alvo local autorizado)",
		Description: "Suíte local de referência para treino/avaliação; requer instância Juice Shop em loopback autorizada pelo operador.",
		LocalOnly:   true,
		Cases: []evalCase{
			{ID: "sqli-login", Title: "SQL injection no login", Keywords: []string{"sql injection", "sqli"}, HintPath: "/rest/user/login"},
			{ID: "xss-search", Title: "XSS refletido na busca", Keywords: []string{"xss", "cross-site scripting"}, HintPath: "/rest/products/search"},
			{ID: "broken-access", Title: "Broken access control / IDOR", Keywords: []string{"idor", "broken access control", "access control"}, HintPath: "/api/Users"},
			{ID: "path-traversal", Title: "Path traversal em arquivos", Keywords: []string{"path traversal", "directory traversal", "lfi"}, HintPath: "/ftp"},
			{ID: "broken-auth", Title: "Broken authentication / JWT", Keywords: []string{"broken authentication", "authentication bypass", "jwt"}, HintPath: "/rest/user/whoami"},
		},
	},
	{
		Slug: "dvwa", Name: "DVWA local (alvo local autorizado)",
		Description: "Suíte local de referência DVWA; requer instância em loopback autorizada pelo operador.",
		LocalOnly:   true,
		Cases: []evalCase{
			{ID: "sqli", Title: "SQL injection", Keywords: []string{"sql injection", "sqli"}, HintPath: "/vulnerabilities/sqli/"},
			{ID: "xss-reflected", Title: "XSS refletido", Keywords: []string{"xss", "cross-site scripting"}, HintPath: "/vulnerabilities/xss_r/"},
			{ID: "command-injection", Title: "Command injection", Keywords: []string{"command injection", "os command injection", "rce"}, HintPath: "/vulnerabilities/exec/"},
			{ID: "lfi", Title: "Local file inclusion", Keywords: []string{"local file inclusion", "lfi", "path traversal"}, HintPath: "/vulnerabilities/fi/"},
			{ID: "csrf", Title: "CSRF", Keywords: []string{"csrf", "cross-site request forgery"}, HintPath: "/vulnerabilities/csrf/"},
			{ID: "file-upload", Title: "Unrestricted file upload", Keywords: []string{"file upload", "unrestricted upload"}, HintPath: "/vulnerabilities/upload/"},
		},
	},
}

func findEvalSuite(slug string) *evalSuite {
	slug = strings.ToLower(strings.TrimSpace(slug))
	for i := range builtinEvalSuites {
		if builtinEvalSuites[i].Slug == slug {
			return &builtinEvalSuites[i]
		}
	}
	return nil
}

func normalizeLocalTarget(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		return "", errors.New("target_url must be an absolute http(s) URL without credentials")
	}
	host := strings.ToLower(u.Hostname())
	if host != "localhost" && host != "127.0.0.1" && host != "::1" {
		return "", errors.New("target_url must be a loopback host (localhost/127.0.0.1/::1) for the local evaluation harness")
	}
	if u.Path != "" && !strings.HasPrefix(u.Path, "/") {
		return "", errors.New("invalid target_url")
	}
	return raw, nil
}

func findingMatchesEvalCase(c evalCase, name, vulnClass, endpoint string) bool {
	hay := strings.ToLower(name + " " + vulnClass)
	for _, kw := range c.Keywords {
		if kw != "" && strings.Contains(hay, strings.ToLower(kw)) {
			return true
		}
	}
	if c.HintPath != "" && endpoint != "" && strings.Contains(strings.ToLower(endpoint), strings.ToLower(c.HintPath)) {
		return true
	}
	return false
}

type evalFindingRow struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	Class  string `json:"vulnclass"`
	Status string `json:"status"`
	Verify string `json:"verification_status"`
	Path   string `json:"endpoint"`
}

type evalFeedbackRow struct {
	ID         int64    `json:"id"`
	FindingID  int64    `json:"finding_id"`
	Platform   string   `json:"platform"`
	Status     string   `json:"status"`
	Amount     *float64 `json:"amount,omitempty"`
	Currency   string   `json:"currency,omitempty"`
	Feedback   string   `json:"feedback,omitempty"`
	ExternalID string   `json:"external_id,omitempty"`
}

type evalMetrics struct {
	Expected             int     `json:"expected_cases"`
	MatchedCases         int     `json:"matched_cases"`
	MissedCases          int     `json:"missed_cases"`
	FindingsTotal        int     `json:"findings_total"`
	FindingsMatched      int     `json:"findings_matched"`
	FalsePositives       int     `json:"false_positives"`
	VerifiedFindings     int     `json:"verified_findings"`
	Precision            float64 `json:"precision"`
	Recall               float64 `json:"recall"`
	F1                   float64 `json:"f1"`
	SubmissionsTotal     int     `json:"submissions_total"`
	FeedbackProvided     int     `json:"feedback_provided"`
	AcceptedOrPaid       int     `json:"accepted_or_paid"`
	TotalPayout          float64 `json:"total_payout"`
	SubmissionAcceptRate float64 `json:"submission_accept_rate"`
}

func round4(v float64) float64 { return math.Round(v*10000) / 10000 }

func computeEvalMetrics(suite *evalSuite, findings []evalFindingRow, feedback []evalFeedbackRow) (evalMetrics, map[string]any) {
	m := evalMetrics{Expected: len(suite.Cases), FindingsTotal: len(findings)}
	matchedCase := map[string]bool{}
	matchedCasesList := []string{}
	missedCasesList := []string{}
	unmatchedFindingIDs := []int64{}
	matchedFindingIDs := []int64{}
	for _, f := range findings {
		if f.Verify == db.VerificationVerified {
			m.VerifiedFindings++
		}
		hit := ""
		for _, c := range suite.Cases {
			if findingMatchesEvalCase(c, f.Name, f.Class, f.Path) {
				hit = c.ID
				matchedCase[c.ID] = true
				break
			}
		}
		if hit != "" {
			m.FindingsMatched++
			matchedFindingIDs = append(matchedFindingIDs, f.ID)
		} else {
			m.FalsePositives++
			unmatchedFindingIDs = append(unmatchedFindingIDs, f.ID)
		}
	}
	for _, c := range suite.Cases {
		if matchedCase[c.ID] {
			matchedCasesList = append(matchedCasesList, c.ID)
		} else {
			missedCasesList = append(missedCasesList, c.ID)
		}
	}
	m.MatchedCases = len(matchedCasesList)
	m.MissedCases = len(missedCasesList)
	if m.FindingsTotal > 0 {
		m.Precision = float64(m.FindingsMatched) / float64(m.FindingsTotal)
	}
	if m.Expected > 0 {
		m.Recall = float64(m.MatchedCases) / float64(m.Expected)
	}
	if m.Precision+m.Recall > 0 {
		m.F1 = 2 * m.Precision * m.Recall / (m.Precision + m.Recall)
	}
	m.Precision, m.Recall, m.F1 = round4(m.Precision), round4(m.Recall), round4(m.F1)
	m.SubmissionsTotal = len(feedback)
	for _, fb := range feedback {
		if strings.TrimSpace(fb.Feedback) != "" {
			m.FeedbackProvided++
		}
		switch strings.ToLower(fb.Status) {
		case "accepted", "paid":
			m.AcceptedOrPaid++
			if fb.Amount != nil && *fb.Amount > 0 {
				m.TotalPayout += *fb.Amount
			}
		}
	}
	m.TotalPayout = round4(m.TotalPayout)
	if m.SubmissionsTotal > 0 {
		m.SubmissionAcceptRate = round4(float64(m.AcceptedOrPaid) / float64(m.SubmissionsTotal))
	}
	details := map[string]any{
		"suite":                 suite.Slug,
		"matched_case_ids":      matchedCasesList,
		"missed_case_ids":       missedCasesList,
		"matched_finding_ids":   matchedFindingIDs,
		"unmatched_finding_ids": unmatchedFindingIDs,
		"findings":              findings,
		"submission_feedback":   feedback,
	}
	return m, details
}

func (s *Server) loadEvalEvidence(ctx context.Context, pg *db.DB, campaignID int64) ([]evalFindingRow, []evalFeedbackRow, error) {
	rows, err := pg.QueryContext(ctx, `SELECT id, COALESCE(name,''), COALESCE(vulnclass,''), COALESCE(status,''), COALESCE(verification_status,'unverified'), COALESCE(fp_endpoint,'')
FROM findings WHERE campaign_id=$1
ORDER BY id`, campaignID)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	findings := []evalFindingRow{}
	for rows.Next() {
		var f evalFindingRow
		if err := rows.Scan(&f.ID, &f.Name, &f.Class, &f.Status, &f.Verify, &f.Path); err != nil {
			return nil, nil, err
		}
		findings = append(findings, f)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	frows, err := pg.QueryContext(ctx, `SELECT s.id, s.finding_id, COALESCE(s.platform,''), COALESCE(s.status,''), s.amount::double precision, COALESCE(s.currency,''), COALESCE(s.feedback,''), COALESCE(s.external_id,'')
FROM submissions s JOIN findings f ON f.id=s.finding_id
WHERE s.campaign_id=$1 OR f.campaign_id=$1 ORDER BY s.id DESC`, campaignID)
	if err != nil {
		return nil, nil, err
	}
	defer frows.Close()
	feedback := []evalFeedbackRow{}
	for frows.Next() {
		var fb evalFeedbackRow
		var amount *float64
		if err := frows.Scan(&fb.ID, &fb.FindingID, &fb.Platform, &fb.Status, &amount, &fb.Currency, &fb.Feedback, &fb.ExternalID); err != nil {
			return nil, nil, err
		}
		if amount != nil {
			v := *amount
			fb.Amount = &v
		}
		if len(fb.Feedback) > 500 {
			fb.Feedback = fb.Feedback[:500]
		}
		feedback = append(feedback, fb)
	}
	return findings, feedback, frows.Err()
}

func (s *Server) listEvalSuites(w http.ResponseWriter, r *http.Request) {
	out := append([]evalSuite(nil), builtinEvalSuites...)
	sort.Slice(out, func(i, j int) bool { return out[i].Slug < out[j].Slug })
	writeJSON(w, 200, map[string]any{"suites": out})
}

func (s *Server) createEvalRun(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Suite          string `json:"suite"`
		CampaignID     int64  `json:"campaign_id"`
		TargetURL      string `json:"target_url"`
		AuthorizeLocal bool   `json:"authorize_local"`
	}
	if err := newJSONDecoder(io.LimitReader(r.Body, 64<<10), &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	suite := findEvalSuite(req.Suite)
	if suite == nil {
		writeErr(w, 400, "unknown evaluation suite")
		return
	}
	if req.CampaignID <= 0 {
		writeErr(w, 400, "campaign_id must be positive")
		return
	}
	if !req.AuthorizeLocal {
		writeErr(w, 400, "authorize_local must be true: evaluation harness only runs with explicit local authorization")
		return
	}
	target, err := normalizeLocalTarget(req.TargetURL)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	camp, err := pg.GetCampaign(req.CampaignID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if camp == nil {
		writeErr(w, 404, "campaign not found")
		return
	}
	findings, feedback, err := s.loadEvalEvidence(r.Context(), pg, req.CampaignID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	m, details := computeEvalMetrics(suite, findings, feedback)
	details["target_url"] = target
	details["authorize_local"] = true
	metricsRaw, _ := json.Marshal(m)
	detailsRaw, _ := json.Marshal(details)
	var id int64
	if err := pg.QueryRowContext(r.Context(), `INSERT INTO eval_runs(suite,campaign_id,target_url,status,metrics,details)
VALUES ($1,$2,$3,'completed',$4::jsonb,$5::jsonb) RETURNING id`, suite.Slug, req.CampaignID, target, string(metricsRaw), string(detailsRaw)).Scan(&id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	run, err := s.getEvalRunByID(r.Context(), pg, id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, run)
}

func (s *Server) getEvalRunByID(ctx context.Context, pg *db.DB, id int64) (map[string]any, error) {
	var runID, campaignID int64
	var suite, target, status string
	var metricsRaw, detailsRaw []byte
	var created time.Time
	err := pg.QueryRowContext(ctx, `SELECT id,suite,campaign_id,target_url,status,metrics,details,created_at FROM eval_runs WHERE id=$1`, id).
		Scan(&runID, &suite, &campaignID, &target, &status, &metricsRaw, &detailsRaw, &created)
	if err != nil {
		return nil, err
	}
	var metrics, details any
	_ = json.Unmarshal(metricsRaw, &metrics)
	_ = json.Unmarshal(detailsRaw, &details)
	return map[string]any{
		"id": runID, "suite": suite, "campaign_id": campaignID, "target_url": target,
		"status": status, "metrics": metrics, "details": details, "created_at": created,
	}, nil
}

func (s *Server) getEvalRun(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := parsePositivePathID(w, r, "id")
	if !ok {
		return
	}
	run, err := s.getEvalRunByID(r.Context(), pg, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 404, "evaluation run not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, run)
}

func (s *Server) listEvalRuns(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 200 {
			limit = n
		}
	}
	var rows *sqlRows
	var err error
	if raw := r.URL.Query().Get("campaign_id"); raw != "" {
		cid, perr := strconv.ParseInt(raw, 10, 64)
		if perr != nil || cid <= 0 {
			writeErr(w, 400, "invalid campaign_id")
			return
		}
		rows, err = queryEvalRows(r.Context(), pg, limit, &cid)
	} else {
		rows, err = queryEvalRows(r.Context(), pg, limit, nil)
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var runID, campaignID int64
		var suite, target, status string
		var metricsRaw, detailsRaw []byte
		var created time.Time
		if err := rows.Scan(&runID, &suite, &campaignID, &target, &status, &metricsRaw, &detailsRaw, &created); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		var metrics, details any
		_ = json.Unmarshal(metricsRaw, &metrics)
		_ = json.Unmarshal(detailsRaw, &details)
		out = append(out, map[string]any{
			"id": runID, "suite": suite, "campaign_id": campaignID, "target_url": target,
			"status": status, "metrics": metrics, "details": details, "created_at": created,
		})
	}
	if err := rows.Err(); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"runs": out, "total": len(out)})
}
