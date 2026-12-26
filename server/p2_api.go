package server

import (
	"context"
	"encoding/json"
	"fmt"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

const settingExportDir = "export_dir"

var slugRe = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

func slugPart(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = slugRe.ReplaceAllString(s, "-")
	for strings.Contains(s, "..") {
		s = strings.ReplaceAll(s, "..", ".")
	}
	s = strings.Trim(s, "-.")
	if s == "" {
		s = "unnamed"
	}
	if len(s) > 80 {
		s = s[:80]
	}
	return s
}

// =====================================================================
// Program memory API (scoped by program; untrusted content sanitized in db)
// =====================================================================

func (s *Server) listProgramMemory(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	programID, ok := parsePositivePathID(w, r, "id")
	if !ok {
		return
	}
	if _, err := pg.GetProgram(programID); err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	limit := 200
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v <= 0 || v > 1000 {
			writeErr(w, 400, "limit must be between 1 and 1000")
			return
		}
		limit = v
	}
	entries, err := pg.ListProgramMemory(r.Context(), programID, strings.TrimSpace(r.URL.Query().Get("kind")), limit)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	if entries == nil {
		entries = []*db.ProgramMemoryEntry{}
	}
	writeJSON(w, 200, map[string]any{"entries": entries, "total": len(entries)})
}

func (s *Server) createProgramMemory(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	programID, ok := parsePositivePathID(w, r, "id")
	if !ok {
		return
	}
	if _, err := pg.GetProgram(programID); err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	var req struct {
		CampaignID  *int64 `json:"campaign_id"`
		TaskID      *int64 `json:"task_id"`
		Kind        string `json:"kind"`
		Key         string `json:"key"`
		Summary     string `json:"summary"`
		Detail      string `json:"detail"`
		Status      string `json:"status"`
		Confidence  string `json:"confidence"`
		Fingerprint string `json:"fingerprint"`
	}
	if !decodeCampaignJSON(w, r, &req) {
		return
	}
	if req.CampaignID != nil {
		var progID int64
		if err := pg.QueryRow(`SELECT program_id FROM campaigns WHERE id=$1`, *req.CampaignID).Scan(&progID); err != nil || progID != programID {
			writeErr(w, 400, "campaign_id does not belong to this program")
			return
		}
	}
	if req.TaskID != nil {
		var progID int64
		if err := pg.QueryRow(`SELECT program_id FROM task_campaign_state WHERE task_id=$1`, *req.TaskID).Scan(&progID); err != nil || progID != programID {
			writeErr(w, 400, "task_id does not belong to this program/campaign")
			return
		}
	}
	out, err := pg.UpsertProgramMemory(r.Context(), &db.ProgramMemoryEntry{
		ProgramID: programID, CampaignID: req.CampaignID, TaskID: req.TaskID,
		Kind: req.Kind, Fingerprint: req.Fingerprint, Key: req.Key, Summary: req.Summary,
		Detail: req.Detail, Status: req.Status, Confidence: req.Confidence,
	})
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	writeJSON(w, 201, out)
}

func (s *Server) updateProgramMemory(w http.ResponseWriter, r *http.Request) {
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
	var req struct {
		Kind       *string `json:"kind"`
		Key        *string `json:"key"`
		Summary    *string `json:"summary"`
		Detail     *string `json:"detail"`
		Status     *string `json:"status"`
		Confidence *string `json:"confidence"`
	}
	if !decodeCampaignJSON(w, r, &req) {
		return
	}
	cur, err := pg.GetProgramMemory(r.Context(), id)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	if req.Kind != nil && *req.Kind != "" && *req.Kind != cur.Kind {
		writeErr(w, 400, "kind cannot be changed")
		return
	}
	if req.Key != nil {
		cur.Key = *req.Key
	}
	if req.Summary != nil {
		cur.Summary = *req.Summary
	}
	if req.Detail != nil {
		cur.Detail = *req.Detail
	}
	if req.Status != nil {
		cur.Status = *req.Status
	}
	if req.Confidence != nil {
		cur.Confidence = *req.Confidence
	}
	out, err := pg.UpdateProgramMemory(r.Context(), id, cur)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (s *Server) deleteProgramMemory(w http.ResponseWriter, r *http.Request) {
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
	if err := pg.DeleteProgramMemory(r.Context(), id); err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// =====================================================================
// Submissions ledger API (manual/audit only; never submits externally)
// =====================================================================

func (s *Server) listFindingSubmissions(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	fid, ok := parsePositivePathID(w, r, "id")
	if !ok {
		return
	}
	if f, err := pg.GetFinding(fid); err != nil {
		writeCampaignDBErr(w, err)
		return
	} else if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	list, err := pg.ListSubmissions(r.Context(), fid)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	if list == nil {
		list = []*db.Submission{}
	}
	writeJSON(w, 200, map[string]any{"submissions": list, "total": len(list)})
}

func (s *Server) createFindingSubmission(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	fid, ok := parsePositivePathID(w, r, "id")
	if !ok {
		return
	}
	var req struct {
		Platform    string   `json:"platform"`
		ExternalID  string   `json:"external_id"`
		ExternalURL string   `json:"external_url"`
		Status      string   `json:"status"`
		Severity    string   `json:"severity"`
		Amount      *float64 `json:"amount"`
		Currency    string   `json:"currency"`
		Feedback    string   `json:"feedback"`
	}
	if !decodeCampaignJSON(w, r, &req) {
		return
	}
	if !s.submissionVerificationGate(w, fid, req.Status) {
		return
	}
	out, err := pg.CreateSubmission(r.Context(), &db.Submission{
		FindingID: fid, Platform: req.Platform, ExternalID: req.ExternalID, ExternalURL: req.ExternalURL,
		Status: req.Status, Severity: req.Severity, Amount: req.Amount, Currency: req.Currency, Feedback: req.Feedback,
	})
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	writeJSON(w, 201, out)
}

func (s *Server) updateSubmission(w http.ResponseWriter, r *http.Request) {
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
	var req struct {
		Platform    *string  `json:"platform"`
		ExternalID  *string  `json:"external_id"`
		ExternalURL *string  `json:"external_url"`
		Status      *string  `json:"status"`
		Severity    *string  `json:"severity"`
		Amount      *float64 `json:"amount"`
		ClearAmount bool     `json:"clear_amount"`
		Currency    *string  `json:"currency"`
		Feedback    *string  `json:"feedback"`
	}
	if !decodeCampaignJSON(w, r, &req) {
		return
	}
	if req.Status != nil && (*req.Status == "ready" || *req.Status == "submitted") {
		sub, err := pg.GetSubmission(r.Context(), id)
		if err != nil {
			writeCampaignDBErr(w, err)
			return
		}
		if sub == nil {
			writeErr(w, 404, "submission not found")
			return
		}
		if !s.submissionVerificationGate(w, sub.FindingID, *req.Status) {
			return
		}
	}
	out, err := pg.UpdateSubmissionPatch(r.Context(), id, &db.SubmissionPatch{
		Platform: req.Platform, ExternalID: req.ExternalID, ExternalURL: req.ExternalURL,
		Status: req.Status, Severity: req.Severity, Amount: req.Amount, ClearAmount: req.ClearAmount,
		Currency: req.Currency, Feedback: req.Feedback,
	})
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (s *Server) deleteSubmission(w http.ResponseWriter, r *http.Request) {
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
	if err := pg.DeleteSubmission(r.Context(), id); err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// =====================================================================
// Safe export (authenticated download + optional server-side export_dir)
// =====================================================================

type exportBundle struct {
	JSON         []byte
	Markdown     []byte
	BaseName     string
	ProgramID    int64
	CampaignID   *int64
	ProgramName  string
	CampaignName string
	Fingerprint  string
}

func (s *Server) exportDirRoot() (string, error) {
	pg := s.m.pg
	raw, ok, err := pg.GetSetting(settingExportDir)
	if err != nil {
		return "", err
	}
	raw = strings.TrimSpace(raw)
	if !ok || raw == "" {
		return "", fmt.Errorf("export_dir is not configured")
	}
	if strings.ContainsRune(raw, 0) {
		return "", fmt.Errorf("export_dir contains invalid characters")
	}
	if !filepath.IsAbs(raw) {
		return "", fmt.Errorf("export_dir must be an absolute path")
	}
	root := filepath.Clean(raw)
	if root == string(filepath.Separator) {
		return "", fmt.Errorf("export_dir cannot be the filesystem root")
	}
	return root, nil
}

func safeJoin(root string, parts ...string) (string, error) {
	for _, p := range parts {
		if p == "" || strings.Contains(p, "..") || strings.ContainsRune(p, filepath.Separator) || strings.ContainsRune(p, '/') || strings.ContainsRune(p, '\\') {
			return "", fmt.Errorf("invalid path segment")
		}
	}
	target := filepath.Join(append([]string{root}, parts...)...)
	rel, err := filepath.Rel(root, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("path escapes export root")
	}
	return target, nil
}

func fpShort(fp string) string {
	if len(fp) > 12 {
		return fp[:12]
	}
	if fp == "" {
		return "nofp"
	}
	return fp
}

func jsonIndent(v any) []byte {
	raw, _ := json.MarshalIndent(v, "", "  ")
	return append(raw, '\n')
}

func (s *Server) buildFindingExport(ctx context.Context, pg *db.DB, fid int64) (*exportBundle, int, error) {
	f, err := pg.GetFinding(fid)
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	if f == nil {
		return nil, http.StatusNotFound, fmt.Errorf("finding not found")
	}
	var programID, campaignID *int64
	var fp, fpStrength, possibleStatus, knownIssue string
	var dupOf, possibleDupOf *int64
	if err := pg.QueryRow(`SELECT program_id, campaign_id, COALESCE(fingerprint,''), COALESCE(fp_strength,''), COALESCE(status,''),
 COALESCE(known_issue,''), duplicate_of_id, possible_duplicate_of_id FROM findings WHERE id=$1`, fid).Scan(
		&programID, &campaignID, &fp, &fpStrength, &possibleStatus, &knownIssue, &dupOf, &possibleDupOf); err != nil {
		return nil, http.StatusInternalServerError, err
	}
	if programID == nil {
		return nil, http.StatusBadRequest, fmt.Errorf("finding is not linked to a program")
	}
	prog, err := pg.GetProgram(*programID)
	if err != nil {
		return nil, http.StatusBadRequest, err
	}
	campName := "no-campaign"
	if campaignID != nil {
		if c, cerr := pg.GetCampaign(*campaignID); cerr == nil && c != nil {
			campName = c.Name
		}
	}
	rawSubs, err := pg.ListSubmissions(ctx, fid)
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	subs := make([]map[string]any, 0, len(rawSubs))
	for _, sub := range rawSubs {
		subs = append(subs, map[string]any{
			"id": sub.ID, "finding_id": sub.FindingID, "platform": db.SanitizeMemoryText(sub.Platform, 100),
			"external_id": db.SanitizeMemoryText(sub.ExternalID, 200), "external_url": db.SanitizeMemoryText(sub.ExternalURL, 500),
			"status": sub.Status, "severity": sub.Severity, "amount": sub.Amount, "currency": sub.Currency,
			"feedback":     db.SanitizeMemoryText(sub.Feedback, db.MaxMemoryDetailRunes),
			"submitted_at": sub.SubmittedAt, "created_at": sub.CreatedAt, "updated_at": sub.UpdatedAt,
		})
	}
	// Referenced traffic evidence metadata only (never raw request/response headers
	// or bodies, which may contain credentials/PII).
	trafficRefs := make([]map[string]any, 0)
	if tf, terr := pg.GetFindingTraffic(ctx, fid); terr == nil && tf != nil {
		for _, b := range tf.Bindings {
			trafficRefs = append(trafficRefs, map[string]any{
				"binding_id": b.ID, "snapshot_id": b.SnapshotID, "role": b.Role,
				"note":              db.SanitizeMemoryText(b.Note, 500),
				"source_traffic_id": b.Snapshot.SourceTrafficID,
				"url":               db.SanitizeMemoryText(b.Snapshot.URL, 500),
				"method":            b.Snapshot.Method, "status": b.Snapshot.Status,
				"content_type": db.SanitizeMemoryText(b.Snapshot.ContentType, 100),
				"req_hash":     b.Snapshot.ReqHash, "resp_hash": b.Snapshot.RespHash,
				"req_len": b.Snapshot.ReqLen, "resp_len": b.Snapshot.RespLen,
				"captured_at": b.Snapshot.CapturedAt,
			})
		}
	}
	summary := db.SanitizeMemoryText(f.Summary, db.MaxMemoryDetailRunes)
	evidence := db.SanitizeMemoryMultiline(f.Evidence, db.MaxMemoryDetailRunes)
	report := db.SanitizeMemoryMultiline(f.Report, 16000)
	name := db.SanitizeMemoryText(f.Name, 500)
	vulnClass := db.SanitizeMemoryText(f.VulnClass, 200)
	progName := db.SanitizeMemoryText(prog.Name, 300)
	campNameSafe := db.SanitizeMemoryText(campName, 300)
	endpointSafe := db.SanitizeMemoryText(f.FPEndpoint, 500)
	paramSafe := db.SanitizeMemoryText(f.FPParameter, 200)
	rootSafe := db.SanitizeMemoryText(f.FPRootCause, 500)
	bundle := map[string]any{
		"exported_at":              time.Now().UTC().Format(time.RFC3339),
		"finding_id":               fid,
		"fingerprint":              fp,
		"fingerprint_strength":     fpStrength,
		"duplicate_of_id":          dupOf,
		"possible_duplicate_of_id": possibleDupOf,
		"known_issue":              db.SanitizeMemoryText(knownIssue, 500),
		"status_at_export":         possibleStatus,
		"identity": map[string]any{
			"endpoint":   endpointSafe,
			"parameter":  paramSafe,
			"root_cause": rootSafe,
		},
		"program":      map[string]any{"id": prog.ID, "name": progName},
		"campaign_id":  campaignID,
		"campaign":     campNameSafe,
		"vulnclass":    vulnClass,
		"name":         name,
		"severity":     f.Severity,
		"status":       f.Status,
		"summary":      summary,
		"evidence":     evidence,
		"report":       report,
		"submissions":  subs,
		"traffic_refs": trafficRefs,
	}
	var md strings.Builder
	fmt.Fprintf(&md, "# [%s] %s\n\n", strings.ToUpper(f.Severity), name)
	fmt.Fprintf(&md, "- Programa: %s (#%d)\n- Campanha: %s (%s)\n", progName, prog.ID, campNameSafe, campaignLabel(campaignID))
	fmt.Fprintf(&md, "- Finding: #%d\n- Status: %s\n- Fingerprint: `%s` (%s)\n", fid, f.Status, fp, fpStrength)
	if dupOf != nil {
		fmt.Fprintf(&md, "- Duplicata de: #%d\n", *dupOf)
	}
	if possibleDupOf != nil {
		fmt.Fprintf(&md, "- Possível duplicata de: #%d\n", *possibleDupOf)
	}
	if knownIssue != "" {
		fmt.Fprintf(&md, "- Known issue: %s\n", db.SanitizeMemoryText(knownIssue, 300))
	}
	if endpointSafe != "" || paramSafe != "" || rootSafe != "" {
		fmt.Fprintf(&md, "- Identidade: endpoint `%s` · parâmetro `%s` · root cause `%s`\n", endpointSafe, paramSafe, rootSafe)
	}
	fmt.Fprintf(&md, "\n## Resumo\n%s\n\n## Evidência\n```\n%s\n```\n\n## Relatório\n%s\n", summary, evidence, report)
	if len(subs) > 0 {
		fmt.Fprintf(&md, "\n## Submissões\n")
		for _, sub := range subs {
			fmt.Fprintf(&md, "- #%v %s · %s · %s\n", sub["id"], sub["platform"], sub["status"], sub["external_id"])
		}
	}
	return &exportBundle{
		JSON: jsonIndent(bundle), Markdown: []byte(md.String()),
		BaseName:  fmt.Sprintf("finding-%d-%s", fid, fpShort(fp)),
		ProgramID: prog.ID, CampaignID: campaignID,
		ProgramName: progName, CampaignName: campNameSafe, Fingerprint: fp,
	}, http.StatusOK, nil
}

func campaignLabel(id *int64) string {
	if id == nil {
		return "none"
	}
	return fmt.Sprintf("#%d", *id)
}

func (s *Server) buildCampaignExport(ctx context.Context, pg *db.DB, cid int64) (*exportBundle, int, error) {
	camp, err := pg.GetCampaign(cid)
	if err != nil {
		return nil, http.StatusNotFound, err
	}
	prog, err := pg.GetProgram(camp.ProgramID)
	if err != nil {
		return nil, http.StatusBadRequest, err
	}
	rows, err := pg.Query(`SELECT id, COALESCE(fingerprint,''), COALESCE(fp_strength,''), duplicate_of_id, possible_duplicate_of_id,
 status, severity, COALESCE(name,''), COALESCE(vulnclass,''), COALESCE(fp_endpoint,''), COALESCE(fp_param,''), COALESCE(fp_root_cause,''), COALESCE(known_issue,''),
 COALESCE(summary,''), COALESCE(report,'')
FROM findings WHERE campaign_id=$1 ORDER BY id`, cid)
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	defer rows.Close()
	findings := make([]map[string]any, 0)
	for rows.Next() {
		var id int64
		var fp, fpStrength, status, severity, name, vulnClass, endpoint, param, rootCause, knownIssue, summary, report string
		var dupOf, possibleDupOf *int64
		if err := rows.Scan(&id, &fp, &fpStrength, &dupOf, &possibleDupOf, &status, &severity, &name, &vulnClass, &endpoint, &param, &rootCause, &knownIssue, &summary, &report); err != nil {
			return nil, http.StatusInternalServerError, err
		}
		findings = append(findings, map[string]any{
			"id": id, "fingerprint": fp, "fingerprint_strength": fpStrength,
			"duplicate_of_id": dupOf, "possible_duplicate_of_id": possibleDupOf,
			"status": status, "severity": severity,
			"name": db.SanitizeMemoryText(name, 500), "vulnclass": db.SanitizeMemoryText(vulnClass, 200),
			"endpoint": db.SanitizeMemoryText(endpoint, 500), "parameter": db.SanitizeMemoryText(param, 200), "root_cause": db.SanitizeMemoryText(rootCause, 500),
			"known_issue": db.SanitizeMemoryText(knownIssue, 500),
			"summary":     db.SanitizeMemoryText(summary, db.MaxMemoryDetailRunes),
			"report":      db.SanitizeMemoryMultiline(report, 8000),
		})
	}
	if err := rows.Err(); err != nil {
		return nil, http.StatusInternalServerError, err
	}
	subs, err := listCampaignSubmissions(ctx, pg, cid)
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	progName := db.SanitizeMemoryText(prog.Name, 300)
	campName := db.SanitizeMemoryText(camp.Name, 300)
	payload := map[string]any{
		"exported_at": time.Now().UTC().Format(time.RFC3339),
		"campaign":    map[string]any{"id": camp.ID, "name": campName, "program_id": prog.ID, "program": progName},
		"findings":    findings,
		"submissions": subs,
	}
	var md strings.Builder
	fmt.Fprintf(&md, "# Campanha: %s\n\n- Programa: %s (#%d)\n- Campanha: #%d\n- Findings: %d\n- Submissões: %d\n\n", campName, progName, prog.ID, camp.ID, len(findings), len(subs))
	for _, f := range findings {
		fmt.Fprintf(&md, "- #%v [%v/%v] %s — %s · endpoint `%v` · param `%v` · root cause `%v` (fp `%v`, %v)\n",
			f["id"], f["severity"], f["status"], f["name"], f["vulnclass"], f["endpoint"], f["parameter"], f["root_cause"], f["fingerprint"], f["fingerprint_strength"])
		if ki, _ := f["known_issue"].(string); ki != "" {
			fmt.Fprintf(&md, "  - known issue: %s\n", ki)
		}
	}
	return &exportBundle{
		JSON: jsonIndent(payload), Markdown: []byte(md.String()),
		BaseName:  fmt.Sprintf("campaign-%d-%s", camp.ID, slugPart(campName)),
		ProgramID: prog.ID, CampaignID: &camp.ID,
		ProgramName: progName, CampaignName: campName,
	}, http.StatusOK, nil
}

func listCampaignSubmissions(ctx context.Context, pg *db.DB, campaignID int64) ([]map[string]any, error) {
	rows, err := pg.QueryContext(ctx, `SELECT id, finding_id, platform, external_id, external_url, status, severity, amount::double precision, currency, feedback, submitted_at
FROM submissions WHERE campaign_id=$1 ORDER BY id`, campaignID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]map[string]any, 0)
	for rows.Next() {
		var id, findingID int64
		var platform, externalID, externalURL, status, severity, currency, feedback string
		var amount *float64
		var submittedAt *time.Time
		if err := rows.Scan(&id, &findingID, &platform, &externalID, &externalURL, &status, &severity, &amount, &currency, &feedback, &submittedAt); err != nil {
			return nil, err
		}
		out = append(out, map[string]any{
			"id": id, "finding_id": findingID, "platform": db.SanitizeMemoryText(platform, 100),
			"external_id": db.SanitizeMemoryText(externalID, 200), "external_url": db.SanitizeMemoryText(externalURL, 500),
			"status": status, "severity": severity,
			"amount": amount, "currency": currency, "feedback": db.SanitizeMemoryText(feedback, db.MaxMemoryDetailRunes),
			"submitted_at": submittedAt,
		})
	}
	return out, rows.Err()
}

func prepareExportDir(root, dir string) (string, string, error) {
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", "", err
	}
	fi, err := os.Stat(root)
	if err != nil || !fi.IsDir() {
		return "", "", fmt.Errorf("export_dir is not a directory")
	}
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", "", err
	}
	if resolvedRoot == string(filepath.Separator) {
		return "", "", fmt.Errorf("export_dir cannot resolve to the filesystem root")
	}
	cleanRoot := filepath.Clean(root)
	rel, err := filepath.Rel(cleanRoot, filepath.Clean(dir))
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", "", fmt.Errorf("export path escapes export root")
	}
	cur := cleanRoot
	if rel != "." {
		for _, part := range strings.Split(rel, string(filepath.Separator)) {
			if part == "" || part == "." {
				continue
			}
			next := filepath.Join(cur, part)
			info, lerr := os.Lstat(next)
			switch {
			case os.IsNotExist(lerr):
				if err := os.Mkdir(next, 0o700); err != nil && !os.IsExist(err) {
					return "", "", err
				}
				info2, lerr2 := os.Lstat(next)
				if lerr2 != nil || info2.Mode()&os.ModeSymlink != 0 || !info2.IsDir() {
					return "", "", fmt.Errorf("export path component is not a safe directory")
				}
			case lerr != nil:
				return "", "", lerr
			case info.Mode()&os.ModeSymlink != 0:
				return "", "", fmt.Errorf("export path component is a symlink")
			case !info.IsDir():
				return "", "", fmt.Errorf("export path component is not a directory")
			}
			cur = next
		}
	}
	resolvedDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", "", err
	}
	rel, err = filepath.Rel(resolvedRoot, resolvedDir)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", "", fmt.Errorf("export path escapes export root")
	}
	return resolvedRoot, resolvedDir, nil
}

func writeExportFile(root, dir, name string, data []byte) (string, error) {
	_, resolvedDir, err := prepareExportDir(root, dir)
	if err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(resolvedDir, ".export-*")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) //nolint:errcheck
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return "", err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	target := filepath.Join(resolvedDir, name)
	if err := os.Rename(tmpName, target); err != nil {
		return "", err
	}
	return target, nil
}

func writeDownload(w http.ResponseWriter, filename, contentType string, data []byte) {
	w.Header().Set("Content-Type", contentType)
	if cd := mime.FormatMediaType("attachment", map[string]string{"filename": filename}); cd != "" {
		w.Header().Set("Content-Disposition", cd)
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) downloadFindingExport(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	fid, ok := parsePositivePathID(w, r, "id")
	if !ok {
		return
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "json"
	}
	b, code, err := s.buildFindingExport(r.Context(), pg, fid)
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	switch format {
	case "json":
		writeDownload(w, b.BaseName+".json", "application/json; charset=utf-8", b.JSON)
	case "md", "markdown":
		writeDownload(w, b.BaseName+".md", "text/markdown; charset=utf-8", b.Markdown)
	default:
		writeErr(w, http.StatusBadRequest, "format must be json or md")
	}
}

func (s *Server) downloadCampaignExport(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	cid, ok := parsePositivePathID(w, r, "id")
	if !ok {
		return
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "json"
	}
	b, code, err := s.buildCampaignExport(r.Context(), pg, cid)
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	switch format {
	case "json":
		writeDownload(w, b.BaseName+".json", "application/json; charset=utf-8", b.JSON)
	case "md", "markdown":
		writeDownload(w, b.BaseName+".md", "text/markdown; charset=utf-8", b.Markdown)
	default:
		writeErr(w, http.StatusBadRequest, "format must be json or md")
	}
}

func (s *Server) exportFindingBundle(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	fid, ok := parsePositivePathID(w, r, "id")
	if !ok {
		return
	}
	root, err := s.exportDirRoot()
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	b, code, err := s.buildFindingExport(r.Context(), pg, fid)
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	campDir := slugPart(b.CampaignName) + "-none"
	if b.CampaignID != nil {
		campDir = fmt.Sprintf("%s-%d", slugPart(b.CampaignName), *b.CampaignID)
	}
	dir, err := safeJoin(root, fmt.Sprintf("%s-%d", slugPart(b.ProgramName), b.ProgramID), campDir, b.BaseName)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	jsonPath, err := writeExportFile(root, dir, "finding.json", b.JSON)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	mdPath, err := writeExportFile(root, dir, "finding.md", b.Markdown)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok": true, "dir": dir, "files": []string{jsonPath, mdPath},
		"fingerprint": b.Fingerprint, "download_url": fmt.Sprintf("/api/findings/%d/export/download", fid),
	})
}

func (s *Server) exportCampaignBundle(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	cid, ok := parsePositivePathID(w, r, "id")
	if !ok {
		return
	}
	root, err := s.exportDirRoot()
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	b, code, err := s.buildCampaignExport(r.Context(), pg, cid)
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	campDir := slugPart(b.CampaignName) + "-none"
	if b.CampaignID != nil {
		campDir = fmt.Sprintf("%s-%d", slugPart(b.CampaignName), *b.CampaignID)
	}
	dir, err := safeJoin(root, fmt.Sprintf("%s-%d", slugPart(b.ProgramName), b.ProgramID), campDir)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	jsonPath, err := writeExportFile(root, dir, "campaign-export.json", b.JSON)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	mdPath, err := writeExportFile(root, dir, "campaign-export.md", b.Markdown)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok": true, "file": jsonPath, "files": []string{jsonPath, mdPath},
		"download_url": fmt.Sprintf("/api/campaigns/%d/export/download", cid),
	})
}
