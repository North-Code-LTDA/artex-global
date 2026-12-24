package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

const settingExportDir = "export_dir"

var slugRe = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

func slugPart(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = slugRe.ReplaceAllString(s, "-")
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
		Key        string `json:"key"`
		Summary    string `json:"summary"`
		Detail     string `json:"detail"`
		Status     string `json:"status"`
		Confidence string `json:"confidence"`
	}
	if !decodeCampaignJSON(w, r, &req) {
		return
	}
	cur, err := pg.GetProgramMemory(r.Context(), id)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	if req.Key != "" {
		cur.Key = req.Key
	}
	if req.Summary != "" {
		cur.Summary = req.Summary
	}
	if req.Detail != "" {
		cur.Detail = req.Detail
	}
	if req.Status != "" {
		cur.Status = req.Status
	}
	if req.Confidence != "" {
		cur.Confidence = req.Confidence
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
	out, err := pg.UpdateSubmission(r.Context(), id, &db.Submission{
		Platform: req.Platform, ExternalID: req.ExternalID, ExternalURL: req.ExternalURL,
		Status: req.Status, Severity: req.Severity, Amount: req.Amount, Currency: req.Currency, Feedback: req.Feedback,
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
// Safe export (configured export_dir only; path traversal guarded; redacted)
// =====================================================================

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
	root, err := filepath.Abs(raw)
	if err != nil {
		return "", err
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
	f, err := pg.GetFinding(fid)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	var programID, campaignID *int64
	var fp string
	var dupOf *int64
	if err := pg.QueryRow(`SELECT program_id, campaign_id, COALESCE(fingerprint,''), duplicate_of_id FROM findings WHERE id=$1`, fid).Scan(&programID, &campaignID, &fp, &dupOf); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if programID == nil {
		writeErr(w, 400, "finding is not linked to a program")
		return
	}
	prog, err := pg.GetProgram(*programID)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	progName, campName := prog.Name, "no-campaign"
	if campaignID != nil {
		if c, cerr := pg.GetCampaign(*campaignID); cerr == nil && c != nil {
			campName = c.Name
		}
	}
	fpShort := fp
	if len(fpShort) > 12 {
		fpShort = fpShort[:12]
	}
	if fpShort == "" {
		fpShort = "nofp"
	}
	dir, err := safeJoin(root, slugPart(progName), slugPart(campName), fmt.Sprintf("%d-%s", fid, slugPart(fpShort)))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	subs, _ := pg.ListSubmissions(r.Context(), fid)
	bundle := map[string]any{
		"exported_at":     "now",
		"finding_id":      fid,
		"fingerprint":     fp,
		"duplicate_of_id": dupOf,
		"program":         map[string]any{"id": prog.ID, "name": prog.Name},
		"campaign_id":     campaignID,
		"vulnclass":       f.VulnClass,
		"name":            f.Name,
		"severity":        f.Severity,
		"status":          f.Status,
		"summary":         db.SanitizeMemoryText(f.Summary, db.MaxMemoryDetailRunes),
		"evidence":        db.SanitizeMemoryMultiline(f.Evidence, db.MaxMemoryDetailRunes),
		"report":          db.SanitizeMemoryMultiline(f.Report, 16000),
		"submissions":     subs,
	}
	raw, _ := json.MarshalIndent(bundle, "", "  ")
	jsonPath := filepath.Join(dir, "finding.json")
	mdPath := filepath.Join(dir, "finding.md")
	if err := os.WriteFile(jsonPath, raw, 0o600); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var md strings.Builder
	fmt.Fprintf(&md, "# [%s] %s\n\n- Programa: %s\n- Campanha: %s\n- Fingerprint: `%s`\n- Status: %s\n- Duplicata de: %v\n\n## Resumo\n%s\n\n## Evidência\n```\n%s\n```\n\n## Relatório\n%s\n",
		strings.ToUpper(f.Severity), f.Name, prog.Name, campName, fp, f.Status, dupOf, bundle["summary"], bundle["evidence"], bundle["report"])
	if err := os.WriteFile(mdPath, []byte(md.String()), 0o600); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "dir": dir, "files": []string{jsonPath, mdPath}, "fingerprint": fp})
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
	camp, err := pg.GetCampaign(cid)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	prog, err := pg.GetProgram(camp.ProgramID)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	root, err := s.exportDirRoot()
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	dir, err := safeJoin(root, slugPart(prog.Name), slugPart(camp.Name))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	rows, err := pg.Query(`SELECT id, COALESCE(fingerprint,''), status, severity, COALESCE(name,'') FROM findings WHERE campaign_id=$1 ORDER BY id`, cid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	var findings []map[string]any
	for rows.Next() {
		var id int64
		var fp, status, severity, name string
		if err := rows.Scan(&id, &fp, &status, &severity, &name); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		findings = append(findings, map[string]any{"id": id, "fingerprint": fp, "status": status, "severity": severity, "name": name})
	}
	payload := map[string]any{
		"campaign": map[string]any{"id": camp.ID, "name": camp.Name, "program": prog.Name},
		"findings": findings,
	}
	raw, _ := json.MarshalIndent(payload, "", "  ")
	out := filepath.Join(dir, "campaign-export.json")
	if err := os.WriteFile(out, raw, 0o600); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "file": out, "findings": len(findings)})
}
