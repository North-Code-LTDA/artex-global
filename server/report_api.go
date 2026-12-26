package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/report"
)

const settingReportTemplates = "report_templates"

type reportTemplateView struct {
	Platform            string   `json:"platform"`
	Label               string   `json:"label"`
	Body                string   `json:"body"`
	DefaultBody         string   `json:"default_body"`
	Custom              bool     `json:"custom"`
	CustomBody          string   `json:"custom_body,omitempty"`
	AllowedPlaceholders []string `json:"allowed_placeholders"`
	MaxBytes            int      `json:"max_bytes"`
}

func (s *Server) reportLanguage() string {
	lang := s.outputLanguage()
	if lang == "" {
		return "en"
	}
	return lang
}

func (s *Server) loadCustomReportTemplates(pg *db.DB) map[string]string {
	out := map[string]string{}
	if pg == nil {
		return out
	}
	raw, ok, err := pg.GetSetting(settingReportTemplates)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return out
	}
	var parsed map[string]string
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return out
	}
	for p, body := range parsed {
		np := report.NormalizePlatform(p)
		if np == "" || len(body) > report.MaxReportTemplateBytes || strings.TrimSpace(body) == "" {
			continue
		}
		if err := report.ValidateTemplate(np, body); err != nil {
			continue
		}
		out[np] = body
	}
	return out
}

func (s *Server) saveCustomReportTemplates(pg *db.DB, m map[string]string) error {
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return pg.SetSetting(settingReportTemplates, string(raw))
}

func (s *Server) reportTemplateView(platform string, custom map[string]string, lang string) reportTemplateView {
	p := report.NormalizePlatform(platform)
	if p == "" {
		p = "generic"
	}
	body, ok := custom[p]
	view := reportTemplateView{
		Platform: p, Label: report.PlatformLabel(p, lang),
		DefaultBody: report.DefaultTemplate(p, lang), Custom: ok,
		AllowedPlaceholders: []string{
			"Title", "Severity", "SeverityLabel", "Status", "StatusLabel", "VulnClass", "Platform",
			"PlatformLabel", "Program", "Campaign", "Task", "Asset", "FindingID", "Fingerprint",
			"GeneratedAt", "VerifiedAt", "BundleVersion", "EvidenceVersion", "Description", "Steps",
			"Evidence", "Impact", "Conclusion", "Recommendation", "Video", "Identity", "Verification",
			"TestAccounts", "Traffic", "Attachments", "Submissions", "ReportSection", "DraftNotice", "FinalNotice",
		},
		MaxBytes: report.MaxReportTemplateBytes,
	}
	view.AllowedPlaceholders = append([]string(nil), view.AllowedPlaceholders...)
	sort.Strings(view.AllowedPlaceholders)
	if ok {
		view.CustomBody = body
		view.Body = body
	} else {
		view.Body = view.DefaultBody
	}
	return view
}

func (s *Server) listReportTemplates(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	custom := s.loadCustomReportTemplates(pg)
	lang := s.reportLanguage()
	out := make([]reportTemplateView, 0, len(report.ReportPlatforms))
	for _, p := range report.ReportPlatforms {
		out = append(out, s.reportTemplateView(p, custom, lang))
	}
	writeJSON(w, 200, map[string]any{"templates": out, "allowed_placeholders": out[0].AllowedPlaceholders, "language": lang})
}

func (s *Server) updateReportTemplate(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	platform := report.NormalizePlatform(r.PathValue("platform"))
	if platform == "" {
		writeErr(w, 400, "invalid report platform")
		return
	}
	var req struct {
		Body string `json:"body"`
	}
	if !decodeCampaignJSON(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Body) == "" {
		writeErr(w, 400, "template body is required")
		return
	}
	if len(req.Body) > report.MaxReportTemplateBytes {
		writeErr(w, 400, "report template is too large")
		return
	}
	if err := report.ValidateTemplate(platform, req.Body); err != nil {
		msg := "invalid report template"
		switch {
		case strings.Contains(err.Error(), "unknown placeholder"):
			msg = "report template has an unknown placeholder"
		case strings.Contains(err.Error(), "too large"):
			msg = "report template is too large"
		}
		writeErr(w, 400, msg)
		return
	}
	custom := s.loadCustomReportTemplates(pg)
	custom[platform] = req.Body
	if err := s.saveCustomReportTemplates(pg, custom); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, s.reportTemplateView(platform, custom, s.reportLanguage()))
}

func (s *Server) deleteReportTemplate(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	platform := report.NormalizePlatform(r.PathValue("platform"))
	if platform == "" {
		writeErr(w, 400, "invalid report platform")
		return
	}
	custom := s.loadCustomReportTemplates(pg)
	delete(custom, platform)
	if err := s.saveCustomReportTemplates(pg, custom); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, s.reportTemplateView(platform, custom, s.reportLanguage()))
}

// findingReportFinal decides whether a template/evidence report is final.
// With independent verification enabled, only verified findings may generate a
// final report (everything else is an explicitly watermarked draft). When the
// feature flag is off, legacy behavior is preserved.
func (s *Server) findingReportFinal(f *db.DBFinding) bool {
	if f == nil {
		return false
	}
	if !s.settingFindingVerificationEnabled() {
		return true
	}
	return f.VerificationStatus == db.VerificationVerified
}

func (s *Server) findingReportOpts(pg *db.DB, f *db.DBFinding, platform, videoURL, impact, conclusion string) (evidence.BundleOptions, error) {
	p := report.NormalizePlatform(platform)
	if p == "" {
		return evidence.BundleOptions{}, report.ErrInvalidTemplate
	}
	custom := s.loadCustomReportTemplates(pg)
	return evidence.BundleOptions{
		Platform: p, Language: s.reportLanguage(), VideoURL: strings.TrimSpace(videoURL),
		Impact: impact, Conclusion: conclusion, TemplateBody: custom[p],
		Final: s.findingReportFinal(f),
	}, nil
}

func (s *Server) getFindingReport(w http.ResponseWriter, r *http.Request) {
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
	f, err := pg.GetFinding(fid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	if f.ProgramID == nil {
		writeErr(w, 400, "finding is not linked to a program")
		return
	}
	q := r.URL.Query()
	platformRaw := q.Get("platform")
	if strings.TrimSpace(platformRaw) == "" {
		platformRaw = "generic"
	}
	opts, err := s.findingReportOpts(pg, f, platformRaw, q.Get("video_url"), q.Get("impact"), q.Get("conclusion"))
	if err != nil {
		writeErr(w, 400, "invalid report platform")
		return
	}
	view, err := s.evidenceStore().FindingReportView(r.Context(), fid, opts)
	if err != nil {
		s.writeReportError(w, err)
		return
	}
	format := strings.ToLower(strings.TrimSpace(q.Get("format")))
	if format == "md" || format == "markdown" || q.Get("download") == "1" {
		name := fmt.Sprintf("finding-%d-%s.md", fid, view.Platform)
		writeDownload(w, name, "text/markdown; charset=utf-8", []byte(view.Markdown))
		return
	}
	writeJSON(w, 200, map[string]any{
		"finding_id": fid, "platform": view.Platform, "platform_label": view.PlatformLabel,
		"language": view.Language, "final": view.Final, "draft": view.Draft,
		"template_custom": view.TemplateCustom, "markdown": view.Markdown, "report_sha256": view.ReportSHA256,
		"redaction": view.Redaction,
	})
}

func (s *Server) writeReportError(w http.ResponseWriter, err error) {
	switch {
	case err == nil:
		return
	case errors.Is(err, evidence.ErrInvalidVideoURL):
		writeErr(w, 400, "video_url must be an http(s) URL")
	case errors.Is(err, report.ErrInvalidTemplate):
		msg := "invalid report template"
		if strings.Contains(err.Error(), "unknown placeholder") {
			msg = "report template has an unknown placeholder"
		} else if strings.Contains(err.Error(), "too large") {
			msg = "report template is too large"
		} else if strings.Contains(err.Error(), "invalid report platform") {
			msg = "invalid report platform"
		}
		writeErr(w, 400, msg)
	case strings.Contains(err.Error(), "finding not found"):
		writeErr(w, 404, "finding not found")
	default:
		writeErr(w, 500, err.Error())
	}
}

func (s *Server) aggregateReportForFindings(ctx context.Context, pg *db.DB, scope, title, platformRaw string, ids []int64) (string, bool, string, string, int, int, error) {
	p := report.NormalizePlatform(platformRaw)
	if p == "" {
		return "", false, "", "", 0, 0, report.ErrInvalidTemplate
	}
	custom := s.loadCustomReportTemplates(pg)
	lang := s.reportLanguage()
	store := s.evidenceStore()
	items := make([]report.FindingData, 0, len(ids))
	draftCount := 0
	for _, fid := range ids {
		f, err := pg.GetFinding(fid)
		if err != nil {
			return "", false, "", "", 0, 0, err
		}
		if f == nil {
			continue
		}
		opts := evidence.BundleOptions{Platform: p, Language: lang, TemplateBody: custom[p], Final: s.findingReportFinal(f)}
		view, err := store.FindingReportView(ctx, fid, opts)
		if err != nil {
			return "", false, "", "", 0, 0, err
		}
		if !view.Final {
			draftCount++
		}
		items = append(items, view.Data)
	}
	md, final, err := report.RenderAggregate(p, custom[p], lang, scope, title, items, time.Now())
	if err != nil {
		return "", false, "", "", 0, 0, err
	}
	return md, final, p, lang, len(items), draftCount, nil
}

func writeAggregateReportResponse(w http.ResponseWriter, r *http.Request, scope string, id int64, title, md string, final bool, platform, lang string, total, draftCount int) {
	q := r.URL.Query()
	format := strings.ToLower(strings.TrimSpace(q.Get("format")))
	if format == "md" || format == "markdown" || q.Get("download") == "1" {
		name := fmt.Sprintf("%s-%d-%s.md", scope, id, platform)
		writeDownload(w, name, "text/markdown; charset=utf-8", []byte(md))
		return
	}
	writeJSON(w, 200, map[string]any{
		"scope": scope, "id": id, "title": title, "platform": platform,
		"platform_label": report.PlatformLabel(platform, lang), "language": lang,
		"final": final, "draft": !final, "markdown": md, "findings": total, "draft_count": draftCount,
	})
}

func (s *Server) getTaskReport(w http.ResponseWriter, r *http.Request) {
	if !s.requireCampaignEnabled(w, r) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	tid, ok := parsePositivePathID(w, r, "id")
	if !ok {
		return
	}
	t, err := pg.GetTask(tid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	platformRaw := strings.TrimSpace(r.URL.Query().Get("platform"))
	if platformRaw == "" {
		platformRaw = "generic"
	}
	if report.NormalizePlatform(platformRaw) == "" {
		writeErr(w, 400, "invalid report platform")
		return
	}
	fs, err := pg.ListFindingsForExport(db.FindingFilter{TaskID: strconv.FormatInt(tid, 10)}, nil)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	ids := make([]int64, 0, len(fs))
	for _, f := range fs {
		ids = append(ids, f.ID)
	}
	title := strings.TrimSpace(t.Name)
	if title == "" {
		title = strings.TrimSpace(t.Description)
	}
	if title == "" {
		title = fmt.Sprintf("task #%d", tid)
	}
	md, final, platform, lang, total, draftCount, err := s.aggregateReportForFindings(r.Context(), pg, "task", title, platformRaw, ids)
	if err != nil {
		s.writeReportError(w, err)
		return
	}
	writeAggregateReportResponse(w, r, "task", tid, title, md, final, platform, lang, total, draftCount)
}

func (s *Server) getCampaignReport(w http.ResponseWriter, r *http.Request) {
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
	c, err := pg.GetCampaign(cid)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	if c == nil {
		writeErr(w, 404, "campaign not found")
		return
	}
	platformRaw := strings.TrimSpace(r.URL.Query().Get("platform"))
	if platformRaw == "" {
		platformRaw = "generic"
	}
	if report.NormalizePlatform(platformRaw) == "" {
		writeErr(w, 400, "invalid report platform")
		return
	}
	rows, err := pg.QueryContext(r.Context(), `SELECT id FROM findings WHERE campaign_id=$1 ORDER BY id DESC`, cid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			writeErr(w, 500, err.Error())
			return
		}
		ids = append(ids, id)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	title := strings.TrimSpace(c.Name)
	if title == "" {
		title = fmt.Sprintf("campaign #%d", cid)
	}
	md, final, platform, lang, total, draftCount, err := s.aggregateReportForFindings(r.Context(), pg, "campaign", title, platformRaw, ids)
	if err != nil {
		s.writeReportError(w, err)
		return
	}
	writeAggregateReportResponse(w, r, "campaign", cid, title, md, final, platform, lang, total, draftCount)
}
