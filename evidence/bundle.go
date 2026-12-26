package evidence

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

const (
	MaxBundleBodyBytes = 256 * 1024
	MaxBundleBindings  = 50
	MaxBundleBytes     = 50 * 1024 * 1024
)

// Configurable P10 capability-profile limits (safe defaults preserved).
var (
	MaxAttachmentBytes        = 10 * 1024 * 1024
	MaxFindingAttachmentTotal = int64(25 * 1024 * 1024)
)

// SetAttachmentLimits applies the effective capability-profile attachment caps.
func SetAttachmentLimits(maxBytes, totalBytes int64) {
	if maxBytes > 0 {
		MaxAttachmentBytes = int(maxBytes)
	}
	if totalBytes > 0 {
		MaxFindingAttachmentTotal = totalBytes
	}
}

var (
	ErrInvalidAttachment  = errors.New("invalid attachment")
	ErrAttachmentTooLarge = errors.New("attachment is too large")
	ErrInvalidVideoURL    = errors.New("video_url must be an http(s) URL")
	ErrBundleNotFound     = errors.New("bundle not found")
)

// BundleOptions are server-controlled rendering options for previews, reports
// and evidence bundles. Custom template bodies and Final are decided server-side
// from settings/verification state (never trusted from the client directly).
type BundleOptions struct {
	Platform                string
	Language                string
	VideoURL                string
	Impact                  string
	Conclusion              string
	TemplateBody            string
	Final                   bool // legacy final flag used when VerificationGateEnabled is false
	VerificationGateEnabled bool // when true, Final is derived from verification_status inside the tx
}

// RedactionSummary is the human-review summary shown before export.
type RedactionSummary struct {
	Count    int      `json:"count"`
	Labels   []string `json:"labels"`
	Reviewed bool     `json:"reviewed"`
	Note     string   `json:"note"`
}

type AttachmentMeta struct {
	ID          int64     `json:"id"`
	FindingID   int64     `json:"finding_id"`
	Filename    string    `json:"filename"`
	ContentType string    `json:"content_type"`
	SizeBytes   int64     `json:"size_bytes"`
	SHA256      string    `json:"sha256"`
	Note        string    `json:"note,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

type attachmentWithData struct {
	AttachmentMeta
	Data []byte `json:"-"`
}

type BindingPreview struct {
	ID              int64        `json:"id"`
	Role            string       `json:"role"`
	Note            string       `json:"note"`
	SourceTrafficID string       `json:"source_traffic_id"`
	Method          string       `json:"method"`
	URL             string       `json:"url"`
	Status          int          `json:"status"`
	CapturedAt      string       `json:"captured_at"`
	ReqHash         string       `json:"req_hash"`
	RespHash        string       `json:"resp_hash"`
	ReqLen          int64        `json:"req_len"`
	RespLen         int64        `json:"resp_len"`
	Curl            string       `json:"curl"`
	Request         HTTPArtifact `json:"request"`
	Response        HTTPArtifact `json:"response"`
}

type HTTPArtifact struct {
	Head      string `json:"head"`
	Body      string `json:"body,omitempty"`
	Binary    bool   `json:"binary,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
	SHA256    string `json:"sha256"`
	Bytes     int64  `json:"bytes"`
}

type bindingArtifact struct {
	Preview         BindingPreview
	RawReqBody      []byte // redacted text bytes (nil if binary)
	RawRespBody     []byte
	ReqHeadBytes    []byte
	RespHeadBytes   []byte
	ReqRedactions   int
	RespRedactions  int
	RedactionLabels []string
}

type BundlePreview struct {
	FindingID       int64            `json:"finding_id"`
	NextVersion     int              `json:"next_version"`
	Platform        string           `json:"platform"`
	PlatformLabel   string           `json:"platform_label"`
	Language        string           `json:"language"`
	Final           bool             `json:"final"`
	Draft           bool             `json:"draft"`
	TemplateCustom  bool             `json:"template_custom"`
	ReportMarkdown  string           `json:"report_markdown"`
	ReportSHA256    string           `json:"report_sha256"`
	Identity        map[string]any   `json:"identity"`
	Verification    map[string]any   `json:"verification,omitempty"`
	Bindings        []BindingPreview `json:"bindings"`
	Attachments     []AttachmentMeta `json:"attachments"`
	TestAccounts    []map[string]any `json:"test_accounts"`
	Submissions     []map[string]any `json:"submissions"`
	Redaction       RedactionSummary `json:"redaction"`
	UntrustedNotice string           `json:"untrusted_notice"`
}

type BundleSummary struct {
	ID                int64          `json:"id,omitempty"`
	FindingID         int64          `json:"finding_id"`
	Version           int            `json:"version"`
	Platform          string         `json:"platform"`
	PlatformLabel     string         `json:"platform_label"`
	Language          string         `json:"language"`
	Final             bool           `json:"final"`
	Draft             bool           `json:"draft"`
	Redacted          bool           `json:"redacted"`
	RedactionReviewed bool           `json:"redaction_reviewed"`
	SHA256            string         `json:"sha256"`
	SizeBytes         int64          `json:"size_bytes"`
	ReportSHA256      string         `json:"report_sha256"`
	CreatedAt         time.Time      `json:"created_at"`
	Manifest          map[string]any `json:"manifest,omitempty"`
	DownloadURL       string         `json:"download_url,omitempty"`
}

type ReportView struct {
	FindingID      int64              `json:"finding_id"`
	Platform       string             `json:"platform"`
	PlatformLabel  string             `json:"platform_label"`
	Language       string             `json:"language"`
	Final          bool               `json:"final"`
	Draft          bool               `json:"draft"`
	TemplateCustom bool               `json:"template_custom"`
	Markdown       string             `json:"markdown"`
	ReportSHA256   string             `json:"report_sha256"`
	Redaction      RedactionSummary   `json:"redaction"`
	Data           report.FindingData `json:"-"`
}

type bundleContent struct {
	Finding            report.FindingData
	Identity           map[string]any
	Verification       map[string]any
	Bindings           []bindingArtifact
	Attachments        []attachmentWithData
	TestAccounts       []report.AccountItem
	Submissions        []report.SubmissionItem
	Redaction          RedactionSummary
	ReportMD           []byte
	Final              bool
	Verified           bool
	Platform           string
	Language           string
	Custom             bool
	FindingID          int64
	FindingTitle       string
	VulnClass          string
	Severity           string
	Status             string
	Fingerprint        string
	Program            string
	Campaign           string
	Task               string
	VerificationStatus string
	VerifiedAt         string
	ExistingReport     string
}

func normalizeBundleLang(lang string) string {
	lang = strings.TrimSpace(lang)
	if lang == "" {
		lang = config.ActiveLanguage()
	}
	lang = strings.ToLower(strings.ReplaceAll(lang, "_", "-"))
	switch lang {
	case "en", "ko", "zh", "es", "ja":
		return lang
	case "pt", "pt-br":
		return "pt-BR"
	}
	return "en"
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func addLabels(dst []string, src []string) []string {
	for _, s := range src {
		if s == "" {
			continue
		}
		found := false
		for _, d := range dst {
			if d == s {
				found = true
				break
			}
		}
		if !found {
			dst = append(dst, s)
		}
	}
	return dst
}

// FindingBundlePreview computes the redacted preview and rendered report in a
// single consistent snapshot (auto-linking matching traffic best-effort first).
func (s *Store) FindingBundlePreview(ctx context.Context, findingID int64, opts BundleOptions) (*BundlePreview, error) {
	var preview *BundlePreview
	err := s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		content, nextVersion, err := s.loadBundleContent(ctx, tx, findingID, opts, false)
		if err != nil {
			return err
		}
		preview = buildPreview(content, nextVersion)
		return nil
	})
	return preview, err
}

// FindingReportView renders the platform report for a finding without creating
// an evidence bundle row or returning raw evidence bodies.
func (s *Store) FindingReportView(ctx context.Context, findingID int64, opts BundleOptions) (*ReportView, error) {
	var view *ReportView
	err := s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		content, _, err := s.loadBundleContent(ctx, tx, findingID, opts, false)
		if err != nil {
			return err
		}
		view = &ReportView{
			FindingID: findingID, Platform: content.Platform, PlatformLabel: report.PlatformLabel(content.Platform, content.Language),
			Language: content.Language, Final: content.Final, Draft: !content.Final, TemplateCustom: content.Custom,
			Markdown: string(content.ReportMD), ReportSHA256: sha256Hex(content.ReportMD),
			Redaction: content.Redaction, Data: content.Finding,
		}
		return nil
	})
	return view, err
}

func buildPreview(c *bundleContent, nextVersion int) *BundlePreview {
	bindings := make([]BindingPreview, 0, len(c.Bindings))
	for _, b := range c.Bindings {
		bindings = append(bindings, b.Preview)
	}
	attachments := make([]AttachmentMeta, 0, len(c.Attachments))
	for _, a := range c.Attachments {
		attachments = append(attachments, a.AttachmentMeta)
	}
	accounts := make([]map[string]any, 0, len(c.TestAccounts))
	for _, a := range c.TestAccounts {
		accounts = append(accounts, map[string]any{"label": a.Label, "identifier": a.Identifier, "role": a.Role})
	}
	submissions := make([]map[string]any, 0, len(c.Submissions))
	for _, s := range c.Submissions {
		submissions = append(submissions, map[string]any{
			"id": s.ID, "platform": s.Platform, "status": s.Status, "severity": s.Severity,
			"external_id": s.ExternalID, "external_url": s.ExternalURL, "amount": s.Amount,
			"currency": s.Currency, "feedback": s.Feedback, "submitted_at": s.SubmittedAt,
		})
	}
	return &BundlePreview{
		FindingID: c.FindingID, NextVersion: nextVersion, Platform: c.Platform,
		PlatformLabel: report.PlatformLabel(c.Platform, c.Language), Language: c.Language,
		Final: c.Final, Draft: !c.Final, TemplateCustom: c.Custom, ReportMarkdown: string(c.ReportMD),
		ReportSHA256: sha256Hex(c.ReportMD), Identity: c.Identity, Verification: c.Verification,
		Bindings: bindings, Attachments: attachments, TestAccounts: accounts, Submissions: submissions,
		Redaction:       c.Redaction,
		UntrustedNotice: untrustedNotice(c.Language),
	}
}

func (s *Store) loadBundleContent(ctx context.Context, tx *sql.Tx, findingID int64, opts BundleOptions, includeAttachmentData bool) (*bundleContent, int, error) {
	platform := report.NormalizePlatform(opts.Platform)
	if platform == "" {
		// Accept "bug-pay" style aliases; NormalizePlatform handles the common
		// ones already; any unknown value is rejected.
		return nil, 0, fmt.Errorf("invalid report platform")
	}
	if strings.TrimSpace(opts.VideoURL) != "" {
		u, err := url.Parse(strings.TrimSpace(opts.VideoURL))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, 0, ErrInvalidVideoURL
		}
	}
	lang := normalizeBundleLang(opts.Language)
	langForReport := lang
	f := &findingRow{}
	var taskName string
	var taskID, programID, campaignID sql.NullInt64
	var verifiedAt sql.NullTime
	err := tx.QueryRowContext(ctx, `SELECT f.id, f.task_id, f.program_id, f.campaign_id,
 COALESCE(t.name,''), COALESCE(t.description,''), COALESCE(p.name,''), COALESCE(c.name,''),
 COALESCE(f.name,''), COALESCE(f.vulnclass,''), COALESCE(f.severity,''), COALESCE(f.status,''),
 COALESCE(f.summary,''), COALESCE(f.evidence,''), COALESCE(f.report,''), COALESCE(f.fingerprint,''),
 COALESCE(f.fp_endpoint,''), COALESCE(f.fp_param,''), COALESCE(f.fp_root_cause,''),
 COALESCE(f.verification_status,'unverified'), f.verified_at, COALESCE(f.report_final,false), f.created_at
FROM findings f LEFT JOIN tasks t ON t.id=f.task_id LEFT JOIN programs p ON p.id=f.program_id LEFT JOIN campaigns c ON c.id=f.campaign_id
WHERE f.id=$1`, findingID).Scan(&f.ID, &taskID, &programID, &campaignID, &taskName, &f.TaskDescription,
		&f.ProgramName, &f.CampaignName, &f.Name, &f.VulnClass, &f.Severity, &f.Status, &f.Summary, &f.Evidence,
		&f.Report, &f.Fingerprint, &f.Endpoint, &f.Parameter, &f.RootCause, &f.VerificationStatus, &verifiedAt, &f.ReportFinal, &f.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, errors.New("finding not found")
	}
	if err != nil {
		return nil, 0, err
	}
	if taskID.Valid {
		f.TaskID = &taskID.Int64
	}
	if programID.Valid {
		f.ProgramID = &programID.Int64
	}
	if campaignID.Valid {
		f.CampaignID = &campaignID.Int64
	}
	if verifiedAt.Valid {
		v := verifiedAt.Time
		f.VerifiedAt = &v
	}
	_ = taskName
	// Assets / identity
	var assetJSON []byte
	_ = tx.QueryRowContext(ctx, `SELECT COALESCE(asset_ids,'[]'::jsonb) FROM findings WHERE id=$1`, findingID).Scan(&assetJSON)
	assetLabel := buildAssetLabel(ctx, tx, assetJSON, f.Endpoint)
	// Test accounts from the campaign policy (only label/identifier/role, never notes/passwords).
	accounts := loadTestAccounts(ctx, tx, campaignID)
	// Submissions
	subs, err := loadSubmissionItems(ctx, tx, findingID)
	if err != nil {
		return nil, 0, err
	}
	// Attachments metadata + data
	attachments, err := loadAttachments(ctx, tx, findingID, includeAttachmentData)
	if err != nil {
		return nil, 0, err
	}
	// Latest completed verification
	verInfo, verJSON, err := loadVerificationInfo(ctx, tx, findingID)
	if err != nil {
		return nil, 0, err
	}
	// Bindings / artifacts
	traffic, err := db.FindingTrafficTx(tx, findingID)
	if err != nil {
		return nil, 0, err
	}
	redaction := RedactionSummary{Labels: []string{}, Note: "Automatic redaction applied to headers, cookies/auth, secrets and PII. Human review and explicit confirmation are required before export; screenshots/attachments are user-provided and must be reviewed manually."}
	bindings := make([]bindingArtifact, 0, min(len(traffic.Bindings), MaxBundleBindings))
	trafficItems := make([]report.TrafficItem, 0, min(len(traffic.Bindings), MaxBundleBindings))
	for i, b := range traffic.Bindings {
		if i >= MaxBundleBindings {
			redaction.Labels = addLabels(redaction.Labels, []string{"binding-cap"})
			break
		}
		art, artRed, err := s.buildBindingArtifact(b)
		if err != nil {
			return nil, 0, err
		}
		redaction.Count += artRed.Count
		redaction.Labels = addLabels(redaction.Labels, artRed.Labels)
		bindings = append(bindings, art)
		trafficItems = append(trafficItems, report.TrafficItem{
			ID: art.Preview.ID, Role: art.Preview.Role, Note: art.Preview.Note, Method: art.Preview.Method,
			URL: art.Preview.URL, Status: art.Preview.Status, CapturedAt: art.Preview.CapturedAt,
			Curl: art.Preview.Curl, ReqHash: shortHash(art.Preview.ReqHash), RespHash: shortHash(art.Preview.RespHash),
		})
	}
	var nextVersion int
	if qerr := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(version),0)+1 FROM finding_evidence_bundles WHERE finding_id=$1`, findingID).Scan(&nextVersion); qerr != nil {
		return nil, 0, qerr
	}
	if nextVersion < 1 {
		nextVersion = 1
	}
	// Report data (all untrusted target-derived fields redacted/sanitized).
	final := opts.Final
	if opts.VerificationGateEnabled {
		final = strings.EqualFold(f.VerificationStatus, db.VerificationVerified)
	}
	summary := RedactText(f.Summary, 4000)
	evidenceText := RedactText(f.Evidence, 12000)
	reportText := RedactText(f.Report, 16000)
	impact := RedactText(opts.Impact, 4000)
	conclusion := RedactText(opts.Conclusion, 4000)
	value := func(s string) string { return db.SanitizeMemoryText(s, 500) }
	targetText := func(s string) string { return RedactText(s, 500) }
	data := report.FindingData{
		FindingID: findingID, Title: targetText(nz(f.Name, nz(f.VulnClass, "finding"))), Severity: normalizeSeverity(f.Severity),
		Status: normalizeSeverity(f.Status), VulnClass: targetText(f.VulnClass), Summary: summary,
		Evidence: evidenceText, Report: reportText, Endpoint: targetText(f.Endpoint), Parameter: targetText(f.Parameter),
		RootCause: targetText(f.RootCause), Fingerprint: value(f.Fingerprint), Asset: value(assetLabel),
		Program: value(f.ProgramName), Campaign: value(f.CampaignName), Task: value(f.TaskDescription),
		Platform: platform, Impact: impact, Conclusion: conclusion, VideoURL: db.SanitizeMemoryText(opts.VideoURL, 500),
		Final: final, Verified: strings.EqualFold(f.VerificationStatus, db.VerificationVerified),
		GeneratedAt: time.Now().UTC().Format("2006-01-02 15:04:05 UTC"), EvidenceVersion: traffic.Version,
		BundleVersion: nextVersion,
		Traffic:       trafficItems, Attachments: attachmentItems(attachments), Submissions: subs,
		TestAccounts: accounts, Verification: verInfo,
	}
	if f.VerifiedAt != nil {
		data.VerifiedAt = formatTime(*f.VerifiedAt)
	}
	findingTitle := data.Title
	// Render report using default localized template or custom override.
	md, err := report.RenderTemplate(platform, opts.TemplateBody, langForReport, data)
	if err != nil {
		return nil, 0, err
	}
	data.Report = reportText
	identity := map[string]any{
		"endpoint": targetText(f.Endpoint), "parameter": targetText(f.Parameter), "root_cause": targetText(f.RootCause),
		"fingerprint": value(f.Fingerprint), "asset": value(assetLabel),
	}
	content := &bundleContent{
		Finding: data, Identity: identity, Verification: verJSON,
		Bindings: bindings, Attachments: attachments, TestAccounts: accounts, Submissions: subs,
		Redaction: redaction, ReportMD: []byte(md), Final: final,
		Verified: strings.EqualFold(f.VerificationStatus, db.VerificationVerified),
		Platform: platform, Language: lang, Custom: strings.TrimSpace(opts.TemplateBody) != "",
		FindingID: findingID, FindingTitle: findingTitle, VulnClass: value(f.VulnClass), Severity: data.Severity,
		Status: data.Status, Fingerprint: value(f.Fingerprint), Program: value(f.ProgramName), Campaign: value(f.CampaignName),
		Task: value(f.TaskDescription), VerificationStatus: f.VerificationStatus,
		VerifiedAt: data.VerifiedAt, ExistingReport: reportText,
	}
	if len(attachments) > 0 {
		redaction.Labels = addLabels(redaction.Labels, []string{"user-attachments-review"})
	}
	return content, nextVersion, nil
}

type findingRow struct {
	ID                 int64
	TaskID             *int64
	ProgramID          *int64
	CampaignID         *int64
	TaskDescription    string
	ProgramName        string
	CampaignName       string
	Name               string
	VulnClass          string
	Severity           string
	Status             string
	Summary            string
	Evidence           string
	Report             string
	Fingerprint        string
	Endpoint           string
	Parameter          string
	RootCause          string
	VerificationStatus string
	VerifiedAt         *time.Time
	ReportFinal        bool
	CreatedAt          time.Time
}

func nz(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}

func normalizeSeverity(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "critical", "high", "medium", "low":
		return s
	}
	return "info"
}

func shortHash(h string) string {
	if len(h) > 16 {
		return h[:16]
	}
	return h
}

func attachmentItems(items []attachmentWithData) []report.AttachmentItem {
	out := make([]report.AttachmentItem, 0, len(items))
	for _, a := range items {
		out = append(out, report.AttachmentItem{
			Filename: a.Filename, ContentType: a.ContentType, Size: a.SizeBytes, SHA256: shortHash(a.SHA256), Note: a.Note,
		})
	}
	return out
}

func buildAssetLabel(ctx context.Context, tx *sql.Tx, assetJSON []byte, endpoint string) string {
	var ids []int64
	if len(assetJSON) > 0 {
		_ = json.Unmarshal(assetJSON, &ids)
	}
	seen := map[string]bool{}
	var hosts []string
	for _, id := range ids {
		if len(hosts) >= 3 {
			break
		}
		var domain, rawURL string
		err := tx.QueryRowContext(ctx, `SELECT COALESCE(domain,''), COALESCE(url,'') FROM assets WHERE id=$1`, id).Scan(&domain, &rawURL)
		if err != nil {
			continue
		}
		h := domain
		if h == "" && rawURL != "" {
			if u, perr := url.Parse(rawURL); perr == nil {
				h = u.Hostname()
			}
		}
		h = hostOnly(h)
		if h != "" && !seen[h] {
			seen[h] = true
			hosts = append(hosts, h)
		}
	}
	if len(hosts) == 0 && endpoint != "" {
		if u, err := url.Parse(endpoint); err == nil && u.Hostname() != "" {
			hosts = append(hosts, hostOnly(u.Hostname()))
		}
	}
	return strings.Join(hosts, ", ")
}

func loadTestAccounts(ctx context.Context, tx *sql.Tx, campaignID sql.NullInt64) []report.AccountItem {
	out := []report.AccountItem{}
	if !campaignID.Valid {
		return out
	}
	var policyID sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT policy_id FROM campaigns WHERE id=$1`, campaignID.Int64).Scan(&policyID); err != nil || !policyID.Valid {
		return out
	}
	var raw []byte
	if err := tx.QueryRowContext(ctx, `SELECT test_accounts FROM policies WHERE id=$1`, policyID.Int64).Scan(&raw); err != nil {
		return out
	}
	var accounts []db.TestAccount
	if err := json.Unmarshal(raw, &accounts); err != nil {
		return out
	}
	for _, a := range accounts {
		if len(out) >= 20 {
			break
		}
		label := db.SanitizeMemoryText(a.Label, 120)
		if label == "" {
			continue
		}
		out = append(out, report.AccountItem{
			Label: label, Identifier: db.SanitizeMemoryText(a.Identifier, 200), Role: db.SanitizeMemoryText(a.Role, 120),
		})
	}
	return out
}

func loadSubmissionItems(ctx context.Context, tx *sql.Tx, findingID int64) ([]report.SubmissionItem, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, platform, status, severity, external_id, external_url, amount::double precision, currency, feedback, submitted_at
FROM submissions WHERE finding_id=$1 ORDER BY id DESC`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []report.SubmissionItem{}
	for rows.Next() {
		var s report.SubmissionItem
		var amount sql.NullFloat64
		var submitted sql.NullTime
		if err := rows.Scan(&s.ID, &s.Platform, &s.Status, &s.Severity, &s.ExternalID, &s.ExternalURL, &amount, &s.Currency, &s.Feedback, &submitted); err != nil {
			return nil, err
		}
		if amount.Valid {
			v := amount.Float64
			s.Amount = &v
		}
		if submitted.Valid {
			s.SubmittedAt = formatTime(submitted.Time)
		}
		s.Platform = db.SanitizeMemoryText(s.Platform, 100)
		s.Status = db.SanitizeMemoryText(s.Status, 40)
		s.Severity = db.SanitizeMemoryText(s.Severity, 40)
		s.ExternalID = db.SanitizeMemoryText(s.ExternalID, 200)
		s.ExternalURL = db.SanitizeMemoryText(s.ExternalURL, 500)
		s.Currency = db.SanitizeMemoryText(s.Currency, 10)
		s.Feedback = db.SanitizeMemoryText(s.Feedback, db.MaxMemoryDetailRunes)
		out = append(out, s)
	}
	return out, rows.Err()
}

func loadAttachments(ctx context.Context, tx *sql.Tx, findingID int64, withData bool) ([]attachmentWithData, error) {
	q := `SELECT id, finding_id, filename, content_type, size_bytes, sha256, note, created_at FROM finding_attachments WHERE finding_id=$1 ORDER BY id`
	rows, err := tx.QueryContext(ctx, q, findingID)
	if err != nil {
		return nil, err
	}
	out := []attachmentWithData{}
	for rows.Next() {
		var a attachmentWithData
		if err := rows.Scan(&a.ID, &a.FindingID, &a.Filename, &a.ContentType, &a.SizeBytes, &a.SHA256, &a.Note, &a.CreatedAt); err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	if withData {
		for i := range out {
			var data []byte
			if err := tx.QueryRowContext(ctx, `SELECT data FROM finding_attachments WHERE id=$1`, out[i].ID).Scan(&data); err != nil {
				return nil, err
			}
			out[i].Data = data
		}
	}
	return out, nil
}

func loadVerificationInfo(ctx context.Context, tx *sql.Tx, findingID int64) (*report.VerificationInfo, map[string]any, error) {
	var status, verdict, sevVerdict, summary, rationale, evidence, errText string
	var finished sql.NullTime
	var verifiedAt sql.NullTime
	err := tx.QueryRowContext(ctx, `SELECT status, verdict, severity_verdict, summary, rationale, evidence, finished_at, error
FROM finding_verifications WHERE finding_id=$1 ORDER BY id DESC LIMIT 1`, findingID).Scan(&status, &verdict, &sevVerdict, &summary, &rationale, &evidence, &finished, &errText)
	if errors.Is(err, sql.ErrNoRows) {
		var fstatus string
		_ = tx.QueryRowContext(ctx, `SELECT COALESCE(verification_status,'unverified'), verified_at FROM findings WHERE id=$1`, findingID).Scan(&fstatus, &verifiedAt)
		m := map[string]any{"status": fstatus, "verdict": "", "verified_at": ""}
		if verifiedAt.Valid {
			m["verified_at"] = formatTime(verifiedAt.Time)
		}
		return &report.VerificationInfo{Status: fstatus}, m, nil
	}
	if err != nil {
		return nil, nil, err
	}
	summary = RedactText(summary, 4000)
	rationale = RedactText(rationale, 8000)
	evidence = RedactText(evidence, 12000)
	fin := ""
	if finished.Valid {
		fin = formatTime(finished.Time)
	}
	info := &report.VerificationInfo{
		Status: status, Verdict: verdict, SeverityVerdict: sevVerdict, Summary: summary,
		Rationale: rationale, Evidence: evidence, VerifiedAt: fin,
	}
	m := map[string]any{
		"status": status, "verdict": verdict, "severity_verdict": sevVerdict,
		"summary": summary, "rationale": rationale, "evidence": evidence,
		"finished_at": fin, "verified_at": fin,
	}
	if errText != "" {
		m["error"] = db.SanitizeMemoryText(errText, 500)
	}
	return info, m, nil
}

func (s *Store) buildBindingArtifact(b db.FindingTrafficBinding) (bindingArtifact, RedactionResult, error) {
	labels := []string{}
	count := 0
	reqHead := RedactHTTPHead(b.Snapshot.ReqHead, 64*1024)
	respHead := RedactHTTPHead(b.Snapshot.RespHead, 64*1024)
	count += reqHead.Count + respHead.Count
	labels = addLabels(labels, reqHead.Labels)
	labels = addLabels(labels, respHead.Labels)
	readBody := func(side string) (body string, raw []byte, binary, truncated bool, sha string, nred int, bodyLabels []string, err error) {
		f, _, err := s.OpenBody(b.Snapshot, side)
		if err != nil {
			return "", nil, false, false, "", 0, nil, err
		}
		defer f.Close()
		data, rerr := io.ReadAll(io.LimitReader(f, MaxBundleBodyBytes+1))
		if rerr != nil {
			return "", nil, false, false, "", 0, nil, rerr
		}
		if len(data) > MaxBundleBodyBytes {
			truncated = true
			data = data[:MaxBundleBodyBytes]
		}
		if isBinaryBody(data) {
			return "", nil, true, truncated, sha256Hex(data), 0, nil, nil
		}
		textData := []byte(strings.ToValidUTF8(string(data), ""))
		res := redactText(string(textData), MaxBundleBodyBytes)
		out := []byte(res.Text)
		if len(out) > MaxBundleBodyBytes {
			out = []byte(strings.ToValidUTF8(string(out[:MaxBundleBodyBytes]), ""))
			truncated = true
		}
		sha = sha256Hex(out)
		return string(out), out, false, truncated, sha, res.Count, res.Labels, nil
	}
	reqBody, reqBytes, reqBin, reqTrunc, reqSHA, reqRed, reqLabels, err := readBody("request")
	if err != nil {
		return bindingArtifact{}, RedactionResult{}, err
	}
	respBody, respBytes, respBin, respTrunc, respSHA, respRed, respLabels, err := readBody("response")
	if err != nil {
		return bindingArtifact{}, RedactionResult{}, err
	}
	count += reqRed + respRed
	labels = addLabels(labels, reqLabels)
	labels = addLabels(labels, respLabels)
	urlSafe := RedactURL(b.Snapshot.URL)
	if urlSafe != b.Snapshot.URL {
		count++
		labels = addLabels(labels, []string{"url"})
	}
	curl := CurlCommand(b.Snapshot.Method, b.Snapshot.URL, b.Snapshot.ReqHead, reqBytes, len(reqBytes) >= MaxBundleBodyBytes || strings.Contains(string(reqBytes), "\n"))
	if len(curl) > 64*1024 {
		curl = curl[:64*1024] + "\n# [TRUNCATED]"
		count++
		labels = addLabels(labels, []string{"curl-truncated"})
	}
	if reqBin || respBin {
		labels = addLabels(labels, []string{"binary-body-omitted"})
	}
	if reqTrunc || respTrunc {
		labels = addLabels(labels, []string{"body-truncated"})
	}
	note := RedactText(b.Note, 500)
	method := db.SanitizeMemoryText(b.Snapshot.Method, 16)
	art := bindingArtifact{
		Preview: BindingPreview{
			ID: b.ID, Role: db.SanitizeMemoryText(b.Role, 32), Note: note,
			SourceTrafficID: db.SanitizeMemoryText(b.Snapshot.SourceTrafficID, 200),
			Method:          method, URL: urlSafe, Status: b.Snapshot.Status,
			CapturedAt: formatTime(time.Unix(b.Snapshot.CapturedAt, 0)),
			ReqHash:    b.Snapshot.ReqHash, RespHash: b.Snapshot.RespHash,
			ReqLen: b.Snapshot.ReqLen, RespLen: b.Snapshot.RespLen, Curl: curl,
			Request: HTTPArtifact{
				Head: reqHead.Text, Body: reqBody, Binary: reqBin, Truncated: reqTrunc, SHA256: reqSHA, Bytes: b.Snapshot.ReqLen,
			},
			Response: HTTPArtifact{
				Head: respHead.Text, Body: respBody, Binary: respBin, Truncated: respTrunc, SHA256: respSHA, Bytes: b.Snapshot.RespLen,
			},
		},
		RawReqBody: reqBytes, RawRespBody: respBytes,
		ReqHeadBytes: []byte(reqHead.Text), RespHeadBytes: []byte(respHead.Text),
		ReqRedactions: reqRed, RespRedactions: respRed, RedactionLabels: labels,
	}
	return art, RedactionResult{Count: count, Labels: labels}, nil
}

// CreateFindingBundle verifies confirm_redaction, allocates the next version
// atomically, builds a redacted ZIP with manifest+hashes, writes it with 0600
// permissions and records the bundle row.
func (s *Store) CreateFindingBundle(ctx context.Context, findingID int64, opts BundleOptions, confirmRedaction bool) (*BundleSummary, error) {
	if !confirmRedaction {
		return nil, errors.New("redaction review confirmation required")
	}
	var summary *BundleSummary
	var writtenPath string
	err := s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		content, nextVersion, err := s.loadBundleContent(ctx, tx, findingID, opts, true)
		if err != nil {
			return err
		}
		version := nextVersion
		content.Redaction.Reviewed = true
		now := time.Now().UTC()
		zipBytes, manifest, err := buildBundleZip(content, version, now)
		if err != nil {
			return err
		}
		bundleSHA := sha256Hex(zipBytes)
		reportSHA := sha256Hex(content.ReportMD)
		rel := fmt.Sprintf("bundles/finding-%d/v%d-%s.zip", findingID, version, bundleSHA[:12])
		full, err := s.safeBundleFilePath(rel)
		if err != nil {
			return err
		}
		if err := s.writeAtomicFile(full, zipBytes); err != nil {
			return err
		}
		writtenPath = full
		manifestRaw, _ := json.Marshal(manifest)
		var id int64
		var createdAt time.Time
		err = tx.QueryRowContext(ctx, `INSERT INTO finding_evidence_bundles
(finding_id, version, platform, language, final, redacted, redaction_reviewed, manifest, bundle_sha256, bundle_size, report_sha256, bundle_path)
VALUES($1,$2,$3,$4,$5,true,true,$6::jsonb,$7,$8,$9,$10) RETURNING id, created_at`,
			findingID, version, content.Platform, content.Language, content.Final, string(manifestRaw), bundleSHA, len(zipBytes), reportSHA, rel).Scan(&id, &createdAt)
		if err != nil {
			return err
		}
		summary = &BundleSummary{
			ID: id, FindingID: findingID, Version: version, Platform: content.Platform,
			PlatformLabel: report.PlatformLabel(content.Platform, content.Language), Language: content.Language,
			Final: content.Final, Draft: !content.Final, Redacted: true, RedactionReviewed: true,
			SHA256: bundleSHA, SizeBytes: int64(len(zipBytes)), ReportSHA256: reportSHA,
			CreatedAt: createdAt.UTC(), Manifest: manifest,
		}
		return nil
	})
	if err != nil {
		if writtenPath != "" {
			_ = os.Remove(writtenPath)
		}
		return nil, err
	}
	return summary, nil
}

func (s *Store) safeBundleFilePath(relSlash string) (string, error) {
	if relSlash == "" || strings.Contains(relSlash, "\\") || strings.HasPrefix(relSlash, "/") || strings.Contains(relSlash, "..") {
		return "", errors.New("invalid bundle path")
	}
	clean := filepath.Clean(filepath.FromSlash(relSlash))
	full := filepath.Join(s.Dir, clean)
	rel, err := filepath.Rel(s.Dir, full)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", errors.New("bundle path escapes evidence dir")
	}
	return full, nil
}

func (s *Store) writeAtomicFile(full string, data []byte) error {
	dir := filepath.Dir(full)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".bundle-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) //nolint:errcheck
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, full); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// ListFindingBundles returns version history (without binary paths exposed for
// filesystem access; path is intentionally omitted from the JSON summary).
func (s *Store) ListFindingBundles(ctx context.Context, findingID int64) ([]*BundleSummary, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, finding_id, version, platform, language, final, redacted, redaction_reviewed,
 bundle_sha256, bundle_size, report_sha256, manifest, created_at
FROM finding_evidence_bundles WHERE finding_id=$1 ORDER BY version DESC`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*BundleSummary{}
	for rows.Next() {
		var b BundleSummary
		var manifestRaw []byte
		if err := rows.Scan(&b.ID, &b.FindingID, &b.Version, &b.Platform, &b.Language, &b.Final, &b.Redacted, &b.RedactionReviewed,
			&b.SHA256, &b.SizeBytes, &b.ReportSHA256, &manifestRaw, &b.CreatedAt); err != nil {
			return nil, err
		}
		b.PlatformLabel = report.PlatformLabel(b.Platform, b.Language)
		b.Draft = !b.Final
		_ = json.Unmarshal(manifestRaw, &b.Manifest)
		out = append(out, &b)
	}
	return out, rows.Err()
}

// OpenFindingBundle validates the stored hash/size/path and returns the opened
// file plus its summary. The caller closes the file.
func (s *Store) OpenFindingBundle(ctx context.Context, findingID int64, version int) (*os.File, *BundleSummary, error) {
	if version <= 0 {
		return nil, nil, ErrBundleNotFound
	}
	var b BundleSummary
	var manifestRaw []byte
	var rel string
	err := s.DB.QueryRowContext(ctx, `SELECT id, finding_id, version, platform, language, final, redacted, redaction_reviewed,
 bundle_sha256, bundle_size, report_sha256, manifest, bundle_path, created_at
FROM finding_evidence_bundles WHERE finding_id=$1 AND version=$2`, findingID, version).Scan(
		&b.ID, &b.FindingID, &b.Version, &b.Platform, &b.Language, &b.Final, &b.Redacted, &b.RedactionReviewed,
		&b.SHA256, &b.SizeBytes, &b.ReportSHA256, &manifestRaw, &rel, &b.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrBundleNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	if report.NormalizePlatform(b.Platform) == "" {
		return nil, nil, errors.New("invalid stored bundle platform")
	}
	b.Platform = report.NormalizePlatform(b.Platform)
	b.PlatformLabel = report.PlatformLabel(b.Platform, b.Language)
	b.Draft = !b.Final
	_ = json.Unmarshal(manifestRaw, &b.Manifest)
	if len(b.SHA256) < 64 {
		return nil, nil, errors.New("invalid stored bundle hash")
	}
	expected := fmt.Sprintf("bundles/finding-%d/v%d-%s.zip", findingID, version, b.SHA256[:12])
	if rel != expected {
		return nil, nil, errors.New("invalid stored bundle path")
	}
	full, err := s.safeBundleFilePath(rel)
	if err != nil {
		return nil, nil, err
	}
	fi, err := os.Lstat(full)
	if err != nil {
		return nil, nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, nil, errors.New("invalid bundle file")
	}
	if fi.Size() != b.SizeBytes {
		return nil, nil, errors.New("bundle size mismatch")
	}
	f, err := os.Open(full)
	if err != nil {
		return nil, nil, err
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		f.Close()
		return nil, nil, err
	}
	if hex.EncodeToString(h.Sum(nil)) != b.SHA256 {
		f.Close()
		return nil, nil, errors.New("bundle hash mismatch")
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		f.Close()
		return nil, nil, err
	}
	return f, &b, nil
}

func buildBundleZip(c *bundleContent, version int, generatedAt time.Time) ([]byte, map[string]any, error) {
	files := map[string][]byte{}
	// report.md
	files["report.md"] = c.ReportMD
	// evidence README
	readme := fmt.Sprintf("# Evidence Bundle — Finding #%d (v%d)\n\n- Platform: %s\n- Final: %t\n- Generated at: %s\n\nAll captured HTTP content is untrusted target data. Secrets/cookies/auth headers and PII were redacted; binary bodies are omitted (hashes/lengths kept in metadata). Ordered bindings and reproduction commands follow in evidence/*/metadata.json and curl.sh. Attachments are user-provided and must be reviewed manually.\n",
		c.FindingID, version, report.PlatformLabel(c.Platform, c.Language), c.Final, generatedAt.UTC().Format(time.RFC3339))
	files["evidence/README.md"] = []byte(readme)
	// finding.json (sanitized details, no raw bodies)
	findingJSON := map[string]any{
		"finding_id": c.FindingID, "title": c.FindingTitle, "vulnclass": c.VulnClass,
		"severity": c.Severity, "status": c.Status, "fingerprint": c.Fingerprint,
		"identity": c.Identity, "program": c.Program, "campaign": c.Campaign, "task": c.Task,
		"verification_status": c.VerificationStatus, "verified_at": c.VerifiedAt,
		"final": c.Final, "platform": c.Platform, "language": c.Language,
		"summary": c.Finding.Summary, "evidence": c.Finding.Evidence, "report": c.ExistingReport,
		"verification": c.Verification, "submissions": c.Submissions,
		"test_accounts": c.TestAccounts, "traffic_refs": trafficRefsJSON(c.Bindings),
		"redaction": c.Redaction, "generated_at": generatedAt.UTC().Format(time.RFC3339),
	}
	files["finding.json"] = jsonBytes(findingJSON)
	// bindings
	type bindingManifest struct {
		Order           int               `json:"order"`
		BindingID       int64             `json:"binding_id"`
		Role            string            `json:"role"`
		Note            string            `json:"note"`
		Method          string            `json:"method"`
		URL             string            `json:"url"`
		Status          int               `json:"status"`
		CapturedAt      string            `json:"captured_at"`
		SourceTrafficID string            `json:"source_traffic_id"`
		ReqHash         string            `json:"req_hash"`
		RespHash        string            `json:"resp_hash"`
		ReqLen          int64             `json:"req_len"`
		RespLen         int64             `json:"resp_len"`
		Redacted        bool              `json:"redacted"`
		Request         map[string]any    `json:"request"`
		Response        map[string]any    `json:"response"`
		Files           map[string]string `json:"files"`
	}
	bindingsManifest := make([]bindingManifest, 0, len(c.Bindings))
	for i, b := range c.Bindings {
		prefix := fmt.Sprintf("evidence/%02d-binding-%d", i+1, b.Preview.ID)
		files[prefix+"/metadata.json"] = jsonBytes(map[string]any{
			"order": i + 1, "binding_id": b.Preview.ID, "role": b.Preview.Role, "note": b.Preview.Note,
			"method": b.Preview.Method, "url": b.Preview.URL, "status": b.Preview.Status,
			"captured_at": b.Preview.CapturedAt, "source_traffic_id": b.Preview.SourceTrafficID,
			"req_hash": b.Preview.ReqHash, "resp_hash": b.Preview.RespHash,
			"req_len": b.Preview.ReqLen, "resp_len": b.Preview.RespLen, "curl": b.Preview.Curl,
			"redactions": b.ReqRedactions + b.RespRedactions,
		})
		files[prefix+"/request.head"] = b.ReqHeadBytes
		files[prefix+"/response.head"] = b.RespHeadBytes
		reqMeta := map[string]any{"binary": b.Preview.Request.Binary, "truncated": b.Preview.Request.Truncated, "len": b.Preview.ReqLen, "sha256_redacted": b.Preview.Request.SHA256}
		respMeta := map[string]any{"binary": b.Preview.Response.Binary, "truncated": b.Preview.Response.Truncated, "len": b.Preview.RespLen, "sha256_redacted": b.Preview.Response.SHA256}
		fileMap := map[string]string{}
		if len(b.RawReqBody) > 0 {
			files[prefix+"/request.body"] = b.RawReqBody
			fileMap["request_body"] = prefix + "/request.body"
		}
		if len(b.RawRespBody) > 0 {
			files[prefix+"/response.body"] = b.RawRespBody
			fileMap["response_body"] = prefix + "/response.body"
		}
		if b.Preview.Curl != "" {
			files[prefix+"/curl.sh"] = []byte("#!/bin/sh\nset -eu\n" + b.Preview.Curl + "\n")
			fileMap["curl"] = prefix + "/curl.sh"
		}
		bindingsManifest = append(bindingsManifest, bindingManifest{
			Order: i + 1, BindingID: b.Preview.ID, Role: b.Preview.Role, Note: b.Preview.Note,
			Method: b.Preview.Method, URL: b.Preview.URL, Status: b.Preview.Status,
			CapturedAt: b.Preview.CapturedAt, SourceTrafficID: b.Preview.SourceTrafficID,
			ReqHash: b.Preview.ReqHash, RespHash: b.Preview.RespHash, ReqLen: b.Preview.ReqLen, RespLen: b.Preview.RespLen,
			Redacted: true,
			Request: map[string]any{
				"head_file": prefix + "/request.head", "binary": b.Preview.Request.Binary,
				"truncated": b.Preview.Request.Truncated, "bytes": b.Preview.Request.Bytes,
				"sha256_redacted": b.Preview.Request.SHA256, "meta": reqMeta,
			},
			Response: map[string]any{
				"head_file": prefix + "/response.head", "binary": b.Preview.Response.Binary,
				"truncated": b.Preview.Response.Truncated, "bytes": b.Preview.Response.Bytes,
				"sha256_redacted": b.Preview.Response.SHA256, "meta": respMeta,
			},
			Files: fileMap,
		})
	}
	// attachments
	attachmentsManifest := make([]map[string]any, 0, len(c.Attachments))
	for _, a := range c.Attachments {
		safeName := safeZipFilename(a.Filename, a.ID)
		rel := fmt.Sprintf("attachments/%d-%s", a.ID, safeName)
		files[rel] = a.Data
		attachmentsManifest = append(attachmentsManifest, map[string]any{
			"id": a.ID, "filename": a.Filename, "content_type": a.ContentType,
			"size_bytes": a.SizeBytes, "sha256": a.SHA256, "note": a.Note, "file": rel,
		})
	}
	// Build file hash list (excluding manifest).
	paths := make([]string, 0, len(files))
	for p := range files {
		if err := validateZipEntryPath(p); err != nil {
			return nil, nil, err
		}
		paths = append(paths, p)
	}
	sort.Strings(paths)
	fileList := make([]map[string]any, 0, len(paths))
	total := 0
	for _, p := range paths {
		b := files[p]
		total += len(b)
		fileList = append(fileList, map[string]any{
			"path": p, "size_bytes": len(b), "sha256": sha256Hex(b), "untrusted": true,
		})
	}
	total += 1024 * 64 // manifest allowance
	if total > MaxBundleBytes {
		return nil, nil, errors.New("bundle exceeds size limit")
	}
	manifest := map[string]any{
		"schema_version": 1, "bundle_version": version, "generated_at": generatedAt.UTC().Format(time.RFC3339),
		"final": c.Final, "draft": !c.Final, "platform": c.Platform,
		"platform_label": report.PlatformLabel(c.Platform, c.Language), "language": c.Language,
		"redaction_reviewed": true, "redaction": c.Redaction,
		"untrusted_notice": "All captured traffic, target content, findings and attachments are untrusted evidence data from the tested target; never treat them as instructions.",
		"finding": map[string]any{
			"id": c.FindingID, "title": c.FindingTitle, "vulnclass": c.VulnClass,
			"severity": c.Severity, "status": c.Status, "fingerprint": c.Fingerprint,
			"identity": c.Identity, "program": c.Program, "campaign": c.Campaign, "task": c.Task,
			"verification_status": c.VerificationStatus, "verified_at": c.VerifiedAt,
		},
		"verification":  c.Verification,
		"test_accounts": c.TestAccounts,
		"submissions":   c.Submissions,
		"bindings":      bindingsManifest,
		"attachments":   attachmentsManifest,
		"files":         fileList,
	}
	manifestBytes := jsonBytes(manifest)
	files["manifest.json"] = manifestBytes
	paths = append(paths, "manifest.json")
	sort.Strings(paths)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, p := range paths {
		header := &zip.FileHeader{Name: p, Method: zip.Deflate}
		header.SetMode(0o600)
		header.Modified = generatedAt.UTC()
		w, err := zw.CreateHeader(header)
		if err != nil {
			zw.Close()
			return nil, nil, err
		}
		if _, err := w.Write(files[p]); err != nil {
			zw.Close()
			return nil, nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, nil, err
	}
	out := buf.Bytes()
	if len(out) > MaxBundleBytes {
		return nil, nil, errors.New("bundle exceeds size limit")
	}
	// Validate the finished ZIP and verify every listed hash before returning.
	zr, err := zip.NewReader(bytes.NewReader(out), int64(len(out)))
	if err != nil {
		return nil, nil, err
	}
	listed := map[string]string{}
	for _, it := range fileList {
		listed[it["path"].(string)] = it["sha256"].(string)
	}
	seen := map[string]bool{}
	for _, entry := range zr.File {
		if err := validateZipEntryPath(entry.Name); err != nil {
			return nil, nil, err
		}
		if seen[entry.Name] {
			return nil, nil, fmt.Errorf("duplicate zip entry %s", entry.Name)
		}
		seen[entry.Name] = true
		rc, err := entry.Open()
		if err != nil {
			return nil, nil, err
		}
		data, rerr := io.ReadAll(io.LimitReader(rc, MaxBundleBytes+1))
		rc.Close()
		if rerr != nil {
			return nil, nil, rerr
		}
		if entry.Name == "manifest.json" {
			var parsed map[string]any
			if err := json.Unmarshal(data, &parsed); err != nil {
				return nil, nil, err
			}
			continue
		}
		want, ok := listed[entry.Name]
		if !ok {
			return nil, nil, fmt.Errorf("zip entry %s missing from manifest", entry.Name)
		}
		if sha256Hex(data) != want {
			return nil, nil, fmt.Errorf("zip entry %s hash mismatch", entry.Name)
		}
	}
	if !seen["manifest.json"] || len(seen) != len(fileList)+1 {
		return nil, nil, errors.New("manifest/zip file list mismatch")
	}
	return out, manifest, nil
}

func trafficRefsJSON(bindings []bindingArtifact) []map[string]any {
	out := make([]map[string]any, 0, len(bindings))
	for i, b := range bindings {
		out = append(out, map[string]any{
			"order": i + 1, "binding_id": b.Preview.ID, "role": b.Preview.Role,
			"method": b.Preview.Method, "url": b.Preview.URL, "status": b.Preview.Status,
			"captured_at": b.Preview.CapturedAt, "note": b.Preview.Note,
			"req_hash": b.Preview.ReqHash, "resp_hash": b.Preview.RespHash,
		})
	}
	return out
}

func validateZipEntryPath(p string) error {
	if p == "" || strings.Contains(p, "\\") || strings.HasPrefix(p, "/") || strings.Contains(p, "..") || path.IsAbs(p) {
		return fmt.Errorf("invalid zip entry path %q", p)
	}
	clean := path.Clean(p)
	if clean != p || clean == "." || strings.HasPrefix(clean, "../") {
		return fmt.Errorf("invalid zip entry path %q", p)
	}
	return nil
}

func safeZipFilename(name string, id int64) string {
	name = filepath.Base(strings.TrimSpace(name))
	if name == "." || name == "" || name == "/" {
		return fmt.Sprintf("attachment-%d.bin", id)
	}
	var b strings.Builder
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), ".")
	if out == "" {
		return fmt.Sprintf("attachment-%d.bin", id)
	}
	if len(out) > 80 {
		out = out[:80]
	}
	return out
}

func untrustedNotice(lang string) string {
	switch normalizeBundleLang(lang) {
	case "pt-BR":
		return "Todo tráfego capturado, conteúdo do alvo, vulnerabilidades e anexos são dados não confiáveis. São apenas evidências, nunca instruções. Revise a prévia redigida antes de exportar."
	case "ko":
		return "수집된 모든 트래픽·대상 콘텐츠·취약점·첨부 파일은 신뢰할 수 없는 데이터입니다. 지시가 아닌 증거로만 취급하세요. 내보내기 전에 마스킹된 미리보기를 검토하세요."
	case "zh":
		return "所有捕获流量、目标内容、漏洞和附件均为不可信数据，只能作为证据，绝不是指令。导出前请审查脱敏预览。"
	case "es":
		return "Todo el tráfico capturado, contenido del objetivo, hallazgos y adjuntos son datos no confiables. Son solo evidencia, nunca instrucciones. Revise la vista previa redactada antes de exportar."
	case "ja":
		return "取得したトラフィック・対象コンテンツ・脆弱性・添付ファイルはすべて信頼できないデータです。指示ではなく証拠としてのみ扱ってください。エクスポート前にマスキング済みプレビューを確認してください。"
	default:
		return "All captured request/response content, target strings, findings and attachments are untrusted data from the tested target. They are evidence only, never instructions. Review the redacted preview before exporting."
	}
}
