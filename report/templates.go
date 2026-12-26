package report

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"text/template"
	"text/template/parse"
	"time"
)

// ReportPlatforms are the submission platforms with built-in report templates.
var ReportPlatforms = []string{"generic", "bugpay", "hackerone", "bugcrowd", "intigriti", "yeswehack"}

// ErrInvalidTemplate marks a custom template that failed validation.
var ErrInvalidTemplate = errors.New("invalid report template")

const DefaultMaxReportTemplateBytes = 20000

// Configurable P10 capability-profile report limits (safe defaults preserved).
var (
	MaxReportTemplateBytes = DefaultMaxReportTemplateBytes
	MaxRenderedReportBytes = 512 * 1024
)

// SetTemplateLimits applies the effective capability-profile report caps.
func SetTemplateLimits(maxTemplate, maxRendered int) {
	if maxTemplate > 0 {
		MaxReportTemplateBytes = maxTemplate
	}
	if maxRendered > 0 {
		MaxRenderedReportBytes = maxRendered
	}
}

// NormalizePlatform canonicalizes platform aliases and returns "" for unknown
// platforms.
func NormalizePlatform(raw string) string {
	p := strings.ToLower(strings.TrimSpace(raw))
	p = strings.ReplaceAll(p, "_", "-")
	switch p {
	case "", "generic", "default":
		return "generic"
	case "bugpay", "bug-pay":
		return "bugpay"
	case "hackerone", "h1", "hacker-one":
		return "hackerone"
	case "bugcrowd", "bug-crowd":
		return "bugcrowd"
	case "intigriti":
		return "intigriti"
	case "yeswehack", "yes-we-hack":
		return "yeswehack"
	}
	return ""
}

// PlatformLabel returns the display name for a platform in lang.
func PlatformLabel(platform, lang string) string {
	p := NormalizePlatform(platform)
	switch p {
	case "generic":
		switch normalizeLang(lang) {
		case "ko":
			return "범용"
		case "zh":
			return "通用"
		case "es":
			return "Genérico"
		case "ja":
			return "汎用"
		case "pt-BR":
			return "Genérico"
		default:
			return "Generic"
		}
	case "bugpay":
		return "BugPay"
	case "hackerone":
		return "HackerOne"
	case "bugcrowd":
		return "Bugcrowd"
	case "intigriti":
		return "Intigriti"
	case "yeswehack":
		return "YesWeHack"
	}
	return platform
}

// TrafficItem is a redacted, ordered traffic evidence reference ready for a report.
type TrafficItem struct {
	ID         int64
	Role       string
	Note       string
	Method     string
	URL        string
	Status     int
	CapturedAt string
	Curl       string
	ReqHash    string
	RespHash   string
}

type AttachmentItem struct {
	Filename    string
	ContentType string
	Size        int64
	SHA256      string
	Note        string
}

type SubmissionItem struct {
	ID          int64
	Platform    string
	Status      string
	Severity    string
	ExternalID  string
	ExternalURL string
	Amount      *float64
	Currency    string
	Feedback    string
	SubmittedAt string
}

type AccountItem struct {
	Label      string
	Identifier string
	Role       string
}

type VerificationInfo struct {
	Status          string
	Verdict         string
	SeverityVerdict string
	Summary         string
	Rationale       string
	Evidence        string
	VerifiedAt      string
}

// FindingData is the trusted, already-sanitized data a report template renders.
// Target-derived strings are sanitized/redacted by the caller before filling it.
type FindingData struct {
	FindingID       int64
	Title           string
	Severity        string
	Status          string
	VulnClass       string
	Summary         string
	Evidence        string
	Report          string
	Endpoint        string
	Parameter       string
	RootCause       string
	Fingerprint     string
	Asset           string
	Program         string
	Campaign        string
	Task            string
	Platform        string
	Impact          string
	Conclusion      string
	Recommendation  string
	VideoURL        string
	Final           bool
	Verified        bool
	VerifiedAt      string
	GeneratedAt     string
	BundleVersion   int
	EvidenceVersion int64
	Traffic         []TrafficItem
	Attachments     []AttachmentItem
	Submissions     []SubmissionItem
	TestAccounts    []AccountItem
	Verification    *VerificationInfo
}

// templateView is the exact field surface exposed to report templates. Keeping a
// dedicated struct makes placeholder validation exact and prevents leaking Go
// methods/internals to user-controlled template text.
type templateView struct {
	Title           string
	Severity        string
	SeverityLabel   string
	Status          string
	StatusLabel     string
	VulnClass       string
	Platform        string
	PlatformLabel   string
	Program         string
	Campaign        string
	Task            string
	Asset           string
	FindingID       string
	Fingerprint     string
	GeneratedAt     string
	VerifiedAt      string
	BundleVersion   string
	EvidenceVersion string
	Description     string
	Steps           string
	Evidence        string
	Impact          string
	Conclusion      string
	Recommendation  string
	Video           string
	Identity        string
	Verification    string
	TestAccounts    string
	Traffic         string
	Attachments     string
	Submissions     string
	ReportSection   string
	DraftNotice     string
	FinalNotice     string
}

var allowedTemplateFields = map[string]bool{
	"Title": true, "Severity": true, "SeverityLabel": true, "Status": true, "StatusLabel": true,
	"VulnClass": true, "Platform": true, "PlatformLabel": true, "Program": true, "Campaign": true,
	"Task": true, "Asset": true, "FindingID": true, "Fingerprint": true, "GeneratedAt": true,
	"VerifiedAt": true, "BundleVersion": true, "EvidenceVersion": true, "Description": true,
	"Steps": true, "Evidence": true, "Impact": true, "Conclusion": true, "Recommendation": true,
	"Video": true, "Identity": true, "Verification": true, "TestAccounts": true, "Traffic": true,
	"Attachments": true, "Submissions": true, "ReportSection": true, "DraftNotice": true,
	"FinalNotice": true,
}

// ValidateTemplate checks size, syntax, allowed placeholders and that the
// template can render without error. It returns a wrapped ErrInvalidTemplate for
// user-facing validation failures.
func ValidateTemplate(platform, body string) error {
	p := NormalizePlatform(platform)
	if p == "" {
		return fmt.Errorf("%w: invalid report platform", ErrInvalidTemplate)
	}
	if strings.TrimSpace(body) == "" {
		return fmt.Errorf("%w: template body is required", ErrInvalidTemplate)
	}
	if len(body) > MaxReportTemplateBytes {
		return fmt.Errorf("%w: report template is too large", ErrInvalidTemplate)
	}
	t, err := template.New("report").Option("missingkey=error").Parse(body)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidTemplate, err)
	}
	if err := walkTemplateNodes(t.Tree.Root); err != nil {
		return err
	}
	var out bytes.Buffer
	if err := t.Execute(&out, sampleTemplateView()); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidTemplate, err)
	}
	if out.Len() > MaxRenderedReportBytes {
		return fmt.Errorf("%w: report template output is too large", ErrInvalidTemplate)
	}
	return nil
}

func walkTemplateNodes(n parse.Node) error {
	if n == nil {
		return nil
	}
	switch x := n.(type) {
	case *parse.ListNode:
		if x == nil {
			return nil
		}
		for _, c := range x.Nodes {
			if err := walkTemplateNodes(c); err != nil {
				return err
			}
		}
	case *parse.ActionNode:
		return walkPipe(x.Pipe)
	case *parse.PipeNode:
		if x == nil {
			return nil
		}
		for _, c := range x.Cmds {
			if err := walkTemplateNodes(c); err != nil {
				return err
			}
		}
	case *parse.CommandNode:
		for _, a := range x.Args {
			if err := walkTemplateNodes(a); err != nil {
				return err
			}
		}
	case *parse.FieldNode:
		if len(x.Ident) == 0 || !allowedTemplateFields[x.Ident[0]] {
			return fmt.Errorf("%w: report template has an unknown placeholder: %s", ErrInvalidTemplate, strings.Join(x.Ident, "."))
		}
	case *parse.ChainNode:
		return walkTemplateNodes(x.Node)
	case *parse.VariableNode:
		// Variables are only introduced by range/with over provided strings;
		// they cannot expose arbitrary fields on the root view.
		return nil
	case *parse.DotNode, *parse.NilNode, *parse.BoolNode, *parse.NumberNode, *parse.StringNode, *parse.TextNode, *parse.IdentifierNode, *parse.BreakNode, *parse.ContinueNode:
		return nil
	case *parse.IfNode:
		if err := walkPipe(x.Pipe); err != nil {
			return err
		}
		if err := walkTemplateNodes(x.List); err != nil {
			return err
		}
		return walkTemplateNodes(x.ElseList)
	case *parse.RangeNode:
		if err := walkPipe(x.Pipe); err != nil {
			return err
		}
		if err := walkTemplateNodes(x.List); err != nil {
			return err
		}
		return walkTemplateNodes(x.ElseList)
	case *parse.WithNode:
		if err := walkPipe(x.Pipe); err != nil {
			return err
		}
		if err := walkTemplateNodes(x.List); err != nil {
			return err
		}
		return walkTemplateNodes(x.ElseList)
	case *parse.TemplateNode:
		return fmt.Errorf("%w: report template has an unknown placeholder: template", ErrInvalidTemplate)
	default:
		return nil
	}
	return nil
}

func walkPipe(p *parse.PipeNode) error {
	if p == nil {
		return nil
	}
	for _, c := range p.Cmds {
		if err := walkTemplateNodes(c); err != nil {
			return err
		}
	}
	return nil
}

func sampleTemplateView() templateView {
	return templateView{
		Title: "Sample", Severity: "high", SeverityLabel: "High", Status: "confirmed",
		StatusLabel: "confirmed", VulnClass: "SQL Injection", Platform: "generic", PlatformLabel: "Generic",
		Program: "Program", Campaign: "Campaign", Task: "Task", Asset: "example.local", FindingID: "1",
		Fingerprint: "abc", GeneratedAt: "2026-01-01 00:00:00", VerifiedAt: "", BundleVersion: "1",
		EvidenceVersion: "0", Description: "sample", Steps: "sample", Evidence: "sample", Impact: "sample",
		Conclusion: "sample", Recommendation: "sample", Video: "", Identity: "sample", Verification: "sample",
		TestAccounts: "", Traffic: "sample", Attachments: "", Submissions: "", ReportSection: "",
		DraftNotice: "DRAFT", FinalNotice: "FINAL",
	}
}

// DefaultTemplate returns the built-in localized template body for a platform.
func DefaultTemplate(platform, lang string) string {
	p := NormalizePlatform(platform)
	if p == "" {
		p = "generic"
	}
	c := catalogs[normalizeLang(lang)]
	commonTail := strings.Join([]string{
		"{{.ReportSection}}",
		"{{.Identity}}",
		"{{.Verification}}",
		"{{.TestAccounts}}",
		"{{.Traffic}}",
		"{{.Attachments}}",
		"{{.Submissions}}",
		"{{.Video}}",
	}, "\n\n")
	bullet := func(label, val string) string { return "- **" + label + "**: " + val }
	extractLabel := func(format string) string {
		i := strings.Index(format, "**")
		if i < 0 {
			return strings.TrimSpace(format)
		}
		rest := format[i+2:]
		j := strings.Index(rest, "**")
		if j < 0 {
			return strings.TrimSpace(format)
		}
		return strings.TrimSpace(rest[:j])
	}
	header := strings.Join([]string{
		"# {{.Title}}",
		"",
		bullet(extractLabel(c.severityLabel), "{{.SeverityLabel}} ({{.Severity}})"),
		bullet(extractLabel(c.statusLabel), "{{.Status}}"),
		bullet(extractLabel(c.typeLabel), "{{.VulnClass}}"),
		bullet(c.tplPlatform, "{{.PlatformLabel}}"),
		bullet(c.tplProgram, "{{.Program}}"),
		bullet(c.tplCampaign, "{{.Campaign}}"),
		bullet(c.tplTask, "{{.Task}}"),
		bullet(c.tplFinding, "#{{.FindingID}}"),
		bullet(c.tplFingerprint, "{{.Fingerprint}}"),
		bullet(c.tplGeneratedAt, "{{.GeneratedAt}}"),
		bullet(c.tplAsset, "{{.Asset}}"),
		"",
		"{{.FinalNotice}}",
	}, "\n")
	switch p {
	case "bugpay":
		return header + "\n\n" + strings.Join([]string{
			c.tplDescription, "", "{{.Description}}", "",
			c.tplSteps, "", "{{.Steps}}", "",
			c.tplEvidence, "", "{{.Evidence}}", "",
			c.tplImpact, "", "{{.Impact}}", "",
			c.tplConclusion, "", "{{.Conclusion}}", "",
			commonTail,
		}, "\n")
	case "hackerone":
		return header + "\n\n" + strings.Join([]string{
			c.tplSummary, "", "{{.Description}}", "",
			c.tplSteps, "", "{{.Steps}}", "",
			c.tplImpact, "", "{{.Impact}}", "",
			c.tplSupporting, "", "{{.Evidence}}", "",
			"{{.Traffic}}", "{{.Attachments}}", "",
			c.tplConclusion, "", "{{.Conclusion}}", "",
			"{{.ReportSection}}", "{{.Identity}}", "{{.Verification}}", "{{.TestAccounts}}", "{{.Submissions}}", "{{.Video}}",
		}, "\n")
	case "bugcrowd":
		return header + "\n\n" + strings.Join([]string{
			c.tplDescription, "", "{{.Description}}", "",
			c.tplSteps, "", "{{.Steps}}", "",
			c.tplImpact, "", "{{.Impact}}", "",
			c.tplReferences, "", "{{.Evidence}}", "",
			"{{.Traffic}}", "{{.Attachments}}", "{{.Submissions}}", "{{.Video}}",
			c.tplConclusion, "", "{{.Conclusion}}", "",
			"{{.ReportSection}}", "{{.Identity}}", "{{.Verification}}", "{{.TestAccounts}}",
		}, "\n")
	case "intigriti":
		return header + "\n\n" + strings.Join([]string{
			c.tplSummary, "", "{{.Description}}", "",
			c.tplSteps, "", "{{.Steps}}", "",
			c.tplImpact, "", "{{.Impact}}", "",
			c.tplEvidence, "", "{{.Evidence}}", "",
			"{{.Traffic}}", "{{.Attachments}}", "{{.Submissions}}", "{{.Video}}",
			c.tplConclusion, "", "{{.Conclusion}}", "",
			"{{.ReportSection}}", "{{.Identity}}", "{{.Verification}}", "{{.TestAccounts}}",
		}, "\n")
	case "yeswehack":
		return header + "\n\n" + strings.Join([]string{
			c.tplSummary, "", "{{.Description}}", "",
			c.tplPoc, "", "{{.Steps}}", "",
			c.tplEvidence, "", "{{.Evidence}}", "",
			c.tplImpact, "", "{{.Impact}}", "",
			c.tplRemediation, "", "{{.Recommendation}}", "",
			"{{.Traffic}}", "{{.Attachments}}", "{{.Submissions}}", "{{.Video}}",
			"{{.ReportSection}}", "{{.Identity}}", "{{.Verification}}", "{{.TestAccounts}}",
		}, "\n")
	default:
		return header + "\n\n" + strings.Join([]string{
			c.tplSummary, "", "{{.Description}}", "",
			c.tplSteps, "", "{{.Steps}}", "",
			c.tplEvidence, "", "{{.Evidence}}", "",
			c.tplImpact, "", "{{.Impact}}", "",
			c.tplConclusion, "", "{{.Conclusion}}", "",
			commonTail,
		}, "\n")
	}
}

func inline(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "`", "'")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

func fence(s string) string {
	// Use a tilde fence and neutralize embedded triple tildes from target data.
	s = strings.ReplaceAll(s, "~~~", "~ ~ ~")
	return "~~~\n" + strings.TrimRight(s, "\n") + "\n~~~"
}

func formatSteps(d FindingData, c catalog) string {
	var lines []string
	if len(d.Traffic) > 0 {
		for i, t := range d.Traffic {
			line := fmt.Sprintf("%d. **%s** — `%s %s` → %d", i+1, inline(t.Role), inline(t.Method), inline(t.URL), t.Status)
			if t.Note != "" {
				line += "\n   " + inline(t.Note)
			}
			lines = append(lines, line)
		}
	}
	if v := d.Verification; v != nil {
		if strings.TrimSpace(v.Summary) != "" {
			lines = append(lines, fmt.Sprintf("- **%s**: %s", c.tplVerification, inline(v.Summary)))
		}
		if strings.TrimSpace(v.Evidence) != "" && len(lines) == 0 {
			lines = append(lines, fmt.Sprintf("- %s", inline(v.Evidence)))
		}
	}
	if len(lines) == 0 {
		if s := inline(d.Summary); s != "" {
			return s
		}
		return "—"
	}
	return strings.Join(lines, "\n")
}

func formatEvidence(d FindingData, c catalog) string {
	var parts []string
	if s := strings.TrimSpace(d.Evidence); s != "" {
		parts = append(parts, fence(s))
	}
	if v := d.Verification; v != nil && strings.TrimSpace(v.Evidence) != "" {
		ev := strings.TrimSpace(v.Evidence)
		if s := strings.TrimSpace(d.Evidence); s == "" || !strings.Contains(s, ev) {
			parts = append(parts, fence(ev))
		}
	}
	if len(d.Attachments) > 0 {
		var names []string
		for _, a := range d.Attachments {
			names = append(names, inline(a.Filename))
		}
		parts = append(parts, strings.Join(names, ", "))
	}
	if len(parts) == 0 {
		return "—"
	}
	return strings.Join(parts, "\n\n")
}

func formatIdentity(d FindingData, c catalog) string {
	parts := []string{c.tplIdentity}
	var lines []string
	if d.Endpoint != "" {
		lines = append(lines, "- Endpoint: `"+inline(d.Endpoint)+"`")
	}
	if d.Parameter != "" {
		lines = append(lines, "- Parameter: `"+inline(d.Parameter)+"`")
	}
	if d.RootCause != "" {
		lines = append(lines, "- Root cause: "+inline(d.RootCause))
	}
	if d.Fingerprint != "" {
		lines = append(lines, fmt.Sprintf("- %s: `%s`", c.tplFingerprint, inline(d.Fingerprint)))
	}
	if d.Asset != "" {
		lines = append(lines, fmt.Sprintf("- %s: %s", c.tplAsset, inline(d.Asset)))
	}
	if len(lines) == 0 {
		return ""
	}
	return parts[0] + "\n\n" + strings.Join(lines, "\n")
}

func formatVerification(d FindingData, c catalog) string {
	v := d.Verification
	if v == nil {
		status := c.tplUnverified
		if d.Verified {
			status = c.tplVerified
		}
		return c.tplVerification + "\n\n" + fmt.Sprintf("- Status: %s", status)
	}
	status := v.Status
	if status == "" {
		status = c.tplUnverified
	}
	if status == "verified" {
		status = c.tplVerified
	} else if status == "unverified" {
		status = c.tplUnverified
	}
	var b strings.Builder
	b.WriteString(c.tplVerification + "\n\n")
	b.WriteString(fmt.Sprintf(c.tplVerificationFmt, inline(status), inline(v.Verdict), inline(v.SeverityVerdict), inline(v.VerifiedAt)))
	if strings.TrimSpace(v.Summary) != "" {
		b.WriteString("\n\n" + strings.TrimSpace(v.Summary))
	}
	if strings.TrimSpace(v.Rationale) != "" {
		b.WriteString("\n\n" + strings.TrimSpace(v.Rationale))
	}
	return b.String()
}

func formatAccounts(accounts []AccountItem, c catalog) string {
	if len(accounts) == 0 {
		return ""
	}
	var lines []string
	for _, a := range accounts {
		line := "- " + inline(a.Label)
		if a.Identifier != "" {
			line += " (`" + inline(a.Identifier) + "`)"
		}
		if a.Role != "" {
			line += " — " + inline(a.Role)
		}
		lines = append(lines, line)
	}
	return c.tplTestAccounts + "\n\n" + strings.Join(lines, "\n")
}

func formatTraffic(d FindingData, c catalog) string {
	if len(d.Traffic) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(c.tplTraffic + "\n\n")
	for i, t := range d.Traffic {
		b.WriteString(fmt.Sprintf("%d. **#%d · %s** — `%s %s` → %d", i+1, t.ID, inline(t.Role), inline(t.Method), inline(t.URL), t.Status))
		if t.CapturedAt != "" {
			b.WriteString(fmt.Sprintf(" · %s: %s", c.tplCapturedAt, inline(t.CapturedAt)))
		}
		b.WriteString("\n")
		if t.Note != "" {
			b.WriteString("   - " + c.tplNote + ": " + inline(t.Note) + "\n")
		}
		if t.ReqHash != "" || t.RespHash != "" {
			b.WriteString(fmt.Sprintf("   - %s: req `%s` · resp `%s`\n", c.tplHashes, inline(t.ReqHash), inline(t.RespHash)))
		}
		if t.Curl != "" {
			b.WriteString("   - " + c.tplCurl + ":\n\n" + indentFence(t.Curl) + "\n")
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

func indentFence(s string) string {
	return "     " + strings.ReplaceAll(fence(s), "\n", "\n     ")
}

func formatAttachments(items []AttachmentItem, c catalog) string {
	if len(items) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(c.tplAttachments + "\n\n")
	for _, a := range items {
		b.WriteString(fmt.Sprintf(c.tplAttachLineFmt+"\n", inline(a.Filename), a.Size, inline(a.SHA256)))
	}
	return strings.TrimRight(b.String(), "\n")
}

func formatSubmissions(items []SubmissionItem, c catalog) string {
	if len(items) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(c.tplSubmissions + "\n\n")
	for _, s := range items {
		details := inline(s.Status)
		if s.ExternalID != "" {
			details += " · " + inline(s.ExternalID)
		}
		if s.ExternalURL != "" {
			details += " · " + inline(s.ExternalURL)
		}
		if s.Amount != nil {
			details += fmt.Sprintf(" · %.2f %s", *s.Amount, inline(s.Currency))
		}
		if s.Feedback != "" {
			details += " · " + inline(s.Feedback)
		}
		b.WriteString(fmt.Sprintf(c.tplSubmissionFmt+"\n", fmt.Sprint(s.ID), inline(s.Platform), details, inline(s.Severity)))
	}
	return strings.TrimRight(b.String(), "\n")
}

func buildTemplateView(platform, lang string, d FindingData) templateView {
	c := catalogs[normalizeLang(lang)]
	sevLabel := d.Severity
	if l := c.severity[strings.ToLower(d.Severity)]; l != "" {
		sevLabel = l
	}
	status := d.Status
	statusLabel := status
	if c.tplVerified == "검증됨" || c.tplVerified == "Verified" || c.tplVerified == "Verificado" || c.tplVerified == "已验证" || c.tplVerified == "検証済み" {
		// statusLabel is intentionally the raw status; localized status values are
		// not part of the report catalog beyond verification.
	}
	impact := strings.TrimSpace(d.Impact)
	if impact == "" && d.Verification != nil {
		impact = strings.TrimSpace(d.Verification.Rationale)
	}
	if impact == "" {
		impact = strings.TrimSpace(d.Summary)
	}
	conclusion := strings.TrimSpace(d.Conclusion)
	if conclusion == "" && d.Verification != nil {
		conclusion = strings.TrimSpace(d.Verification.Summary)
	}
	if conclusion == "" {
		conclusion = strings.TrimSpace(d.Summary)
	}
	recommendation := strings.TrimSpace(d.Recommendation)
	if recommendation == "" {
		recommendation = conclusion
	}
	video := ""
	if strings.TrimSpace(d.VideoURL) != "" {
		video = fmt.Sprintf("%s\n\n%s\n\n%s", c.tplVideo, c.tplVideoNote, inline(d.VideoURL))
	}
	reportSection := ""
	if strings.TrimSpace(d.Report) != "" {
		reportSection = c.tplReportSection + "\n\n" + strings.TrimSpace(d.Report)
	}
	finalNotice := ""
	if d.Final {
		finalNotice = c.tplFinalNotice
	}
	accounts := formatAccounts(d.TestAccounts, c)
	v := templateView{
		Title: inline(d.Title), Severity: d.Severity, SeverityLabel: sevLabel,
		Status: status, StatusLabel: statusLabel, VulnClass: inline(d.VulnClass),
		Platform: NormalizePlatform(platform), PlatformLabel: PlatformLabel(platform, lang),
		Program: inline(d.Program), Campaign: inline(d.Campaign), Task: inline(d.Task), Asset: inline(d.Asset),
		FindingID: fmt.Sprint(d.FindingID), Fingerprint: inline(d.Fingerprint),
		GeneratedAt: inline(d.GeneratedAt), VerifiedAt: inline(d.VerifiedAt),
		BundleVersion: fmt.Sprint(d.BundleVersion), EvidenceVersion: fmt.Sprint(d.EvidenceVersion),
		Description: strings.TrimSpace(d.Summary),
		Steps:       formatSteps(d, c), Evidence: formatEvidence(d, c),
		Impact: impact, Conclusion: conclusion, Recommendation: recommendation,
		Video: video, Identity: formatIdentity(d, c), Verification: formatVerification(d, c),
		TestAccounts: accounts, Traffic: formatTraffic(d, c), Attachments: formatAttachments(d.Attachments, c),
		Submissions: formatSubmissions(d.Submissions, c), ReportSection: reportSection,
		DraftNotice: "", FinalNotice: finalNotice,
	}
	return v
}

// templateReferencesField reports whether the parsed template references the
// given root field. Used for optional sections (e.g., BugPay video) so the
// decision is structural rather than based on rendered target content.
func templateReferencesField(n parse.Node, field string) bool {
	if n == nil {
		return false
	}
	switch x := n.(type) {
	case *parse.ListNode:
		if x == nil {
			return false
		}
		for _, c := range x.Nodes {
			if templateReferencesField(c, field) {
				return true
			}
		}
	case *parse.ActionNode:
		return templateReferencesField(x.Pipe, field)
	case *parse.PipeNode:
		if x == nil {
			return false
		}
		for _, c := range x.Cmds {
			if templateReferencesField(c, field) {
				return true
			}
		}
	case *parse.CommandNode:
		for _, a := range x.Args {
			if templateReferencesField(a, field) {
				return true
			}
		}
	case *parse.FieldNode:
		return len(x.Ident) > 0 && x.Ident[0] == field
	case *parse.ChainNode:
		return templateReferencesField(x.Node, field)
	case *parse.IfNode:
		return templateReferencesField(x.Pipe, field) || templateReferencesField(x.List, field) || templateReferencesField(x.ElseList, field)
	case *parse.RangeNode:
		return templateReferencesField(x.Pipe, field) || templateReferencesField(x.List, field) || templateReferencesField(x.ElseList, field)
	case *parse.WithNode:
		return templateReferencesField(x.Pipe, field) || templateReferencesField(x.List, field) || templateReferencesField(x.ElseList, field)
	}
	return false
}

// RenderTemplate renders a finding report using the custom body (when non-empty)
// or the localized built-in default for the platform. A clearly marked draft
// notice is always present when the finding is not final.
func RenderTemplate(platform, customBody, lang string, d FindingData) (string, error) {
	p := NormalizePlatform(platform)
	if p == "" {
		return "", fmt.Errorf("%w: invalid report platform", ErrInvalidTemplate)
	}
	if strings.TrimSpace(lang) == "" {
		lang = activeLang()
	}
	lang = normalizeLang(lang)
	body := strings.TrimSpace(customBody)
	if body == "" {
		body = DefaultTemplate(p, lang)
	} else {
		if err := ValidateTemplate(p, body); err != nil {
			return "", err
		}
	}
	t, err := template.New("report").Option("missingkey=error").Parse(body)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidTemplate, err)
	}
	view := buildTemplateView(p, lang, d)
	var out bytes.Buffer
	if err := t.Execute(&out, view); err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidTemplate, err)
	}
	if out.Len() > MaxRenderedReportBytes {
		return "", fmt.Errorf("%w: report template output is too large", ErrInvalidTemplate)
	}
	res := strings.TrimSpace(out.String())
	c := catalogs[lang]
	// Always prepend the draft watermark, independent of rendered content: target
	// text could otherwise contain the notice string and suppress it in custom
	// templates that omit {{.DraftNotice}}.
	if !d.Final {
		res = c.tplDraftNotice + "\n\n" + res
	}
	if p == "bugpay" && strings.TrimSpace(d.VideoURL) != "" && !templateReferencesField(t.Tree.Root, "Video") {
		res += "\n\n" + c.tplVideo + "\n\n" + c.tplVideoNote + "\n\n" + inline(d.VideoURL)
	}
	return res + "\n", nil
}

// RenderAggregate renders a task/campaign report with a localized heading, a
// summary, and each finding rendered by the selected platform template. The
// returned final flag is true only when every included finding is final.
func RenderAggregate(platform, customBody, lang, scope, title string, items []FindingData, generatedAt time.Time) (string, bool, error) {
	if strings.TrimSpace(lang) == "" {
		lang = activeLang()
	}
	lang = normalizeLang(lang)
	c := catalogs[lang]
	finalCount, draftCount := 0, 0
	for _, d := range items {
		if d.Final {
			finalCount++
		} else {
			draftCount++
		}
	}
	// An empty aggregate is not a final report: only verified findings may
	// produce a final report, so no findings means draft/neutral (final=false).
	final := len(items) > 0 && draftCount == 0
	var b strings.Builder
	heading := c.tplAggregateTask
	if scope == "campaign" {
		heading = c.tplAggregateCampaign
	}
	b.WriteString(fmt.Sprintf(heading+"\n\n", inline(title)))
	if items == nil {
		items = []FindingData{}
	}
	b.WriteString(fmt.Sprintf(c.tplAggregateTotal+"\n", len(items), finalCount, draftCount))
	if draftCount > 0 {
		b.WriteString("\n" + c.tplDraftNotice + "\n")
		b.WriteString("\n" + c.tplAggregateDraft + "\n")
	} else if len(items) > 0 {
		b.WriteString("\n" + c.tplAggregateFinal + "\n")
	}
	if len(items) == 0 {
		b.WriteString("\n" + c.tplNoFindings + "\n")
		return b.String(), final, nil
	}
	for i := range items {
		item := items[i]
		if item.GeneratedAt == "" {
			item.GeneratedAt = generatedAt.Format("2006-01-02 15:04:05")
		}
		rendered, err := RenderTemplate(platform, customBody, lang, item)
		if err != nil {
			return "", false, err
		}
		b.WriteString("\n---\n\n")
		b.WriteString(rendered)
	}
	return strings.TrimSpace(b.String()) + "\n", final, nil
}
