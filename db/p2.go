package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	MaxMemorySummaryRunes = 1000
	MaxMemoryDetailRunes  = 4000
)

var (
	rePEMPrivateKey = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`)
	reURLUserinfo   = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://)[^/?#\s@]+@`)
	reHeaderValue   = regexp.MustCompile(`(?i)\b(authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|api-key)\s*:\s*[^\n]+`)
	reSecretKV      = regexp.MustCompile(`(?i)(["']?[a-z0-9_.-]*(?:password|passwd|pass|pwd|secret|token|api[_-]?key|apikey|authorization|cookie|session(?:_id)?|sess(?:ion)?(?:id)?|sid|csrf(?:_token)?|credential|private[_-]?key|client[_-]?secret|signature)[a-z0-9_.-]*["']?(?:\s*[:=]\s*|\s+(?:is|was)\s*[:=]?\s*))(?:"[^"]*"|'[^']*'|[^\n,;&]+)`)
	reTagSecret     = regexp.MustCompile(`(?is)<(password|passwd|pwd|secret|token|api[_-]?key|authorization|cookie)\b[^>]*>[^<]*</[a-z0-9:_-]+>`)
	reInputSecret   = regexp.MustCompile(`(?is)<input\b[^>]*(?:\b(?:name|id)\s*=\s*["']?(?:password|passwd|pwd|secret|token|api[_-]?key)["']?|\btype\s*=\s*["']?password["']?)[^>]*>`)
	reRefDanger     = regexp.MustCompile(`(?i)(\b[A-Za-z0-9_.-]+\s*=\s*\S+|-----BEGIN|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.)`)
	reRefAllowed    = regexp.MustCompile(`(?i)\bref:[A-Za-z0-9_.\-/]+`)
	reRefPlainURL   = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>]+`)
	reRefColonPair  = regexp.MustCompile(`\S+:\S+`)
	reBearer        = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{1,}`)
	reJWT           = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	reAWSAccessKey  = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	reGitHubToken   = regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b`)
	reSlackToken    = regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`)
	reOpenAIKey     = regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{16,}\b`)
	reGoogleAPIKey  = regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{30,}\b`)
	reLongSecret    = regexp.MustCompile(`\b[A-Za-z0-9_\-]{32,}\b`)

	httpRequestLineRe = regexp.MustCompile(`(?im)^\s*(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\S+)`)
	httpURLRe         = regexp.MustCompile(`(?i)https?://[^\s"'<>\\)]+`)
	pathTokenRe       = regexp.MustCompile(`(?:^|[\s"'=(])(/[A-Za-z0-9._~%\-]+(?:/[A-Za-z0-9._~%{}\-]+)*(?:\?[A-Za-z0-9._~%=\-&]+)?)`)
	queryParamRe      = regexp.MustCompile(`[?&]([A-Za-z0-9_][A-Za-z0-9_.\-\[\]]*)=`)
	paramLabelRe      = regexp.MustCompile(`(?i)\b(?:param(?:eter)?|query(?:\s*param)?|field)\s*[:=]\s*["']?([A-Za-z0-9_.\-\[\]]{1,64})`)
)

// redactSecrets applies header-aware and key-aware redaction for common secret
// formats (cookies/auth headers, multi-pair cookies, query/JSON key-values,
// URL userinfo, JWT/Bearer/basic, cloud/provider tokens and PEM private keys).
func redactSecrets(s string) string {
	s = strings.ToValidUTF8(s, "")
	s = rePEMPrivateKey.ReplaceAllString(s, "[REDACTED_PRIVATE_KEY]")
	s = reTagSecret.ReplaceAllString(s, "[REDACTED_TAG]")
	s = reInputSecret.ReplaceAllString(s, "[REDACTED_INPUT]")
	s = reHeaderValue.ReplaceAllStringFunc(s, func(m string) string {
		// Keep the header name, redact the entire value (including multiple cookies).
		if i := strings.IndexByte(m, ':'); i > 0 {
			return strings.TrimSpace(m[:i]) + ": [REDACTED]"
		}
		return "[REDACTED_HEADER]"
	})
	s = reURLUserinfo.ReplaceAllString(s, "$1[REDACTED_USERINFO]@")
	s = reJWT.ReplaceAllString(s, "[REDACTED_JWT]")
	s = reBearer.ReplaceAllString(s, "[REDACTED_AUTH]")
	s = reSecretKV.ReplaceAllString(s, "${1}[REDACTED_SECRET]")
	s = reAWSAccessKey.ReplaceAllString(s, "[REDACTED_AWS_KEY]")
	s = reGitHubToken.ReplaceAllString(s, "[REDACTED_GITHUB_TOKEN]")
	s = reSlackToken.ReplaceAllString(s, "[REDACTED_SLACK_TOKEN]")
	s = reOpenAIKey.ReplaceAllString(s, "[REDACTED_API_KEY]")
	s = reGoogleAPIKey.ReplaceAllString(s, "[REDACTED_API_KEY]")
	s = reLongSecret.ReplaceAllString(s, "[REDACTED_TOKEN]")
	return s
}

func stripControl(s string, keepNewlines bool) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			if keepNewlines {
				return r
			}
			return ' '
		}
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}

// SanitizeMemoryText makes untrusted target-derived text safe for persistent
// program memory/prompt digest: strips control chars, redacts common secret
// patterns, collapses excessive whitespace and truncates by runes.
func SanitizeMemoryText(s string, maxRunes int) string {
	if maxRunes <= 0 {
		maxRunes = MaxMemorySummaryRunes
	}
	s = stripControl(s, false)
	s = redactSecrets(s)
	s = strings.TrimSpace(strings.Join(strings.Fields(s), " "))
	runes := []rune(s)
	if len(runes) > maxRunes {
		s = string(runes[:maxRunes]) + "…"
	}
	return s
}

// SanitizeMemoryMultiline is the multiline variant preserving newlines.
func SanitizeMemoryMultiline(s string, maxRunes int) string {
	if maxRunes <= 0 {
		maxRunes = MaxMemoryDetailRunes
	}
	s = stripControl(s, true)
	s = redactSecrets(s)
	s = strings.TrimSpace(s)
	runes := []rune(s)
	if len(runes) > maxRunes {
		s = string(runes[:maxRunes]) + "…"
	}
	return s
}

// NormalizeFingerprintPart lowercases and strips punctuation/whitespace noise.
func NormalizeFingerprintPart(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	lastSpace := true
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			lastSpace = false
		} else if !lastSpace {
			b.WriteByte(' ')
			lastSpace = true
		}
	}
	return strings.TrimSpace(b.String())
}

// NormalizeEndpoint canonicalizes an endpoint/path: strips scheme/host, query
// and fragment, lowercases and collapses duplicate slashes. Full URLs or bare
// paths both map to the same canonical path so fingerprinting is deterministic.
func NormalizeEndpoint(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if i := strings.Index(s, "://"); i >= 0 {
		if u, err := url.Parse(s); err == nil && u.Path != "" {
			s = u.Path
		} else if j := strings.IndexAny(s[i+3:], "/?#"); j >= 0 {
			s = s[i+3+j:]
		} else {
			s = "/"
		}
	}
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return ""
	}
	if !strings.HasPrefix(s, "/") {
		s = "/" + s
	}
	for strings.Contains(s, "//") {
		s = strings.ReplaceAll(s, "//", "/")
	}
	if len(s) > 1 {
		s = strings.TrimRight(s, "/")
	}
	if s == "" {
		return "/"
	}
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

// NormalizeParameter canonicalizes a vulnerable parameter/component name.
func NormalizeParameter(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.Trim(s, `"'`+"`")
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// NormalizeRootCause canonicalizes free-text root cause (word-normalized).
func NormalizeRootCause(s string) string {
	s = NormalizeFingerprintPart(SanitizeMemoryText(s, 400))
	runes := []rune(s)
	if len(runes) > 300 {
		s = string(runes[:300])
	}
	return s
}

// NormalizeAssetKey reduces an asset domain/URL/IP to a stable host key.
func NormalizeAssetKey(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			return strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
		}
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if host, _, err := splitHostPortLoose(s); err == nil && host != "" {
		s = host
	}
	return strings.TrimSuffix(strings.TrimSpace(s), ".")
}

func splitHostPortLoose(s string) (string, string, error) {
	if strings.HasPrefix(s, "[") {
		if i := strings.IndexByte(s, ']'); i > 0 {
			host := strings.Trim(s[1:i], "[]")
			rest := strings.TrimPrefix(s[i+1:], ":")
			return host, rest, nil
		}
	}
	if i := strings.LastIndexByte(s, ':'); i > 0 && !strings.Contains(s[:i], ":") {
		return s[:i], s[i+1:], nil
	}
	return s, "", nil
}

func endpointHasSignal(p string) bool {
	for _, r := range p {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return true
		}
	}
	return false
}

// ExtractEndpoint pulls a path/URL from explicit text (evidence/summary).
func ExtractEndpoint(texts ...string) string {
	for _, text := range texts {
		if strings.TrimSpace(text) == "" {
			continue
		}
		if m := httpRequestLineRe.FindStringSubmatch(text); len(m) > 1 {
			if p := NormalizeEndpoint(m[1]); p != "" && p != "/" && endpointHasSignal(p) {
				return p
			}
		}
		if m := httpURLRe.FindString(text); m != "" {
			if p := NormalizeEndpoint(m); p != "" && p != "/" && endpointHasSignal(p) {
				return p
			}
		}
		for _, m := range pathTokenRe.FindAllStringSubmatch(text, -1) {
			if len(m) < 2 {
				continue
			}
			if p := NormalizeEndpoint(m[1]); p != "" && p != "/" && endpointHasSignal(p) {
				return p
			}
		}
	}
	return ""
}

// ExtractParameter tries to find the vulnerable parameter name from a query
// string or explicit "param: x"/"parameter=x" hint in evidence/summary.
func ExtractParameter(texts ...string) string {
	for _, text := range texts {
		if strings.TrimSpace(text) == "" {
			continue
		}
		if m := queryParamRe.FindStringSubmatch(text); len(m) > 1 {
			if p := NormalizeParameter(m[1]); p != "" {
				return p
			}
		}
		if m := paramLabelRe.FindStringSubmatch(text); len(m) > 1 {
			if p := NormalizeParameter(m[1]); p != "" {
				return p
			}
		}
	}
	return ""
}

// FindingIdentity is the normalized structural identity of a finding.
type FindingIdentity struct {
	Class       string
	Asset       string
	Endpoint    string
	Parameter   string
	RootCause   string
	Fingerprint string
	Strength    string // "strong" or "weak"
}

// BuildFindingIdentity normalizes all identity dimensions. Root cause is only
// used when available; automatic exact dedup (Strength=="strong") additionally
// requires a concrete asset + endpoint + vuln class and either a parameter or
// a root cause so distinct bugs on the same asset do not collapse together.
func BuildFindingIdentity(programID int64, vulnClass, asset, endpoint, parameter, rootCause string) FindingIdentity {
	id := FindingIdentity{
		Class:     NormalizeFingerprintPart(vulnClass),
		Asset:     NormalizeAssetKey(asset),
		Endpoint:  NormalizeEndpoint(endpoint),
		Parameter: NormalizeParameter(parameter),
		RootCause: NormalizeRootCause(rootCause),
	}
	if id.Class != "" && id.Asset != "" && id.Endpoint != "" && (id.Parameter != "" || id.RootCause != "") {
		id.Strength = "strong"
	} else {
		id.Strength = "weak"
	}
	id.Fingerprint = ComputeFindingFingerprint(programID, vulnClass, asset, endpoint, parameter, rootCause)
	return id
}

// ComputeFindingFingerprint builds a deterministic SHA-256 over normalized
// program + vulnerability class + asset host + endpoint/path + parameter +
// root cause. The human-readable title/name is intentionally excluded so a
// reworded report of the same structural finding still deduplicates. Endpoint
// and parameter are included so distinct endpoints/params on the same asset
// never collide, and root cause is included when provided.
func ComputeFindingFingerprint(programID int64, vulnClass, asset, endpoint, parameter, rootCause string) string {
	parts := []string{
		fmt.Sprintf("program:%d", programID),
		"class:" + NormalizeFingerprintPart(vulnClass),
		"asset:" + NormalizeAssetKey(asset),
		"endpoint:" + NormalizeEndpoint(endpoint),
		"param:" + NormalizeParameter(parameter),
		"root:" + NormalizeRootCause(rootCause),
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\n")))
	return hex.EncodeToString(sum[:])
}

type ProgramMemoryEntry struct {
	ID          int64     `json:"id"`
	ProgramID   int64     `json:"program_id"`
	CampaignID  *int64    `json:"campaign_id,omitempty"`
	TaskID      *int64    `json:"task_id,omitempty"`
	Kind        string    `json:"kind"`
	Fingerprint string    `json:"fingerprint"`
	Key         string    `json:"key"`
	Summary     string    `json:"summary"`
	Detail      string    `json:"detail,omitempty"`
	Status      string    `json:"status,omitempty"`
	Confidence  string    `json:"confidence,omitempty"`
	SeenCount   int64     `json:"seen_count"`
	FirstSeenAt time.Time `json:"first_seen_at"`
	LastSeenAt  time.Time `json:"last_seen_at"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

var validMemoryKinds = map[string]bool{
	"endpoint_tested": true, "param_tested": true, "dead_end": true, "hypothesis": true,
	"finding": true, "asset_tested": true, "credential_ref": true, "note": true,
}

func validateProgramMemory(m *ProgramMemoryEntry) error {
	if m == nil || m.ProgramID <= 0 {
		return validationErr("program_id must be > 0")
	}
	if !validMemoryKinds[m.Kind] {
		return validationErr("invalid memory kind")
	}
	m.Summary = SanitizeMemoryText(m.Summary, MaxMemorySummaryRunes)
	m.Detail = SanitizeMemoryMultiline(m.Detail, MaxMemoryDetailRunes)
	m.Key = SanitizeMemoryText(m.Key, 200)
	m.Status = SanitizeMemoryText(m.Status, 100)
	m.Confidence = SanitizeMemoryText(m.Confidence, 50)
	if strings.TrimSpace(m.Summary) == "" {
		return validationErr("summary is required")
	}
	if m.Kind == "credential_ref" {
		// Credentials are references/metadata only. Reject obvious secret material
		// (user:pass, assignments, cloud tokens/PEM) rather than storing it.
		refText := m.Key + " " + m.Summary + " " + m.Detail
		refCleaned := reRefPlainURL.ReplaceAllString(refText, " ")
		refCleaned = reRefAllowed.ReplaceAllString(refCleaned, " ")
		if reRefDanger.MatchString(refText) || reRefColonPair.MatchString(refCleaned) {
			return validationErr("credential entries must contain references/metadata only, not secret values")
		}
		if m.Key == "" {
			m.Key = "ref"
		}
	}
	if m.Fingerprint == "" {
		seed := m.Kind + "|" + NormalizeFingerprintPart(m.Key) + "|" + NormalizeFingerprintPart(m.Summary)
		sum := sha256.Sum256([]byte(seed))
		m.Fingerprint = hex.EncodeToString(sum[:])
	} else {
		m.Fingerprint = NormalizeFingerprintPart(m.Fingerprint)
		if len(m.Fingerprint) > 128 {
			m.Fingerprint = m.Fingerprint[:128]
		}
	}
	return nil
}

func (d *DB) UpsertProgramMemory(ctx context.Context, m *ProgramMemoryEntry) (*ProgramMemoryEntry, error) {
	if err := validateProgramMemory(m); err != nil {
		return nil, err
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	out, err := UpsertProgramMemoryTx(ctx, tx, m)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

// UpsertProgramMemoryTx inserts/merges one program-memory row. Scoped strictly
// by program_id so memories never leak across programs/companies.
func UpsertProgramMemoryTx(ctx context.Context, tx *sql.Tx, m *ProgramMemoryEntry) (*ProgramMemoryEntry, error) {
	if err := validateProgramMemory(m); err != nil {
		return nil, err
	}
	row := tx.QueryRowContext(ctx, `
INSERT INTO program_memory(program_id, campaign_id, task_id, kind, fingerprint, key, summary, detail, status, confidence, last_seen_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,now())
ON CONFLICT (program_id, kind, fingerprint) DO UPDATE SET
  campaign_id = COALESCE(EXCLUDED.campaign_id, program_memory.campaign_id),
  task_id = COALESCE(EXCLUDED.task_id, program_memory.task_id),
  key = CASE WHEN EXCLUDED.key <> '' THEN EXCLUDED.key ELSE program_memory.key END,
  summary = EXCLUDED.summary,
  detail = CASE WHEN EXCLUDED.detail <> '' THEN EXCLUDED.detail ELSE program_memory.detail END,
  status = CASE WHEN EXCLUDED.status <> '' THEN EXCLUDED.status ELSE program_memory.status END,
  confidence = CASE WHEN EXCLUDED.confidence <> '' THEN EXCLUDED.confidence ELSE program_memory.confidence END,
  seen_count = program_memory.seen_count + 1,
  last_seen_at = now(),
  updated_at = now()
RETURNING id, program_id, campaign_id, task_id, kind, fingerprint, key, summary, detail, status, confidence, seen_count, first_seen_at, last_seen_at, created_at, updated_at`,
		m.ProgramID, m.CampaignID, m.TaskID, m.Kind, m.Fingerprint, m.Key, m.Summary, m.Detail, m.Status, m.Confidence)
	return scanProgramMemory(row)
}

func scanProgramMemory(sc interface{ Scan(...any) error }) (*ProgramMemoryEntry, error) {
	var m ProgramMemoryEntry
	var camp, task sql.NullInt64
	if err := sc.Scan(&m.ID, &m.ProgramID, &camp, &task, &m.Kind, &m.Fingerprint, &m.Key, &m.Summary, &m.Detail, &m.Status, &m.Confidence,
		&m.SeenCount, &m.FirstSeenAt, &m.LastSeenAt, &m.CreatedAt, &m.UpdatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, notFoundErr("program memory entry not found")
		}
		return nil, err
	}
	if camp.Valid {
		v := camp.Int64
		m.CampaignID = &v
	}
	if task.Valid {
		v := task.Int64
		m.TaskID = &v
	}
	return &m, nil
}

func (d *DB) ListProgramMemory(ctx context.Context, programID int64, kind string, limit int) ([]*ProgramMemoryEntry, error) {
	if programID <= 0 {
		return nil, validationErr("program_id must be > 0")
	}
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	query := `SELECT id, program_id, campaign_id, task_id, kind, fingerprint, key, summary, detail, status, confidence, seen_count,
 first_seen_at, last_seen_at, created_at, updated_at
FROM program_memory WHERE program_id=$1`
	args := []any{programID}
	if strings.TrimSpace(kind) != "" {
		if !validMemoryKinds[kind] {
			return nil, validationErr("invalid memory kind")
		}
		args = append(args, kind)
		query += fmt.Sprintf(" AND kind=$%d", len(args))
	}
	args = append(args, limit)
	query += fmt.Sprintf(" ORDER BY last_seen_at DESC, id DESC LIMIT $%d", len(args))
	rows, err := d.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*ProgramMemoryEntry
	for rows.Next() {
		m, err := scanProgramMemory(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (d *DB) GetProgramMemory(ctx context.Context, id int64) (*ProgramMemoryEntry, error) {
	return scanProgramMemory(d.QueryRowContext(ctx, `SELECT id, program_id, campaign_id, task_id, kind, fingerprint, key, summary, detail, status, confidence, seen_count,
 first_seen_at, last_seen_at, created_at, updated_at FROM program_memory WHERE id=$1`, id))
}

func (d *DB) UpdateProgramMemory(ctx context.Context, id int64, m *ProgramMemoryEntry) (*ProgramMemoryEntry, error) {
	existing, err := d.GetProgramMemory(ctx, id)
	if err != nil {
		return nil, err
	}
	if m == nil {
		return nil, validationErr("body is required")
	}
	// Program/kind/fingerprint are immutable scope identity; allow text/status edits.
	m.ProgramID = existing.ProgramID
	m.Kind = existing.Kind
	m.Fingerprint = existing.Fingerprint
	if err := validateProgramMemory(m); err != nil {
		return nil, err
	}
	row := d.QueryRowContext(ctx, `UPDATE program_memory SET
 key=$2, summary=$3, detail=$4, status=$5, confidence=$6, updated_at=now(), last_seen_at=now()
 WHERE id=$1 AND program_id=$7
 RETURNING id, program_id, campaign_id, task_id, kind, fingerprint, key, summary, detail, status, confidence, seen_count, first_seen_at, last_seen_at, created_at, updated_at`,
		id, m.Key, m.Summary, m.Detail, m.Status, m.Confidence, existing.ProgramID)
	return scanProgramMemory(row)
}

func (d *DB) DeleteProgramMemory(ctx context.Context, id int64) error {
	res, err := d.ExecContext(ctx, `DELETE FROM program_memory WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return notFoundErr("program memory entry not found")
	}
	return nil
}

// ProgramMemoryDigest returns a bounded, untrusted-content-marked digest for
// prompt injection. Entries are strictly scoped to programID and ordered by
// kind priority (findings/dead-ends before generic notes) so fact flooding
// cannot hide useful program memory; newest-first within each priority bucket.
func (d *DB) ProgramMemoryDigest(ctx context.Context, programID int64, maxEntries int) (string, error) {
	if maxEntries <= 0 || maxEntries > 30 {
		maxEntries = 12
	}
	rows, err := d.QueryContext(ctx, `SELECT id, program_id, campaign_id, task_id, kind, fingerprint, key, summary, detail, status, confidence, seen_count,
 first_seen_at, last_seen_at, created_at, updated_at
FROM program_memory WHERE program_id=$1
ORDER BY CASE kind
  WHEN 'finding' THEN 0 WHEN 'dead_end' THEN 1 WHEN 'hypothesis' THEN 2
  WHEN 'endpoint_tested' THEN 3 WHEN 'param_tested' THEN 4 WHEN 'asset_tested' THEN 5
  WHEN 'credential_ref' THEN 6 ELSE 9 END, last_seen_at DESC, id DESC
LIMIT $2`, programID, maxEntries)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var b strings.Builder
	count := 0
	for rows.Next() {
		e, err := scanProgramMemory(rows)
		if err != nil {
			return "", err
		}
		line := fmt.Sprintf("- (%s/%s) %s", e.Kind, e.Confidence, e.Summary)
		if e.Key != "" {
			line += " [ref=" + e.Key + "]"
		}
		b.WriteString(SanitizeMemoryText(line, 400))
		b.WriteString("\n")
		count++
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	if count == 0 {
		return "", nil
	}
	return strings.TrimRight(b.String(), "\n"), nil
}

func knownIssueMatches(known []KnownIssue, name, vulnClass, summary string) string {
	nName := NormalizeFingerprintPart(name)
	nClass := NormalizeFingerprintPart(vulnClass)
	nSummary := NormalizeFingerprintPart(summary)
	for _, ki := range known {
		title := NormalizeFingerprintPart(ki.Title)
		if title == "" {
			continue
		}
		for _, candidate := range []string{nName, nClass} {
			if candidate != "" && (candidate == title || strings.Contains(candidate, title)) {
				return ki.Title
			}
		}
		if len(title) >= 12 && strings.Contains(nSummary, title) {
			return ki.Title
		}
	}
	return ""
}

func matchKnownIssueTx(ctx context.Context, tx *sql.Tx, taskID int64, name, vulnClass, summary string) string {
	if taskID <= 0 || tx == nil {
		return ""
	}
	var raw []byte
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(policy_snapshot->'known_issues','[]'::jsonb) FROM task_campaign_state WHERE task_id=$1`, taskID).Scan(&raw); err != nil {
		return ""
	}
	var known []KnownIssue
	if json.Unmarshal(raw, &known) != nil {
		return ""
	}
	return knownIssueMatches(known, name, vulnClass, summary)
}

// FindingFingerprintResult reports the computed identity/dedup links for a
// newly recorded finding. DuplicateOfID is only set for strong/exact matches;
// PossibleDuplicateOfID is a weaker link that preserves the original status.
type FindingFingerprintResult struct {
	Fingerprint           string
	Strength              string
	Endpoint              string
	Parameter             string
	RootCause             string
	DuplicateOfID         *int64
	PossibleDuplicateOfID *int64
	KnownIssue            string
}

// RecordFindingFingerprintTx computes and persists the finding fingerprint,
// checks duplicates inside the same program only (never across programs), and
// records a sanitized finding memory entry.
//
// Automatic dedup (duplicate_of_id + status='duplicate') ONLY happens on an
// exact strong fingerprint match (same normalized class + asset + endpoint +
// parameter + root cause, with strong identity requirements). When only a
// weaker correlation exists (e.g. same asset/class/endpoint/param but a
// different or missing root cause, or no endpoint), the finding is linked via
// possible_duplicate_of_id and its original status is preserved. Findings are
// never deleted or hidden.
func RecordFindingFingerprintTx(ctx context.Context, tx *sql.Tx, findingID, taskID int64, in RecordFindingInput) (*FindingFingerprintResult, error) {
	res := &FindingFingerprintResult{}
	var programID, campaignID sql.NullInt64
	if taskID > 0 {
		if err := tx.QueryRowContext(ctx, `SELECT program_id, campaign_id FROM task_campaign_state WHERE task_id=$1`, taskID).Scan(&programID, &campaignID); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
	}
	if !programID.Valid {
		return res, nil
	}
	var assetKey, assetPath string
	for _, aid := range in.AssetIDs {
		var domain, rawURL, ip string
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(domain,''), COALESCE(url,''), COALESCE(ip,'') FROM assets WHERE id=$1`, aid).Scan(&domain, &rawURL, &ip); err == nil {
			if assetKey == "" {
				switch {
				case strings.TrimSpace(domain) != "":
					assetKey = domain
				case strings.TrimSpace(rawURL) != "":
					assetKey = rawURL
				case strings.TrimSpace(ip) != "":
					assetKey = ip
				}
			}
			if assetPath == "" && rawURL != "" {
				assetPath = NormalizeEndpoint(rawURL)
				if assetPath == "/" {
					assetPath = ""
				}
			}
			if assetKey != "" && assetPath != "" {
				break
			}
		}
	}
	rawEndpoint := strings.TrimSpace(in.Endpoint)
	if rawEndpoint == "" {
		rawEndpoint = ExtractEndpoint(in.Evidence, in.Summary)
	}
	if rawEndpoint == "" {
		rawEndpoint = assetPath
	}
	param := strings.TrimSpace(in.Parameter)
	if param == "" {
		param = ExtractParameter(in.Evidence, in.Summary, in.Endpoint, rawEndpoint)
	}
	identity := BuildFindingIdentity(programID.Int64, in.VulnClass, assetKey, rawEndpoint, param, in.RootCause)
	res.Fingerprint = identity.Fingerprint
	res.Strength = identity.Strength
	res.Endpoint = identity.Endpoint
	res.Parameter = identity.Parameter
	res.RootCause = identity.RootCause

	if identity.Fingerprint != "" {
		// Serialize concurrent writers computing the same program fingerprint so
		// two identical findings cannot both miss each other's uncommitted row.
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`,
			fmt.Sprintf("finding-fp:%d:%s", programID.Int64, identity.Fingerprint)); err != nil {
			return nil, err
		}
	}

	// Exact/strong match -> duplicate.
	if identity.Strength == "strong" {
		var dup int64
		err := tx.QueryRowContext(ctx,
			`SELECT id FROM findings WHERE program_id=$1 AND fingerprint=$2 AND fp_strength='strong' AND id<>$3 AND COALESCE(status,'pending') IN ('pending','in_progress','confirmed','risk_accepted') ORDER BY id LIMIT 1`,
			programID.Int64, identity.Fingerprint, findingID).Scan(&dup)
		if err == nil {
			res.DuplicateOfID = &dup
		} else if !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
	}

	// Weaker correlation -> possible duplicate link; original status preserved.
	if res.DuplicateOfID == nil && identity.Class != "" && identity.Asset != "" {
		var cand int64
		var err error
		switch {
		case identity.Endpoint != "":
			err = tx.QueryRowContext(ctx,
				`SELECT id FROM findings WHERE program_id=$1 AND id<>$2
				   AND fp_class=$3 AND fp_asset=$4 AND fp_endpoint=$5 AND fp_param=$6
				   AND COALESCE(status,'pending') IN ('pending','in_progress','confirmed','risk_accepted')
				 ORDER BY id LIMIT 1`,
				programID.Int64, findingID, identity.Class, identity.Asset, identity.Endpoint, identity.Parameter).Scan(&cand)
		default:
			err = tx.QueryRowContext(ctx,
				`SELECT id FROM findings WHERE program_id=$1 AND id<>$2
				   AND fp_class=$3 AND fp_asset=$4
				   AND COALESCE(status,'pending') IN ('pending','in_progress','confirmed','risk_accepted')
				 ORDER BY id LIMIT 1`,
				programID.Int64, findingID, identity.Class, identity.Asset).Scan(&cand)
		}
		if err == nil {
			res.PossibleDuplicateOfID = &cand
		} else if !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
	}

	statusVal := ""
	if res.DuplicateOfID != nil {
		statusVal = FindingDuplicate
	}
	res.KnownIssue = matchKnownIssueTx(ctx, tx, taskID, in.Name, in.VulnClass, in.Summary)
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET
 fingerprint=$2, fp_class=$3, fp_asset=$4, fp_endpoint=$5, fp_param=$6, fp_root_cause=$7, fp_strength=$8,
 program_id=$9, campaign_id=$10,
 duplicate_of_id=COALESCE($11, duplicate_of_id),
 possible_duplicate_of_id=CASE WHEN $11::bigint IS NOT NULL THEN NULL ELSE COALESCE($12, possible_duplicate_of_id) END,
 verification_status=CASE WHEN $11::bigint IS NOT NULL THEN 'duplicate' ELSE verification_status END,
 report_final=CASE WHEN $11::bigint IS NOT NULL THEN false ELSE report_final END,
 known_issue=$14,
 status=CASE WHEN $13 <> '' THEN $13 ELSE status END
 WHERE id=$1`,
		findingID, identity.Fingerprint, identity.Class, identity.Asset, identity.Endpoint, identity.Parameter,
		identity.RootCause, identity.Strength, programID.Int64, campaignID, res.DuplicateOfID, res.PossibleDuplicateOfID, statusVal, res.KnownIssue); err != nil {
		return nil, err
	}
	if res.DuplicateOfID == nil {
		if err := enqueueAutoVerificationTx(ctx, tx, findingID); err != nil {
			return nil, err
		}
	}

	// Program memory ingestion (same program only, sanitized untrusted summary).
	var campPtr *int64
	if campaignID.Valid {
		c := campaignID.Int64
		campPtr = &c
	}
	tid := taskID
	if tid > 0 {
		memStatus := ""
		switch {
		case res.DuplicateOfID != nil:
			memStatus = "duplicate"
		case res.PossibleDuplicateOfID != nil:
			memStatus = "possible_duplicate"
		case res.KnownIssue != "":
			memStatus = "known_issue"
		}
		key := strings.TrimSpace(in.Name)
		if key == "" {
			key = identity.Endpoint
		}
		summaryParts := []string{strings.TrimSpace(in.VulnClass) + ": " + strings.TrimSpace(in.Name)}
		if identity.Endpoint != "" {
			summaryParts = append(summaryParts, identity.Endpoint)
		}
		if identity.Parameter != "" {
			summaryParts = append(summaryParts, "param="+identity.Parameter)
		}
		if strings.TrimSpace(in.Summary) != "" {
			summaryParts = append(summaryParts, strings.TrimSpace(in.Summary))
		}
		detailParts := []string{}
		if identity.RootCause != "" {
			detailParts = append(detailParts, "root_cause="+identity.RootCause)
		}
		if res.DuplicateOfID != nil {
			detailParts = append(detailParts, fmt.Sprintf("duplicate_of=%d", *res.DuplicateOfID))
		} else if res.PossibleDuplicateOfID != nil {
			detailParts = append(detailParts, fmt.Sprintf("possible_duplicate_of=%d", *res.PossibleDuplicateOfID))
		}
		if res.KnownIssue != "" {
			detailParts = append(detailParts, "known_issue="+res.KnownIssue)
		}
		memFP := identity.Fingerprint
		if res.DuplicateOfID != nil || res.PossibleDuplicateOfID != nil {
			// Keep the original finding memory entry intact; duplicates/possible
			// links get their own auditable entry keyed by finding id.
			memFP = identity.Fingerprint + ":link:" + strconv.FormatInt(findingID, 10)
		}
		m := &ProgramMemoryEntry{
			ProgramID: programID.Int64, CampaignID: campPtr, TaskID: &tid,
			Kind: "finding", Fingerprint: memFP,
			Key:     SanitizeMemoryText(key, 200),
			Summary: SanitizeMemoryText(strings.Join(summaryParts, " — "), MaxMemorySummaryRunes),
			Detail:  SanitizeMemoryMultiline(strings.Join(detailParts, "\n"), MaxMemoryDetailRunes),
			Status:  memStatus, Confidence: "observed",
		}
		if _, merr := UpsertProgramMemoryTx(ctx, tx, m); merr != nil {
			return nil, merr
		}
	}
	return res, nil
}

// --- Submissions ledger ---

type Submission struct {
	ID          int64      `json:"id"`
	FindingID   int64      `json:"finding_id"`
	ProgramID   *int64     `json:"program_id,omitempty"`
	CampaignID  *int64     `json:"campaign_id,omitempty"`
	Platform    string     `json:"platform"`
	ExternalID  string     `json:"external_id,omitempty"`
	ExternalURL string     `json:"external_url,omitempty"`
	Status      string     `json:"status"`
	Severity    string     `json:"severity,omitempty"`
	Amount      *float64   `json:"amount,omitempty"`
	Currency    string     `json:"currency,omitempty"`
	Feedback    string     `json:"feedback,omitempty"`
	SubmittedAt *time.Time `json:"submitted_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

type SubmissionAudit struct {
	ID           int64          `json:"id"`
	SubmissionID *int64         `json:"submission_id,omitempty"`
	FindingID    int64          `json:"finding_id"`
	Platform     string         `json:"platform"`
	Action       string         `json:"action"`
	FromStatus   string         `json:"from_status"`
	ToStatus     string         `json:"to_status"`
	Changes      map[string]any `json:"changes,omitempty"`
	Actor        string         `json:"actor"`
	CreatedAt    time.Time      `json:"created_at"`
}

type CampaignSubmission struct {
	Submission
	FindingTitle       string `json:"finding_title"`
	FindingVulnClass   string `json:"finding_vulnclass"`
	FindingStatus      string `json:"finding_status"`
	VerificationStatus string `json:"verification_status"`
}

func insertSubmissionAuditTx(ctx context.Context, tx *sql.Tx, submissionID *int64, findingID int64, platform, action, fromStatus, toStatus string, changes map[string]any) error {
	if changes == nil {
		changes = map[string]any{}
	}
	raw, err := json.Marshal(changes)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO submission_audit(submission_id, finding_id, platform, action, from_status, to_status, changes, actor)
VALUES($1,$2,$3,$4,$5,$6,$7::jsonb,'manual')`, submissionID, findingID, SanitizeMemoryText(platform, 100), action, fromStatus, toStatus, string(raw))
	return err
}

// submissionVerifiedGateTx enforces the independent-verification gate at the
// database layer too: when P3 verification is effectively enabled for a
// campaign/bounty finding, a submission cannot become ready/submitted unless
// the finding is verified. Returns ErrConflict otherwise.
func submissionVerifiedGateTx(ctx context.Context, tx *sql.Tx, findingID int64, targetStatus string) error {
	if targetStatus != "ready" && targetStatus != "submitted" {
		return nil
	}
	require, err := findingVerificationRequiredTx(ctx, tx, findingID)
	if err != nil {
		return err
	}
	if !require {
		return nil
	}
	var status string
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(verification_status,'unverified') FROM findings WHERE id=$1`, findingID).Scan(&status); err != nil {
		return err
	}
	if status != VerificationVerified {
		return conflictErr("finding must be independently verified before submission-ready")
	}
	return nil
}

var validSubmissionStatuses = map[string]bool{
	"draft": true, "ready": true, "submitted": true, "accepted": true,
	"rejected": true, "duplicate": true, "paid": true, "withdrawn": true,
}

func validateSubmissionStatus(s string) error {
	if !validSubmissionStatuses[s] {
		return validationErr("invalid submission status %q", s)
	}
	return nil
}

// ValidateSubmissionTransition permits ledger workflow transitions; there is no
// automatic external submission action in P2 (ledger is manual/audit only).
func ValidateSubmissionTransition(from, to string) error {
	if err := validateSubmissionStatus(to); err != nil {
		return err
	}
	if from == to {
		return nil
	}
	allowed := map[string]map[string]bool{
		"draft":     {"ready": true, "withdrawn": true},
		"ready":     {"submitted": true, "withdrawn": true, "draft": true},
		"submitted": {"accepted": true, "rejected": true, "duplicate": true, "withdrawn": true},
		"accepted":  {"paid": true, "withdrawn": true},
		"rejected":  {"submitted": true, "withdrawn": true},
		"duplicate": {"withdrawn": true},
		"paid":      {},
		"withdrawn": {"draft": true},
	}
	if !allowed[from][to] {
		return conflictErr("invalid submission transition %s -> %s", from, to)
	}
	return nil
}

func scanSubmission(sc interface{ Scan(...any) error }) (*Submission, error) {
	var s Submission
	var prog, camp sql.NullInt64
	var amount sql.NullFloat64
	var submitted sql.NullTime
	if err := sc.Scan(&s.ID, &s.FindingID, &prog, &camp, &s.Platform, &s.ExternalID, &s.ExternalURL, &s.Status, &s.Severity, &amount, &s.Currency, &s.Feedback, &submitted, &s.CreatedAt, &s.UpdatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, notFoundErr("submission not found")
		}
		return nil, err
	}
	if prog.Valid {
		v := prog.Int64
		s.ProgramID = &v
	}
	if camp.Valid {
		v := camp.Int64
		s.CampaignID = &v
	}
	if amount.Valid {
		v := amount.Float64
		s.Amount = &v
	}
	if submitted.Valid {
		v := submitted.Time
		s.SubmittedAt = &v
	}
	return &s, nil
}

func validateSubmissionFields(s *Submission) error {
	if strings.TrimSpace(s.Platform) == "" {
		return validationErr("platform is required")
	}
	if s.Amount != nil {
		if math.IsNaN(*s.Amount) || math.IsInf(*s.Amount, 0) || *s.Amount < 0 || *s.Amount > 1e12 {
			return validationErr("amount must be a finite non-negative number")
		}
	}
	if s.Severity != "" && !ValidSeverity(s.Severity) {
		return validationErr("invalid severity %q", s.Severity)
	}
	if s.Currency != "" {
		cur := strings.ToUpper(strings.TrimSpace(s.Currency))
		if len(cur) != 3 {
			return validationErr("currency must be a 3-letter code")
		}
		for _, r := range cur {
			if r < 'A' || r > 'Z' {
				return validationErr("currency must be a 3-letter code")
			}
		}
		s.Currency = cur
	}
	if s.ExternalURL != "" {
		u, err := url.Parse(s.ExternalURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return validationErr("external_url must be an http(s) URL")
		}
	}
	return nil
}

func submissionActiveConflictTx(ctx context.Context, tx *sql.Tx, findingID int64, platform string, excludeID int64) (bool, error) {
	var exists bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM submissions
		WHERE finding_id=$1 AND lower(platform)=lower($2) AND status IN ('draft','ready','submitted') AND id<>$3)`,
		findingID, platform, excludeID).Scan(&exists)
	return exists, err
}

func lockSubmissionFindingTx(ctx context.Context, tx *sql.Tx, findingID int64) error {
	key := "submission-active:" + strconv.FormatInt(findingID, 10)
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, key)
	return err
}

func (d *DB) CreateSubmission(ctx context.Context, s *Submission) (*Submission, error) {
	if s == nil || s.FindingID <= 0 {
		return nil, validationErr("finding_id must be > 0")
	}
	if s.Status == "" {
		s.Status = "draft"
	}
	if err := validateSubmissionStatus(s.Status); err != nil {
		return nil, err
	}
	// A new ledger entry starts in the workflow; terminal states are only
	// reachable through validated transitions (manual submission tracking).
	if s.Status != "draft" && s.Status != "ready" {
		return nil, validationErr("new submissions must start as draft or ready")
	}
	s.Platform = SanitizeMemoryText(s.Platform, 100)
	s.ExternalID = SanitizeMemoryText(s.ExternalID, 200)
	s.ExternalURL = SanitizeMemoryText(s.ExternalURL, 500)
	s.Feedback = SanitizeMemoryText(s.Feedback, MaxMemoryDetailRunes)
	s.Severity = strings.ToLower(SanitizeMemoryText(s.Severity, 30))
	s.Currency = SanitizeMemoryText(s.Currency, 10)
	if err := validateSubmissionFields(s); err != nil {
		return nil, err
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	var findingProgram, findingCampaign sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT program_id, campaign_id FROM findings WHERE id=$1`, s.FindingID).Scan(&findingProgram, &findingCampaign); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, notFoundErr("finding not found")
		}
		return nil, err
	}
	if !findingProgram.Valid {
		return nil, validationErr("finding is not linked to a program/campaign")
	}
	if err := lockSubmissionFindingTx(ctx, tx, s.FindingID); err != nil {
		return nil, err
	}
	conflict, err := submissionActiveConflictTx(ctx, tx, s.FindingID, s.Platform, 0)
	if err != nil {
		return nil, err
	}
	if conflict {
		return nil, conflictErr("an active submission already exists for this finding/platform")
	}
	if err := submissionVerifiedGateTx(ctx, tx, s.FindingID, s.Status); err != nil {
		return nil, err
	}
	s.ProgramID = ptrFromNull(findingProgram)
	s.CampaignID = ptrFromNull(findingCampaign)
	row := tx.QueryRowContext(ctx, `INSERT INTO submissions(finding_id, program_id, campaign_id, platform, external_id, external_url, status, severity, amount, currency, feedback, submitted_at)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11, CASE WHEN $7 IN ('submitted','accepted','rejected','duplicate','paid') THEN now() ELSE NULL END)
RETURNING id, finding_id, program_id, campaign_id, platform, external_id, external_url, status, severity,
 amount::double precision, currency, feedback, submitted_at, created_at, updated_at`,
		s.FindingID, s.ProgramID, s.CampaignID, s.Platform, s.ExternalID, s.ExternalURL, s.Status, s.Severity, s.Amount, s.Currency, s.Feedback)
	out, err := scanSubmission(row)
	if err != nil {
		return nil, err
	}
	changes := map[string]any{}
	if out.ExternalID != "" {
		changes["external_id"] = out.ExternalID
	}
	if out.ExternalURL != "" {
		changes["external_url"] = out.ExternalURL
	}
	if out.Severity != "" {
		changes["severity"] = out.Severity
	}
	if out.Amount != nil {
		changes["amount"] = *out.Amount
	}
	if out.Currency != "" {
		changes["currency"] = out.Currency
	}
	if out.Feedback != "" {
		changes["feedback"] = out.Feedback
	}
	subID := out.ID
	if err := insertSubmissionAuditTx(ctx, tx, &subID, out.FindingID, out.Platform, "create", "", out.Status, changes); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

func ptrFromNull(n sql.NullInt64) *int64 {
	if !n.Valid {
		return nil
	}
	v := n.Int64
	return &v
}

func (d *DB) ListSubmissions(ctx context.Context, findingID int64) ([]*Submission, error) {
	if findingID <= 0 {
		return nil, validationErr("finding_id must be > 0")
	}
	rows, err := d.QueryContext(ctx, `SELECT id, finding_id, program_id, campaign_id, platform, external_id, external_url, status, severity,
 amount::double precision, currency, feedback, submitted_at, created_at, updated_at
FROM submissions WHERE finding_id=$1 ORDER BY id DESC`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Submission
	for rows.Next() {
		s, err := scanSubmission(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (d *DB) GetSubmission(ctx context.Context, id int64) (*Submission, error) {
	return scanSubmission(d.QueryRowContext(ctx, `SELECT id, finding_id, program_id, campaign_id, platform, external_id, external_url, status, severity,
 amount::double precision, currency, feedback, submitted_at, created_at, updated_at FROM submissions WHERE id=$1`, id))
}

type SubmissionPatch struct {
	Platform    *string
	ExternalID  *string
	ExternalURL *string
	Status      *string
	Severity    *string
	Amount      *float64
	ClearAmount bool
	Currency    *string
	Feedback    *string
}

// UpdateSubmission preserves the legacy P2 patch semantics where empty string
// fields mean "no change" (callers such as older agent/tests use a Submission
// struct as patch). New UI/API clearing uses UpdateSubmissionPatch.
func (d *DB) UpdateSubmission(ctx context.Context, id int64, patch *Submission) (*Submission, error) {
	if patch == nil {
		return nil, validationErr("body is required")
	}
	p := &SubmissionPatch{}
	if patch.Platform != "" {
		p.Platform = &patch.Platform
	}
	if patch.ExternalID != "" {
		p.ExternalID = &patch.ExternalID
	}
	if patch.ExternalURL != "" {
		p.ExternalURL = &patch.ExternalURL
	}
	if patch.Status != "" {
		p.Status = &patch.Status
	}
	if patch.Severity != "" {
		p.Severity = &patch.Severity
	}
	if patch.Currency != "" {
		p.Currency = &patch.Currency
	}
	if patch.Feedback != "" {
		p.Feedback = &patch.Feedback
	}
	if patch.Amount != nil {
		p.Amount = patch.Amount
	}
	return d.UpdateSubmissionPatch(ctx, id, p)
}

// UpdateSubmissionPatch applies an explicit presence-based patch: provided
// string pointers replace the field even with an empty value (allowing users to
// clear manual ID/URL/feedback/currency), ClearAmount removes the payout amount,
// and nil pointers leave fields unchanged. All transitions remain validated and
// audited in the same transaction.
func (d *DB) UpdateSubmissionPatch(ctx context.Context, id int64, patch *SubmissionPatch) (*Submission, error) {
	if patch == nil {
		return nil, validationErr("body is required")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	cur, err := scanSubmission(tx.QueryRowContext(ctx, `SELECT id, finding_id, program_id, campaign_id, platform, external_id, external_url, status, severity,
 amount::double precision, currency, feedback, submitted_at, created_at, updated_at FROM submissions WHERE id=$1 FOR UPDATE`, id))
	if err != nil {
		return nil, err
	}
	oldSub := *cur
	fromStatus := cur.Status
	if patch.Status != nil && *patch.Status != "" && *patch.Status != cur.Status {
		if err := ValidateSubmissionTransition(cur.Status, *patch.Status); err != nil {
			return nil, err
		}
		cur.Status = *patch.Status
	}
	if patch.Platform != nil {
		cur.Platform = SanitizeMemoryText(*patch.Platform, 100)
	}
	if patch.ExternalID != nil {
		cur.ExternalID = SanitizeMemoryText(*patch.ExternalID, 200)
	}
	if patch.ExternalURL != nil {
		cur.ExternalURL = SanitizeMemoryText(*patch.ExternalURL, 500)
	}
	if patch.Severity != nil {
		cur.Severity = strings.ToLower(SanitizeMemoryText(*patch.Severity, 30))
	}
	if patch.Currency != nil {
		cur.Currency = strings.ToUpper(SanitizeMemoryText(*patch.Currency, 10))
	}
	if patch.Feedback != nil {
		cur.Feedback = SanitizeMemoryText(*patch.Feedback, MaxMemoryDetailRunes)
	}
	if patch.ClearAmount {
		cur.Amount = nil
	} else if patch.Amount != nil {
		cur.Amount = patch.Amount
	}
	if err := validateSubmissionFields(cur); err != nil {
		return nil, err
	}
	if err := submissionVerifiedGateTx(ctx, tx, cur.FindingID, cur.Status); err != nil {
		return nil, err
	}
	if cur.Status == "draft" || cur.Status == "ready" || cur.Status == "submitted" {
		if err := lockSubmissionFindingTx(ctx, tx, cur.FindingID); err != nil {
			return nil, err
		}
		conflict, err := submissionActiveConflictTx(ctx, tx, cur.FindingID, cur.Platform, cur.ID)
		if err != nil {
			return nil, err
		}
		if conflict {
			return nil, conflictErr("an active submission already exists for this finding/platform")
		}
	}
	submittedAt := cur.SubmittedAt
	if cur.Status == "submitted" || cur.Status == "accepted" || cur.Status == "rejected" || cur.Status == "duplicate" || cur.Status == "paid" {
		if submittedAt == nil {
			now := time.Now().UTC()
			submittedAt = &now
		}
	}
	out, err := scanSubmission(tx.QueryRowContext(ctx, `UPDATE submissions SET status=$2, platform=$3, external_id=$4, external_url=$5, severity=$6,
 amount=$7, currency=$8, feedback=$9, submitted_at=$10, updated_at=now() WHERE id=$1
 RETURNING id, finding_id, program_id, campaign_id, platform, external_id, external_url, status, severity,
 amount::double precision, currency, feedback, submitted_at, created_at, updated_at`,
		id, cur.Status, cur.Platform, cur.ExternalID, cur.ExternalURL, cur.Severity, cur.Amount, cur.Currency, cur.Feedback, submittedAt))
	if err != nil {
		return nil, err
	}
	changes := map[string]any{}
	changed := false
	addChange := func(k string, oldV, newV any) {
		if fmt.Sprint(oldV) != fmt.Sprint(newV) {
			changes[k] = map[string]any{"from": oldV, "to": newV}
			changed = true
		}
	}
	addChange("platform", oldSub.Platform, out.Platform)
	addChange("external_id", oldSub.ExternalID, out.ExternalID)
	addChange("external_url", oldSub.ExternalURL, out.ExternalURL)
	addChange("status", fromStatus, out.Status)
	addChange("severity", oldSub.Severity, out.Severity)
	oldAmt, newAmt := any(nil), any(nil)
	if oldSub.Amount != nil {
		oldAmt = *oldSub.Amount
	}
	if out.Amount != nil {
		newAmt = *out.Amount
	}
	addChange("amount", oldAmt, newAmt)
	addChange("currency", oldSub.Currency, out.Currency)
	addChange("feedback", oldSub.Feedback, out.Feedback)
	if changed {
		action := "update"
		if oldSub.Status != out.Status {
			action = "transition"
		}
		subID := out.ID
		if err := insertSubmissionAuditTx(ctx, tx, &subID, out.FindingID, out.Platform, action, oldSub.Status, out.Status, changes); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

func (d *DB) DeleteSubmission(ctx context.Context, id int64) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	var status string
	if err := tx.QueryRowContext(ctx, `SELECT status FROM submissions WHERE id=$1 FOR UPDATE`, id).Scan(&status); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return notFoundErr("submission not found")
		}
		return err
	}
	if status != "draft" && status != "ready" && status != "withdrawn" {
		return conflictErr("cannot delete submission in status %s; keep ledger history", status)
	}
	var findingID int64
	var platform string
	if err := tx.QueryRowContext(ctx, `SELECT finding_id, platform FROM submissions WHERE id=$1`, id).Scan(&findingID, &platform); err != nil {
		return err
	}
	subID := id
	if err := insertSubmissionAuditTx(ctx, tx, &subID, findingID, platform, "delete", status, "", map[string]any{"deleted": true}); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM submissions WHERE id=$1`, id); err != nil {
		return err
	}
	return tx.Commit()
}

func isNegativeFactText(text string) bool {
	t := strings.ToLower(text)
	if t == "" {
		return false
	}
	positive := []string{"not vulnerable", "no vulnerability", "sem vulnerabilidade", "não vulnerável", "nao vulneravel"}
	for _, p := range positive {
		if strings.Contains(t, p) {
			return true
		}
	}
	negatives := []string{
		"not injectable", "not vulnerable", "port closed", "closed port", "no login", "no endpoint",
		"no impact", "not exploitable", "failed", "denied", "blocked", "unreachable", "not found",
		"no finding", "none found", "negative", "não injetável", "nao injetavel", "porta fechada",
		"sem entrada", "não encontrado", "nao encontrado", "não explorável", "nao exploravel",
		"não acessível", "nao acessivel", "不可注入", "未发现", "端口关闭", "无权限",
	}
	for _, n := range negatives {
		if strings.Contains(t, n) {
			return true
		}
	}
	return false
}

// RememberExplorationFactTx stores a sanitized fact into program memory when the
// exploration belongs to a bounty campaign task (same-program scope). Negative
// conclusions map to kind=dead_end; inferred observations keep confidence=inferred.
func RememberExplorationFactTx(ctx context.Context, tx *sql.Tx, expID int64, summary, detail, confidence, evidence string, anchors []int64) error {
	if expID <= 0 {
		return nil
	}
	var programID, taskID, campaignID sql.NullInt64
	err := tx.QueryRowContext(ctx, `SELECT s.program_id, t.id, s.campaign_id FROM tasks t JOIN task_campaign_state s ON s.task_id=t.id WHERE t.exploration_id=$1`, expID).Scan(&programID, &taskID, &campaignID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if !programID.Valid || !taskID.Valid {
		return nil
	}
	var campPtr *int64
	if campaignID.Valid {
		v := campaignID.Int64
		campPtr = &v
	}
	tid := taskID.Int64
	cleanSummary := SanitizeMemoryText(summary, MaxMemorySummaryRunes)
	cleanDetail := SanitizeMemoryMultiline(strings.TrimSpace(detail+"\n"+evidence), MaxMemoryDetailRunes)
	if strings.TrimSpace(cleanSummary) == "" {
		cleanDetail = strings.TrimSpace(cleanDetail)
		if cleanDetail == "" {
			return nil
		}
		cleanSummary = cleanDetail
		if len([]rune(cleanSummary)) > MaxMemorySummaryRunes {
			cleanSummary = string([]rune(cleanSummary)[:MaxMemorySummaryRunes]) + "…"
		}
	}
	conf := strings.ToLower(strings.TrimSpace(confidence))
	if conf != "observed" && conf != "inferred" {
		conf = "observed"
	}
	kind := "note"
	if isNegativeFactText(summary + " " + detail + " " + evidence) {
		kind = "dead_end"
	}
	m := &ProgramMemoryEntry{
		ProgramID: programID.Int64, CampaignID: campPtr, TaskID: &tid,
		Kind: kind, Key: "fact:" + conf,
		Summary:    SanitizeMemoryText(cleanSummary, MaxMemorySummaryRunes),
		Detail:     SanitizeMemoryMultiline(cleanDetail, MaxMemoryDetailRunes),
		Confidence: conf,
	}
	if _, err = UpsertProgramMemoryTx(ctx, tx, m); err != nil {
		return err
	}
	// Facts anchored to assets imply coverage/testing of those assets/endpoints.
	for _, assetID := range anchors {
		if assetID <= 0 {
			continue
		}
		var domain, rawURL, ip string
		if qerr := tx.QueryRowContext(ctx, `SELECT COALESCE(domain,''), COALESCE(url,''), COALESCE(ip,'') FROM assets WHERE id=$1`, assetID).Scan(&domain, &rawURL, &ip); qerr != nil {
			continue
		}
		label := strings.TrimSpace(domain)
		kind := "asset_tested"
		if strings.TrimSpace(rawURL) != "" {
			label = strings.TrimSpace(rawURL)
			if p := NormalizeEndpoint(rawURL); p != "/" {
				kind = "endpoint_tested"
			}
		} else if label == "" {
			label = strings.TrimSpace(ip)
		}
		if label == "" {
			continue
		}
		fpSeed := kind + "|" + NormalizeFingerprintPart(label)
		sum := sha256.Sum256([]byte(fpSeed))
		am := &ProgramMemoryEntry{
			ProgramID: programID.Int64, CampaignID: campPtr, TaskID: &tid,
			Kind: kind, Fingerprint: hex.EncodeToString(sum[:]),
			Key:     SanitizeMemoryText(label, 200),
			Summary: SanitizeMemoryText(strings.TrimSpace(label)+" — "+cleanSummary, MaxMemorySummaryRunes),
			Detail:  SanitizeMemoryMultiline(cleanDetail, MaxMemoryDetailRunes), Confidence: conf,
		}
		if _, aerr := UpsertProgramMemoryTx(ctx, tx, am); aerr != nil {
			return aerr
		}
	}
	return nil
}

// DecodeJSON helper for seed/API use.
func decodeJSONMap(raw []byte) map[string]any {
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return m
}

// ListCampaignSubmissions returns all ledger entries of a campaign, enriched
// with the finding title/status/verification status for the campaign UI.
func (d *DB) ListCampaignSubmissions(ctx context.Context, campaignID int64) ([]*CampaignSubmission, error) {
	rows, err := d.QueryContext(ctx, `SELECT s.id, s.finding_id, s.program_id, s.campaign_id, s.platform, s.external_id, s.external_url,
 s.status, s.severity, s.amount::double precision, s.currency, s.feedback, s.submitted_at, s.created_at, s.updated_at,
 COALESCE(f.name,''), COALESCE(f.vulnclass,''), COALESCE(f.status,''), COALESCE(f.verification_status,'unverified')
FROM submissions s JOIN findings f ON f.id=s.finding_id
WHERE s.campaign_id=$1 OR f.campaign_id=$1
ORDER BY s.id DESC`, campaignID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*CampaignSubmission{}
	for rows.Next() {
		var cs CampaignSubmission
		var prog, camp sql.NullInt64
		var amount sql.NullFloat64
		var submitted sql.NullTime
		if err := rows.Scan(&cs.ID, &cs.FindingID, &prog, &camp, &cs.Platform, &cs.ExternalID, &cs.ExternalURL,
			&cs.Status, &cs.Severity, &amount, &cs.Currency, &cs.Feedback, &submitted, &cs.CreatedAt, &cs.UpdatedAt,
			&cs.FindingTitle, &cs.FindingVulnClass, &cs.FindingStatus, &cs.VerificationStatus); err != nil {
			return nil, err
		}
		if prog.Valid {
			v := prog.Int64
			cs.ProgramID = &v
		}
		if camp.Valid {
			v := camp.Int64
			cs.CampaignID = &v
		}
		if amount.Valid {
			v := amount.Float64
			cs.Amount = &v
		}
		if submitted.Valid {
			v := submitted.Time
			cs.SubmittedAt = &v
		}
		out = append(out, &cs)
	}
	return out, rows.Err()
}

// ListSubmissionAudit returns the audit trail for all submissions of a finding.
func (d *DB) ListSubmissionAudit(ctx context.Context, findingID int64) ([]*SubmissionAudit, error) {
	return d.listSubmissionAuditQuery(ctx, `SELECT id, submission_id, finding_id, platform, action, from_status, to_status, changes, actor, created_at
FROM submission_audit WHERE finding_id=$1 ORDER BY id DESC LIMIT 500`, findingID)
}

// ListSubmissionAuditForSubmission returns the audit trail of one submission.
func (d *DB) ListSubmissionAuditForSubmission(ctx context.Context, submissionID int64) ([]*SubmissionAudit, error) {
	return d.listSubmissionAuditQuery(ctx, `SELECT id, submission_id, finding_id, platform, action, from_status, to_status, changes, actor, created_at
FROM submission_audit WHERE submission_id=$1 OR finding_id=(SELECT finding_id FROM submissions WHERE id=$1) ORDER BY id DESC LIMIT 500`, submissionID)
}

func (d *DB) listSubmissionAuditQuery(ctx context.Context, q string, args ...any) ([]*SubmissionAudit, error) {
	rows, err := d.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*SubmissionAudit{}
	for rows.Next() {
		var a SubmissionAudit
		var raw []byte
		if err := rows.Scan(&a.ID, &a.SubmissionID, &a.FindingID, &a.Platform, &a.Action, &a.FromStatus, &a.ToStatus, &raw, &a.Actor, &a.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(raw, &a.Changes)
		out = append(out, &a)
	}
	return out, rows.Err()
}
