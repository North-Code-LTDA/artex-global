// Package recon implements untrusted recon ingestion parsing, normalization and
// sanitization for P4. It is intentionally pure (no network, no filesystem, no
// database) so preview and commit share exactly the same deterministic pipeline.
package recon

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/idna"
	"gopkg.in/yaml.v3"
)

const (
	MaxBytes       = 2 << 20 // 2 MiB request/file cap
	MaxEntries     = 10000   // parsed entries per import
	MaxLineBytes   = 4096
	MaxURLLength   = 2048
	MaxParams      = 50
	MaxFilenameLen = 120
)

var (
	ErrEmpty        = errors.New("empty recon content")
	ErrTooLarge     = errors.New("recon content exceeds size limit")
	ErrBinary       = errors.New("binary or compressed content is not supported")
	ErrInvalidUTF8  = errors.New("content is not valid UTF-8")
	ErrTooMany      = errors.New("too many recon entries")
	ErrBadFilename  = errors.New("invalid filename")
	ErrUnsupported  = errors.New("unsupported recon source type")
	errInvalidValue = errors.New("invalid value")
)

// Limits bounds one parse. Zero fields fall back to DefaultLimits.
type Limits struct {
	MaxBytes     int
	MaxEntries   int
	MaxLineBytes int
}

func DefaultLimits() Limits {
	return Limits{MaxBytes: MaxBytes, MaxEntries: MaxEntries, MaxLineBytes: MaxLineBytes}
}

func (l Limits) normalized() Limits {
	d := DefaultLimits()
	if l.MaxBytes <= 0 {
		l.MaxBytes = d.MaxBytes
	}
	if l.MaxEntries <= 0 {
		l.MaxEntries = d.MaxEntries
	}
	if l.MaxLineBytes <= 0 {
		l.MaxLineBytes = d.MaxLineBytes
	}
	return l
}

// InputOptions configures one parse. SourceType is one of text/urls/subdomains/
// js/openapi/graphql/params/auto. BaseURL/Endpoint are trusted operator inputs
// (not imported content) used to resolve relative entries.
type InputOptions struct {
	SourceType string
	Filename   string
	BaseURL    string
	Endpoint   string
	Limits     Limits
}

// ParsedItem is one normalized, canonical, deduplicated target candidate.
type ParsedItem struct {
	Kind       string         `json:"kind"` // subdomain | service | endpoint | ip
	Method     string         `json:"method,omitempty"`
	Value      string         `json:"value"`
	DedupKey   string         `json:"dedup_key"`
	Priority   int            `json:"priority"`
	Domain     string         `json:"domain,omitempty"`
	URL        string         `json:"url,omitempty"`
	IP         string         `json:"ip,omitempty"`
	Params     []string       `json:"params,omitempty"`
	SourceRef  string         `json:"source_ref,omitempty"`
	Metadata   map[string]any `json:"metadata,omitempty"`
	LineNumber int            `json:"-"`
}

// InvalidItem records a rejected line/entry with a bounded, safe reason.
type InvalidItem struct {
	Value  string `json:"value"`
	Reason string `json:"reason"`
	Source string `json:"source_ref,omitempty"`
}

// Result is the deterministic output of Parse.
type Result struct {
	SourceType         string        `json:"source_type"`
	Filename           string        `json:"filename,omitempty"`
	Bytes              int           `json:"bytes"`
	Items              []ParsedItem  `json:"items"`
	Invalid            []InvalidItem `json:"invalid"`
	WithinDuplicates   int           `json:"within_duplicates"`
	CredentialRedacted int           `json:"credentials_redacted"`
}

// Parse validates and normalizes raw recon content. Any structural problem
// (oversize, binary/archive magic, invalid UTF-8, too many entries) fails the
// whole request; malformed individual lines are counted in Invalid instead.
func Parse(opts InputOptions, data []byte) (*Result, error) {
	lim := opts.Limits.normalized()
	st := strings.ToLower(strings.TrimSpace(opts.SourceType))
	if st == "" {
		st = "text"
	}
	switch st {
	case "text", "auto", "urls", "subdomains", "params", "js", "openapi", "graphql", "csv":
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupported, st)
	}
	if len(data) > lim.MaxBytes {
		return nil, ErrTooLarge
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, ErrEmpty
	}
	if hasBinaryMagic(data) {
		return nil, ErrBinary
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return nil, ErrBinary
	}
	if !utf8.Valid(data) {
		return nil, ErrInvalidUTF8
	}
	filename, err := ValidateFilename(opts.Filename)
	if err != nil {
		return nil, err
	}
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	// Strip any control characters except tab/newline/CR; bidi overrides are
	// stripped too so imported data cannot spoof terminal/prompt text.
	clean := sanitizeControl(string(data))
	res := &Result{SourceType: st, Filename: filename, Bytes: len(data)}
	p := &parser{opts: opts, lim: lim, res: res, base: parseBase(opts.BaseURL)}

	switch st {
	case "js":
		if err := p.parseJS(clean); err != nil {
			return nil, err
		}
	case "openapi":
		if err := p.parseOpenAPI(clean); err != nil {
			return nil, err
		}
	case "graphql":
		if err := p.parseGraphQL(clean); err != nil {
			return nil, err
		}
	case "csv":
		// CSV: one target per comma-separated cell.
		var expanded strings.Builder
		for _, line := range strings.Split(clean, "\n") {
			for _, cell := range strings.Split(line, ",") {
				cell = strings.Trim(strings.TrimSpace(cell), "\"'")
				if cell != "" {
					expanded.WriteString(cell)
					expanded.WriteByte('\n')
				}
			}
		}
		if err := p.parseLines(expanded.String(), "text"); err != nil {
			return nil, err
		}
	case "text", "auto", "urls", "subdomains", "params":
		mode := st
		if mode == "auto" {
			mode = "text"
		}
		if err := p.parseLines(clean, mode); err != nil {
			return nil, err
		}
	}
	if err := p.finalize(); err != nil {
		return nil, err
	}
	return res, nil
}

// ValidateFilename rejects path traversal and non-display filenames. The
// filename is never used as a filesystem path.
func ValidateFilename(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	if strings.ContainsAny(s, "/\\\x00") || strings.Contains(s, "..") || strings.HasPrefix(s, ".") {
		return "", ErrBadFilename
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return "", ErrBadFilename
		}
	}
	runes := []rune(s)
	if len(runes) > MaxFilenameLen {
		s = string(runes[:MaxFilenameLen])
	}
	return s, nil
}

func hasBinaryMagic(b []byte) bool {
	prefixes := [][]byte{
		{0x50, 0x4b, 0x03, 0x04}, // zip
		{0x50, 0x4b, 0x05, 0x06},
		{0x1f, 0x8b},             // gzip
		{0x42, 0x5a, 0x68},       // bzip2
		{0xfd, 0x37, 0x7a, 0x58}, // xz
		{0x37, 0x7a, 0xbc, 0xaf}, // 7z
		{0x52, 0x61, 0x72, 0x21}, // rar
		{0x7f, 0x45, 0x4c, 0x46}, // elf
		{0x4d, 0x5a},             // pe
		{0x25, 0x50, 0x44, 0x46}, // pdf
	}
	for _, p := range prefixes {
		if bytes.HasPrefix(b, p) {
			return true
		}
	}
	return false
}

func sanitizeControl(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n' || r == '\t' || r == '\r':
			b.WriteRune(r)
		case r == 0x200b || r == 0x200c || r == 0x200d || r == 0x202a || r == 0x202b || r == 0x202c || r == 0x202d || r == 0x202e || r == 0x2066 || r == 0x2067 || r == 0x2068 || r == 0x2069 || r == 0xfeff:
			continue
		case unicode.IsControl(r):
			continue
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func parseBase(raw string) *url.URL {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil
	}
	return u
}

type parser struct {
	opts    InputOptions
	lim     Limits
	res     *Result
	base    *url.URL
	seen    map[string]bool
	entries int
}

func (p *parser) addItem(it ParsedItem) error {
	p.entries++
	if p.entries > p.lim.MaxEntries {
		return ErrTooMany
	}
	if it.DedupKey == "" {
		return fmt.Errorf("missing dedup key")
	}
	if p.seen == nil {
		p.seen = map[string]bool{}
	}
	if p.seen[it.DedupKey] {
		p.res.WithinDuplicates++
		return nil
	}
	p.seen[it.DedupKey] = true
	p.res.Items = append(p.res.Items, it)
	return nil
}

func (p *parser) addInvalid(raw, reason, ref string) {
	p.entries++
	if p.entries > p.lim.MaxEntries {
		return
	}
	if len(p.res.Invalid) >= p.lim.MaxEntries {
		return
	}
	p.res.Invalid = append(p.res.Invalid, InvalidItem{
		Value:  sanitizeInvalidSnippet(raw),
		Reason: truncateRunes(reason, 160),
		Source: ref,
	})
}

func (p *parser) finalize() error {
	if p.entries > p.lim.MaxEntries || len(p.res.Items)+len(p.res.Invalid) > p.lim.MaxEntries {
		return ErrTooMany
	}
	return nil
}

func (p *parser) parseLines(content, mode string) error {
	lines := strings.Split(content, "\n")
	for i, line := range lines {
		ref := "line:" + strconv.Itoa(i+1)
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if len(line) > p.lim.MaxLineBytes {
			p.addInvalid(line, "line too long", ref)
			continue
		}
		switch mode {
		case "subdomains":
			it, err := normalizeHostOrIP(line, ref)
			if err != nil {
				p.addInvalid(line, err.Error(), ref)
				continue
			}
			if it.Kind != "subdomain" && it.Kind != "ip" {
				p.addInvalid(line, "not a hostname or IP", ref)
				continue
			}
			if err := p.addItem(it); err != nil {
				return err
			}
		case "urls":
			it, err := p.urlItem(line, "GET", ref)
			if err != nil {
				p.addInvalid(line, err.Error(), ref)
				continue
			}
			if err := p.addItem(it); err != nil {
				return err
			}
		case "params":
			it, err := p.paramsLine(line, ref)
			if err != nil {
				p.addInvalid(line, err.Error(), ref)
				continue
			}
			if err := p.addItem(it); err != nil {
				return err
			}
		default: // text/auto
			it, err := p.textItem(line, ref)
			if err != nil {
				p.addInvalid(line, err.Error(), ref)
				continue
			}
			if err := p.addItem(it); err != nil {
				return err
			}
		}
	}
	return nil
}

func (p *parser) textItem(line, ref string) (ParsedItem, error) {
	line = strings.TrimSpace(strings.Trim(line, "\"'`"))
	fields := strings.Fields(line)
	if len(fields) >= 2 && isHTTPMethod(fields[0]) && (strings.Contains(fields[1], "://") || strings.HasPrefix(fields[1], "/")) {
		return p.urlItem(fields[0]+" "+fields[1], strings.ToUpper(fields[0]), ref)
	}
	if len(fields) != 1 {
		// A whole free-text line is untrusted; only accept an unambiguous URL.
		for _, tok := range fields {
			tok = strings.Trim(tok, "\"'`,;<>()")
			if strings.HasPrefix(tok, "http://") || strings.HasPrefix(tok, "https://") {
				return p.urlItem(tok, "GET", ref)
			}
		}
		return ParsedItem{}, errors.New("unrecognized line")
	}
	line = fields[0]
	lower := strings.ToLower(line)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		return p.urlItem(line, "GET", ref)
	}
	if strings.HasPrefix(line, "/") {
		if p.base == nil {
			return ParsedItem{}, errors.New("relative path requires base_url")
		}
		return p.urlItem(line, "GET", ref)
	}
	it, err := normalizeHostOrIP(line, ref)
	if err != nil {
		return ParsedItem{}, err
	}
	if it.Kind != "subdomain" && it.Kind != "ip" {
		return ParsedItem{}, errors.New("unrecognized target")
	}
	return it, nil
}

func (p *parser) urlItem(raw, method, ref string) (ParsedItem, error) {
	if method == "" {
		method = "GET"
	}
	// Accept "METHOD URL".
	if f := strings.Fields(raw); len(f) == 2 && isHTTPMethod(f[0]) {
		method = strings.ToUpper(f[0])
		raw = f[1]
	}
	raw = strings.TrimSpace(strings.Trim(raw, "\"'`"))
	if strings.HasPrefix(raw, "/") && p.base != nil {
		u := *p.base
		pu, err := url.Parse(raw)
		if err != nil {
			return ParsedItem{}, errors.New("malformed URL")
		}
		u.Path = joinPath(u.Path, pu.Path)
		u.RawQuery = pu.RawQuery
		raw = u.String()
	}
	if strings.HasPrefix(raw, "//") && p.base != nil {
		raw = p.base.Scheme + ":" + raw
	}
	it, err := NormalizeURLAsset(raw, method, ref)
	if err != nil {
		return ParsedItem{}, err
	}
	if it.Metadata == nil {
		it.Metadata = map[string]any{}
	}
	if it.Metadata["credentials_removed"] == true {
		p.res.CredentialRedacted++
	}
	return it, nil
}

func (p *parser) paramsLine(line, ref string) (ParsedItem, error) {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return ParsedItem{}, errors.New("empty")
	}
	method := "GET"
	var rawURL string
	var rest []string
	if isHTTPMethod(fields[0]) && len(fields) >= 2 {
		method = strings.ToUpper(fields[0])
		rawURL = fields[1]
		if len(fields) > 2 {
			rest = fields[2:]
		}
	} else {
		rawURL = fields[0]
		if len(fields) > 1 {
			rest = fields[1:]
		}
	}
	it, err := p.urlItem(method+" "+rawURL, method, ref)
	if err != nil {
		return ParsedItem{}, err
	}
	seen := map[string]bool{}
	for _, n := range it.Params {
		seen[n] = true
	}
	for _, e := range rest {
		for _, name := range strings.FieldsFunc(e, func(r rune) bool { return r == ',' || r == ';' || r == '[' || r == ']' }) {
			if n, ok := sanitizeParamName(name); ok && !seen[n] && len(it.Params) < MaxParams {
				seen[n] = true
				it.Params = append(it.Params, n)
			}
		}
	}
	it.Kind = "endpoint"
	it.Priority = priorityFor("endpoint", len(it.Params))
	it.DedupKey = dedupKey("endpoint", method, it.URL, it.IP, it.Domain)
	if it.Metadata == nil {
		it.Metadata = map[string]any{}
	}
	it.Metadata["source"] = "params"
	it.Metadata["param_count"] = len(it.Params)
	return it, nil
}

var (
	jsURLRe      = regexp.MustCompile(`https?://[^\s"'` + "`" + `<>()\\]+`)
	jsAssignRe   = regexp.MustCompile(`(?i)(?:["']?)(?:url|endpoint|api|path|fetch|axios(?:\.get|\.post)?)(?:["']?)\s*[:=(]\s*["']([^"']{1,512})["']`)
	jsPathRe     = regexp.MustCompile(`["'](/[A-Za-z0-9_\-./~%]{2,255}(?:\?[A-Za-z0-9_\-=&%./~+]*)?)["']`)
	sensitiveKey = regexp.MustCompile(`(?i)(token|secret|passw|passwd|pwd|api[_-]?key|access[_-]?key|auth|session|sid|cookie|jwt|credential|signature|^sig$|^key$|^code$)`)
	emailLike    = regexp.MustCompile(`(?i)\b[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}\b`)
	paramNameRe  = regexp.MustCompile(`^[A-Za-z0-9_.\[\]\-]{1,64}$`)
	// PII patterns applied only to URL query values / path segments (never hostnames).
	// Anchored to whole values/segments to avoid corrupting numeric IDs with partial
	// suffix matches; query keys with PII names are redacted entirely regardless.
	piiKeyRe  = regexp.MustCompile(`(?i)(cpf|cnpj|card|credit|debit|phone|telefone|tel|mobile|celular|email|e-mail|ssn|passport)`)
	cpfLike   = regexp.MustCompile(`^\s*\d{3}\.\d{3}\.\d{3}-\d{2}\s*$`)
	cardLike  = regexp.MustCompile(`^\s*(?:\d[ -]?){14,18}\d\s*$`)
	phoneLike = regexp.MustCompile(`^\s*(?:\+?55\s?)?(?:\(?[1-9]{2}\)?\s?)?(?:9?\d{4}[-\s]\d{4}|9\d{8}|[2-5]\d{7})\s*$`)
	// Redacts key=value secrets in free-form invalid snippets (e.g. malformed query lines).
	snippetSecretKV = regexp.MustCompile(`(?i)(token|secret|passw(?:or)?d|pwd|api[_-]?key|access[_-]?key|auth|session|sig|signature)=([^&\s;]+)`)
)

func sanitizeInvalidSnippet(raw string) string {
	s := strings.TrimSpace(sanitizeControl(raw))
	s = snippetSecretKV.ReplaceAllString(s, "$1=[REDACTED]")
	if cleaned, changed := redactPIIValue(s); changed {
		s = cleaned
	}
	return truncateRunes(s, 240)
}

func (p *parser) parseJS(content string) error {
	matches := 0
	addURL := func(raw, ref string) error {
		raw = strings.TrimRight(strings.TrimSpace(raw), ".,;:!?)")
		raw = strings.ReplaceAll(raw, `\/`, "/")
		if raw == "" {
			return nil
		}
		if strings.HasPrefix(raw, "/") {
			if p.base == nil {
				return nil
			}
			it, err := p.urlItem(raw, "GET", ref)
			if err != nil {
				return nil
			}
			it.Metadata["source"] = "js"
			matches++
			return p.addItem(it)
		}
		if !strings.HasPrefix(raw, "http://") && !strings.HasPrefix(raw, "https://") {
			return nil
		}
		it, err := p.urlItem(raw, "GET", ref)
		if err != nil {
			return nil
		}
		it.Metadata["source"] = "js"
		matches++
		return p.addItem(it)
	}
	for i, loc := range jsURLRe.FindAllStringIndex(content, p.lim.MaxEntries+1) {
		if err := addURL(content[loc[0]:loc[1]], "js:url:"+strconv.Itoa(i+1)); err != nil {
			return err
		}
	}
	for i, m := range jsAssignRe.FindAllStringSubmatch(content, p.lim.MaxEntries+1) {
		if len(m) > 1 {
			if err := addURL(m[1], "js:assign:"+strconv.Itoa(i+1)); err != nil {
				return err
			}
		}
	}
	if p.base != nil {
		for i, m := range jsPathRe.FindAllStringSubmatch(content, p.lim.MaxEntries+1) {
			if len(m) > 1 {
				if err := addURL(m[1], "js:path:"+strconv.Itoa(i+1)); err != nil {
					return err
				}
			}
		}
	}
	if matches == 0 && len(p.res.Items) == 0 {
		p.addInvalid("js", "no URLs or paths found in JavaScript", "")
	}
	return nil
}

func (p *parser) parseOpenAPI(content string) error {
	var doc map[string]any
	if err := json.Unmarshal([]byte(content), &doc); err != nil {
		if yerr := yaml.Unmarshal([]byte(content), &doc); yerr != nil || doc == nil {
			return fmt.Errorf("invalid OpenAPI document: %v", err)
		}
	}
	servers, _ := doc["servers"].([]any)
	if len(servers) == 0 {
		servers = []any{map[string]any{"url": p.opts.BaseURL}}
	}
	var base *url.URL
	for _, sv := range servers {
		sm, _ := sv.(map[string]any)
		raw, _ := sm["url"].(string)
		raw = strings.TrimSpace(raw)
		if raw == "" && p.base != nil {
			base = p.base
			break
		}
		if strings.HasPrefix(raw, "/") && p.base != nil {
			raw = strings.TrimRight(p.base.String(), "/") + raw
		}
		if u, err := url.Parse(raw); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" {
			base = u
			break
		}
	}
	paths, _ := doc["paths"].(map[string]any)
	if len(paths) == 0 {
		return errors.New("invalid OpenAPI document: no paths")
	}
	count := 0
	keys := make([]string, 0, len(paths))
	for k := range paths {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, rawPath := range keys {
		pi, _ := paths[rawPath].(map[string]any)
		if pi == nil {
			continue
		}
		if base == nil {
			return errors.New("openapi requires an absolute server URL or base_url")
		}
		pathParams := extractOpenAPIParams(pi["parameters"])
		for _, method := range []string{"get", "post", "put", "patch", "delete", "head", "options"} {
			op, ok := pi[method].(map[string]any)
			if !ok {
				continue
			}
			count++
			if count > p.lim.MaxEntries {
				return ErrTooMany
			}
			u := *base
			u.Path = joinPath(base.Path, rawPath)
			u.RawQuery = ""
			params := append([]string{}, pathParams...)
			params = append(params, extractOpenAPIParams(op["parameters"])...)
			params = append(params, extractOpenAPIBodyParams(op["requestBody"])...)
			params = mergeParams(params)
			it, err := NormalizeURLAsset(u.String(), strings.ToUpper(method), "openapi:"+rawPath)
			if err != nil {
				p.addInvalid(rawPath, err.Error(), "openapi")
				continue
			}
			it.Kind = "endpoint"
			it.Params = mergeParams(append(it.Params, params...))
			it.Priority = priorityFor("endpoint", len(it.Params))
			it.DedupKey = dedupKey("endpoint", it.Method, it.URL, "", "")
			if it.Metadata == nil {
				it.Metadata = map[string]any{}
			}
			it.Metadata["source"] = "openapi"
			if opID, _ := op["operationId"].(string); opID != "" {
				it.Metadata["operation_id"] = truncateRunes(sanitizeControl(opID), 120)
			}
			if err := p.addItem(it); err != nil {
				return err
			}
		}
	}
	if count == 0 {
		return errors.New("invalid OpenAPI document: no operations")
	}
	return nil
}

func extractOpenAPIParams(raw any) []string {
	var out []string
	list, _ := raw.([]any)
	for _, item := range list {
		m, _ := item.(map[string]any)
		if m == nil {
			continue
		}
		loc, _ := m["in"].(string)
		if loc != "path" && loc != "query" {
			continue
		}
		name, _ := m["name"].(string)
		if n, ok := sanitizeParamName(name); ok {
			out = append(out, n)
		}
	}
	return out
}

func extractOpenAPIBodyParams(raw any) []string {
	m, _ := raw.(map[string]any)
	if m == nil {
		return nil
	}
	content, _ := m["content"].(map[string]any)
	var out []string
	for _, ct := range []string{"application/json", "application/x-www-form-urlencoded", "multipart/form-data"} {
		mt, _ := content[ct].(map[string]any)
		if mt == nil {
			continue
		}
		schema, _ := mt["schema"].(map[string]any)
		if props, ok := schema["properties"].(map[string]any); ok {
			for k := range props {
				if n, ok := sanitizeParamName(k); ok {
					out = append(out, n)
				}
			}
		}
	}
	return out
}

var gqlFieldRe = regexp.MustCompile(`(?m)^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:\([^)]*\))?\s*:`)

func (p *parser) parseGraphQL(content string) error {
	endpoint := strings.TrimSpace(p.opts.Endpoint)
	if endpoint == "" {
		endpoint = strings.TrimSpace(p.opts.BaseURL)
	}
	var operations []string
	trimmed := strings.TrimSpace(content)
	var obj map[string]any
	if strings.HasPrefix(trimmed, "{") && json.Unmarshal([]byte(trimmed), &obj) == nil {
		if u, _ := obj["url"].(string); u != "" {
			endpoint = u
		}
		if u, _ := obj["endpoint"].(string); u != "" {
			endpoint = u
		}
		if ops, ok := obj["operations"].([]any); ok {
			for _, o := range ops {
				if s, ok := o.(string); ok {
					if n, ok := sanitizeParamName(s); ok {
						operations = append(operations, n)
					}
				}
			}
		}
		if sdl, _ := obj["sdl"].(string); sdl != "" {
			operations = append(operations, extractGraphQLFields(sdl)...)
		}
	} else {
		operations = extractGraphQLFields(trimmed)
	}
	if endpoint == "" {
		// Line format: first whitespace token is endpoint, remainder optional fields.
		lines := strings.Split(trimmed, "\n")
		if len(lines) > 0 {
			fields := strings.Fields(strings.TrimSpace(lines[0]))
			if len(fields) > 0 && (strings.HasPrefix(fields[0], "http://") || strings.HasPrefix(fields[0], "https://")) {
				endpoint = fields[0]
			}
		}
	}
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return errors.New("graphql requires an endpoint (endpoint field or JSON url)")
	}
	operations = mergeParams(operations)
	if len(operations) == 0 {
		operations = []string{"query"}
	}
	if len(operations) > 200 {
		operations = operations[:200]
	}
	it, err := NormalizeURLAsset(endpoint, "POST", "graphql")
	if err != nil {
		return fmt.Errorf("invalid graphql endpoint: %w", err)
	}
	it.Kind = "endpoint"
	it.Params = mergeParams(append(it.Params, operations...))
	it.Priority = priorityFor("endpoint", len(it.Params))
	it.DedupKey = dedupKey("endpoint", it.Method, it.URL, "", "")
	if it.Metadata == nil {
		it.Metadata = map[string]any{}
	}
	it.Metadata["source"] = "graphql"
	it.Metadata["operation_count"] = len(operations)
	if err := p.addItem(it); err != nil {
		return err
	}
	if len(p.res.Items) > p.lim.MaxEntries {
		return ErrTooMany
	}
	return nil
}

func extractGraphQLFields(sdl string) []string {
	var out []string
	blocks := regexp.MustCompile(`(?s)type\s+(?:Query|Mutation)\s*\{(.*?)\}`).FindAllStringSubmatch(sdl, 10)
	for _, b := range blocks {
		if len(b) < 2 {
			continue
		}
		for _, m := range gqlFieldRe.FindAllStringSubmatch(b[1], 200) {
			if len(m) > 1 {
				if n, ok := sanitizeParamName(m[1]); ok {
					out = append(out, n)
				}
			}
		}
	}
	return out
}

func mergeParams(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		n, ok := sanitizeParamName(s)
		if !ok || seen[n] {
			continue
		}
		if len(out) >= MaxParams {
			break
		}
		seen[n] = true
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func sanitizeParamName(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "$") {
		s = strings.TrimPrefix(s, "$")
	}
	if !paramNameRe.MatchString(s) {
		return "", false
	}
	return s, true
}

func isHTTPMethod(s string) bool {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE":
		return true
	}
	return false
}

// AssetInput is a structured asset supplied by a wrapper/toolchain ingest.
type AssetInput struct {
	Type          string   `json:"type"`
	Domain        string   `json:"domain,omitempty"`
	URL           string   `json:"url,omitempty"`
	Method        string   `json:"method,omitempty"`
	IP            string   `json:"ip,omitempty"`
	Params        []string `json:"params,omitempty"`
	StatusCode    *int     `json:"status_code,omitempty"`
	ContentLength *int64   `json:"content_length,omitempty"`
	PageTitle     string   `json:"page_title,omitempty"`
	Technologies  []string `json:"technologies,omitempty"`
	RecordType    string   `json:"record_type,omitempty"`
	RecordValue   []string `json:"record_value,omitempty"`
}

// NormalizeAsset validates a structured asset from a wrapper into the same
// canonical item representation used by recon imports.
func NormalizeAsset(in AssetInput) (ParsedItem, error) {
	typ := strings.ToLower(strings.TrimSpace(in.Type))
	switch typ {
	case "subdomain", "root_domain":
		it, err := normalizeHostOrIP(strings.TrimSpace(in.Domain), "tool")
		if err != nil {
			return ParsedItem{}, err
		}
		if it.Kind == "ip" {
			return ParsedItem{}, errors.New("domain expected")
		}
		if it.Metadata == nil {
			it.Metadata = map[string]any{}
		}
		if rt := strings.TrimSpace(in.RecordType); rt != "" {
			it.Metadata["record_type"] = truncateRunes(sanitizeControl(rt), 16)
		}
		if len(in.RecordValue) > 0 {
			vals := make([]string, 0, len(in.RecordValue))
			for _, v := range in.RecordValue {
				if len(vals) >= 20 {
					break
				}
				vals = append(vals, truncateRunes(sanitizeControl(strings.TrimSpace(v)), 128))
			}
			it.Metadata["record_value"] = vals
		}
		return it, nil
	case "ip":
		ip := net.ParseIP(strings.TrimSpace(in.IP))
		if ip == nil {
			return ParsedItem{}, errors.New("invalid IP")
		}
		return ipItem(ip, "tool"), nil
	case "service", "endpoint":
		method := strings.ToUpper(strings.TrimSpace(in.Method))
		if method == "" {
			method = "GET"
		}
		if !isHTTPMethod(method) {
			return ParsedItem{}, errors.New("invalid method")
		}
		it, err := NormalizeURLAsset(strings.TrimSpace(in.URL), method, "tool")
		if err != nil {
			return ParsedItem{}, err
		}
		if typ == "endpoint" || len(in.Params) > 0 {
			it.Kind = "endpoint"
		}
		if len(in.Params) > 0 {
			params := append([]string{}, it.Params...)
			params = append(params, in.Params...)
			it.Params = mergeParams(params)
		}
		it.Priority = priorityFor(it.Kind, len(it.Params))
		it.DedupKey = dedupKey(it.Kind, it.Method, it.URL, it.IP, it.Domain)
		if it.Metadata == nil {
			it.Metadata = map[string]any{}
		}
		if in.StatusCode != nil && *in.StatusCode > 0 && *in.StatusCode < 1000 {
			it.Metadata["status_code"] = *in.StatusCode
		}
		if in.ContentLength != nil && *in.ContentLength >= 0 {
			it.Metadata["content_length"] = *in.ContentLength
		}
		if title := strings.TrimSpace(in.PageTitle); title != "" {
			it.Metadata["page_title"] = truncateRunes(sanitizeControl(title), 200)
		}
		if len(in.Technologies) > 0 {
			techs := make([]string, 0, 12)
			for _, tech := range in.Technologies {
				if len(techs) >= 12 {
					break
				}
				if t := truncateRunes(sanitizeControl(strings.TrimSpace(tech)), 60); t != "" {
					techs = append(techs, t)
				}
			}
			it.Metadata["technologies"] = techs
		}
		return it, nil
	default:
		return ParsedItem{}, fmt.Errorf("unsupported asset type %q", typ)
	}
}

func normalizeHostOrIP(raw, ref string) (ParsedItem, error) {
	raw = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if raw == "" {
		return ParsedItem{}, errors.New("empty host")
	}
	// Accept host:port by stripping a numeric port.
	if h, p, err := net.SplitHostPort(raw); err == nil {
		if n, e := strconv.Atoi(p); e == nil && n > 0 && n < 65536 {
			raw = h
		}
	}
	raw = strings.Trim(raw, "[]")
	if ip := net.ParseIP(raw); ip != nil {
		return ipItem(ip, ref), nil
	}
	host, err := normalizeHostname(raw)
	if err != nil {
		return ParsedItem{}, err
	}
	return ParsedItem{
		Kind:      "subdomain",
		Domain:    host,
		Value:     host,
		DedupKey:  dedupKey("subdomain", "", "https://"+host, "", host),
		Priority:  priorityFor("subdomain", 0),
		SourceRef: ref,
	}, nil
}

func ipItem(ip net.IP, ref string) ParsedItem {
	isV4 := ip.To4() != nil
	canon := ip.String()
	key := "ipv6|" + canon
	if isV4 {
		key = "ipv4|" + canon
	}
	return ParsedItem{
		Kind:      "ip",
		IP:        canon,
		Value:     canon,
		DedupKey:  dedupKey("ip", "", key, canon, ""),
		Priority:  priorityFor("ip", 0),
		SourceRef: ref,
	}
}

func normalizeHostname(raw string) (string, error) {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if raw == "" || strings.Contains(raw, "*") || strings.ContainsAny(raw, " /\\@?#") {
		return "", errors.New("invalid hostname")
	}
	ascii, err := idna.Lookup.ToASCII(raw)
	if err != nil {
		return "", errors.New("invalid hostname")
	}
	ascii = strings.TrimSuffix(strings.ToLower(ascii), ".")
	if ascii == "" || len(ascii) > 253 || !strings.Contains(ascii, ".") {
		return "", errors.New("invalid hostname")
	}
	for _, label := range strings.Split(ascii, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("invalid hostname")
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') && r != '-' {
				return "", errors.New("invalid hostname")
			}
		}
	}
	return ascii, nil
}

// NormalizeURLAsset validates/normalizes an HTTP(S) URL into a service or
// endpoint item. Credentials are always stripped; sensitive query values are
// redacted before the URL is ever persisted.
func NormalizeURLAsset(raw, method, ref string) (ParsedItem, error) {
	raw = strings.TrimSpace(strings.Trim(raw, "\"'`"))
	if raw == "" || len(raw) > MaxURLLength {
		return ParsedItem{}, errors.New("URL empty or too long")
	}
	if strings.ContainsAny(raw, "\r\n\t ") {
		return ParsedItem{}, errors.New("URL contains whitespace")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ParsedItem{}, errors.New("malformed URL")
	}
	for _, part := range []string{u.Path, u.RawPath, u.RawQuery, u.Fragment, u.Host} {
		for _, r := range part {
			if r < 0x20 || r == 0x7f || r == 0x200b || r == 0x200c || r == 0x200d || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
				return ParsedItem{}, errors.New("URL contains control characters")
			}
		}
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if u.Scheme != "http" && u.Scheme != "https" {
		return ParsedItem{}, errors.New("only http/https URLs are accepted")
	}
	hostRaw := u.Hostname()
	if hostRaw == "" {
		return ParsedItem{}, errors.New("URL has no host")
	}
	credRemoved := false
	if u.User != nil {
		u.User = nil
		credRemoved = true
	}
	var ipStr, host string
	if ip := net.ParseIP(hostRaw); ip != nil {
		ipStr = ip.String()
		if strings.Contains(ipStr, ":") {
			host = "[" + ipStr + "]"
		} else {
			host = ipStr
		}
	} else {
		h, err := normalizeHostname(hostRaw)
		if err != nil {
			return ParsedItem{}, err
		}
		host = h
	}
	port := u.Port()
	if (u.Scheme == "http" && port == "80") || (u.Scheme == "https" && port == "443") {
		port = ""
	}
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n <= 0 || n > 65535 {
			return ParsedItem{}, errors.New("invalid URL port")
		}
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		method = "GET"
	}
	if !isHTTPMethod(method) {
		return ParsedItem{}, errors.New("invalid HTTP method")
	}

	params := []string{}
	redacted := false
	query, qerr := url.ParseQuery(u.RawQuery)
	if qerr != nil {
		return ParsedItem{}, errors.New("malformed query string")
	}
	out := url.Values{}
	if len(query) > 0 {
		keys := make([]string, 0, len(query))
		for k := range query {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if n, ok := sanitizeParamName(k); ok && len(params) < MaxParams {
				params = append(params, n)
			}
			vals := append([]string(nil), query[k]...)
			cleanVals := make([]string, 0, len(vals))
			for _, v := range vals {
				cv := v
				if sensitiveKey.MatchString(k) || piiKeyRe.MatchString(k) || looksSecretValue(cv) {
					cv = "[REDACTED]"
					redacted = true
				} else if r, changed := redactPIIValue(cv); changed {
					cv = r
					redacted = true
				}
				cleanVals = append(cleanVals, cv)
			}
			// Canonical repeated-value ordering so ?a=1&a=2 and ?a=2&a=1 dedup.
			sort.Strings(cleanVals)
			for _, v := range cleanVals {
				out.Add(k, v)
			}
		}
	}
	// Always rebuild: malformed/empty queries never fall back to raw values.
	u.RawQuery = out.Encode()
	u.Fragment = ""
	pipePath, pathRedacted := redactURLPath(u.Path)
	if pathRedacted {
		redacted = true
	}
	u.Path = pipePath
	path := u.EscapedPath()
	if path == "/" {
		path = ""
	}
	// Rebuild deterministically (lowercase host, optional port, encoded query).
	canon := u.Scheme + "://" + strings.ToLower(host)
	if port != "" {
		canon += ":" + port
	}
	canon += path
	if u.RawQuery != "" {
		canon += "?" + u.RawQuery
	}
	isRoot := path == "" && u.RawQuery == ""
	kind := "service"
	if !isRoot {
		kind = "endpoint"
	}
	if method != "GET" {
		kind = "endpoint"
	}
	sort.Strings(params)
	params = mergeParams(params)
	it := ParsedItem{
		Kind:      kind,
		Method:    method,
		Value:     canon,
		URL:       canon,
		IP:        ipStr,
		Domain:    host,
		Params:    params,
		Priority:  priorityFor(kind, len(params)),
		DedupKey:  dedupKey(kind, method, canon, ipStr, host),
		SourceRef: ref,
	}
	if ipStr != "" {
		it.Domain = ""
	}
	if redacted || credRemoved {
		it.Metadata = map[string]any{}
		if credRemoved {
			it.Metadata["credentials_removed"] = true
		}
		if redacted {
			it.Metadata["query_redacted"] = true
		}
	}
	return it, nil
}

// redactPIIValue redacts email/CPF/card/phone values only when they match the
// whole value/segment (anchored). This preserves ordinary numeric IDs and URL
// structure instead of replacing suffixes. Query keys with PII names are
// redacted wholesale by the caller.
func redactPIIValue(s string) (string, bool) {
	orig := s
	if emailLike.MatchString(s) {
		s = emailLike.ReplaceAllString(s, "[REDACTED_EMAIL]")
		return s, s != orig
	}
	t := strings.TrimSpace(s)
	if strings.ContainsAny(t, ".-") && cpfLike.MatchString(s) {
		return "[REDACTED_CPF]", true
	}
	if strings.ContainsAny(t, " -") && cardLike.MatchString(s) {
		return "[REDACTED_CARD]", true
	}
	if strings.ContainsAny(t, " -+()") && phoneLike.MatchString(s) {
		return "[REDACTED_PHONE]", true
	}
	return s, false
}

var sensitivePathWords = map[string]bool{
	"token": true, "tokens": true, "invite": true, "invites": true, "key": true, "keys": true,
	"api_key": true, "apikey": true, "api-key": true, "secret": true, "secrets": true,
	"password": true, "passwd": true, "pwd": true, "reset": true, "session": true,
	"sessions": true, "auth": true, "authorization": true, "signature": true, "sig": true,
	"code": true, "jwt": true, "credential": true, "credentials": true, "activate": true,
	"activation": true, "verify": true, "verification": true, "unsubscribe": true,
	"cpf": true, "cnpj": true, "phone": true, "telefone": true, "mobile": true, "celular": true, "email": true,
}

// redactURLPath redacts PII and secret-like tokens in decoded path segments
// (e.g. /users/alice@example.com, /invite/<token>, /api/key/<key>) while
// preserving the URL structure. Hostnames are never passed through this.
func redactURLPath(decodedPath string) (string, bool) {
	if decodedPath == "" || decodedPath == "/" {
		return decodedPath, false
	}
	changed := false
	parts := strings.Split(decodedPath, "/")
	redactNext := false
	for i := 1; i < len(parts); i++ {
		seg := parts[i]
		if seg == "" {
			continue
		}
		lower := strings.ToLower(seg)
		if redactNext {
			if sensitivePathWords[lower] {
				continue // keep the pending redaction across sensitive word chains
			}
			parts[i] = "[REDACTED]"
			changed = true
			redactNext = false
			continue
		}
		if sensitivePathWords[lower] {
			redactNext = true
			continue
		}
		// key=<value> or token:value inside a single segment.
		if idx := strings.IndexAny(lower, "=:"); idx > 0 && sensitivePathWords[lower[:idx]] {
			parts[i] = seg[:idx+1] + "[REDACTED]"
			changed = true
			continue
		}
		if looksSecretValue(seg) {
			parts[i] = "[REDACTED]"
			changed = true
			continue
		}
		if cleaned, ok := redactPIIValue(seg); ok {
			parts[i] = cleaned
			changed = true
		}
	}
	return strings.Join(parts, "/"), changed
}

func looksSecretValue(v string) bool {
	if v == "" {
		return false
	}
	l := strings.ToLower(v)
	if strings.HasPrefix(l, "bearer ") || strings.HasPrefix(l, "basic ") {
		return true
	}
	if strings.Count(v, ".") == 2 && len(v) > 40 {
		return true // JWT-like
	}
	if len(v) > 120 {
		return true
	}
	if len(v) >= 24 {
		letters, digits := 0, 0
		for _, r := range v {
			switch {
			case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
				letters++
			case r >= '0' && r <= '9':
				digits++
			}
		}
		if letters >= 12 && digits >= 8 {
			return true
		}
	}
	return false
}

func priorityFor(kind string, paramCount int) int {
	switch kind {
	case "endpoint":
		if paramCount > 0 {
			return 90
		}
		return 70
	case "service":
		return 60
	case "ip":
		return 50
	case "subdomain":
		return 40
	default:
		return 30
	}
}

func dedupKey(kind, method, canonical, ip, domain string) string {
	h := sha256.Sum256([]byte(kind + "|" + strings.ToUpper(method) + "|" + canonical + "|" + ip + "|" + domain))
	return hex.EncodeToString(h[:])
}

// TargetHost returns the scope-check target (hostname or IP) and path for an
// item. Used by the server-side scope classifier.
func (it ParsedItem) TargetHost() string {
	if it.Domain != "" {
		return it.Domain
	}
	if it.IP != "" {
		return it.IP
	}
	if it.URL != "" {
		if u, err := url.Parse(it.URL); err == nil {
			return u.Hostname()
		}
	}
	return ""
}

// TargetPathURL returns the path and full URL for policy exclusions.
func (it ParsedItem) TargetPathURL() (string, string) {
	if it.URL == "" {
		return "", ""
	}
	u, err := url.Parse(it.URL)
	if err != nil {
		return "", it.URL
	}
	return u.Path, it.URL
}

// Capacity returns the normalized limit for entries.
func Capacity(l Limits) int { return l.normalized().MaxEntries }

func truncateRunes(s string, n int) string {
	if n <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

func joinPath(base, p string) string {
	base = strings.TrimRight(base, "/")
	if p == "" {
		if base == "" {
			return "/"
		}
		return base
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	res := base + p
	for strings.Contains(res, "//") {
		res = strings.ReplaceAll(res, "//", "/")
	}
	return res
}
