package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

// RedactionResult carries the redacted text and a coarse count/category list
// used only for the human preview summary (never the raw sensitive values).
type RedactionResult struct {
	Text   string
	Count  int
	Labels []string
}

var sensitiveHeaderNames = map[string]bool{
	"authorization":       true,
	"proxy-authorization": true,
	"cookie":              true,
	"set-cookie":          true,
	"x-api-key":           true,
	"api-key":             true,
	"x-auth-token":        true,
	"x-csrf-token":        true,
	"x-xsrf-token":        true,
	"x-session-id":        true,
	"x-access-token":      true,
	"x-refresh-token":     true,
	"www-authenticate":    true,
	"proxy-authenticate":  true,
}

// sensitiveHeaderName covers known auth/cookie headers plus heuristic
// name patterns (e.g. X-Custom-Auth, Authentication) fail-closed.
func sensitiveHeaderName(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	if sensitiveHeaderNames[name] {
		return true
	}
	for _, token := range []string{"auth", "token", "cookie", "secret", "session", "credential", "csrf", "passw", "api-key", "apikey", "private-key", "access-key", "signature"} {
		if strings.Contains(name, token) {
			return true
		}
	}
	return name == "key" || strings.HasSuffix(name, "-key") || strings.HasSuffix(name, "_key")
}

func sensitiveQueryKey(key string) bool {
	lk := strings.ToLower(strings.TrimSpace(key))
	for _, token := range []string{"token", "secret", "pass", "pwd", "auth", "session", "cookie", "csrf", "credential", "cred", "private", "otp", "signature", "sig"} {
		if strings.Contains(lk, token) {
			return true
		}
	}
	return lk == "key" || strings.HasSuffix(lk, "_key") || strings.HasSuffix(lk, "-key") || strings.HasPrefix(lk, "key_") || strings.HasPrefix(lk, "key-")
}

func addLabel(labels []string, label string) []string {
	for _, l := range labels {
		if l == label {
			return labels
		}
	}
	return append(labels, label)
}

func countRedactedMarkers(before, after string) int {
	// Count the redaction placeholders introduced by db sanitizers, plus
	// whole-header replacements. This is intentionally approximate and only
	// shown as a summary count to the reviewer.
	n := 0
	for _, marker := range []string{
		"[REDACTED_HEADER]", "[REDACTED]", "[REDACTED_PRIVATE_KEY]", "[REDACTED_USERINFO]",
		"[REDACTED_JWT]", "[REDACTED_AUTH]", "[REDACTED_SECRET]", "[REDACTED_AWS_KEY]",
		"[REDACTED_GITHUB_TOKEN]", "[REDACTED_SLACK_TOKEN]", "[REDACTED_API_KEY]",
		"[REDACTED_TOKEN]", "[REDACTED_EMAIL]", "[REDACTED_CPF]", "[REDACTED_CARD]",
		"[REDACTED_PHONE]", "[REDACTED_SECRET]", "[REDACTED_API_KEY]",
	} {
		n += strings.Count(after, marker) - strings.Count(before, marker)
	}
	if n < 0 {
		// The sanitizer may collapse/rewrite existing markers; fall back to the
		// count of markers present in the redacted output.
		n = 0
		for _, marker := range []string{"[REDACTED"} {
			n += strings.Count(after, marker)
		}
	}
	return n
}

// RedactHTTPHead removes secret-bearing headers entirely (value replaced with
// [REDACTED]) and applies PII/secret pattern redaction to the remaining lines.
// The original header value is never returned.
func RedactHTTPHead(head string, maxBytes int) RedactionResult {
	out := &RedactionResult{}
	if strings.TrimSpace(head) == "" {
		return *out
	}
	lines := strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n")
	var b strings.Builder
	labels := []string{}
	count := 0
	prevSensitive := false
	for i, line := range lines {
		if i == 0 {
			// Request/status line: redact any URL userinfo / secret-looking query
			// values inside the request target as well.
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				fields[1] = RedactURL(fields[1])
				line = strings.Join(fields, " ")
			}
			res := redactText(line, 4096)
			b.WriteString(res.Text)
			b.WriteByte('\n')
			count += res.Count
			labels = append(labels, res.Labels...)
			continue
		}
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			// Folded header continuation: inherit the sensitive status of the
			// previous header so credentials split across lines never leak.
			if prevSensitive {
				b.WriteString(" [REDACTED]\n")
				count++
				labels = addLabel(labels, "header:folded")
				continue
			}
		} else if colon := strings.IndexByte(line, ':'); colon > 0 {
			name := strings.ToLower(strings.TrimSpace(line[:colon]))
			if sensitiveHeaderName(name) {
				b.WriteString(strings.TrimSpace(line[:colon]) + ": [REDACTED]\n")
				count++
				labels = addLabel(labels, "header:"+name)
				prevSensitive = true
				continue
			}
			prevSensitive = false
		} else if strings.TrimSpace(line) != "" {
			prevSensitive = false
		}
		res := redactText(line, 4096)
		b.WriteString(res.Text)
		b.WriteByte('\n')
		count += res.Count
		labels = append(labels, res.Labels...)
	}
	text := strings.TrimRight(b.String(), "\n")
	if maxBytes > 0 && len(text) > maxBytes {
		text = strings.ToValidUTF8(text[:maxBytes], "") + "\n[TRUNCATED]"
		count++
		labels = addLabel(labels, "truncated")
	}
	out.Text = text
	out.Count = count
	out.Labels = labels
	return *out
}

// redactText applies the shared secret + PII redaction (never returns raw
// sensitive values) and counts the redaction markers.
func redactText(s string, maxRunes int) RedactionResult {
	if maxRunes <= 0 {
		maxRunes = 4096
	}
	before := s
	text := db.SanitizeVerificationMultiline(s, maxRunes)
	count := countRedactedMarkers(before, text)
	var labels []string
	for _, marker := range []string{
		"[REDACTED_EMAIL]", "[REDACTED_CPF]", "[REDACTED_CARD]", "[REDACTED_PHONE]",
		"[REDACTED_JWT]", "[REDACTED_AUTH]", "[REDACTED_HEADER]", "[REDACTED_SECRET]",
		"[REDACTED_TOKEN]", "[REDACTED_API_KEY]", "[REDACTED_PRIVATE_KEY]", "[REDACTED_USERINFO]",
		"[REDACTED_AWS_KEY]", "[REDACTED_GITHUB_TOKEN]", "[REDACTED_SLACK_TOKEN]",
	} {
		if strings.Contains(text, marker) {
			labels = addLabel(labels, strings.Trim(marker, "[]"))
		}
	}
	if count == 0 && len(labels) > 0 {
		count = len(labels)
	}
	return RedactionResult{Text: text, Count: count, Labels: labels}
}

// RedactText exposes redaction for report/evidence text fields.
func RedactText(s string, maxRunes int) string {
	return redactText(s, maxRunes).Text
}

// RedactTextDetailed returns text + count/labels.
func RedactTextDetailed(s string, maxRunes int) RedactionResult {
	return redactText(s, maxRunes)
}

// RedactURL removes userinfo and secret-looking query values from a URL while
// preserving a usable (redacted) pointer for reports.
func RedactURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return redactText(raw, 2000).Text
	}
	if u.User != nil {
		u.User = url.User("[REDACTED]")
	}
	q := u.Query()
	changed := false
	for key := range q {
		if sensitiveQueryKey(key) {
			q.Set(key, "[REDACTED]")
			changed = true
		}
	}
	if changed {
		u.RawQuery = q.Encode()
	}
	return redactText(u.String(), 2000).Text
}

// isBinaryBody reports whether a captured body should be treated as opaque
// binary (and therefore omitted from the redacted text bundle, keeping only
// hashes/length metadata).
func isBinaryBody(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	if !utf8.Valid(b) {
		return true
	}
	// NUL byte or a high ratio of non-text control bytes marks binary data.
	nul := false
	ctrl := 0
	for _, c := range b {
		if c == 0 {
			nul = true
			break
		}
		if c < 0x09 || (c > 0x0d && c < 0x20) || c == 0x7f {
			ctrl++
		}
	}
	if nul {
		return true
	}
	return ctrl > len(b)/20 && ctrl > 8
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// shellQuote quotes a single shell argument safely.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

// headerLines extracts header name/value pairs from a redacted HTTP head,
// skipping the request/status line and transport-managed headers.
func headerLines(head string) [][2]string {
	lines := strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n")
	var out [][2]string
	for i, line := range lines {
		if i == 0 {
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		name := strings.TrimSpace(line[:colon])
		val := strings.TrimSpace(line[colon+1:])
		ln := strings.ToLower(name)
		switch ln {
		case "host", "content-length", "transfer-encoding", "connection", "accept-encoding":
			continue
		}
		if sensitiveHeaderName(ln) {
			// Never emit cookies/auth even redacted: callers see only a note in
			// the manifest redaction summary.
			continue
		}
		out = append(out, [2]string{name, val})
	}
	return out
}

// CurlCommand builds a reproducible curl command from redacted request data.
// Secrets are already removed; sensitive headers are omitted; large bodies are
// referenced via the request.body file instead of inlined.
func CurlCommand(method, rawURL, reqHead string, reqBodyText []byte, bodyFileRef bool) string {
	urlSafe := RedactURL(rawURL)
	headRes := RedactHTTPHead(reqHead, 1<<20)
	method = strings.TrimSpace(strings.ToUpper(method))
	if method == "" {
		if parts := strings.Fields(strings.Split(strings.ReplaceAll(reqHead, "\r\n", "\n"), "\n")[0]); len(parts) > 0 {
			method = strings.ToUpper(parts[0])
		}
	}
	if method == "" {
		method = "GET"
	}
	var b strings.Builder
	b.WriteString("curl -i -sS")
	b.WriteString(" -X ")
	b.WriteString(shellQuote(method))
	b.WriteString(" ")
	b.WriteString(shellQuote(urlSafe))
	for _, h := range headerLines(headRes.Text) {
		b.WriteString(" \\\n  -H ")
		b.WriteString(shellQuote(h[0] + ": " + h[1]))
	}
	if len(reqBodyText) > 0 {
		redactedBody := redactText(string(reqBodyText), 65536).Text
		if bodyFileRef || len(redactedBody) > 4096 {
			b.WriteString(" \\\n  --data-binary @request.body")
		} else {
			b.WriteString(" \\\n  --data-raw ")
			b.WriteString(shellQuote(redactedBody))
		}
	}
	return b.String()
}

// sanitizeFilename returns a safe attachment filename or "" if unsafe.
func sanitizeFilename(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 120 {
		return ""
	}
	base := raw
	if strings.ContainsAny(base, "/\\") || strings.Contains(base, "..") {
		return ""
	}
	for _, r := range base {
		if r < 0x20 || r == 0x7f {
			return ""
		}
	}
	if base == "." {
		return ""
	}
	return base
}

func jsonBytes(v any) []byte {
	raw, _ := json.MarshalIndent(v, "", "  ")
	return append(raw, '\n')
}
