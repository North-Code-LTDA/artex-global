package server

import (
	"strings"
	"unicode"

	"github.com/Autumn-27/artex/db"
)

// stripUntrustedFormat removes control/format (bidi, zero-width) characters and
// neutralizes markup that could break out of data framing or HTML/text views.
func stripUntrustedFormat(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n' || r == '\t':
			b.WriteRune(r)
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r):
			continue
		case r == '\u2028' || r == '\u2029':
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	out := b.String()
	out = strings.ReplaceAll(out, "```", "'''")
	out = strings.ReplaceAll(out, "<", "‹")
	out = strings.ReplaceAll(out, ">", "›")
	return out
}

// sanitizeUntrustedText applies format/markup neutralization plus secret/PII
// redaction and truncation for imported/tool-derived free text.
func sanitizeUntrustedText(s string, maxRunes int, multiline bool) string {
	s = stripUntrustedFormat(s)
	if multiline {
		return db.SanitizeVerificationMultiline(s, maxRunes)
	}
	return db.SanitizeVerificationText(s, maxRunes)
}
