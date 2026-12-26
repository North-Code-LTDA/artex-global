package notify

import (
	"strings"
	"testing"
)

func TestNotifyPortugueseLocalization(t *testing.T) {
	prev := Lang
	t.Cleanup(func() { Lang = prev })
	Lang = func() string { return "pt" } // alias canonicalizes to pt-BR
	if got := SeverityLabel("critical"); !strings.Contains(got, "Crítica") || hasHangul(got) || hasHan(got) {
		t.Fatalf("pt-BR severity label = %q", got)
	}
	if got := StatusLabel("confirmed"); !strings.Contains(got, "Confirmada") || hasHangul(got) || hasHan(got) {
		t.Fatalf("pt-BR status label = %q", got)
	}
	items := []Item{{FindingID: 1, Name: "SQLi login", VulnClass: "SQLi", Severity: "high", Summary: "injection via q", Assets: []string{"a.example", "b.example", "c.example", "d.example"}}}
	msg := Message{Items: items, Batch: true, WindowMinutes: 30, HomeURL: "https://example.test/ui"}
	markdown, kept := markdownBody(msg, 20000)
	if kept != 1 {
		t.Fatalf("kept=%d", kept)
	}
	title := markdownTitle(msg)
	html := htmlBody(msg, 0)
	tg, _ := telegramHTML(msg)
	feishu, _ := feishuCard(msg)
	joined := title + markdown + html + tg + strings.Join([]string{feishu["header"].(map[string]any)["title"].(map[string]any)["content"].(string)}, " ")
	for _, out := range []string{title, markdown, html, tg, joined} {
		if hasHangul(out) || hasHan(out) {
			t.Fatalf("pt-BR notification leaked Korean/Chinese script: %q", out)
		}
	}
	for _, want := range []string{"Resumo de vulnerabilidades", "Últimos 30 min", "Ver tudo na plataforma"} {
		if !strings.Contains(title+markdown+html, want) {
			t.Errorf("pt-BR notification missing %q\nmarkdown=%s\nhtml=%s", want, markdown, html)
		}
	}
	if !strings.Contains(markdown, "e mais 4") {
		t.Errorf("asset more suffix not localized: %s", markdown)
	}
	// Placeholder localized.
	if got := (Item{}).Title(); got != "(vulnerabilidade sem nome)" || hasHangul(got) || hasHan(got) {
		t.Fatalf("pt-BR unnamed placeholder = %q", got)
	}
	// Unknown languages still fall back to Korean baseline.
	Lang = func() string { return "fr" }
	if got := (Item{}).Title(); !hasHangul(got) {
		t.Fatalf("unknown language placeholder = %q, want Korean baseline", got)
	}
}
