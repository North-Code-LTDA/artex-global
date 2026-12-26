package agent

import (
	"strings"
	"testing"
)

func TestPtBRDirectiveAndAliases(t *testing.T) {
	t.Cleanup(func() { OutputLanguage = nil })
	for _, alias := range []string{"pt", "pt-BR", "pt-br", "pt_BR"} {
		OutputLanguage = func() string { return alias }
		if got := resolveOutputLang(); got != "pt-BR" {
			t.Fatalf("alias %q resolved to %q, want pt-BR", alias, got)
		}
		dir := langDirective(resolveOutputLang())
		if !strings.Contains(dir, "Português do Brasil") {
			t.Fatalf("pt-BR directive missing native marker: %q", dir)
		}
		// Internal reasoning directive remains Chinese and preserves raw technical fragments.
		if !strings.Contains(dir, "原样逐字保留") || !strings.Contains(dir, "payload") {
			t.Fatalf("directive lost reasoning/technical preservation clauses: %q", dir)
		}
	}
	// Unknown/legacy locale falls back safely to default Korean internal prompt behavior.
	OutputLanguage = func() string { return "fr" }
	if got := resolveOutputLang(); got != "ko" {
		t.Fatalf("unknown locale resolved to %q, want ko fallback", got)
	}
	// Internal reasoning prompt body is untouched for pt-BR; only the output tail changes.
	OutputLanguage = func() string { return "pt-BR" }
	sys := workerSystem("", "", "/data", "/data")
	if !strings.Contains(sys, "执行者") && !strings.Contains(sys, "你是") {
		t.Fatalf("Chinese internal prompt body was modified/lost: %q", sys[:min(len(sys), 120)])
	}
	if !strings.Contains(sys, "Português do Brasil") {
		t.Fatalf("worker prompt missing pt-BR output directive")
	}
}
