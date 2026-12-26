package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNormalizeLanguagePtBRAndLegacyFallback(t *testing.T) {
	for _, raw := range []string{"pt", "pt-BR", "pt-br", "PT-BR", " pt_BR ", "PT"} {
		if got := NormalizeLanguage(raw); got != "pt-BR" {
			t.Errorf("NormalizeLanguage(%q)=%q, want pt-BR", raw, got)
		}
	}
	for _, keep := range []string{"en", "ko", "zh", "es", "ja"} {
		if got := NormalizeLanguage(keep); got != keep {
			t.Errorf("NormalizeLanguage(%q)=%q", keep, got)
		}
	}
	for _, bad := range []string{"", "fr", "pt-PT", "ko-KR", "en-US", "xx"} {
		if got := NormalizeLanguage(bad); got != "" {
			t.Errorf("NormalizeLanguage(%q)=%q, want empty (safe fallback)", bad, got)
		}
	}
	found := false
	for _, l := range SupportedLanguages {
		if l == "pt-BR" {
			found = true
		}
	}
	if !found {
		t.Fatal("SupportedLanguages missing pt-BR")
	}
}

func TestLanguageBootstrapPTAliasAndSafeLegacyFallback(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"database":{"dsn":"postgres://x/y"},"language":"pt"}`), 0o600)
	t.Setenv("ARTEX_CONFIG", filepath.Join(dir, "config.json"))
	t.Setenv("ARTEX_LANG", "")
	if got := Language(); got != "pt-BR" {
		t.Fatalf("config language pt -> %q, want pt-BR", got)
	}
	t.Setenv("ARTEX_LANG", "pt-br")
	if got := Language(); got != "pt-BR" {
		t.Fatalf("ARTEX_LANG pt-br -> %q, want pt-BR", got)
	}
	// Legacy/unknown bootstrap values must not crash; fall through to default.
	t.Setenv("ARTEX_LANG", "")
	os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"language":"fr-FR"}`), 0o600)
	if got := Language(); got != DefaultLanguage {
		t.Fatalf("legacy language fr-FR -> %q, want default %q", got, DefaultLanguage)
	}
	t.Setenv("ARTEX_LANG", "ko-KR")
	if got := Language(); got != DefaultLanguage {
		t.Fatalf("legacy ARTEX_LANG ko-KR -> %q, want default %q", got, DefaultLanguage)
	}
}

func TestActiveLanguageHookCanonicalizesPtAliases(t *testing.T) {
	prev := CurrentLanguage
	t.Cleanup(func() { CurrentLanguage = prev })
	CurrentLanguage = func() string { return "pt" }
	if got := ActiveLanguage(); got != "pt-BR" {
		t.Fatalf("ActiveLanguage pt -> %q, want pt-BR", got)
	}
	CurrentLanguage = func() string { return "pt_BR" }
	if got := ActiveLanguage(); got != "pt-BR" {
		t.Fatalf("ActiveLanguage pt_BR -> %q, want pt-BR", got)
	}
	CurrentLanguage = func() string { return "fr" }
	if got := ActiveLanguage(); got != "ko" {
		t.Fatalf("ActiveLanguage invalid -> %q, want safe fallback ko", got)
	}
}
