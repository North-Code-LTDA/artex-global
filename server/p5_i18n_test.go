package server

import (
	"strings"
	"testing"
	"unicode"

	"github.com/Autumn-27/artex/config"
)

func TestTrMsgPortugueseAndFallback(t *testing.T) {
	t.Cleanup(func() { config.CurrentLanguage = nil })
	config.CurrentLanguage = func() string { return "pt-BR" }
	hasHangul := func(s string) bool {
		for _, r := range s {
			if unicode.Is(unicode.Hangul, r) {
				return true
			}
		}
		return false
	}
	hasHan := func(s string) bool {
		for _, r := range s {
			if unicode.Is(unicode.Han, r) {
				return true
			}
		}
		return false
	}
	if got := trMsg(errAssetIDRequired); !strings.Contains(got, "obrigatório") || hasHangul(got) || hasHan(got) {
		t.Fatalf("pt-BR asset error = %q", got)
	}
	if got := trMsg(errOutputLanguageInvalid); !strings.Contains(got, "Idioma não suportado") || hasHangul(got) || hasHan(got) {
		t.Fatalf("pt-BR language error = %q", got)
	}
	if got := trMsg("finding must be independently verified before submission-ready"); !strings.Contains(got, "verificada") || hasHangul(got) || hasHan(got) {
		t.Fatalf("pt-BR verification gate error = %q", got)
	}
	if got := trMsg("invalid attachment type or filename"); !strings.Contains(got, "anexo") || hasHangul(got) || hasHan(got) {
		t.Fatalf("pt-BR attachment error = %q", got)
	}
	// A catalog entry without a curated pt-BR string must fall back to English,
	// never to Korean/Chinese.
	const legacyKo = "목표를 저장한 뒤 읽지 못했습니다"
	if got := trMsg(legacyKo); got == legacyKo || hasHangul(got) || hasHan(got) {
		t.Fatalf("pt-BR fallback leaked source %q -> %q", legacyKo, got)
	}
	// Every generated catalog entry produces pt-BR output free of Korean/Chinese.
	for key := range errCatalog {
		got := trMsg(key)
		if hasHangul(got) || hasHan(got) {
			t.Fatalf("pt-BR catalog leaked CJK for %q: %q", key, got)
		}
	}
	// Existing locales keep working (Korean passthrough, English translation).
	config.CurrentLanguage = func() string { return "ko" }
	if got := trMsg(errAssetIDRequired); got != errAssetIDRequired {
		t.Fatalf("ko passthrough changed: %q", got)
	}
	config.CurrentLanguage = func() string { return "en" }
	if got := trMsg(errAssetIDRequired); !strings.Contains(got, "asset_id") {
		t.Fatalf("en translation = %q", got)
	}
}
