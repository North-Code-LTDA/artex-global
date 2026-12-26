package report

import (
	"errors"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
)

func setReportLang(t *testing.T, lang string) {
	t.Helper()
	prev := config.CurrentLanguage
	config.CurrentLanguage = func() string { return lang }
	t.Cleanup(func() { config.CurrentLanguage = prev })
}

func hasHangulOrHan(s string) (rune, bool) {
	for _, r := range s {
		if unicode.Is(unicode.Hangul, r) || unicode.Is(unicode.Han, r) {
			return r, true
		}
	}
	return 0, false
}

func sampleLocalizedFinding() *db.DBFinding {
	return &db.DBFinding{
		ID: 7, VulnClass: "IDOR", Name: "Cross-tenant user read", Severity: "high", Status: "confirmed",
		Summary: "User A can read User B record via id parameter.", Evidence: "GET /api/users/2 -> 200",
		Report: "Detailed analysis text.", CreatedAt: time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC),
		EvidenceVersion: 1, ReportEvidenceVersion: 1, TaskDescription: "Authorized sandbox task",
		TrafficBindings: []db.FindingTrafficBinding{{ID: 3, Role: "proof", Note: "repro request", Snapshot: db.TrafficEvidenceSnapshot{Method: "GET", URL: "https://sandbox.example/api/users/2", Status: 200}}},
	}
}

func TestReportLocalizedNonKoreanLocalesNoLeak(t *testing.T) {
	for _, lang := range []string{"en", "es", "ja", "pt-BR"} {
		setReportLang(t, lang)
		f := sampleLocalizedFinding()
		outputs := map[string]string{
			"Markdown":              Markdown(Input{Title: "Demo", Goal: "Sandbox", GeneratedAt: time.Now(), AssetCounts: map[string]int{"host": 1}}),
			"FindingsMarkdown":      FindingsMarkdown([]*db.DBFinding{f}, time.Now()),
			"SingleFindingMarkdown": SingleFindingMarkdown(f, time.Now()),
			"CSV":                   strings.TrimPrefix(string(FindingsCSV([]*db.DBFinding{f})), "\xEF\xBB\xBF"),
		}
		tplData := FindingData{
			FindingID: 7, Title: "Cross-tenant user read", Severity: "high", Status: "confirmed", VulnClass: "IDOR",
			Summary: "User A can read User B record.", Evidence: "HTTP 200", Program: "Demo Program",
			Campaign: "Demo Campaign", Task: "Demo Task", Asset: "sandbox.example", Fingerprint: "abc123",
			Final: true, GeneratedAt: "2026-12-26 12:00:00 UTC",
		}
		for _, p := range ReportPlatforms {
			md, err := RenderTemplate(p, "", lang, tplData)
			if err != nil {
				t.Fatalf("%s/%s: %v", lang, p, err)
			}
			outputs["tpl-"+p] = md
		}
		for name, out := range outputs {
			if lang == "ja" || lang == "zh" {
				// Japanese uses Han/Kana legitimately; only check Korean Hangul isn't leaking.
				for _, r := range out {
					if unicode.Is(unicode.Hangul, r) {
						t.Fatalf("%s/%s leaked Hangul: %q", lang, name, string(r))
					}
				}
				continue
			}
			if r, ok := hasHangulOrHan(out); ok {
				t.Fatalf("%s/%s leaked CJK char %q:\n%s", lang, name, string(r), out)
			}
		}
	}
}

func TestReportPortugueseGolden(t *testing.T) {
	setReportLang(t, "pt-BR")
	f := sampleLocalizedFinding()
	md := Markdown(Input{Title: "Demonstração", Goal: "Sandbox local", GeneratedAt: time.Now(), AssetCounts: map[string]int{"host": 1}})
	for _, want := range []string{"# Relatório de Teste de Penetração: Demonstração", "- **Objetivo**: Sandbox local", "## Resumo", "## Vulnerabilidades"} {
		if !strings.Contains(md, want) {
			t.Errorf("pt-BR Markdown missing %q:\n%s", want, md)
		}
	}
	fm := FindingsMarkdown([]*db.DBFinding{f}, time.Now())
	for _, want := range []string{"# Relatório Resumido de Vulnerabilidades", "- **Total de vulnerabilidades**: 1", "| Severidade | Quantidade |", "| Crítica | 0 |", "| Alta | 1 |", "## Detalhes das Vulnerabilidades", "**Evidência:**", "## Evidências de Tráfego Relacionadas"} {
		if !strings.Contains(fm, want) {
			t.Errorf("pt-BR FindingsMarkdown missing %q:\n%s", want, fm)
		}
	}
	final, err := RenderTemplate("bugpay", "", "pt-BR", FindingData{
		FindingID: 7, Title: "Leitura entre tenants", Severity: "high", VulnClass: "IDOR",
		Summary: "Usuário A lê registro de B.", Evidence: "HTTP 200", Impact: "Exposição de dados",
		Conclusion: "Confirmado", VideoURL: "https://video.example.test/private/1", Final: true,
		Program: "Programa", Campaign: "Campanha", Task: "Tarefa", Asset: "sandbox.example",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"## Descrição", "## Etapas de Reprodução", "## Impacto", "## Conclusão", "## Vídeo (privado/não listado)", "https://video.example.test/private/1", "Relatório final"} {
		if !strings.Contains(final, want) {
			t.Errorf("pt-BR BugPay report missing %q:\n%s", want, final)
		}
	}
	if strings.Contains(final, "RASCUNHO") {
		t.Fatalf("final report has draft notice:\n%s", final)
	}
}

func TestTemplateValidationAndDraftWatermark(t *testing.T) {
	if err := ValidateTemplate("generic", "# {{.Title}}"); err != nil {
		t.Fatalf("valid template rejected: %v", err)
	}
	for _, body := range []string{"", "# {{.Bogus}}", "{{if false}}{{.Bogus}}{{end}}", "{{template \"x\" .}}", "{{.Title}", strings.Repeat("a", MaxReportTemplateBytes+1)} {
		if err := ValidateTemplate("generic", body); err == nil {
			t.Errorf("invalid template accepted: %q", body[:min(len(body), 40)])
		} else if !errors.Is(err, ErrInvalidTemplate) {
			t.Errorf("error does not wrap ErrInvalidTemplate: %v", err)
		}
	}
	if err := ValidateTemplate("unknown-platform", "x"); err == nil {
		t.Error("unknown platform accepted")
	}
	// Custom template cannot drop the draft watermark, and must render only allowed fields.
	draft, err := RenderTemplate("generic", "# {{.Title}} — {{.Severity}}", "pt-BR", FindingData{FindingID: 1, Title: "T", Severity: "high", Final: false})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(draft, "RASCUNHO") || !strings.Contains(draft, "# T — high") {
		t.Fatalf("custom draft rendering wrong:\n%s", draft)
	}
	// Target content containing the draft notice or video URL cannot suppress
	// the renderer-owned draft watermark / optional BugPay video section.
	setReportLang(t, "pt-BR")
	notice := catalogs["pt-BR"].tplDraftNotice
	injected, err := RenderTemplate("generic", "# {{.Title}}\n\n{{.Description}}", "pt-BR", FindingData{
		FindingID: 1, Title: "T", Summary: "target says: " + notice, Final: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(injected, notice+"\n\n") {
		t.Fatalf("target content suppressed draft watermark:\n%s", injected)
	}
	withVideo, err := RenderTemplate("bugpay", "# {{.Title}}\n\n{{.Description}}", "en", FindingData{
		FindingID: 1, Title: "T", Summary: "leaked https://video.example.test/v/1", Final: true, VideoURL: "https://video.example.test/v/1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(withVideo, "https://video.example.test/v/1") || !strings.Contains(withVideo, "## Video") || strings.Contains(strings.ToLower(withVideo), "rascunho") {
		t.Fatalf("custom BugPay video handling wrong:\n%s", withVideo)
	}
	// Without a video URL no video section is emitted.
	noVideo, err := RenderTemplate("bugpay", "", "en", FindingData{FindingID: 1, Title: "T", Final: true})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(noVideo, "## Video") {
		t.Fatalf("empty video section emitted:\n%s", noVideo)
	}
	for _, p := range ReportPlatforms {
		body := DefaultTemplate(p, "pt-BR")
		if err := ValidateTemplate(p, body); err != nil {
			t.Errorf("default template %s invalid: %v", p, err)
		}
	}
}

func TestRenderAggregateFinalFlagAndLocalization(t *testing.T) {
	setReportLang(t, "pt-BR")
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	items := []FindingData{
		{FindingID: 1, Title: "Primeiro", Severity: "high", Summary: "resumo 1", Final: true},
		{FindingID: 2, Title: "Segundo", Severity: "low", Summary: "resumo 2", Final: false},
	}
	md, final, err := RenderAggregate("generic", "", "pt-BR", "campaign", "Campanha Demo", items, now)
	if err != nil {
		t.Fatal(err)
	}
	if final {
		t.Fatal("aggregate with draft item reported final=true")
	}
	for _, want := range []string{"# Relatório de Vulnerabilidades da Campanha: Campanha Demo", "Total de vulnerabilidades: 2 (finais 1 · rascunhos 1)", "RASCUNHO", "Primeiro", "Segundo"} {
		if !strings.Contains(md, want) {
			t.Errorf("aggregate missing %q:\n%s", want, md)
		}
	}
	if r, ok := hasHangulOrHan(md); ok {
		t.Fatalf("aggregate leaked CJK %q", string(r))
	}
	emptyMD, emptyFinal, err := RenderAggregate("generic", "", "pt-BR", "campaign", "Campanha Vazia", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	if emptyFinal || strings.Contains(emptyMD, "Todos os itens são relatórios finais") || !strings.Contains(emptyMD, "Nenhuma vulnerabilidade") {
		t.Fatalf("empty aggregate must not be final: final=%v md=%s", emptyFinal, emptyMD)
	}
	for i := range items {
		items[i].Final = true
	}
	md2, final2, err := RenderAggregate("generic", "", "pt-BR", "task", "Tarefa Demo", items, now)
	if err != nil {
		t.Fatal(err)
	}
	if !final2 || strings.Contains(md2, "RASCUNHO") || !strings.Contains(md2, "# Relatório de Vulnerabilidades da Tarefa: Tarefa Demo") {
		t.Fatalf("final aggregate wrong (final=%v):\n%s", final2, md2)
	}
}
