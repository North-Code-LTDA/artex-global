package report

import (
	"strings"

	"github.com/Autumn-27/artex/config"
)

// catalog holds every user-facing string rendered by the report package. The
// Korean values intentionally match the historical hard-coded skeleton so the
// existing Korean golden tests stay green; the other locales are real
// translations (no Chinese/Korean leakage into non-CJK locales).
type catalog struct {
	reportTitleFmt      string
	unnamedTask         string
	goalLabel           string
	unspecified         string
	generatedAtLabel    string
	summaryHeading      string
	confirmedFindings   string // fmt %d
	assetsLabel         string
	findingsHeading     string
	noFindings          string
	uncategorized       string
	pocEvidence         string
	findingHeadingFmt   string // %d, %s, %s
	findingsSummary     string
	findingsTotalFmt    string // %d
	severityCol         string
	countCol            string
	noMatch             string
	detailsHeading      string
	typeLabel           string
	statusLabel         string
	taskLabel           string
	foundAtLabel        string
	evidenceLabel       string
	detailedReportLabel string
	severityLabel       string
	overviewHeading     string
	csvHeaders          []string
	trafficHeading      string
	trafficVersionFmt   string // %d, %d
	trafficStale        string
	trafficItemFmt      string // %d, %d, %s, %s, %s, %d
	requestMsg          string
	responseMsg         string
	severity            map[string]string

	// Template labels
	tplSummary           string
	tplDescription       string
	tplSteps             string
	tplEvidence          string
	tplImpact            string
	tplConclusion        string
	tplRecommendation    string
	tplVideo             string
	tplVideoNote         string
	tplSupporting        string
	tplReferences        string
	tplPoc               string
	tplRemediation       string
	tplIdentity          string
	tplVerification      string
	tplTestAccounts      string
	tplTraffic           string
	tplAttachments       string
	tplSubmissions       string
	tplAsset             string
	tplProgram           string
	tplCampaign          string
	tplTask              string
	tplFingerprint       string
	tplGeneratedAt       string
	tplPlatform          string
	tplFinding           string
	tplDraftNotice       string
	tplFinalNotice       string
	tplNoTraffic         string
	tplNoAttachments     string
	tplNoSubmissions     string
	tplNoAccounts        string
	tplCurl              string
	tplAttachLineFmt     string // filename, size, sha
	tplSubmissionFmt     string // platform, status, id/url, amount, feedback
	tplVerificationFmt   string
	tplRole              string
	tplNote              string
	tplCapturedAt        string
	tplHashes            string
	tplAggregateTask     string
	tplAggregateCampaign string
	tplAggregateTotal    string
	tplAggregateDraft    string
	tplAggregateFinal    string
	tplNoFindings        string
	tplReportSection     string
	tplUnverified        string
	tplVerified          string
}

func normalizeLang(lang string) string {
	lang = strings.TrimSpace(lang)
	switch strings.ToLower(strings.ReplaceAll(lang, "_", "-")) {
	case "en":
		return "en"
	case "ko":
		return "ko"
	case "zh":
		return "zh"
	case "es":
		return "es"
	case "ja":
		return "ja"
	case "pt", "pt-br":
		return "pt-BR"
	}
	if _, ok := catalogs[lang]; ok {
		return lang
	}
	// Unwired/standalone and unknown legacy values keep the Korean baseline,
	// matching config.ActiveLanguage's fallback behavior.
	return "ko"
}

// activeLang resolves the report display language from the same runtime hook
// as the rest of the backend (config.ActiveLanguage).
func activeLang() string {
	return normalizeLang(config.ActiveLanguage())
}

func cat() catalog { return catalogs[activeLang()] }

var catalogs = map[string]catalog{
	"ko": {
		reportTitleFmt:      "# 침투 테스트 보고서: %s",
		unnamedTask:         "이름 없는 작업",
		goalLabel:           "- **작업 목표**: %s",
		unspecified:         "(지정되지 않음)",
		generatedAtLabel:    "- **생성 시각**: %s",
		summaryHeading:      "## 요약",
		confirmedFindings:   "- 확인된 취약점: **%d**건",
		assetsLabel:         "- 자산: ",
		findingsHeading:     "## 취약점",
		noFindings:          "_이번에 확인된 취약점이 없습니다._",
		uncategorized:       "미분류",
		pocEvidence:         "**PoC / 증거:**",
		findingHeadingFmt:   "### %d. [%s] %s",
		findingsSummary:     "# 취약점 요약 보고서",
		findingsTotalFmt:    "- **취약점 총계**: %d건",
		severityCol:         "심각도",
		countCol:            "개수",
		noMatch:             "_일치하는 취약점이 없습니다._",
		detailsHeading:      "## 취약점 상세",
		typeLabel:           "- **유형**: %s",
		statusLabel:         "- **상태**: %s",
		taskLabel:           "- **소속 작업**: %s",
		foundAtLabel:        "- **발견 시각**: %s",
		evidenceLabel:       "**증거:**",
		detailedReportLabel: "**상세 보고서:**",
		severityLabel:       "- **심각도**: %s",
		overviewHeading:     "## 개요",
		csvHeaders:          []string{"ID", "이름", "유형", "심각도", "상태", "소속 작업", "발견 시각", "개요", "트래픽 증거 개수", "트래픽 증거 ID"},
		trafficHeading:      "## 관련 트래픽 증거",
		trafficVersionFmt:   "증거 버전: %d, 바인딩 개수: %d.",
		trafficStale:        "증거가 변경되어 상세 보고서를 갱신해야 합니다.",
		trafficItemFmt:      "%d. **증거 #%d · %s**: `%s %s`, 상태 코드 %d",
		requestMsg:          "요청 메시지",
		responseMsg:         "응답 메시지",
		severity:            map[string]string{"critical": "심각", "high": "높음", "medium": "중간", "low": "낮음"},
		tplSummary:          "## 개요", tplDescription: "## 설명", tplSteps: "## 재현 단계",
		tplEvidence: "## 증거", tplImpact: "## 영향", tplConclusion: "## 결론",
		tplRecommendation: "## 권고", tplVideo: "## 영상 (비공개/일부 공개)", tplVideoNote: "업로드되지 않은 참조 링크",
		tplSupporting: "## 지원 자료", tplReferences: "## 참고 자료", tplPoc: "## PoC", tplRemediation: "## 해결 방안",
		tplIdentity: "## 식별 정보", tplVerification: "## 독립 검증", tplTestAccounts: "## 테스트 계정",
		tplTraffic: "## 관련 트래픽 증거", tplAttachments: "## 첨부 파일", tplSubmissions: "## 제출 기록",
		tplAsset: "영향 자산", tplProgram: "프로그램", tplCampaign: "캠페인", tplTask: "작업",
		tplFingerprint: "지문", tplGeneratedAt: "생성 시각", tplPlatform: "플랫폼", tplFinding: "취약점",
		tplDraftNotice: "> ⚠️ **초안 — 아직 최종 보고서가 아닙니다.** 독립 검증이 완료된 후 최종 보고서로 갱신됩니다.",
		tplFinalNotice: "> ✅ **최종 보고서** — 독립 검증 완료",
		tplNoTraffic:   "바인딩된 트래픽 증거가 없습니다.", tplNoAttachments: "첨부 파일이 없습니다.",
		tplNoSubmissions: "제출 기록이 없습니다.", tplNoAccounts: "등록된 테스트 계정이 없습니다.",
		tplCurl: "재현 명령", tplAttachLineFmt: "- `%s` (%d bytes, SHA-256 `%s`)",
		tplSubmissionFmt:   "- #%s %s · %s · %s · %s",
		tplVerificationFmt: "- 검증 상태: %s · 판정: %s · 심각도 판정: %s · 검증 시각: %s",
		tplRole:            "용도", tplNote: "설명", tplCapturedAt: "수집 시각", tplHashes: "해시",
		tplAggregateTask: "# 작업 취약점 보고서: %s", tplAggregateCampaign: "# 캠페인 취약점 보고서: %s",
		tplAggregateTotal: "- 총 취약점: %d건 (최종 %d건 · 초안 %d건)", tplAggregateDraft: "이 보고서에는 최종 검증되지 않은 초안 항목이 포함되어 있습니다.",
		tplAggregateFinal: "모든 항목이 최종 보고서입니다.", tplNoFindings: "이 범위에 취약점이 없습니다.",
		tplReportSection: "## 상세 보고서", tplUnverified: "미검증", tplVerified: "검증됨",
	},
	"en": {
		reportTitleFmt:      "# Penetration Test Report: %s",
		unnamedTask:         "Untitled task",
		goalLabel:           "- **Goal**: %s",
		unspecified:         "(not specified)",
		generatedAtLabel:    "- **Generated at**: %s",
		summaryHeading:      "## Summary",
		confirmedFindings:   "- Confirmed findings: **%d**",
		assetsLabel:         "- Assets: ",
		findingsHeading:     "## Findings",
		noFindings:          "_No findings were confirmed in this run._",
		uncategorized:       "Uncategorized",
		pocEvidence:         "**PoC / Evidence:**",
		findingHeadingFmt:   "### %d. [%s] %s",
		findingsSummary:     "# Findings Summary Report",
		findingsTotalFmt:    "- **Total findings**: %d",
		severityCol:         "Severity",
		countCol:            "Count",
		noMatch:             "_No matching findings._",
		detailsHeading:      "## Finding Details",
		typeLabel:           "- **Type**: %s",
		statusLabel:         "- **Status**: %s",
		taskLabel:           "- **Task**: %s",
		foundAtLabel:        "- **Found at**: %s",
		evidenceLabel:       "**Evidence:**",
		detailedReportLabel: "**Detailed report:**",
		severityLabel:       "- **Severity**: %s",
		overviewHeading:     "## Overview",
		csvHeaders:          []string{"ID", "Name", "Type", "Severity", "Status", "Task", "Found at", "Summary", "Traffic evidence count", "Traffic evidence IDs"},
		trafficHeading:      "## Related Traffic Evidence",
		trafficVersionFmt:   "Evidence version: %d, bindings: %d.",
		trafficStale:        "Evidence changed; the detailed report needs to be refreshed.",
		trafficItemFmt:      "%d. **Evidence #%d · %s**: `%s %s`, status %d",
		requestMsg:          "Request message",
		responseMsg:         "Response message",
		severity:            map[string]string{"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"},
		tplSummary:          "## Summary", tplDescription: "## Description", tplSteps: "## Steps to Reproduce",
		tplEvidence: "## Evidence", tplImpact: "## Impact", tplConclusion: "## Conclusion",
		tplRecommendation: "## Recommendation", tplVideo: "## Video (private/unlisted)", tplVideoNote: "Reference link; not uploaded automatically",
		tplSupporting: "## Supporting Material", tplReferences: "## References", tplPoc: "## Proof of Concept", tplRemediation: "## Remediation",
		tplIdentity: "## Identity", tplVerification: "## Independent Verification", tplTestAccounts: "## Test Accounts",
		tplTraffic: "## Related Traffic Evidence", tplAttachments: "## Attachments", tplSubmissions: "## Submission Ledger",
		tplAsset: "Affected asset", tplProgram: "Program", tplCampaign: "Campaign", tplTask: "Task",
		tplFingerprint: "Fingerprint", tplGeneratedAt: "Generated at", tplPlatform: "Platform", tplFinding: "Finding",
		tplDraftNotice: "> ⚠️ **DRAFT — this is not a final report yet.** It becomes final after independent verification.",
		tplFinalNotice: "> ✅ **Final report** — independently verified",
		tplNoTraffic:   "No traffic evidence bound.", tplNoAttachments: "No attachments.",
		tplNoSubmissions: "No submission records.", tplNoAccounts: "No test accounts registered.",
		tplCurl: "Reproduction command", tplAttachLineFmt: "- `%s` (%d bytes, SHA-256 `%s`)",
		tplSubmissionFmt:   "- #%s %s · %s · %s · %s",
		tplVerificationFmt: "- Verification status: %s · verdict: %s · severity verdict: %s · verified at: %s",
		tplRole:            "Role", tplNote: "Note", tplCapturedAt: "Captured at", tplHashes: "Hashes",
		tplAggregateTask: "# Task Vulnerability Report: %s", tplAggregateCampaign: "# Campaign Vulnerability Report: %s",
		tplAggregateTotal: "- Total findings: %d (final %d · draft %d)", tplAggregateDraft: "This report includes items that have not been finally verified.",
		tplAggregateFinal: "All items are final reports.", tplNoFindings: "No findings in this scope.",
		tplReportSection: "## Detailed Report", tplUnverified: "Unverified", tplVerified: "Verified",
	},
	"pt-BR": {
		reportTitleFmt:      "# Relatório de Teste de Penetração: %s",
		unnamedTask:         "Tarefa sem nome",
		goalLabel:           "- **Objetivo**: %s",
		unspecified:         "(não especificado)",
		generatedAtLabel:    "- **Gerado em**: %s",
		summaryHeading:      "## Resumo",
		confirmedFindings:   "- Vulnerabilidades confirmadas: **%d**",
		assetsLabel:         "- Ativos: ",
		findingsHeading:     "## Vulnerabilidades",
		noFindings:          "_Nenhuma vulnerabilidade confirmada nesta execução._",
		uncategorized:       "Sem categoria",
		pocEvidence:         "**PoC / Evidência:**",
		findingHeadingFmt:   "### %d. [%s] %s",
		findingsSummary:     "# Relatório Resumido de Vulnerabilidades",
		findingsTotalFmt:    "- **Total de vulnerabilidades**: %d",
		severityCol:         "Severidade",
		countCol:            "Quantidade",
		noMatch:             "_Nenhuma vulnerabilidade correspondente._",
		detailsHeading:      "## Detalhes das Vulnerabilidades",
		typeLabel:           "- **Tipo**: %s",
		statusLabel:         "- **Status**: %s",
		taskLabel:           "- **Tarefa**: %s",
		foundAtLabel:        "- **Encontrada em**: %s",
		evidenceLabel:       "**Evidência:**",
		detailedReportLabel: "**Relatório detalhado:**",
		severityLabel:       "- **Severidade**: %s",
		overviewHeading:     "## Visão geral",
		csvHeaders:          []string{"ID", "Nome", "Tipo", "Severidade", "Status", "Tarefa", "Encontrada em", "Resumo", "Qtd. evidências de tráfego", "IDs de evidências de tráfego"},
		trafficHeading:      "## Evidências de Tráfego Relacionadas",
		trafficVersionFmt:   "Versão da evidência: %d, vínculos: %d.",
		trafficStale:        "As evidências mudaram; o relatório detalhado precisa ser atualizado.",
		trafficItemFmt:      "%d. **Evidência #%d · %s**: `%s %s`, status %d",
		requestMsg:          "Mensagem de requisição",
		responseMsg:         "Mensagem de resposta",
		severity:            map[string]string{"critical": "Crítica", "high": "Alta", "medium": "Média", "low": "Baixa"},
		tplSummary:          "## Resumo", tplDescription: "## Descrição", tplSteps: "## Etapas de Reprodução",
		tplEvidence: "## Evidências", tplImpact: "## Impacto", tplConclusion: "## Conclusão",
		tplRecommendation: "## Recomendação", tplVideo: "## Vídeo (privado/não listado)", tplVideoNote: "Link de referência; sem upload automático",
		tplSupporting: "## Material de Apoio", tplReferences: "## Referências", tplPoc: "## Prova de Conceito", tplRemediation: "## Correção",
		tplIdentity: "## Identidade", tplVerification: "## Verificação Independente", tplTestAccounts: "## Contas de Teste",
		tplTraffic: "## Evidências de Tráfego Relacionadas", tplAttachments: "## Anexos", tplSubmissions: "## Registro de Submissões",
		tplAsset: "Ativo afetado", tplProgram: "Programa", tplCampaign: "Campanha", tplTask: "Tarefa",
		tplFingerprint: "Fingerprint", tplGeneratedAt: "Gerado em", tplPlatform: "Plataforma", tplFinding: "Vulnerabilidade",
		tplDraftNotice: "> ⚠️ **RASCUNHO — este ainda não é um relatório final.** Ele se torna final após a verificação independente.",
		tplFinalNotice: "> ✅ **Relatório final** — verificado de forma independente",
		tplNoTraffic:   "Nenhuma evidência de tráfego vinculada.", tplNoAttachments: "Nenhum anexo.",
		tplNoSubmissions: "Nenhum registro de submissão.", tplNoAccounts: "Nenhuma conta de teste registrada.",
		tplCurl: "Comando de reprodução", tplAttachLineFmt: "- `%s` (%d bytes, SHA-256 `%s`)",
		tplSubmissionFmt:   "- #%s %s · %s · %s · %s",
		tplVerificationFmt: "- Status da verificação: %s · veredito: %s · severidade: %s · verificado em: %s",
		tplRole:            "Papel", tplNote: "Observação", tplCapturedAt: "Capturado em", tplHashes: "Hashes",
		tplAggregateTask: "# Relatório de Vulnerabilidades da Tarefa: %s", tplAggregateCampaign: "# Relatório de Vulnerabilidades da Campanha: %s",
		tplAggregateTotal: "- Total de vulnerabilidades: %d (finais %d · rascunhos %d)", tplAggregateDraft: "Este relatório inclui itens que ainda não foram verificados como finais.",
		tplAggregateFinal: "Todos os itens são relatórios finais.", tplNoFindings: "Nenhuma vulnerabilidade neste escopo.",
		tplReportSection: "## Relatório Detalhado", tplUnverified: "Não verificado", tplVerified: "Verificado",
	},
	"zh": {
		reportTitleFmt: "# 渗透测试报告：%s", unnamedTask: "未命名任务", goalLabel: "- **任务目标**：%s", unspecified: "(未指定)",
		generatedAtLabel: "- **生成时间**：%s", summaryHeading: "## 概要", confirmedFindings: "- 已确认漏洞：**%d** 个",
		assetsLabel: "- 资产：", findingsHeading: "## 漏洞", noFindings: "_本次未确认漏洞。_", uncategorized: "未分类",
		pocEvidence: "**PoC / 证据：**", findingHeadingFmt: "### %d. [%s] %s", findingsSummary: "# 漏洞摘要报告",
		findingsTotalFmt: "- **漏洞总数**：%d", severityCol: "严重程度", countCol: "数量", noMatch: "_没有匹配的漏洞。_",
		detailsHeading: "## 漏洞详情", typeLabel: "- **类型**：%s", statusLabel: "- **状态**：%s", taskLabel: "- **任务**：%s",
		foundAtLabel: "- **发现时间**：%s", evidenceLabel: "**证据：**", detailedReportLabel: "**详细报告：**", severityLabel: "- **严重程度**：%s",
		overviewHeading: "## 概述", csvHeaders: []string{"ID", "名称", "类型", "严重程度", "状态", "任务", "发现时间", "概要", "流量证据数", "流量证据 ID"},
		trafficHeading: "## 相关流量证据", trafficVersionFmt: "证据版本：%d，绑定数：%d。", trafficStale: "证据已变更，需要更新详细报告。",
		trafficItemFmt: "%d. **证据 #%d · %s**：`%s %s`，状态码 %d", requestMsg: "请求报文", responseMsg: "响应报文",
		severity:   map[string]string{"critical": "严重", "high": "高危", "medium": "中危", "low": "低危"},
		tplSummary: "## 概要", tplDescription: "## 描述", tplSteps: "## 复现步骤", tplEvidence: "## 证据", tplImpact: "## 影响",
		tplConclusion: "## 结论", tplRecommendation: "## 建议", tplVideo: "## 视频（私密/不公开）", tplVideoNote: "仅参考链接，不自动上传",
		tplSupporting: "## 支持材料", tplReferences: "## 参考资料", tplPoc: "## 概念验证", tplRemediation: "## 修复建议",
		tplIdentity: "## 标识信息", tplVerification: "## 独立验证", tplTestAccounts: "## 测试账号",
		tplTraffic: "## 相关流量证据", tplAttachments: "## 附件", tplSubmissions: "## 提交记录",
		tplAsset: "受影响资产", tplProgram: "项目", tplCampaign: "活动", tplTask: "任务", tplFingerprint: "指纹",
		tplGeneratedAt: "生成时间", tplPlatform: "平台", tplFinding: "漏洞",
		tplDraftNotice: "> ⚠️ **草稿 — 尚非最终报告。** 独立验证完成后才会成为最终报告。",
		tplFinalNotice: "> ✅ **最终报告** — 已完成独立验证", tplNoTraffic: "未绑定流量证据。", tplNoAttachments: "无附件。",
		tplNoSubmissions: "无提交记录。", tplNoAccounts: "未登记测试账号。", tplCurl: "复现命令",
		tplAttachLineFmt: "- `%s`（%d 字节，SHA-256 `%s`）", tplSubmissionFmt: "- #%s %s · %s · %s",
		tplVerificationFmt: "- 验证状态：%s · 判定：%s · 严重度判定：%s · 验证时间：%s",
		tplRole:            "用途", tplNote: "说明", tplCapturedAt: "采集时间", tplHashes: "哈希",
		tplAggregateTask: "# 任务漏洞报告：%s", tplAggregateCampaign: "# 活动漏洞报告：%s",
		tplAggregateTotal: "- 漏洞总数：%d（最终 %d · 草稿 %d）", tplAggregateDraft: "本报告包含尚未最终验证的条目。",
		tplAggregateFinal: "所有条目均为最终报告。", tplNoFindings: "该范围内没有漏洞。", tplReportSection: "## 详细报告",
		tplUnverified: "未验证", tplVerified: "已验证",
	},
	"es": {
		reportTitleFmt: "# Informe de Prueba de Penetración: %s", unnamedTask: "Tarea sin nombre", goalLabel: "- **Objetivo**: %s",
		unspecified: "(no especificado)", generatedAtLabel: "- **Generado el**: %s", summaryHeading: "## Resumen",
		confirmedFindings: "- Vulnerabilidades confirmadas: **%d**", assetsLabel: "- Activos: ", findingsHeading: "## Vulnerabilidades",
		noFindings: "_No se confirmaron vulnerabilidades en esta ejecución._", uncategorized: "Sin categoría", pocEvidence: "**PoC / Evidencia:**",
		findingHeadingFmt: "### %d. [%s] %s", findingsSummary: "# Informe Resumido de Vulnerabilidades",
		findingsTotalFmt: "- **Total de vulnerabilidades**: %d", severityCol: "Severidad", countCol: "Cantidad",
		noMatch: "_No hay vulnerabilidades coincidentes._", detailsHeading: "## Detalles de Vulnerabilidades", typeLabel: "- **Tipo**: %s",
		statusLabel: "- **Estado**: %s", taskLabel: "- **Tarea**: %s", foundAtLabel: "- **Encontrada el**: %s", evidenceLabel: "**Evidencia:**",
		detailedReportLabel: "**Informe detallado:**", severityLabel: "- **Severidad**: %s", overviewHeading: "## Descripción general",
		csvHeaders:     []string{"ID", "Nombre", "Tipo", "Severidad", "Estado", "Tarea", "Encontrada el", "Resumen", "Cantidad de evidencias de tráfico", "IDs de evidencias de tráfico"},
		trafficHeading: "## Evidencias de Tráfico Relacionadas", trafficVersionFmt: "Versión de evidencia: %d, vínculos: %d.",
		trafficStale:   "La evidencia cambió; es necesario actualizar el informe detallado.",
		trafficItemFmt: "%d. **Evidencia #%d · %s**: `%s %s`, estado %d", requestMsg: "Mensaje de solicitud", responseMsg: "Mensaje de respuesta",
		severity:   map[string]string{"critical": "Crítica", "high": "Alta", "medium": "Media", "low": "Baja"},
		tplSummary: "## Resumen", tplDescription: "## Descripción", tplSteps: "## Pasos para Reproducir", tplEvidence: "## Evidencia",
		tplImpact: "## Impacto", tplConclusion: "## Conclusión", tplRecommendation: "## Recomendación", tplVideo: "## Video (privado/no listado)",
		tplVideoNote: "Enlace de referencia; sin carga automática", tplSupporting: "## Material de Apoyo", tplReferences: "## Referencias",
		tplPoc: "## Prueba de Concepto", tplRemediation: "## Remediación", tplIdentity: "## Identidad", tplVerification: "## Verificación Independiente",
		tplTestAccounts: "## Cuentas de Prueba", tplTraffic: "## Evidencias de Tráfico Relacionadas", tplAttachments: "## Adjuntos",
		tplSubmissions: "## Registro de Envíos", tplAsset: "Activo afectado", tplProgram: "Programa", tplCampaign: "Campaña", tplTask: "Tarea",
		tplFingerprint: "Huella", tplGeneratedAt: "Generado el", tplPlatform: "Plataforma", tplFinding: "Vulnerabilidad",
		tplDraftNotice: "> ⚠️ **BORRADOR — aún no es un informe final.** Se convertirá en final tras la verificación independiente.",
		tplFinalNotice: "> ✅ **Informe final** — verificado de forma independiente", tplNoTraffic: "Sin evidencias de tráfico vinculadas.",
		tplNoAttachments: "Sin adjuntos.", tplNoSubmissions: "Sin registros de envío.", tplNoAccounts: "Sin cuentas de prueba registradas.",
		tplCurl: "Comando de reproducción", tplAttachLineFmt: "- `%s` (%d bytes, SHA-256 `%s`)", tplSubmissionFmt: "- #%s %s · %s · %s",
		tplVerificationFmt: "- Estado de verificación: %s · veredicto: %s · severidad: %s · verificado el: %s",
		tplRole:            "Rol", tplNote: "Nota", tplCapturedAt: "Capturado el", tplHashes: "Hashes",
		tplAggregateTask: "# Informe de Vulnerabilidades de la Tarea: %s", tplAggregateCampaign: "# Informe de Vulnerabilidades de la Campaña: %s",
		tplAggregateTotal: "- Total de vulnerabilidades: %d (finales %d · borradores %d)",
		tplAggregateDraft: "Este informe incluye elementos que aún no se verificaron como finales.", tplAggregateFinal: "Todos los elementos son informes finales.",
		tplNoFindings: "No hay vulnerabilidades en este alcance.", tplReportSection: "## Informe Detallado", tplUnverified: "Sin verificar", tplVerified: "Verificado",
	},
	"ja": {
		reportTitleFmt: "# ペネトレーションテストレポート: %s", unnamedTask: "無名のタスク", goalLabel: "- **タスク目標**: %s",
		unspecified: "(未指定)", generatedAtLabel: "- **生成日時**: %s", summaryHeading: "## 概要", confirmedFindings: "- 確認済み脆弱性: **%d**件",
		assetsLabel: "- 資産: ", findingsHeading: "## 脆弱性", noFindings: "_今回確認された脆弱性はありません。_", uncategorized: "未分類",
		pocEvidence: "**PoC / 証跡:**", findingHeadingFmt: "### %d. [%s] %s", findingsSummary: "# 脆弱性サマリーレポート",
		findingsTotalFmt: "- **脆弱性合計**: %d件", severityCol: "重大度", countCol: "件数", noMatch: "_一致する脆弱性がありません。_",
		detailsHeading: "## 脆弱性詳細", typeLabel: "- **種類**: %s", statusLabel: "- **状態**: %s", taskLabel: "- **タスク**: %s",
		foundAtLabel: "- **発見日時**: %s", evidenceLabel: "**証跡:**", detailedReportLabel: "**詳細レポート:**", severityLabel: "- **重大度**: %s",
		overviewHeading: "## 概要", csvHeaders: []string{"ID", "名前", "種類", "重大度", "状態", "タスク", "発見日時", "概要", "トラフィック証跡数", "トラフィック証跡 ID"},
		trafficHeading: "## 関連トラフィック証跡", trafficVersionFmt: "証跡バージョン: %d、バインディング数: %d。",
		trafficStale:   "証跡が変更されたため、詳細レポートを更新する必要があります。",
		trafficItemFmt: "%d. **証跡 #%d · %s**: `%s %s`、ステータス %d", requestMsg: "リクエストメッセージ", responseMsg: "レスポンスメッセージ",
		severity:   map[string]string{"critical": "重大", "high": "高", "medium": "中", "low": "低"},
		tplSummary: "## 概要", tplDescription: "## 説明", tplSteps: "## 再現手順", tplEvidence: "## 証跡", tplImpact: "## 影響",
		tplConclusion: "## 結論", tplRecommendation: "## 推奨事項", tplVideo: "## 動画(非公開/限定公開)", tplVideoNote: "参照リンクのみ。自動アップロードは行いません",
		tplSupporting: "## 補足資料", tplReferences: "## 参考資料", tplPoc: "## 概念実証", tplRemediation: "## 修正案",
		tplIdentity: "## 識別情報", tplVerification: "## 独立検証", tplTestAccounts: "## テストアカウント",
		tplTraffic: "## 関連トラフィック証跡", tplAttachments: "## 添付ファイル", tplSubmissions: "## 提出記録",
		tplAsset: "影響資産", tplProgram: "プログラム", tplCampaign: "キャンペーン", tplTask: "タスク", tplFingerprint: "フィンガープリント",
		tplGeneratedAt: "生成日時", tplPlatform: "プラットフォーム", tplFinding: "脆弱性",
		tplDraftNotice: "> ⚠️ **下書き — まだ最終レポートではありません。** 独立検証の完了後に最終レポートになります。",
		tplFinalNotice: "> ✅ **最終レポート** — 独立検証済み", tplNoTraffic: "紐付けられたトラフィック証跡はありません。",
		tplNoAttachments: "添付ファイルはありません。", tplNoSubmissions: "提出記録はありません。", tplNoAccounts: "登録済みテストアカウントはありません。",
		tplCurl: "再現コマンド", tplAttachLineFmt: "- `%s` (%d bytes, SHA-256 `%s`)", tplSubmissionFmt: "- #%s %s · %s · %s",
		tplVerificationFmt: "- 検証状態: %s · 判定: %s · 重要度判定: %s · 検証日時: %s",
		tplRole:            "用途", tplNote: "説明", tplCapturedAt: "取得日時", tplHashes: "ハッシュ",
		tplAggregateTask: "# タスク脆弱性レポート: %s", tplAggregateCampaign: "# キャンペーン脆弱性レポート: %s",
		tplAggregateTotal: "- 脆弱性合計: %d件(最終 %d件 · 下書き %d件)", tplAggregateDraft: "このレポートには未検証の下書き項目が含まれています。",
		tplAggregateFinal: "すべての項目が最終レポートです。", tplNoFindings: "この範囲に脆弱性はありません。", tplReportSection: "## 詳細レポート",
		tplUnverified: "未検証", tplVerified: "検証済み",
	},
}
