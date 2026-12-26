package notify

import "fmt"

// notifyStrings holds the localizable user-facing strings rendered into push
// messages. All six supported display languages are present; unknown/legacy
// values resolve to the Korean baseline (labelLang), preserving existing tests
// and the pre-localization behavior of the standalone package.
type notifyStrings struct {
	AlertTitle        string
	BatchTitleFmt     string // total
	BatchWindowFmt    string // window minutes, total
	BatchNewFmt       string // total
	MdOverflowFmt     string // kept, extra
	TgOverflowFmt     string // kept, extra
	TgWindowPrefixFmt string // window minutes, title
	HomeLink          string
	DetailLink        string
	StatusChange      string
	TypeLabel         string
	AssetLabel        string
	SummaryLabel      string
	Unnamed           string
	AssetMoreFmt      string // total count
}

var notifyTexts = map[string]notifyStrings{
	"ko": {
		AlertTitle:        "취약점 알림",
		BatchTitleFmt:     "취약점 요약 · 총 %d건",
		BatchWindowFmt:    "최근 %d분간 신규 취약점 %d건",
		BatchNewFmt:       "신규 취약점 %d건",
		MdOverflowFmt:     "(이 메시지에는 앞 %d건만 표시하며, 나머지 %d건은 다음 메시지에서 이어서 보냅니다)",
		TgOverflowFmt:     " (앞 %d건만 표시, 나머지 %d건은 다음 메시지에서 이어집니다)",
		TgWindowPrefixFmt: "최근 %d분간 · %s",
		HomeLink:          "플랫폼에서 전체 보기",
		DetailLink:        "상세 보기",
		StatusChange:      "상태 변경",
		TypeLabel:         "유형",
		AssetLabel:        "자산",
		SummaryLabel:      "개요",
		Unnamed:           "(이름 없는 취약점)",
		AssetMoreFmt:      " 등 %d개",
	},
	"en": {
		AlertTitle:        "Vulnerability alert",
		BatchTitleFmt:     "Vulnerability summary · %d total",
		BatchWindowFmt:    "Recent %d min: %d new vulnerabilities",
		BatchNewFmt:       "%d new vulnerabilities",
		MdOverflowFmt:     "(showing the first %d items; the remaining %d will follow in the next message)",
		TgOverflowFmt:     " (showing the first %d items; the remaining %d will follow in the next message)",
		TgWindowPrefixFmt: "Last %d min · %s",
		HomeLink:          "View all in the platform",
		DetailLink:        "View details",
		StatusChange:      "Status change",
		TypeLabel:         "Type",
		AssetLabel:        "Asset",
		SummaryLabel:      "Summary",
		Unnamed:           "(unnamed vulnerability)",
		AssetMoreFmt:      " and %d more",
	},
	"zh": {
		AlertTitle:        "漏洞通知",
		BatchTitleFmt:     "漏洞摘要 · 共 %d 条",
		BatchWindowFmt:    "最近 %d 分钟新增漏洞 %d 条",
		BatchNewFmt:       "新增漏洞 %d 条",
		MdOverflowFmt:     "（本条消息仅显示前 %d 条，其余 %d 条将在下一条消息中继续发送）",
		TgOverflowFmt:     "（仅显示前 %d 条，其余 %d 条将在下一条消息中继续发送）",
		TgWindowPrefixFmt: "最近 %d 分钟 · %s",
		HomeLink:          "在平台查看全部",
		DetailLink:        "查看详情",
		StatusChange:      "状态变更",
		TypeLabel:         "类型",
		AssetLabel:        "资产",
		SummaryLabel:      "概要",
		Unnamed:           "（未命名漏洞）",
		AssetMoreFmt:      " 等 %d 个",
	},
	"es": {
		AlertTitle:        "Alerta de vulnerabilidad",
		BatchTitleFmt:     "Resumen de vulnerabilidades · %d en total",
		BatchWindowFmt:    "Últimos %d min: %d nuevas vulnerabilidades",
		BatchNewFmt:       "%d nuevas vulnerabilidades",
		MdOverflowFmt:     "(se muestran solo los primeros %d; los otros %d se enviarán en el siguiente mensaje)",
		TgOverflowFmt:     " (se muestran solo los primeros %d; los otros %d se enviarán en el siguiente mensaje)",
		TgWindowPrefixFmt: "Últimos %d min · %s",
		HomeLink:          "Ver todo en la plataforma",
		DetailLink:        "Ver detalles",
		StatusChange:      "Cambio de estado",
		TypeLabel:         "Tipo",
		AssetLabel:        "Activo",
		SummaryLabel:      "Resumen",
		Unnamed:           "(vulnerabilidad sin nombre)",
		AssetMoreFmt:      " y %d más",
	},
	"ja": {
		AlertTitle:        "脆弱性通知",
		BatchTitleFmt:     "脆弱性サマリー · 計 %d 件",
		BatchWindowFmt:    "直近 %d 分間の新規脆弱性 %d 件",
		BatchNewFmt:       "新規脆弱性 %d 件",
		MdOverflowFmt:     "(このメッセージには先頭 %d 件のみ表示し、残り %d 件は次のメッセージで送信します)",
		TgOverflowFmt:     " (先頭 %d 件のみ表示、残り %d 件は次のメッセージで送信します)",
		TgWindowPrefixFmt: "直近 %d 分間 · %s",
		HomeLink:          "プラットフォームで全体を見る",
		DetailLink:        "詳細を見る",
		StatusChange:      "ステータス変更",
		TypeLabel:         "種類",
		AssetLabel:        "資産",
		SummaryLabel:      "概要",
		Unnamed:           "(名前のない脆弱性)",
		AssetMoreFmt:      " 他 %d 件",
	},
	"pt-BR": {
		AlertTitle:        "Alerta de vulnerabilidade",
		BatchTitleFmt:     "Resumo de vulnerabilidades · %d no total",
		BatchWindowFmt:    "Últimos %d min: %d novas vulnerabilidades",
		BatchNewFmt:       "%d novas vulnerabilidades",
		MdOverflowFmt:     "(exibindo apenas os primeiros %d itens; os outros %d serão enviados na próxima mensagem)",
		TgOverflowFmt:     " (exibindo apenas os primeiros %d itens; os outros %d serão enviados na próxima mensagem)",
		TgWindowPrefixFmt: "Últimos %d min · %s",
		HomeLink:          "Ver tudo na plataforma",
		DetailLink:        "Ver detalhes",
		StatusChange:      "Mudança de status",
		TypeLabel:         "Tipo",
		AssetLabel:        "Ativo",
		SummaryLabel:      "Resumo",
		Unnamed:           "(vulnerabilidade sem nome)",
		AssetMoreFmt:      " e mais %d",
	},
}

func texts() notifyStrings {
	if t, ok := notifyTexts[labelLang()]; ok {
		return t
	}
	return notifyTexts["ko"]
}

// Localized format helpers keep the Sprintf templates in one place so renderers
// never embed language-specific literals.
func fmtBatchIntro(lang string, m Message, items []Item, total int) string {
	t := notifyTexts[lang]
	var out string
	if m.WindowMinutes > 0 {
		out = fmt.Sprintf(t.BatchWindowFmt, m.WindowMinutes, total)
	} else {
		out = fmt.Sprintf(t.BatchNewFmt, total)
	}
	if extra := total - len(items); extra > 0 {
		out += fmt.Sprintf(t.MdOverflowFmt, len(items), extra)
	}
	return out
}
