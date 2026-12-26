package agent

import "strings"

// 사용자 대면 출력 언어(展示语言) 선택. artex-global 은 영어·한국어·중국어·스페인어·일본어
// 다섯 언어 중 하나로 에이전트가 사용자에게 보이는 자연어를 쓰도록 강제한다. 에이전트의
// "뇌"(벤치마크된 중국어 추론 본문 段[A])는 언어와 무관하게 그대로 둔다. 여기서 정하는
// 것은 오직 사용자가 읽는 표면의 언어다.

// OutputLanguage 는 서버가 설정(config 의 ARTEX_LANG, 런타임 settings KV)에서 고른
// 출력 언어 코드("en"/"ko"/"zh"/"es"/"ja"/"pt-BR")를 돌려주도록 서버가 배선하는 훅이다. nil 이거나
// 빈 값이면 아래 기본값으로 떨어진다. PromptOverride 와 같은 방식으로 서버가 주입한다.
var OutputLanguage func() string

// 서버가 훅을 배선하지 않은 경우(예: 에이전트 패키지 단독 테스트)의 기본 출력 언어.
// 기본값은 한국어다(에이전트 패키지 단독 테스트의 폴백이며, 운영에서는 서버가 설정
// 계층의 기본값인 영어로 OutputLanguage 훅을 배선한다). 영어·중국어·스페인어·일본어는 설정으로 전환한다.
const defaultOutputLang = "ko"

// SupportedOutputLangs 는 전환할 수 있는 출력 언어 코드 목록이다.
var SupportedOutputLangs = []string{"en", "ko", "zh", "es", "ja", "pt-BR"}

// normalizeLang 은 지원 목록 밖의 코드를 기본값으로 좁힌다. 레거시/별칭
// 포르투갈어 코드(pt, pt-br, pt_BR)는 pt-BR 로 정규화하고, 알 수 없는 값은
// 기본값으로 안전하게 떨어진다.
func normalizeLang(code string) string {
	code = strings.ToLower(strings.TrimSpace(code))
	code = strings.ReplaceAll(code, "_", "-")
	if code == "pt" || code == "pt-br" {
		return "pt-BR"
	}
	for _, c := range SupportedOutputLangs {
		if strings.ToLower(c) == code {
			return c
		}
	}
	return defaultOutputLang
}

// resolveOutputLang 은 현재 적용할 출력 언어 코드를 돌려준다. 서버가 배선한 훅을 먼저
// 보고, 없으면 기본값을 쓴다.
func resolveOutputLang() string {
	if OutputLanguage != nil {
		if code := OutputLanguage(); code != "" {
			return normalizeLang(code)
		}
	}
	return defaultOutputLang
}

// langPhrase names the target display language natively/neutrally inside the
// output-language directive. No Chinese instructional characters are used:
// directives are written in the configured prompt language (pt-BR/EN).
var langPhrase = map[string]string{
	"ko":    "한국어 (Korean)",
	"en":    "English",
	"zh":    "中文 (Chinese)",
	"es":    "Español (Spanish)",
	"ja":    "日本語 (Japanese)",
	"pt-BR": "Português do Brasil",
}

// langBare is the short target-language label repeated in the directive.
var langBare = map[string]string{
	"ko":    "한국어",
	"en":    "English",
	"zh":    "中文",
	"es":    "Español",
	"ja":    "日本語",
	"pt-BR": "Português do Brasil",
}
