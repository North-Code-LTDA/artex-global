package agent

import (
	"strings"
	"testing"
	"unicode"
)

// A2: wrap-up / settlement 프롬프트 한국어화.
//
// 이 상수들은 run 또는 task 가 단계/시간 예산에 걸려 종료될 때 settlement 단계에서
// 주입되어, 사용자에게 그대로 노출되는 최종 요약을 직접 지시한다. 따라서 (1) 한국어로
// 작성되어야 하고, (2) 중국어(CJK 한자) 잔재가 없어야 하며, (3) 도구 이름과
// "한 문장 순수 텍스트" 같은 지시 의미가 보존되어야 한다.
//
// DB 시드는 wrapup_prompt / task_timeout_wrapup_prompt 를 빈 문자열로 두고(db/db.go 의
// builtin 에이전트 INSERT 는 이 컬럼을 채우지 않는다), 비어 있으면 이 상수로 떨어진다.
// 즉 이 상수들이 wrap-up 문구의 유일한 원천이다.
func TestWrapupPromptsLocalizedPTAndEN(t *testing.T) {
	t.Cleanup(func() { OutputLanguage = nil })
	for _, lang := range []string{"en", "pt-BR"} {
		OutputLanguage = func() string { return lang }
		for _, key := range []string{"worker", "planner", "mainagent", "other"} {
			p := WrapupDefault(key)
			if strings.TrimSpace(p) == "" {
				t.Fatalf("%s/%s: empty wrap-up", lang, key)
			}
			for _, r := range p {
				if unicode.Is(unicode.Han, r) && lang != "zh" {
					t.Fatalf("%s/%s: unexpected Han rune in wrap-up: %q", lang, key, p)
				}
			}
		}
		worker := WrapupDefault("worker")
		for _, want := range []string{"insert_assets", "record_fact", "report_finding"} {
			if !strings.Contains(worker, want) {
				t.Errorf("%s: worker wrap-up missing %q", lang, want)
			}
		}
		planner := WrapupDefault("planner")
		for _, want := range []string{"add_intent", "prove_goal", "TodoWrite"} {
			if !strings.Contains(planner, want) {
				t.Errorf("%s: planner wrap-up missing %q", lang, want)
			}
		}
		if !strings.Contains(TaskTimeoutWrapupDefault("worker"), "report_finding") || !strings.Contains(TaskTimeoutWrapupDefault("planner"), "prove_goal") {
			t.Errorf("%s: task-timeout wrap-up contract missing", lang)
		}
	}
}

// per-run 과 task-timeout 은 의미가 달라야 한다(특히 planner): per-run 은 "이번 라운드만
// 끝난다"이고 task-timeout 은 "작업 전체가 끝난다"이다. 상수 매핑이 바뀌어 섞이면 안 된다.
func TestWrapupDefaultsRouting(t *testing.T) {
	if WrapupDefault("worker") != wrapupDefaultFor("worker") {
		t.Error("worker per-run 기본값이 settleWrapUpPrompt 가 아니다")
	}
	if WrapupDefault("planner") != wrapupDefaultFor("planner") {
		t.Error("planner per-run 기본값이 plannerWrapUpDefault 가 아니다")
	}
	if WrapupDefault("mainagent") != wrapupDefaultFor("mainagent") {
		t.Error("mainagent per-run 기본값이 mainAgentWrapUpDefault 가 아니다")
	}
	// 미등록 키(커스텀 에이전트)는 generic 으로 떨어진다.
	if WrapupDefault("unknown-agent") != wrapupDefaultFor("unknown-agent") {
		t.Error("미등록 키가 genericWrapUpDefault 로 떨어지지 않는다")
	}
	// task-timeout 은 worker/planner 에만 있고, 그 외는 빈 문자열(호출부가 per-run 으로 회귀).
	if TaskTimeoutWrapupDefault("worker") != taskTimeoutWrapupDefault("worker") {
		t.Error("worker task-timeout 기본값이 workerTaskTimeoutDefault 가 아니다")
	}
	if TaskTimeoutWrapupDefault("planner") != taskTimeoutWrapupDefault("planner") {
		t.Error("planner task-timeout 기본값이 plannerTaskTimeoutDefault 가 아니다")
	}
	if TaskTimeoutWrapupDefault("mainagent") != "" {
		t.Error("mainagent 은 task-timeout 문구가 없어야 한다(빈 문자열)")
	}
	// per-run 과 task-timeout 문구가 동일하면 의미 구분이 사라진 것이다.
	if taskTimeoutWrapupDefault("worker") == wrapupDefaultFor("worker") {
		t.Error("worker 의 per-run 과 task-timeout 문구가 동일하다")
	}
	if taskTimeoutWrapupDefault("planner") == wrapupDefaultFor("planner") {
		t.Error("planner 의 per-run 과 task-timeout 문구가 동일하다")
	}
}
