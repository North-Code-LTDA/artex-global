package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// DeepDivePolicy bounds the extended execution budget a deep-dive intent may
// receive. The feature is disabled unless Enabled is true (server reads the
// default-off deep_dive_enabled setting on every run).
type DeepDivePolicy struct {
	Enabled         bool
	DefaultTurns    int
	MaxTurns        int
	DefaultDuration time.Duration
	MaxDuration     time.Duration
}

var (
	deepDiveLimitsMu           sync.RWMutex
	defaultDeepDiveMaxTurns    = 160
	hardDeepDiveMaxTurns       = 320
	defaultDeepDiveMaxDuration = 60 * time.Minute
	hardDeepDiveMaxDuration    = 4 * time.Hour
)

// SetDeepDiveHardLimits updates the effective deep-dive sanity bounds from the
// operator capability profile. Values must stay positive; defaults never exceed
// the hard bound after the update.
func SetDeepDiveHardLimits(maxTurns int, maxDuration time.Duration) {
	deepDiveLimitsMu.Lock()
	defer deepDiveLimitsMu.Unlock()
	if maxTurns > 0 {
		hardDeepDiveMaxTurns = maxTurns
	}
	if maxDuration > 0 {
		hardDeepDiveMaxDuration = maxDuration
	}
	if defaultDeepDiveMaxTurns > hardDeepDiveMaxTurns {
		defaultDeepDiveMaxTurns = hardDeepDiveMaxTurns
	}
	if defaultDeepDiveMaxDuration > hardDeepDiveMaxDuration {
		defaultDeepDiveMaxDuration = hardDeepDiveMaxDuration
	}
}

// DefaultDeepDivePolicy returns bounded defaults for the given flag state.
func DefaultDeepDivePolicy(enabled bool) DeepDivePolicy {
	deepDiveLimitsMu.RLock()
	defer deepDiveLimitsMu.RUnlock()
	return DeepDivePolicy{
		Enabled: enabled, DefaultTurns: defaultDeepDiveMaxTurns, MaxTurns: defaultDeepDiveMaxTurns,
		DefaultDuration: defaultDeepDiveMaxDuration, MaxDuration: defaultDeepDiveMaxDuration,
	}
}

// Normalized clamps policy caps to safe hard limits.
func (p DeepDivePolicy) Normalized() DeepDivePolicy {
	deepDiveLimitsMu.RLock()
	defTurns, hardTurns := defaultDeepDiveMaxTurns, hardDeepDiveMaxTurns
	defDur, hardDur := defaultDeepDiveMaxDuration, hardDeepDiveMaxDuration
	deepDiveLimitsMu.RUnlock()
	if p.MaxTurns <= 0 {
		p.MaxTurns = defTurns
	}
	if p.MaxTurns > hardTurns {
		p.MaxTurns = hardTurns
	}
	if p.MaxDuration <= 0 {
		p.MaxDuration = defDur
	}
	if p.MaxDuration > hardDur {
		p.MaxDuration = hardDur
	}
	if p.DefaultTurns <= 0 {
		p.DefaultTurns = defTurns
	}
	if p.DefaultTurns > p.MaxTurns {
		p.DefaultTurns = p.MaxTurns
	}
	if p.DefaultDuration <= 0 {
		p.DefaultDuration = defDur
	}
	if p.DefaultDuration > p.MaxDuration {
		p.DefaultDuration = p.MaxDuration
	}
	return p
}

// EffectiveTurns extends a worker's turn budget for a deep dive while keeping
// the hard cap (and never reducing an already larger base).
func (p DeepDivePolicy) EffectiveTurns(base int) int {
	p = p.Normalized()
	if base <= 0 {
		return p.DefaultTurns
	}
	ext := base * 2
	if base+8 > ext {
		ext = base + 8
	}
	if ext > p.MaxTurns {
		ext = p.MaxTurns
	}
	if ext < base {
		ext = base
	}
	return ext
}

// EffectiveDuration extends the wall-clock budget for a deep dive, bounded by
// the hard cap and never shorter than the normal run budget.
func (p DeepDivePolicy) EffectiveDuration(base time.Duration) time.Duration {
	p = p.Normalized()
	if base <= 0 {
		return p.DefaultDuration
	}
	ext := base * 2
	if base+5*time.Minute > ext {
		ext = base + 5*time.Minute
	}
	if ext > p.MaxDuration {
		ext = p.MaxDuration
	}
	if ext < base {
		ext = base
	}
	return ext
}

// intentDeepDive reports whether an intent's payload requests deep-dive mode.
// It is only a request: execution honors it only when the feature flag is on.
func intentDeepDive(intent *db.Node) bool {
	if intent == nil {
		return false
	}
	var p struct {
		DeepDive bool `json:"deep_dive"`
	}
	if err := json.Unmarshal(intent.Payload, &p); err != nil {
		return false
	}
	return p.DeepDive
}

// hunterPlannerBlock is appended to the planner system prompt when deep dive is
// enabled so the planner knows how to request it without changing the default
// behaviour when the flag is off.
const hunterPlannerBlock = `

【深挖模式（deep-dive，可选，受功能开关控制）】：
- 仅有【高价值、值得多步连续验证的假设】（例如有强证据指向可利用链、需分步绕过/取证的高危候选）才在 add_intent 里设 deep_dive=true；常规枚举/单步验证保持默认 false。
- deep_dive 意图仍由你（规划者）唯一产出，worker 不得自派意图；它只在同一条意图内扩展步数/时长，并持久化 scratchpad/子待办供暂停/恢复后续跑。
- 系统仍强制所有预算/速率/范围/guard/P1.2/验证规则：候选漏洞必须经独立验证流程，绝不自动确认。`

func hunterWorkerPrompt(state *db.HunterState, policy DeepDivePolicy, turns int, dur time.Duration) string {
	var b strings.Builder
	b.WriteString("\n\n【深挖模式（deep-dive）——本条意图已启用扩展预算】\n")
	b.WriteString(fmt.Sprintf("边界：仍只做这一条意图；不得派生/执行其它意图；仍受范围、guard、代理、速率、预算与验证约束。硬上限：最多 %d 轮 / %s；超出会被强制收尾并保留已写回内容。\n", turns, dur))
	b.WriteString("用 hunter_state 工具持久化你的多步进展：scratchpad（当前假设、已验证/否定的点、下一步计划）与 subtodos（子步骤，建议 3-8 条，状态 pending/in_progress/completed）。每完成一个子步骤就更新，并传 add_step=true + step_note（简短记录本步结论）以便审计追踪；这些状态在暂停/恢复/重跑后仍保留。\n")
	b.WriteString("发现事实/资产/漏洞仍用 record_fact / insert_assets / report_finding 立即写回；候选漏洞必须交由独立验证流程，不得自行标记已确认。\n")
	if state != nil {
		b.WriteString("【持久化深挖状态（上次保存）】\n")
		if strings.TrimSpace(state.Scratchpad) != "" {
			b.WriteString("scratchpad:\n" + state.Scratchpad + "\n")
		} else {
			b.WriteString("scratchpad: (空)\n")
		}
		if len(state.Subtodos) > 0 {
			b.WriteString("subtodos:\n")
			for _, it := range state.Subtodos {
				b.WriteString(fmt.Sprintf("- [%s] %s\n", it.Status, it.Content))
			}
		} else {
			b.WriteString("subtodos: (空)\n")
		}
		b.WriteString(fmt.Sprintf("steps=%d\n", state.Steps))
	} else {
		b.WriteString("首次进入深挖：先用 hunter_state 记录 scratchpad 与 subtodos，再逐步推进。\n")
	}
	return b.String()
}

// SetDeepDivePolicy wires a per-run resolver for the deep-dive feature policy.
// nil or Enabled=false leaves all runs on the existing normal budget/prompt/tools.
func (w *Worker) SetDeepDivePolicy(fn func() DeepDivePolicy) { w.deepDivePolicyFn = fn }

// SetDeepDiveEnabled wires the planner/tool resolver that allows add_intent
// deep_dive requests. When nil/false the tool rejects deep_dive=true.
func (p *Planner) SetDeepDiveEnabled(fn func() bool) { p.deepDiveEnabledFn = fn }

func (p *Planner) deepDiveEnabled() bool { return p.deepDiveEnabledFn != nil && p.deepDiveEnabledFn() }

// SetDeepDiveEnabled records whether this ToolSet's planner may request deep dive.
func (t *ToolSet) SetDeepDiveEnabled(fn func() bool) { t.deepDiveEnabledFn = fn }

func (t *ToolSet) deepDiveEnabled() bool { return t.deepDiveEnabledFn != nil && t.deepDiveEnabledFn() }

// SetHunterRuntime wires persisted hunter state + trace emitter for this run.
func (t *ToolSet) SetHunterRuntime(state *db.HunterState, emit func(db.Activity)) {
	t.hunterState = state
	t.emitActivity = emit
}

// hunterStateTool is offered only to workers running an enabled deep-dive intent.
func (t *ToolSet) hunterStateTool() actool.CoreTool {
	return writeTool("hunter_state",
		"读取/更新当前深挖意图的持久化 scratchpad 与子步骤（跨暂停/恢复保留，并写入审计 trace）。字段都可选：传 scratchpad 覆盖笔记；传 todos 覆盖子步骤数组（content+status: pending|in_progress|completed，最多 12 条）；传 add_step=true 与 step_note 记录本步进展并递增步骤计数（每次完成一个子步骤调用一次）；都不传则只读取。",
		obj(map[string]any{
			"scratchpad": str("当前深挖笔记：假设、已证实/已否定点、下一步计划（上限 8000 字，密钥/PII 自动脱敏）"),
			"todos": map[string]any{"type": "array", "description": "子步骤数组（最多 12 条，覆盖旧值）", "items": obj(map[string]any{
				"content": str("子步骤内容"),
				"status":  map[string]any{"type": "string", "enum": []string{"pending", "in_progress", "completed"}},
			}, "content", "status")},
			"add_step":  map[string]any{"type": "boolean", "description": "是否递增步骤计数（每完成一个子步骤传 true）"},
			"step_note": str("本步简短记录（写入审计 trace 的 hunter_step 活动）"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("hunter_state 需要任务上下文"), nil
			}
			var a struct {
				Scratchpad *string          `json:"scratchpad"`
				Todos      *[]db.HunterTodo `json:"todos"`
				AddStep    bool             `json:"add_step"`
				StepNote   string           `json:"step_note"`
			}
			if len(strings.TrimSpace(string(in))) > 0 {
				if err := json.Unmarshal(in, &a); err != nil {
					return actool.Errorf(fmt.Sprintf("参数解析失败: %v", err)), nil
				}
			}
			// Need the intent id: ownerNode is the worker's claimed intent.
			intentID := t.ownerNode
			if intentID <= 0 {
				return actool.Errorf("hunter_state 仅可用于深挖意图 worker"), nil
			}
			if a.Scratchpad != nil || a.Todos != nil || a.AddStep || strings.TrimSpace(a.StepNote) != "" {
				state, err := t.ts.SaveHunterState(ctx, intentID, a.Scratchpad, a.Todos, a.AddStep, a.StepNote)
				if err != nil {
					return actool.Errorf(fmt.Sprintf("保存深挖状态失败: %v", err)), nil
				}
				t.hunterState = state
				note := db.SanitizeHunterStepNote(a.StepNote)
				if note == "" && a.AddStep {
					note = fmt.Sprintf("deep-dive step %d", state.Steps)
				}
				if t.emitActivity != nil && (a.AddStep || note != "") {
					stJSON, _ := json.Marshal(state)
					detail := truncateHunterRunes(string(stJSON), 4000)
					t.emitActivity(db.Activity{Kind: "hunter_step", Tool: "hunter_state", Summary: firstLine(note, 200), Detail: detail})
				}
				return jsonResult(map[string]any{"saved": true, "state": state})
			}
			state := t.hunterState
			if state == nil {
				if s, err := t.ts.GetHunterState(intentID); err == nil {
					state = s
				}
			}
			if state == nil {
				state = &db.HunterState{IntentID: intentID, ExplorationID: t.ts.ID(), Subtodos: []db.HunterTodo{}}
			}
			return jsonResult(map[string]any{"saved": false, "state": state})
		})
}

// truncateHunterRunes truncates by runes (never splits a UTF-8 sequence).
func truncateHunterRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
