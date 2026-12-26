package server

import (
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// toolchainPromptBlock is appended when the wrapper toolchain is enabled for the
// task engagement mode. It describes only the structured wrappers, never raw non-proxied
// tools; browser/Playwright remain disabled in bounty (P1.2 gate).
func (s *Server) toolchainPromptBlock(mode string) string {
	if !s.toolchainEnabledForMode(mode) {
		return ""
	}
	passive := s.passiveDatasources()
	passiveText := "(未配置任何第三方被动数据源——subfinder/gau/waybackurls 将被拒绝)"
	if len(passive) > 0 {
		passiveText = strings.Join(passive, ", ")
	}
	activeText := "默认关闭（需服务端开启 active tools 能力）"
	if s.activeToolsEnabledForMode(mode) {
		activeText = "已开启，但仍受范围/guard/代理/速率/时间窗约束"
	}
	return fmt.Sprintf(`【赏金工具链包装器（服务端已启用 bounty_toolchain_enabled）】
只能通过 Bash 调用结构化包装器 `+"`artex-bounty-tool <tool> ...`"+`；不要直接调用裸工具或试图绕过代理/guard。
- HTTP 主动探测（固定代理 pinado + guard/rate/budget）：artex-bounty-tool httpx --target URL；artex-bounty-tool katana --target URL --depth 2
- DNS 主动解析（仅授权范围 + 限速）：artex-bounty-tool dnsx --target HOST
- 被动第三方数据源（仅已配置允许列表：%s）：artex-bounty-tool subfinder --target DOMAIN；gau --target DOMAIN；waybackurls --target DOMAIN
- 主动扫描（%s）：ffuf --target URL --wordlist NAME；nuclei --target URL；sqlmap --target URL
包装器只输出结构化 JSON，并自动把范围内的资产/事实通过内部 API 写入任务图谱（越界项被拒绝并计数）。nuclei/ffuf/sqlmap 的命中只是线索：候选漏洞仍需你用 report_finding 上报（需真实可复现证据，之后由独立验证器验证，绝不自动确认）。浏览器/Playwright/MCP 在 bounty 模式保持禁用。`, passiveText, activeText)
}

// toolAPIBaseURL is the loopback ARTEX API used by wrapper commands in
// non-sandboxed (pentest/redteam) runs. Override with ARTEX_API_URL when the
// server listens elsewhere.
func toolAPIBaseURL() string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_API_URL")); v != "" {
		return strings.TrimRight(v, "/")
	}
	return "http://127.0.0.1:8787"
}

func (s *Server) toolchainTokenTTL(mode string) time.Duration {
	maxTimeout := s.capabilityLimitInt(CapLimitToolchainMaxTimeout, mode)
	if maxTimeout <= 0 {
		maxTimeout = 1800
	}
	ttl := time.Duration(maxTimeout+120) * time.Second
	if ttl < 5*time.Minute {
		ttl = 5 * time.Minute
	}
	if ttl > toolTokenTTL {
		ttl = toolTokenTTL
	}
	return ttl
}

// toolchainEnv returns the environment for wrapper invocations (never logged).
// Empty unless the toolchain feature is enabled for the mode. Bounty runs get
// only task/intent ids: the sandbox broker injects the wrapper token/API URL
// per run (never worker env). Pentest/redteam runs are not sandboxed, so they
// receive a short-lived task+intent-bound ARTEX_TOOL_TOKEN (TTL derived from the
// profile toolchain timeout and revoked when the worker run ends) and the
// loopback ARTEX_TOOL_API_URL. Activity output is scrubbed of the token.
func (s *Server) toolchainEnv(taskID, intentID int64, mode string) []string {
	if !s.toolchainEnabledForMode(mode) || taskID <= 0 {
		return nil
	}
	env := []string{
		fmt.Sprintf("ARTEX_TASK_ID=%d", taskID),
		"ARTEX_ENGAGEMENT_MODE=" + mode,
	}
	if intentID > 0 {
		env = append(env, fmt.Sprintf("ARTEX_INTENT_ID=%d", intentID))
	}
	if mode == db.EngagementModeBounty {
		return env
	}
	tok, err := s.toolTokenForTTL(taskID, intentID, s.toolchainTokenTTL(mode))
	if err != nil || tok == "" {
		log.Printf("[toolchain] failed to issue per-run wrapper token task=%d mode=%s: %v", taskID, mode, err)
		return env
	}
	timeout := s.capabilityLimitInt(CapLimitToolchainDefaultTimeout, mode)
	if timeout <= 0 {
		timeout = 300
	}
	env = append(env,
		"ARTEX_TOOL_TOKEN="+tok,
		"ARTEX_TOOL_API_URL="+toolAPIBaseURL(),
		fmt.Sprintf("ARTEX_TOOL_TIMEOUT=%d", timeout),
	)
	return env
}
