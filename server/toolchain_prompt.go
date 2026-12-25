package server

import (
	"fmt"
	"os"
	"strings"
)

// toolchainPromptBlock is appended (bounty only) when the wrapper toolchain is
// enabled. It describes only the structured wrappers, never raw non-proxied
// tools; browser/Playwright remain disabled in bounty (P1.2 gate).
func (s *Server) toolchainPromptBlock() string {
	if !s.bountyToolchainEnabledBool() {
		return ""
	}
	passive := s.passiveDatasources()
	passiveText := "(未配置任何第三方被动数据源——subfinder/gau/waybackurls 将被拒绝)"
	if len(passive) > 0 {
		passiveText = strings.Join(passive, ", ")
	}
	activeText := "默认关闭（需服务端开启 bounty_active_tools_enabled）"
	if s.bountyActiveToolsEnabledBool() {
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

// toolchainEnv returns the per-run environment for wrapper invocations. Empty
// unless the task is in bounty mode and the toolchain flag is on. The token is
// never logged; only the in-container tools receive it.
func (s *Server) toolchainEnv(taskID, intentID int64, mode string) []string {
	if mode != "bounty" || !s.bountyToolchainEnabledBool() || taskID <= 0 {
		return nil
	}
	token, err := s.toolAPIToken()
	if err != nil || token == "" {
		return nil
	}
	base := strings.TrimSpace(os.Getenv("ARTEX_TOOL_API_URL"))
	if base == "" {
		base = "http://127.0.0.1:8787"
	}
	env := []string{
		"ARTEX_API_URL=" + strings.TrimRight(base, "/"),
		"ARTEX_TOOL_TOKEN=" + token,
		fmt.Sprintf("ARTEX_TASK_ID=%d", taskID),
		"ARTEX_ENGAGEMENT_MODE=" + mode,
	}
	if intentID > 0 {
		env = append(env, fmt.Sprintf("ARTEX_INTENT_ID=%d", intentID))
	}
	return env
}
