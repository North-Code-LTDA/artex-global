package server

import (
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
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
	passiveText := "(no passive third-party datasource configured — subfinder/gau/waybackurls will be denied)"
	if len(passive) > 0 {
		passiveText = strings.Join(passive, ", ")
	}
	activeText := "off by default (server must enable active tools capability)"
	if s.activeToolsEnabledForMode(mode) {
		activeText = "enabled, still bound by scope/guard/proxy/rate/time window"
	}
	if agent.PromptLanguage() == "pt-BR" {
		return fmt.Sprintf(`【Wrappers de toolchain de bounty (bounty_toolchain_enabled habilitado no servidor)】
Use apenas via Bash os wrappers estruturados `+"`artex-bounty-tool <tool> ...`"+`; não chame ferramentas cruas nem tente contornar proxy/guard.
- Sondagem HTTP ativa (proxy fixo + guard/rate/budget): artex-bounty-tool httpx --target URL; artex-bounty-tool katana --target URL --depth 2
- Resolução DNS ativa (somente escopo autorizado + rate limit): artex-bounty-tool dnsx --target HOST
- Fontes passivas de terceiros (somente allowlist configurada: %s): artex-bounty-tool subfinder --target DOMAIN; gau --target DOMAIN; waybackurls --target DOMAIN
- Varredura ativa (%s): ffuf --target URL --wordlist NAME; nuclei --target URL; sqlmap --target URL
Os wrappers retornam somente JSON estruturado e gravam ativos/fatos no grafo da tarefa via API interna (itens fora do escopo são rejeitados e contados). Hits de nuclei/ffuf/sqlmap são apenas pistas: candidatos continuam exigindo report_finding com evidência reproduzível e verificação independente; nunca são confirmados automaticamente. Navegador/Playwright/MCP permanecem desabilitados no modo bounty.`, passiveText, activeText)
	}
	return fmt.Sprintf(`【Bounty toolchain wrappers (server bounty_toolchain_enabled is on)】
Use only the structured wrappers via Bash: `+"`artex-bounty-tool <tool> ...`"+`; never invoke raw tools or attempt to bypass proxy/guard.
- Active HTTP probing (pinned proxy + guard/rate/budget): artex-bounty-tool httpx --target URL; artex-bounty-tool katana --target URL --depth 2
- Active DNS resolution (authorized scope + rate limit only): artex-bounty-tool dnsx --target HOST
- Passive third-party sources (configured allowlist only: %s): artex-bounty-tool subfinder --target DOMAIN; gau --target DOMAIN; waybackurls --target DOMAIN
- Active scanning (%s): ffuf --target URL --wordlist NAME; nuclei --target URL; sqlmap --target URL
Wrappers return structured JSON only and automatically write in-scope assets/facts to the task graph through the internal API (out-of-scope items are rejected and counted). nuclei/ffuf/sqlmap hits are leads only: candidates still require report_finding with reproducible evidence and independent verification; they are never auto-confirmed. Browser/Playwright/MCP stay disabled in bounty mode.`, passiveText, activeText)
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
