package server

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

type toolchainTokenEntry struct {
	token     string
	expiresAt time.Time
}

// registerToolchainToken records the token behind a per-run file handle. The
// registry is authoritative for revocation: cleanup must never rely on reading
// the file (the agent can delete/truncate/overwrite it).
func (s *Server) registerToolchainToken(path, token string, ttl time.Duration) {
	path, token = strings.TrimSpace(path), strings.TrimSpace(token)
	if s == nil || path == "" || token == "" {
		return
	}
	if ttl <= 0 {
		ttl = toolTokenTTL
	}
	s.toolchainTokenMu.Lock()
	if s.toolchainTokenByFile == nil {
		s.toolchainTokenByFile = map[string]toolchainTokenEntry{}
	}
	s.toolchainTokenByFile[path] = toolchainTokenEntry{token: token, expiresAt: time.Now().Add(ttl)}
	s.toolchainTokenMu.Unlock()
}

// toolchainTokenFileRoot returns the private runtime token dir, if resolvable.
func (s *Server) toolchainTokenFileRoot() string {
	base := ""
	if s != nil && s.m != nil {
		base = s.m.dir
	}
	if base == "" {
		base = os.TempDir()
	}
	return filepath.Clean(filepath.Join(base, "runtime", "toolchain-tokens"))
}

func pathInsideDir(dir, ref string) (string, bool) {
	dir, ref = filepath.Clean(dir), filepath.Clean(strings.TrimSpace(ref))
	rel, err := filepath.Rel(dir, ref)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return "", false
	}
	return ref, true
}

// looksLikeToolToken accepts only the stateless HMAC token shape (v1.task.intent.exp.hmac)
// so cleanup fallback never treats a filesystem path as a token.
func looksLikeToolToken(ref string) bool {
	parts := strings.Split(strings.TrimSpace(ref), ".")
	if len(parts) != 5 || parts[0] != "v1" {
		return false
	}
	for _, p := range parts[1:4] {
		if p == "" {
			return false
		}
		if _, err := strconv.ParseInt(p, 10, 64); err != nil {
			return false
		}
	}
	if len(parts[4]) != 64 {
		return false
	}
	if _, err := hex.DecodeString(parts[4]); err != nil {
		return false
	}
	return true
}

// gcToolchainTokenFiles removes expired map entries and orphan/stale files from
// the private runtime token directory. Called at server boot (New) and reusable
// by tests/ops; it never follows symlinks and never touches the runtime bin dir.
func (s *Server) gcToolchainTokenFiles() {
	if s == nil {
		return
	}
	s.gcToolTokenLedger()
	now := time.Now()
	expiredPaths := []string{}
	active := map[string]bool{}
	s.toolchainTokenMu.Lock()
	for path, e := range s.toolchainTokenByFile {
		if !e.expiresAt.IsZero() && !e.expiresAt.After(now) {
			expiredPaths = append(expiredPaths, path)
			delete(s.toolchainTokenByFile, path)
			continue
		}
		active[filepath.Clean(path)] = true
	}
	s.toolchainTokenMu.Unlock()
	for _, p := range expiredPaths {
		if p, ok := pathInsideDir(s.toolchainTokenFileRoot(), p); ok {
			_ = os.Remove(p)
		}
	}
	dir := s.toolchainTokenFileRoot()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		p := filepath.Join(dir, e.Name())
		if !active[filepath.Clean(p)] {
			_ = os.Remove(p)
		}
	}
}

// toolchainPromptBlock is appended when the wrapper toolchain is enabled for the
// task engagement mode. It describes only the structured wrappers, never raw non-proxied
// tools; browser/Playwright remain disabled in bounty (P1.2 gate).
func (s *Server) toolchainPromptBlock(mode string) string {
	lang := agent.PromptLanguage()
	capacityPT := `【Capacidades P11 — sandbox rootless, navegador/MCP e web_search】
- Todo processo/script/interpretador/Bash roda confinado no sandbox rootless por run (sem egresso direto; apenas proxy fixado/API internos). Não tente burlar guard/proxy/sandbox; credenciais nunca vão para env/argv/transcript.
- Browser/Playwright/MCP e web_search ficam disponíveis por padrão quando campanha/escopo/RoE existem e o perfil de capacidade permite (sem hard-block em bounty). MCP stdio roda dentro do sandbox com proxy fixado; MCP HTTP/SSE usa o proxy da tarefa; web_search usa o proxy controlado com allowlist do backend de busca.
- Use ferramentas MCP/browser e web_search para mapear superfícies e coletar evidências reais dentro do escopo; requisições fora do escopo/janela/rate continuam bloqueadas pelo guard/proxy. Shell interativo PTY e tarefas em background seguem indisponíveis no sandbox por run.
- P12 cofre/rede: para credenciais registradas pelo operador no cofre use refs opacas vault://... (Bash aceita secrets: {"chave":"vault://..."}; wrappers AD/rede aceitam --password-ref/--hash-ref); valores são injetados só no processo filho, auditados e redigidos na saída — nunca imprima/envie segredos brutos. Em pentest/redteam com network_sessions+raw_sockets habilitados, use network_session_start/list/stop para pivôs/SOCKS/port-forward/listeners/reverse-shell/C2 (TTL/escopo/RoE; cleanup automático) e artex-bounty-tool nmap|nxc|netexec|impacket|certipy|bloodhound|enum4linux para AD/rede server-side em JSON.`
	capacityEN := `【P11 capabilities — rootless sandbox, browser/MCP and web_search】
- Every process/script/interpreter/Bash runs confined in the per-run rootless sandbox (no direct egress; pinned proxy/internal APIs only). Never bypass guard/proxy/sandbox; credentials never go into env/argv/transcript.
- Browser/Playwright/MCP and web_search are available by default when campaign/scope/RoE exist and the capability profile allows them (no bounty hard block). Stdio MCP runs inside the sandbox through the pinned proxy; HTTP/SSE MCP uses the task proxy; web_search uses the controlled search-backend allowlist proxy.
- Use MCP/browser tools and web_search to map surface and collect real evidence inside scope; out-of-scope/window/rate requests remain blocked by the guard/proxy. Interactive PTY shells and background tasks remain unavailable in the per-run sandbox.
- P12 vault/network: for operator-registered credentials use opaque vault://... refs (Bash accepts secrets: {"key":"vault://..."}; AD/network wrappers accept --password-ref/--hash-ref); values are injected only into the child process, audited and redacted from output — never print/emit raw secrets. In pentest/redteam with network_sessions+raw_sockets enabled, use network_session_start/list/stop for pivots/SOCKS/port-forward/listeners/reverse-shell/C2 (TTL/scope/RoE; automatic cleanup) and artex-bounty-tool nmap|nxc|netexec|impacket|certipy|bloodhound|enum4linux for server-side AD/network JSON wrappers.`
	if !s.toolchainEnabledForMode(mode) {
		if lang == "pt-BR" {
			return capacityPT
		}
		return capacityEN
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
	if lang == "pt-BR" {
		return fmt.Sprintf(`【Wrappers de toolchain (toolchain habilitado no servidor)】
Use apenas via Bash os wrappers estruturados `+"`artex-bounty-tool <tool> ...`"+`; não chame ferramentas cruas nem tente contornar proxy/guard.
- Sondagem HTTP ativa (proxy fixo + guard/rate/budget): artex-bounty-tool httpx --target URL; artex-bounty-tool katana --target URL --depth 2
- Resolução DNS ativa (somente escopo autorizado + rate limit): artex-bounty-tool dnsx --target HOST
- Fontes passivas de terceiros (somente allowlist configurada: %s): artex-bounty-tool subfinder --target DOMAIN; gau --target DOMAIN; waybackurls --target DOMAIN
- Varredura ativa (%s): ffuf --target URL --wordlist NAME; nuclei --target URL; sqlmap --target URL; dalfox --target URL; arjun --target URL
Os wrappers retornam somente JSON estruturado e gravam ativos/fatos no grafo da tarefa via API interna (itens fora do escopo são rejeitados e contados). Hits de nuclei/ffuf/sqlmap/dalfox/arjun são apenas pistas: candidatos continuam exigindo report_finding com evidência reproduzível e verificação independente; nunca são confirmados automaticamente.
%s`, passiveText, activeText, capacityPT)
	}
	return fmt.Sprintf(`【Toolchain wrappers (server toolchain is on)】
Use only the structured wrappers via Bash: `+"`artex-bounty-tool <tool> ...`"+`; never invoke raw tools or attempt to bypass proxy/guard.
- Active HTTP probing (pinned proxy + guard/rate/budget): artex-bounty-tool httpx --target URL; artex-bounty-tool katana --target URL --depth 2
- Active DNS resolution (authorized scope + rate limit only): artex-bounty-tool dnsx --target HOST
- Passive third-party sources (configured allowlist only: %s): artex-bounty-tool subfinder --target DOMAIN; gau --target DOMAIN; waybackurls --target DOMAIN
- Active scanning (%s): ffuf --target URL --wordlist NAME; nuclei --target URL; sqlmap --target URL; dalfox --target URL; arjun --target URL
Wrappers return structured JSON only and automatically write in-scope assets/facts to the task graph through the internal API (out-of-scope items are rejected and counted). nuclei/ffuf/sqlmap/dalfox/arjun hits are leads only: candidates still require report_finding with reproducible evidence and independent verification; they are never auto-confirmed.
%s`, passiveText, activeText, capacityEN)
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
	// Margin above the longest allowed tool run (max 7200s) so a token never
	// expires mid-execution. The cap is configurable per mode via the profile
	// (toolchain_token_ttl_sec, default 4h, hard ceiling 24h).
	margin := int64(300)
	ttl := time.Duration(int64(maxTimeout)+margin) * time.Second
	if ttl < 5*time.Minute {
		ttl = 5 * time.Minute
	}
	if limit := time.Duration(s.capabilityLimitValue(CapLimitToolchainTokenTTL, mode)) * time.Second; limit > 0 && ttl > limit {
		ttl = limit
	}
	if ttl > toolTokenMaxTTL {
		ttl = toolTokenMaxTTL
	}
	if ttl < time.Minute {
		ttl = time.Minute
	}
	return ttl
}

// toolchainRuntimeTokenDir returns the private 0700 directory where per-run
// wrapper token files are written (never inside a world-readable workspace).
func (s *Server) toolchainRuntimeTokenDir() (string, error) {
	base := ""
	if s != nil && s.m != nil {
		base = s.m.dir
	}
	if base == "" {
		base = os.TempDir()
	}
	dir := filepath.Join(base, "runtime", "toolchain-tokens")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", err
	}
	return dir, nil
}

// toolchainWrapperCandidates lists the installed wrapper path (container) and a
// dev fallback, so the runtime shim can exec the real wrapper without recursion.
func toolchainWrapperCandidates() []string {
	out := []string{}
	if v := strings.TrimSpace(os.Getenv("ARTEX_TOOL_WRAPPER_PATH")); v != "" {
		out = append(out, v)
	}
	out = append(out, "/usr/local/bin/artex-bounty-tool", "scripts/toolchain/artex-bounty-tool")
	return out
}

func toolchainRealWrapperPath() string {
	for _, c := range toolchainWrapperCandidates() {
		if st, err := os.Stat(c); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0 {
			if abs, aerr := filepath.Abs(c); aerr == nil {
				return abs
			}
			return c
		}
	}
	return ""
}

// ensureToolchainShim creates a 0700 runtime shim named artex-bounty-tool that
// reads ARTEX_TOOL_TOKEN_FILE and exports ARTEX_TOOL_TOKEN only into the wrapper
// process (never into the agent BashEnv). This keeps existing wrappers working
// without placing the raw token in the agent environment; native file-reading
// wrappers also receive ARTEX_TOOL_TOKEN_FILE directly.
func (s *Server) ensureToolchainShim() (string, error) {
	real := toolchainRealWrapperPath()
	if real == "" {
		return "", nil
	}
	dir, err := s.toolchainRuntimeTokenDir()
	if err != nil {
		return "", err
	}
	shimDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(shimDir, 0o700); err != nil {
		return "", err
	}
	_ = os.Chmod(shimDir, 0o700)
	path := filepath.Join(shimDir, "artex-bounty-tool")
	quoted := "'" + strings.ReplaceAll(real, "'", "'\\''") + "'"
	body := "#!/bin/sh\n" +
		"if [ -n \"${ARTEX_TOOL_TOKEN_FILE:-}\" ] && [ -r \"$ARTEX_TOOL_TOKEN_FILE\" ]; then\n" +
		"  ARTEX_TOOL_TOKEN=\"$(cat \"$ARTEX_TOOL_TOKEN_FILE\")\"\n" +
		"  export ARTEX_TOOL_TOKEN\n" +
		"fi\n" +
		"exec " + quoted + " \"$@\"\n"
	if raw, rerr := os.ReadFile(path); rerr != nil || string(raw) != body {
		if err := os.WriteFile(path, []byte(body), 0o700); err != nil {
			return "", err
		}
		_ = os.Chmod(path, 0o700)
	}
	return shimDir, nil
}

// writeToolchainTokenFile writes one opaque token to a fresh 0600 file so the
// token never appears in BashEnv/transcripts. The wrapper reads the path from
// ARTEX_TOOL_TOKEN_FILE; cleanupToolchainSecret removes it and revokes the token.
func (s *Server) writeToolchainTokenFile(taskID, intentID int64, token string) (string, error) {
	dir, err := s.toolchainRuntimeTokenDir()
	if err != nil {
		return "", err
	}
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	path := filepath.Join(dir, fmt.Sprintf("task-%d-intent-%d-%s.token", taskID, intentID, hex.EncodeToString(buf)))
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return "", err
	}
	if _, err := f.WriteString(token); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return "", err
	}
	return path, nil
}

// toolTokenRevocationUntil derives the natural expiry from a wrapper token so
// the revocation map entry can expire with it (bounded fallback 5m).
func toolTokenRevocationUntil(token string) time.Time {
	now := time.Now()
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) == 5 {
		if exp, err := strconv.ParseInt(parts[3], 10, 64); err == nil && exp > now.Unix() {
			return time.Unix(exp, 0).Add(5 * time.Minute)
		}
	}
	return now.Add(5 * time.Minute)
}

// cleanupToolchainSecret handles the per-run cleanup callback: revokes the
// token from the server-side file registry (never reading the file, which may
// have been deleted/truncated/overwritten by the agent), removes the file if it
// is inside the private runtime dir, and only falls back to treating the ref as
// a token when it has the exact stateless token shape (never a filesystem path).
func (s *Server) cleanupToolchainSecret(ref string) {
	ref = strings.TrimSpace(ref)
	if ref == "" || s == nil {
		return
	}
	token := ""
	s.toolchainTokenMu.Lock()
	if s.toolchainTokenByFile != nil {
		if entry, ok := s.toolchainTokenByFile[ref]; ok {
			token = entry.token
			delete(s.toolchainTokenByFile, ref)
		}
	}
	s.toolchainTokenMu.Unlock()
	if token == "" && looksLikeToolToken(ref) {
		token = ref
	}
	if token != "" {
		s.revokeToolToken(token, toolTokenRevocationUntil(token))
	}
	if p, ok := pathInsideDir(s.toolchainTokenFileRoot(), ref); ok {
		_ = os.Remove(p)
	}
}

// toolchainEnv returns the environment for wrapper invocations (never logged).
// Empty unless the toolchain feature is enabled for the mode. Bounty runs get
// only task/intent ids: the sandbox broker injects the wrapper token/API URL
// per run (never worker env). Pentest/redteam runs are not sandboxed, so they
// receive ARTEX_TOOL_TOKEN_FILE pointing to a 0600 per-run task+intent-bound
// token file (TTL derived from the profile toolchain timeout and revoked+removed
// when the worker run ends) plus the loopback ARTEX_TOOL_API_URL. The raw token
// never enters BashEnv/transcripts; activity output is still scrubbed defensively.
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
	ttl := s.toolchainTokenTTL(mode)
	tok, err := s.toolTokenForTTL(taskID, intentID, ttl)
	if err != nil || tok == "" {
		log.Printf("[toolchain] failed to issue per-run wrapper token task=%d mode=%s: %v", taskID, mode, err)
		return env
	}
	tokenFile, err := s.writeToolchainTokenFile(taskID, intentID, tok)
	if err != nil || tokenFile == "" {
		log.Printf("[toolchain] failed to write per-run token file task=%d mode=%s: %v", taskID, mode, err)
		return env
	}
	s.registerToolchainToken(tokenFile, tok, ttl)
	timeout := s.capabilityLimitInt(CapLimitToolchainDefaultTimeout, mode)
	if timeout <= 0 {
		timeout = 300
	}
	env = append(env,
		"ARTEX_TOOL_TOKEN_FILE="+tokenFile,
		"ARTEX_TOOL_API_URL="+toolAPIBaseURL(),
		fmt.Sprintf("ARTEX_TOOL_TIMEOUT=%d", timeout),
	)
	if shimDir, serr := s.ensureToolchainShim(); serr == nil && shimDir != "" {
		pathEnv := os.Getenv("PATH")
		if pathEnv == "" {
			pathEnv = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
		}
		env = append(env, "PATH="+shimDir+":"+pathEnv)
	}
	return env
}
