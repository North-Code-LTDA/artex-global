package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/vault"
)

// Toolchain binary/dir locations in the ARTEX container. They are package vars
// so tests can point at isolated fixtures. The sandbox sidecar hides these raw
// binaries (tmpfs mount) and only exposes /api/toolchain/{authorize,exec,ingest}
// through the per-run broker, so arbitrary agent code never executes them.
var (
	toolchainBinDir       = "/opt/artex-tools/bin"
	toolchainWordlistDir  = "/usr/share/artex/wordlists"
	toolchainTemplatesDir = "/opt/nuclei-templates"
	toolchainMaxOutput    = 4 << 20
)

var toolchainWrapWordlistRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
var toolchainParamRe = regexp.MustCompile(`^[A-Za-z0-9_.\[\]-]{1,64}$`)

type toolchainExecRequest struct {
	TaskID        int64             `json:"task_id"`
	IntentID      int64             `json:"intent_id,omitempty"`
	Tool          string            `json:"tool"`
	Target        string            `json:"target"`
	Datasources   []string          `json:"datasources,omitempty"`
	Depth         int               `json:"depth,omitempty"`
	Record        string            `json:"record,omitempty"`
	Wordlist      string            `json:"wordlist,omitempty"`
	Param         string            `json:"param,omitempty"`
	Timeout       int               `json:"timeout,omitempty"`
	Script        string            `json:"script,omitempty"`         // impacket script
	Protocol      string            `json:"protocol,omitempty"`       // nxc protocol
	Username      string            `json:"username,omitempty"`       // AD username
	Domain        string            `json:"domain,omitempty"`         // AD domain
	DCIP          string            `json:"dc_ip,omitempty"`          // DC host/IP
	Command       string            `json:"command,omitempty"`        // optional command for exec scripts / -x
	Collection    string            `json:"collection,omitempty"`     // bloodhound collection
	Action        string            `json:"action,omitempty"`         // certipy action
	Template      string            `json:"template,omitempty"`       // certipy template
	CA            string            `json:"ca,omitempty"`             // certipy CA
	Ports         string            `json:"ports,omitempty"`          // nmap -p
	Scripts       string            `json:"scripts,omitempty"`        // nmap NSE scripts
	ServiceDetect bool              `json:"service_detect,omitempty"` // nmap -sV
	TopPorts      int               `json:"top_ports,omitempty"`      // nmap --top-ports
	Secrets       map[string]string `json:"secrets,omitempty"`        // key -> vault://ref
}

type cappedBuffer struct {
	buf bytes.Buffer
	max int
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	remain := c.max - c.buf.Len()
	if remain <= 0 {
		return len(p), nil
	}
	if len(p) > remain {
		_, _ = c.buf.Write(p[:remain])
		return len(p), nil
	}
	_, _ = c.buf.Write(p)
	return len(p), nil
}

// toolchainExec executes one pinned recon binary with a server-built argv
// (never shell) after re-validating task mode, flags, scope/exclusions and
// passive allowlist. HTTP/active tools receive a short-lived per-run egress
// credential; the token is scrubbed from returned stdout/stderr.
func (s *Server) toolchainExec(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	var req toolchainExecRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !s.requireToolTokenFor(w, r, req.TaskID, req.IntentID, r.Header.Get("X-ARTEX-Tool-Token")) {
		return
	}
	fail := func(code int, msg string) { writeErr(w, code, msg) }
	if s.m == nil || s.m.pg == nil {
		fail(http.StatusServiceUnavailable, "database unavailable")
		return
	}
	if s.m.pg.GetBool(settingEgressKillSwitch, false) {
		fail(http.StatusForbidden, "egress kill switch is active")
		return
	}
	tool := strings.ToLower(strings.TrimSpace(req.Tool))
	action, ok := toolchainWrappers[tool]
	if !ok {
		fail(http.StatusBadRequest, "unsupported tool wrapper")
		return
	}
	task, err := s.m.pg.GetTask(req.TaskID)
	if err != nil {
		fail(http.StatusInternalServerError, err.Error())
		return
	}
	if task == nil {
		fail(http.StatusNotFound, "task not found")
		return
	}
	mode := task.EngagementMode
	if !s.toolchainEnabledForMode(mode) {
		fail(http.StatusForbidden, "toolchain is disabled for this mode/engagement")
		return
	}
	if (action == "active" || action == "network" || action == "ad") && !s.activeToolsEnabledForMode(mode) {
		fail(http.StatusForbidden, "active tool wrappers are disabled for this mode/engagement: "+tool)
		return
	}
	if (action == "network" || action == "ad") && mode != "pentest" && mode != "redteam" {
		fail(http.StatusForbidden, "direct AD/network wrappers are only allowed in pentest/redteam engagements (bounty is proxy-only)")
		return
	}
	data, err := s.m.pg.LoadTaskEgressPolicy(req.TaskID)
	if err != nil {
		fail(http.StatusInternalServerError, err.Error())
		return
	}
	if data == nil {
		fail(http.StatusForbidden, "no campaign policy/scope available (fail-closed)")
		return
	}
	pol := egress.BuildPolicy(data, s.egressResolver)
	if err := egress.CheckWindow(pol.Window, time.Now().UTC()); err != nil {
		fail(http.StatusForbidden, err.Error())
		return
	}
	target := req.Target
	if target == "" || len(target) > 2048 || target != strings.TrimSpace(target) || strings.ContainsAny(target, "\r\n\t\x00") {
		fail(http.StatusBadRequest, "invalid target")
		return
	}
	timeoutSec := s.toolchainTimeoutSeconds(mode, tool, req.Timeout)

	// P12 vault injection: resolve secrets only for direct AD/network wrappers
	// (server-side execution boundary). Values stay ephemeral in this call and
	// are redacted from all returned output.
	var secretValues map[string]string
	var secretPlain []string
	if len(req.Secrets) > 0 {
		if action != "ad" && action != "network" {
			fail(http.StatusForbidden, "vault secret injection is only supported for AD/network wrappers")
			return
		}
		vals, list, verr := s.resolveVaultSecretMap(r.Context(), req.TaskID, req.Secrets, "toolchain:"+tool, "toolchain:"+tool)
		if verr != nil {
			fail(http.StatusForbidden, verr.Error())
			return
		}
		secretValues = map[string]string{}
		for k, v := range vals {
			secretValues[strings.ToLower(k)] = v
		}
		secretPlain = list
	}

	// Build argv + env per tool with strict validated inputs.
	args, stdin, proxyNeeded, err := s.buildToolchainArgv(r.Context(), tool, action, pol, req, target, mode, secretValues)
	if err != nil {
		fail(http.StatusForbidden, err.Error())
		return
	}
	tmpDir, err := os.MkdirTemp("", "artex-toolchain-")
	if err != nil {
		fail(http.StatusInternalServerError, "temp dir unavailable")
		return
	}
	defer os.RemoveAll(tmpDir)

	var proxyToken, proxyURL, caPath string
	if proxyNeeded {
		if s.egressProxy == nil {
			fail(http.StatusServiceUnavailable, "pinned egress proxy unavailable (fail-closed)")
			return
		}
		proxyToken, err = s.egressProxy.IssueToken(req.TaskID, time.Duration(timeoutSec+30)*time.Second)
		if err != nil {
			fail(http.StatusInternalServerError, "failed to issue egress credential")
			return
		}
		defer s.egressProxy.RevokeToken(proxyToken)
		proxyURL = "http://" + "task:" + proxyToken + "@" + s.egressProxy.Addr()
		caPath = s.egressProxy.CAFile()
	}
	// Tools that write structured output to a file (ffuf, arjun) get a
	// dedicated server-side path inside the per-run temp dir.
	ffufOut := ""
	outputFile := ""
	switch tool {
	case "ffuf":
		ffufOut = filepath.Join(tmpDir, "ffuf.json")
		outputFile = ffufOut
	case "arjun":
		outputFile = filepath.Join(tmpDir, "arjun.json")
	}
	upper := strings.ToUpper(tool)
	finalArgs := make([]string, 0, len(args))
	for _, a := range args {
		a = strings.ReplaceAll(a, "{{PROXY_URL}}", proxyURL)
		a = strings.ReplaceAll(a, "{{FFUF_OUT}}", ffufOut)
		a = strings.ReplaceAll(a, "{{WORDLIST}}", req.Wordlist)
		a = strings.ReplaceAll(a, "{{TMPDIR}}", tmpDir)
		finalArgs = append(finalArgs, a)
	}
	bin, berr := resolveToolchainBinaryPath(tool, req)
	if berr != nil {
		fail(http.StatusServiceUnavailable, "tool binary not available")
		return
	}
	env := []string{
		"PATH=/opt/artex-tools/bin:/usr/local/bin:/usr/bin:/bin",
		"HOME=" + tmpDir,
		"TMPDIR=" + tmpDir,
		"LANG=C.UTF-8",
	}
	if proxyNeeded {
		pu := proxyURL
		env = append(env,
			"HTTP_PROXY="+pu, "HTTPS_PROXY="+pu, "ALL_PROXY="+pu,
			"http_proxy="+pu, "https_proxy="+pu, "all_proxy="+pu,
			"NO_PROXY=", "no_proxy=",
			"SSL_CERT_FILE="+caPath, "CURL_CA_BUNDLE="+caPath,
			"REQUESTS_CA_BUNDLE="+caPath, "NODE_EXTRA_CA_CERTS="+caPath,
		)
	}
	if len(secretValues) > 0 {
		keys := make([]string, 0, len(secretValues))
		for k := range secretValues {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			up := strings.ToUpper(k)
			if !vault.ValidEnvKey(k) {
				continue
			}
			v := secretValues[k]
			env = append(env, "ARTEX_SECRET_"+up+"="+v)
			// Also provide a 0600 file for tools that accept credential files;
			// the temp dir is removed when execution returns.
			fp := filepath.Join(tmpDir, "secret_"+k)
			if werr := os.WriteFile(fp, []byte(v), 0o600); werr == nil {
				env = append(env, "ARTEX_SECRET_"+up+"_FILE="+fp)
			}
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(timeoutSec)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, finalArgs...)
	cmd.Dir = tmpDir
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			return cmd.Process.Kill()
		}
		return nil
	}
	cmd.WaitDelay = 2 * time.Second
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	maxOutput := s.capabilityLimitInt(CapLimitToolchainOutputBytes, mode)
	if maxOutput <= 0 {
		maxOutput = toolchainMaxOutput
	}
	stderrMax := s.capabilityLimitInt(CapLimitToolchainStderrBytes, mode)
	if stderrMax <= 0 {
		stderrMax = 1 << 20
	}
	stdout := &cappedBuffer{max: maxOutput}
	stderr := &cappedBuffer{max: stderrMax}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	runErr := cmd.Run()
	timedOut := ctx.Err() == context.DeadlineExceeded
	exitCode := 0
	if runErr != nil {
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			exitCode = ee.ExitCode()
		} else {
			exitCode = -1
		}
	}
	outStr := stdout.buf.String()
	if outputFile != "" {
		if raw, rerr := os.ReadFile(outputFile); rerr == nil {
			outStr = string(raw)
			if len(outStr) > maxOutput {
				outStr = outStr[:maxOutput]
			}
		}
	}
	errStr := stderr.buf.String()
	redactVals := append([]string(nil), secretPlain...)
	if proxyToken != "" {
		redactVals = append(redactVals, proxyToken)
	}
	if len(redactVals) > 0 {
		outStr = vault.Redact(outStr, redactVals)
		errStr = vault.Redact(errStr, redactVals)
	}
	resp := map[string]any{
		"ok": true, "tool": upper, "exit_code": exitCode, "timed_out": timedOut,
		"stdout": outStr, "stderr": errStr,
	}
	if tool == "nmap" {
		if parsed := parseNmapXML(outStr); parsed != nil {
			resp["parsed"] = parsed
		}
	}
	if tool == "bloodhound" || tool == "bloodhound-python" || tool == "bloodhound-ce-python" {
		if arts := s.saveToolchainArtifacts(req.TaskID, tmpDir); len(arts) > 0 {
			resp["artifacts"] = arts
		}
	}
	if exitCode == -1 && !timedOut {
		resp["ok"] = false
		resp["error"] = "tool execution failed"
	}
	writeJSON(w, http.StatusOK, resp)
}

// toolchainTimeoutSeconds resolves the effective per-run wrapper timeout from
// the capability profile, applying high sanity bounds and the sqlmap cap.
func (s *Server) toolchainTimeoutSeconds(mode, tool string, requested int) int {
	timeoutSec := requested
	if timeoutSec <= 0 {
		timeoutSec = s.capabilityLimitInt(CapLimitToolchainDefaultTimeout, mode)
	}
	if timeoutSec <= 0 {
		timeoutSec = 300
	}
	if timeoutSec < 5 {
		timeoutSec = 5
	}
	maxTimeout := s.capabilityLimitInt(CapLimitToolchainMaxTimeout, mode)
	if maxTimeout <= 0 {
		maxTimeout = 1800
	}
	if timeoutSec > maxTimeout {
		timeoutSec = maxTimeout
	}
	if tool == "sqlmap" {
		sqlmapMax := s.capabilityLimitInt(CapLimitToolchainSqlmapTimeout, mode)
		if sqlmapMax <= 0 {
			sqlmapMax = 1200
		}
		if timeoutSec > sqlmapMax {
			timeoutSec = sqlmapMax
		}
	}
	return timeoutSec
}

// buildToolchainArgv validates tool-specific inputs against policy/allowlists
// and returns argv (with placeholders), optional stdin, and whether the pinned
// proxy must be injected.
func (s *Server) buildToolchainArgv(ctx context.Context, tool, action string, pol *egress.Policy, req toolchainExecRequest, target, mode string, secrets map[string]string) ([]string, string, bool, error) {
	if action == "ad" || action == "network" {
		return s.buildADNetworkArgv(ctx, tool, action, pol, req, target, mode, secrets)
	}
	switch tool {
	case "subfinder":
		host, err := passiveTargetHost(target)
		if err != nil {
			return nil, "", false, err
		}
		if err := s.checkToolchainScope(ctx, pol, mode, host, "", ""); err != nil {
			return nil, "", false, err
		}
		sources := intersectStrings(s.toolchainAllowedPassive(tool), req.Datasources)
		if len(sources) == 0 {
			return nil, "", false, errors.New("no configured passive datasource for subfinder")
		}
		return []string{"-d", host, "-s", strings.Join(sources, ","), "-json", "-silent"}, "", false, nil
	case "gau":
		host, err := passiveTargetHost(target)
		if err != nil {
			return nil, "", false, err
		}
		if err := s.checkToolchainScope(ctx, pol, mode, host, "", ""); err != nil {
			return nil, "", false, err
		}
		sources := intersectStrings(s.toolchainAllowedPassive("gau"), req.Datasources)
		if len(sources) == 0 {
			return nil, "", false, errors.New("no configured passive datasource for gau")
		}
		return []string{"--json", "--providers", strings.Join(sources, ","), "--threads", "2", host}, "", false, nil
	case "waybackurls":
		host, err := passiveTargetHost(target)
		if err != nil {
			return nil, "", false, err
		}
		if err := s.checkToolchainScope(ctx, pol, mode, host, "", ""); err != nil {
			return nil, "", false, err
		}
		sources := intersectStrings(s.toolchainAllowedPassive("waybackurls"), req.Datasources)
		if len(sources) == 0 {
			return nil, "", false, errors.New("wayback datasource is not configured")
		}
		return []string{host}, "", false, nil
	case "dnsx":
		host, err := normalizeToolchainHost(target, true)
		if err != nil {
			return nil, "", false, errors.New("invalid DNS target")
		}
		if err := s.checkToolchainScope(ctx, pol, mode, host, "", ""); err != nil {
			return nil, "", false, err
		}
		record := strings.ToLower(strings.TrimSpace(req.Record))
		if record == "" {
			record = "a"
		}
		flags := map[string][]string{
			"a": {"-a"}, "aaaa": {"-aaaa"}, "cname": {"-cname"}, "mx": {"-mx"},
			"txt": {"-txt"}, "ns": {"-ns"}, "all": {"-a", "-aaaa", "-cname", "-mx", "-txt", "-ns"},
		}[record]
		if flags == nil {
			return nil, "", false, errors.New("invalid record type")
		}
		rate := s.capabilityLimitInt(CapLimitToolchainDNSRate, mode)
		if rate <= 0 {
			rate = 20
		}
		args := append([]string{"-silent", "-json", "-rate-limit", strconv.Itoa(rate)}, flags...)
		return args, host + "\n", false, nil
	case "httpx":
		u, err := parseToolchainHTTPURL(target)
		if err != nil {
			return nil, "", false, err
		}
		if err := s.checkToolchainScope(ctx, pol, mode, u.Hostname(), u.Path, target); err != nil {
			return nil, "", false, err
		}
		return []string{"-u", target, "-json", "-silent", "-nc", "-proxy", "{{PROXY_URL}}"}, "", true, nil
	case "katana":
		u, err := parseToolchainHTTPURL(target)
		if err != nil {
			return nil, "", false, err
		}
		if err := s.checkToolchainScope(ctx, pol, mode, u.Hostname(), u.Path, target); err != nil {
			return nil, "", false, err
		}
		depth := req.Depth
		if depth <= 0 {
			depth = 2
		}
		maxDepth := s.capabilityLimitInt(CapLimitToolchainMaxDepth, mode)
		if maxDepth <= 0 {
			maxDepth = 5
		}
		if depth > maxDepth {
			depth = maxDepth
		}
		return []string{"-u", target, "-jsonl", "-silent", "-proxy", "{{PROXY_URL}}", "-d", fmt.Sprintf("%d", depth)}, "", true, nil
	case "ffuf":
		u, err := parseToolchainHTTPURL(target)
		if err != nil {
			return nil, "", false, err
		}
		if !strings.Contains(target, "FUZZ") {
			return nil, "", false, errors.New("ffuf target must contain FUZZ")
		}
		if err := s.checkToolchainScope(ctx, pol, mode, u.Hostname(), u.Path, target); err != nil {
			return nil, "", false, err
		}
		wl := strings.TrimSpace(req.Wordlist)
		if wl == "" {
			wl = "common.txt"
		}
		if !toolchainWrapWordlistRe.MatchString(wl) || strings.Contains(wl, "..") {
			return nil, "", false, errors.New("invalid wordlist name (basename only)")
		}
		base, err := filepath.EvalSymlinks(toolchainWordlistDir)
		if err != nil {
			return nil, "", false, errors.New("wordlist directory not installed")
		}
		wlPath, err := filepath.EvalSymlinks(filepath.Join(base, wl))
		if err != nil || !strings.HasPrefix(wlPath, base+string(os.PathSeparator)) {
			return nil, "", false, errors.New("wordlist not found")
		}
		if info, err := os.Stat(wlPath); err != nil || !info.Mode().IsRegular() {
			return nil, "", false, errors.New("wordlist not found")
		}
		// Replace the placeholder with the validated absolute path via a safe
		// placeholder token; the wordlist basename regex prevents traversal.
		args := []string{"-u", target, "-w", filepath.Join(toolchainWordlistDir, wl), "-of", "json", "-o", "{{FFUF_OUT}}", "-x", "{{PROXY_URL}}", "-t", "2", "-s"}
		return args, "", true, nil
	case "nuclei":
		u, err := parseToolchainHTTPURL(target)
		if err != nil {
			return nil, "", false, err
		}
		if err := s.checkToolchainScope(ctx, pol, mode, u.Hostname(), u.Path, target); err != nil {
			return nil, "", false, err
		}
		if info, err := os.Stat(toolchainTemplatesDir); err != nil || !info.IsDir() {
			return nil, "", false, errors.New("nuclei templates directory not installed")
		}
		return []string{"-u", target, "-jsonl", "-silent", "-nc", "-duc", "-proxy", "{{PROXY_URL}}", "-t", toolchainTemplatesDir}, "", true, nil
	case "sqlmap":
		u, err := parseToolchainHTTPURL(target)
		if err != nil {
			return nil, "", false, err
		}
		if err := s.checkToolchainScope(ctx, pol, mode, u.Hostname(), u.Path, target); err != nil {
			return nil, "", false, err
		}
		args := []string{"-u", target, "--batch", "--proxy", "{{PROXY_URL}}", "--output-dir", "{{TMPDIR}}",
			"--level", "1", "--risk", "1", "--threads", "1", "--timeout", "10", "--retries", "1"}
		if p := strings.TrimSpace(req.Param); p != "" {
			if !toolchainParamRe.MatchString(p) {
				return nil, "", false, errors.New("invalid sqlmap parameter")
			}
			args = append(args, "-p", p)
		}
		return args, "", true, nil
	case "dalfox":
		u, err := parseToolchainHTTPURL(target)
		if err != nil {
			return nil, "", false, err
		}
		if err := s.checkToolchainScope(ctx, pol, mode, u.Hostname(), u.Path, target); err != nil {
			return nil, "", false, err
		}
		// JSON to stdout, silent logs, single worker and a low fixed request
		// rate; the pinned proxy enforces scope/rate at request time.
		return []string{
			"scan", target, "-f", "json", "-S", "--no-color",
			"--proxy", "{{PROXY_URL}}", "--workers", "1", "--rate-limit", "5",
			"--timeout", "10", "--scan-timeout", "60",
		}, "", true, nil
	case "arjun":
		u, err := parseToolchainHTTPURL(target)
		if err != nil {
			return nil, "", false, err
		}
		if err := s.checkToolchainScope(ctx, pol, mode, u.Hostname(), u.Path, target); err != nil {
			return nil, "", false, err
		}
		// arjun has no --proxy flag; toolchainExec injects the pinned proxy via
		// HTTP(S)_PROXY/ALL_PROXY env. JSON results are written inside the
		// per-run temp dir and read back by toolchainExec.
		return []string{
			"-u", target, "-o", "{{TMPDIR}}/arjun.json",
			"-t", "1", "-T", "10", "--rate-limit", "5", "-q",
		}, "", true, nil
	default:
		_ = action
		return nil, "", false, errors.New("unsupported tool wrapper")
	}
}

func parseToolchainHTTPURL(raw string) (*url.URL, error) {
	if raw == "" || raw != strings.TrimSpace(raw) || strings.ContainsAny(raw, "\r\n\t\x00") {
		return nil, errors.New("target must be an absolute http(s) URL without credentials")
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		return nil, errors.New("target must be an absolute http(s) URL without credentials")
	}
	normHost, herr := validateHostnameOrIP(u.Hostname())
	if herr != nil {
		return nil, errors.New("invalid target host")
	}
	if port := u.Port(); port != "" {
		u.Host = net.JoinHostPort(normHost, port)
	} else if strings.Contains(normHost, ":") {
		u.Host = "[" + normHost + "]"
	} else {
		u.Host = normHost
	}
	return u, nil
}

func intersectStrings(allowed, requested []string) []string {
	if len(allowed) == 0 {
		return nil
	}
	if len(requested) == 0 {
		out := append([]string(nil), allowed...)
		return out
	}
	want := map[string]bool{}
	for _, r := range requested {
		r = strings.ToLower(strings.TrimSpace(r))
		if r != "" {
			want[r] = true
		}
	}
	var out []string
	for _, a := range allowed {
		if want[a] {
			out = append(out, a)
		}
	}
	return out
}
