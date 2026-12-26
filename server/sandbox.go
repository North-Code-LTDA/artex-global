package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/vault"
	actool "github.com/Autumn-27/norma/tool"
)

type sandboxRuntimeConfig struct {
	dir          string
	socket       string
	grantsDir    string
	egressSocket string
}

// loadSandboxRuntimeConfig resolves the sidecar broker paths. Production
// compose sets ARTEX_SANDBOX_DIR=/run/artex-sandbox; unit tests/dev without the
// sidecar keep it empty so every sandboxed bounty tool fails closed instead of
// silently running locally.
func loadSandboxRuntimeConfig(dataDir string) sandboxRuntimeConfig {
	dir := strings.TrimSpace(os.Getenv("ARTEX_SANDBOX_DIR"))
	sock := strings.TrimSpace(os.Getenv("ARTEX_SANDBOX_SOCKET"))
	grants := strings.TrimSpace(os.Getenv("ARTEX_SANDBOX_GRANTS_DIR"))
	if dir == "" && sock == "" {
		if st, err := os.Stat(sandbox.DefaultDir); err == nil && st.IsDir() {
			dir = sandbox.DefaultDir
		}
	}
	if dir == "" && sock == "" {
		return sandboxRuntimeConfig{}
	}
	if dir == "" {
		dir = filepath.Dir(sock)
		if clean := filepath.Clean(dir); clean == string(os.PathSeparator) || clean == filepath.Clean(os.TempDir()) {
			log.Printf("[sandbox] refusing unsafe derived sandbox dir %q from ARTEX_SANDBOX_SOCKET", dir)
			return sandboxRuntimeConfig{}
		}
	}
	if sock == "" {
		sock = filepath.Join(dir, "runner.sock")
	}
	if grants == "" {
		grants = filepath.Join(dir, "grants")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		log.Printf("[sandbox] create dir %s: %v", dir, err)
	} else {
		_ = os.Chmod(dir, 0o700)
	}
	if err := os.MkdirAll(grants, 0o700); err != nil {
		log.Printf("[sandbox] create grants dir %s: %v", grants, err)
	} else {
		_ = os.Chmod(grants, 0o700)
	}
	// Stale one-shot grants from a previous process are unusable (tokens live
	// only in the egress proxy's in-memory registry), so clear them at boot.
	if entries, err := os.ReadDir(grants); err == nil {
		for _, e := range entries {
			_ = os.Remove(filepath.Join(grants, e.Name()))
		}
	}
	if dataDir != "" {
		secureSandboxWorkRoots(dataDir)
	}
	return sandboxRuntimeConfig{
		dir:          dir,
		socket:       sock,
		grantsDir:    grants,
		egressSocket: filepath.Join(dir, "egress-proxy.sock"),
	}
}

// secureSandboxWorkRoots locks existing task/session workspaces to root 0700
// at boot (legacy 0755 dirs from pre-P4.1 data included). The sidecar runner
// later re-opens only the active task dir as 0770 with a per-task GID, so
// sandboxed code can never read another task's artifacts before/without that
// task's own prepared run.
func secureSandboxWorkRoots(dataDir string) {
	for _, name := range []string{"tasks", "sessions"} {
		root := filepath.Join(dataDir, name)
		if err := os.MkdirAll(root, 0o711); err != nil {
			log.Printf("[sandbox] work root %s: %v", root, err)
			continue
		}
		_ = os.Chmod(root, 0o711)
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, e := range entries {
			p := filepath.Join(root, e.Name())
			info, lerr := os.Lstat(p)
			if lerr != nil || info.Mode()&os.ModeSymlink != 0 {
				continue
			}
			_ = os.Lchown(p, 0, 0)
			if info.IsDir() {
				_ = os.Chmod(p, 0o700)
			} else if info.Mode().IsRegular() {
				_ = os.Chmod(p, 0o600)
			}
		}
	}
}

func randomRunID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func writeSandboxGrant(path string, g sandbox.Grant) error {
	raw, err := json.Marshal(g)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

// sandboxExecHook is the agent.SandboxExec implementation for bounty tasks. It
// issues a per-run egress token + wrapper token, writes a 0600 one-shot grant
// file consumed by the sidecar, calls the sidecar over its 0600 Unix socket and
// revokes everything as soon as the run returns.
func (s *Server) sandboxExecHook(ctx context.Context, req agent.SandboxExecRequest) (agent.SandboxExecResult, error) {
	ri := agent.RunInfoFrom(ctx)
	if ri.TaskID <= 0 || !agent.RequiresSandbox(ri.EngagementMode) {
		return agent.SandboxExecResult{}, errors.New("sandbox execution requires a task")
	}
	if s == nil || s.sandboxClient == nil || s.sandboxDir == "" || s.sandboxGrantsDir == "" {
		return agent.SandboxExecResult{}, errors.New("sandbox sidecar is not configured (fail-closed)")
	}
	if s.egressProxy == nil {
		return agent.SandboxExecResult{}, errors.New("egress proxy unavailable (fail-closed)")
	}
	if s.m == nil || s.m.pg == nil || s.m.pg.GetBool(settingEgressKillSwitch, false) {
		return agent.SandboxExecResult{}, errors.New("egress kill switch is active")
	}
	var grantSecrets map[string]string
	var secretValues []string
	if len(req.SecretRefs) > 0 {
		vals, list, verr := s.resolveVaultSecretMap(ctx, ri.TaskID, req.SecretRefs, "sandbox:"+req.Tool, "sandbox-bash")
		if verr != nil {
			return agent.SandboxExecResult{}, verr
		}
		total := 0
		for _, v := range vals {
			total += len(v)
		}
		if total > 48<<10 {
			return agent.SandboxExecResult{}, errors.New("injected sandbox secrets exceed grant size limit")
		}
		grantSecrets = vals
		secretValues = list
	}
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	maxTimeout := time.Duration(s.capabilityLimitValue(CapLimitSandboxMaxTimeout, normalizeCapabilityMode(ri.EngagementMode))) * time.Second
	if maxTimeout <= 0 {
		maxTimeout = 30 * time.Minute
	}
	if timeout > maxTimeout {
		timeout = maxTimeout
	}
	// P11: raw (non-proxy) sockets are only allowed when the operator explicitly
	// enabled the raw_sockets capability for this mode AND the task has a valid
	// scope/RoE policy/window. The allowlist is derived server-side from the
	// effective scope minus exclusions and enforced by per-run iptables rules.
	// The run timeout is clamped to the end of the authorized window so raw
	// rules cannot outlive that window.
	var directCIDRs []string
	if s.capabilityFeatureEnabled(CapFeatureRawSockets, ri.EngagementMode) {
		data, derr := s.m.pg.LoadTaskEgressPolicy(ri.TaskID)
		if derr != nil {
			return agent.SandboxExecResult{}, errors.New("raw_sockets policy load failed (fail-closed)")
		}
		if data == nil {
			return agent.SandboxExecResult{}, errors.New("raw_sockets requires an engagement policy/scope (fail-closed)")
		}
		pol := egress.BuildPolicy(data, s.egressResolver)
		if werr := egress.CheckWindow(pol.Window, time.Now().UTC()); werr != nil {
			return agent.SandboxExecResult{}, werr
		}
		clamped, cerrW := clampRawSocketTimeout(timeout, pol.Window.EndAt, time.Now())
		if cerrW != nil {
			return agent.SandboxExecResult{}, cerrW
		}
		timeout = clamped
		cidrs, cerr := egress.DirectScopeCIDRs(ctx, data, s.egressResolver, 512)
		if cerr != nil {
			return agent.SandboxExecResult{}, cerr
		}
		directCIDRs = cidrs
	}
	ttl := timeout + 300*time.Second
	if ttl < 5*time.Minute {
		ttl = 5 * time.Minute
	}
	if ttl > toolTokenMaxTTL {
		ttl = toolTokenMaxTTL
	}
	runID, err := randomRunID()
	if err != nil {
		return agent.SandboxExecResult{}, err
	}
	proxyToken, err := s.egressProxy.IssueToken(ri.TaskID, ttl)
	if err != nil {
		return agent.SandboxExecResult{}, errors.New("failed to issue egress credential")
	}
	defer s.egressProxy.RevokeToken(proxyToken)

	caPEM, err := os.ReadFile(s.egressProxy.CAFile())
	if err != nil || len(caPEM) == 0 {
		return agent.SandboxExecResult{}, errors.New("egress proxy CA unavailable")
	}

	var toolToken string
	if s.toolchainEnabledForMode(ri.EngagementMode) {
		tok, err := s.toolTokenForTTL(ri.TaskID, ri.IntentID, ttl)
		if err != nil || tok == "" {
			return agent.SandboxExecResult{}, errors.New("failed to issue wrapper credential")
		}
		toolToken = tok
		defer s.revokeToolToken(toolToken, time.Now().Add(ttl))
	}

	grant := sandbox.Grant{
		RunID:      runID,
		TaskID:     ri.TaskID,
		IntentID:   ri.IntentID,
		ProxyToken: proxyToken,
		ToolToken:  toolToken,
		CAPEM:      string(caPEM),
		ExpiresAt:  time.Now().Add(ttl).Unix(),
		Secrets:    grantSecrets,
	}
	grantPath := filepath.Join(s.sandboxGrantsDir, runID+".json")
	if err := writeSandboxGrant(grantPath, grant); err != nil {
		log.Printf("[sandbox] write grant failed: %v", err)
		return agent.SandboxExecResult{}, errors.New("failed to write sandbox grant")
	}
	defer os.Remove(grantPath)

	// P12: allow this run to reach loopback ports of this task's active managed
	// network sessions (never another task's ports). Best-effort: DB errors
	// simply expose no pivot ports (existing proxy/scope rules still apply).
	var loopbackPorts []int
	if sess, lerr := s.m.pg.ListNetworkSessions(ri.TaskID, true, 32); lerr == nil {
		seen := map[int]bool{}
		for _, ns := range sess {
			if ns == nil || ns.LocalPort <= 0 || ns.LocalPort > 65535 || seen[ns.LocalPort] {
				continue
			}
			seen[ns.LocalPort] = true
			loopbackPorts = append(loopbackPorts, ns.LocalPort)
			if len(loopbackPorts) >= 16 {
				break
			}
		}
		sort.Ints(loopbackPorts)
	}
	cctx, cancel := context.WithTimeout(ctx, timeout+30*time.Second)
	defer cancel()
	res, err := s.sandboxClient.Exec(cctx, sandbox.ExecRequest{
		RunID:         runID,
		Command:       req.Command,
		WorkingDir:    req.WorkingDir,
		TimeoutMS:     int(timeout / time.Millisecond),
		Env:           sanitizeSandboxEnv(req.Env),
		Stdin:         req.Stdin,
		DirectCIDRs:   directCIDRs,
		LoopbackPorts: loopbackPorts,
	})
	if err != nil {
		return agent.SandboxExecResult{}, err
	}
	if len(secretValues) > 0 {
		res.Output = vault.Redact(res.Output, secretValues)
	}
	return agent.SandboxExecResult{
		Output:   res.Output,
		ExitCode: res.ExitCode,
		TimedOut: res.TimedOut,
		Canceled: res.Canceled,
		Error:    res.Error,
	}, nil
}

// sandboxHealth is exposed in diagnostics so the UI/operator can see whether
// the sidecar socket is reachable without running a command.
func (s *Server) sandboxHealth(ctx context.Context) error {
	if s == nil || s.sandboxClient == nil || s.sandboxClient.SocketPath() == "" {
		return fmt.Errorf("sandbox sidecar socket not configured")
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return s.sandboxClient.Health(cctx)
}

// formatSandboxToolResult turns a sandbox outcome into the same tool-result
// shape the SDK Bash/custom commands return (bounded output + exit/timeout note).
func formatSandboxToolResult(tc *actool.ToolContext, res agent.SandboxExecResult, timeout time.Duration) actool.Result {
	out := res.Output
	isErr := false
	switch {
	case res.TimedOut:
		if strings.TrimSpace(out) == "" {
			out = "(no output)"
		}
		out += fmt.Sprintf("\n\n[command timed out after %s]", timeout)
		isErr = true
	case res.Canceled:
		if strings.TrimSpace(out) == "" {
			out = "(no output)"
		}
		out += "\n\n[command canceled]"
		isErr = true
	case res.Error != "" || res.ExitCode != 0:
		if strings.TrimSpace(out) == "" {
			out = "(no output)"
		}
		if res.Error != "" {
			out += "\n\n[failed to run: " + res.Error + "]"
		} else {
			out += fmt.Sprintf("\n\n[exit code %d]", res.ExitCode)
		}
		isErr = true
	}
	if strings.TrimSpace(out) == "" {
		out = "(command produced no output)"
	}
	if tc != nil {
		out = actool.Capture(tc, out)
	}
	if isErr {
		return actool.Errorf(out)
	}
	return actool.Text(out)
}

// sanitizeSandboxEnv is defense-in-depth on the server side: only non-secret
// whitelisted toolchain/custom env keys may cross the broker socket. Tokens,
// proxy and CA variables are always discarded and rebuilt by the runner.
func sanitizeSandboxEnv(in []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, kv := range in {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" || seen[k] || strings.ContainsAny(k+v, "\x00\n\r") {
			continue
		}
		up := strings.ToUpper(k)
		if strings.Contains(up, "TOKEN") || strings.Contains(up, "PROXY") || strings.Contains(up, "SECRET") ||
			strings.Contains(up, "PASSWORD") || strings.Contains(up, "API_KEY") || strings.Contains(up, "CERT") ||
			strings.Contains(up, "CA_") {
			continue
		}
		if k == "ARTEX_ENGAGEMENT_MODE" || k == "ARTEX_TOOL_TIMEOUT" || strings.HasPrefix(k, "TOOL_") {
			seen[k] = true
			out = append(out, k+"="+v)
		}
	}
	return out
}

// syncSandboxKillSwitch applies the kill switch to the sandbox runner: ON
// terminates active runs/sessions and locks iptables down (sticky in the runner
// until explicit resume); OFF clears that sticky lockdown. A race with an
// in-flight exec hook is closed by the runner's lockedDown flag.
func (s *Server) syncSandboxKillSwitch(ctx context.Context, on bool) error {
	if s == nil || s.sandboxClient == nil || s.sandboxSocket == "" {
		return nil
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if on {
		if err := s.sandboxClient.EmergencyStop(cctx); err != nil {
			// Leave network-session rows active/pending so reconciliation can
			// retry after the runner is reachable again (no false verified).
			return err
		}
		// The runner cancelled all sessions; confirm each cancellation, close/
		// verify tracked network sessions and revoke their egress tokens.
		s.closeAllNetworkSessions(ctx, "kill switch")
		return nil
	}
	return s.sandboxClient.Resume(cctx)
}

// emergencySandboxStop terminates active sandbox execs/sessions and locks down
// dynamic iptables allow rules when the operator activates the kill switch.
func (s *Server) emergencySandboxStop(ctx context.Context) {
	if err := s.syncSandboxKillSwitch(ctx, true); err != nil {
		log.Printf("[sandbox] emergency stop failed: %v", err)
	}
}

func (s *Server) resumeSandboxNetwork(ctx context.Context) {
	if err := s.syncSandboxKillSwitch(ctx, false); err != nil {
		log.Printf("[sandbox] resume after kill switch failed: %v", err)
	}
}

// clampRawSocketTimeout bounds a raw-sockets run to the authorized policy
// window end. If the window ends in less than one second (or is invalid/ended)
// it fails closed rather than extending a raw rule past window_end.
func clampRawSocketTimeout(timeout time.Duration, endRaw string, now time.Time) (time.Duration, error) {
	endRaw = strings.TrimSpace(endRaw)
	if endRaw == "" {
		return timeout, nil
	}
	end, err := time.Parse(time.RFC3339, endRaw)
	if err != nil {
		return 0, errors.New("raw_sockets invalid policy window end (fail-closed)")
	}
	remaining := end.Sub(now)
	if remaining <= 0 {
		return 0, errors.New("raw_sockets authorized window has ended")
	}
	if remaining < time.Second {
		return 0, errors.New("raw_sockets authorized window ends too soon (fail-closed)")
	}
	if remaining < timeout {
		return remaining, nil
	}
	return timeout, nil
}
