package server

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
)

func writeP11FakeTool(t *testing.T, dir, name, body string) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func p11ToolchainEnabled(t *testing.T, f *p4Fixture) {
	t.Helper()
	restore := p8SaveCapabilitySetting(t, f)
	t.Cleanup(restore)
	if _, err := f.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingCapabilityProfiles); err != nil {
		t.Fatal(err)
	}
	f.s.applyCapabilityHooks()
	if err := f.pg.SetBool(settingBountyToolchainEnabled, true); err != nil {
		t.Fatal(err)
	}
	if err := f.pg.SetBool(settingBountyActiveToolsEnabled, true); err != nil {
		t.Fatal(err)
	}
}

func TestP11ToolchainDalfoxArjunArgvAuthorizeAndScope(t *testing.T) {
	f := newP4Fixture(t)
	p11ToolchainEnabled(t, f)
	for _, tool := range []string{"dalfox", "arjun"} {
		if toolchainWrappers[tool] != "active" {
			t.Fatalf("toolchainWrappers[%q] = %q, want active", tool, toolchainWrappers[tool])
		}
	}

	token, err := f.s.toolTokenFor(f.taskID, 0)
	if err != nil {
		t.Fatal(err)
	}
	data, err := f.pg.LoadTaskEgressPolicy(f.taskID)
	if err != nil || data == nil {
		t.Fatalf("load bounty policy: data=%v err=%v", data, err)
	}
	pol := egress.BuildPolicy(data, f.s.egressResolver)

	dalfoxTarget := "https://" + f.host + "/search?q=1"
	args, stdin, proxyNeeded, err := f.s.buildToolchainArgv(context.Background(), "dalfox", "active", pol,
		toolchainExecRequest{TaskID: f.taskID}, dalfoxTarget, db.EngagementModeBounty, nil)
	if err != nil {
		t.Fatalf("dalfox buildToolchainArgv: %v", err)
	}
	wantDalfox := []string{
		"scan", dalfoxTarget, "-f", "json", "-S", "--no-color",
		"--proxy", "{{PROXY_URL}}", "--workers", "1", "--rate-limit", "5",
		"--timeout", "10", "--scan-timeout", "60",
	}
	if !reflect.DeepEqual(args, wantDalfox) || stdin != "" || !proxyNeeded {
		t.Fatalf("dalfox argv mismatch: args=%v stdin=%q proxyNeeded=%v", args, stdin, proxyNeeded)
	}

	arjunTarget := "https://" + f.host + "/api"
	args, stdin, proxyNeeded, err = f.s.buildToolchainArgv(context.Background(), "arjun", "active", pol,
		toolchainExecRequest{TaskID: f.taskID}, arjunTarget, db.EngagementModeBounty, nil)
	if err != nil {
		t.Fatalf("arjun buildToolchainArgv: %v", err)
	}
	wantArjun := []string{
		"-u", arjunTarget, "-o", "{{TMPDIR}}/arjun.json",
		"-t", "1", "-T", "10", "--rate-limit", "5", "-q",
	}
	if !reflect.DeepEqual(args, wantArjun) || stdin != "" || !proxyNeeded {
		t.Fatalf("arjun argv mismatch: args=%v stdin=%q proxyNeeded=%v", args, stdin, proxyNeeded)
	}
	if !containsArgPair(wantDalfox, "--proxy", "{{PROXY_URL}}") {
		t.Fatal("dalfox --proxy must use the server placeholder")
	}

	// Authorize allow path in bounty: active + proxy_required.
	for _, tc := range []struct{ tool, target string }{
		{"dalfox", dalfoxTarget},
		{"arjun", arjunTarget},
	} {
		status, out := f.toolRequest(t, f.s.toolchainAuthorize, map[string]any{
			"task_id": f.taskID, "tool": tc.tool, "target": tc.target,
		}, token)
		if status != http.StatusOK || out["allowed"] != true || out["action"] != "active" ||
			out["proxy_required"] != true || out["tool"] != tc.tool {
			t.Fatalf("authorize %s allowed path wrong: status=%d out=%v", tc.tool, status, out)
		}
	}

	// Pentest tasks with derived company RoE scope support both wrappers too.
	ptTask, err := f.m.CreateTaskWithOptions("p11 pentest toolchain", "goal", db.TaskCreateOptions{
		EngagementMode: db.EngagementModePentest, CompanyIDs: []int64{f.company},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.m.DeleteTask(ptTask.ID, DeleteTaskOptions{}) })
	ptID, _ := parseTaskID(ptTask.ID)
	ptData, err := f.pg.LoadTaskEgressPolicy(ptID)
	if err != nil || ptData == nil {
		t.Fatalf("load pentest policy: data=%v err=%v", ptData, err)
	}
	ptPol := egress.BuildPolicy(ptData, f.s.egressResolver)
	ptTok, err := f.s.toolTokenFor(ptID, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"dalfox", "arjun"} {
		target := "https://" + f.host + "/pentest"
		_, _, proxyNeeded, err := f.s.buildToolchainArgv(context.Background(), tool, "active", ptPol,
			toolchainExecRequest{TaskID: ptID}, target, db.EngagementModePentest, nil)
		if err != nil || !proxyNeeded {
			t.Fatalf("pentest %s argv failed: proxyNeeded=%v err=%v", tool, proxyNeeded, err)
		}
		status, out := f.toolRequest(t, f.s.toolchainAuthorize, map[string]any{
			"task_id": ptID, "tool": tool, "target": target,
		}, ptTok)
		if status != http.StatusOK || out["allowed"] != true || out["action"] != "active" || out["proxy_required"] != true {
			t.Fatalf("pentest authorize %s failed: status=%d out=%v", tool, status, out)
		}
	}

	// Out-of-scope, exclusion, credentials and bad schemes are rejected by
	// buildToolchainArgv and authorize; exec fails closed with 403.
	badTargets := []string{
		"https://evil.example/",
		"https://excluded." + f.host + "/x",
		"https://user:pass@" + f.host + "/x",
		"ftp://" + f.host + "/x",
	}
	for _, tool := range []string{"dalfox", "arjun"} {
		for _, target := range badTargets {
			if _, _, _, err := f.s.buildToolchainArgv(context.Background(), tool, "active", pol,
				toolchainExecRequest{TaskID: f.taskID}, target, db.EngagementModeBounty, nil); err == nil {
				t.Fatalf("buildToolchainArgv %s accepted bad target %q", tool, target)
			}
			if _, out := f.toolRequest(t, f.s.toolchainAuthorize, map[string]any{
				"task_id": f.taskID, "tool": tool, "target": target,
			}, token); out["allowed"] == true {
				t.Fatalf("authorize %s accepted bad target %q: %v", tool, target, out)
			}
			if status, _ := f.toolRequest(t, f.s.toolchainExec, map[string]any{
				"task_id": f.taskID, "tool": tool, "target": target,
			}, token); status != http.StatusForbidden {
				t.Fatalf("exec %s bad target %q status=%d want 403", tool, target, status)
			}
		}
	}

	// Redteam no_touch host is rejected for both wrappers.
	rtTask, err := f.m.CreateTaskWithOptions("p11 redteam no_touch", "goal", db.TaskCreateOptions{
		EngagementMode: db.EngagementModeRedteam, CompanyIDs: []int64{f.company},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.m.DeleteTask(rtTask.ID, DeleteTaskOptions{}) })
	rtID, _ := parseTaskID(rtTask.ID)
	plan, err := f.pg.EnsureRedTeamPlan(rtID)
	if err != nil || plan == nil {
		t.Fatalf("ensure redteam plan: plan=%v err=%v", plan, err)
	}
	plan.RoE.NoTouch = []string{"blocked." + f.host}
	if err := f.pg.SaveRedTeamPlan(plan); err != nil {
		t.Fatal(err)
	}
	rtData, err := f.pg.LoadTaskEgressPolicy(rtID)
	if err != nil || rtData == nil {
		t.Fatalf("load redteam policy: data=%v err=%v", rtData, err)
	}
	rtPol := egress.BuildPolicy(rtData, f.s.egressResolver)
	rtTok, err := f.s.toolTokenFor(rtID, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"dalfox", "arjun"} {
		target := "https://blocked." + f.host + "/x"
		if _, _, _, err := f.s.buildToolchainArgv(context.Background(), tool, "active", rtPol,
			toolchainExecRequest{TaskID: rtID}, target, db.EngagementModeRedteam, nil); err == nil {
			t.Fatalf("redteam no_touch %s target accepted", tool)
		}
		if _, out := f.toolRequest(t, f.s.toolchainAuthorize, map[string]any{
			"task_id": rtID, "tool": tool, "target": target,
		}, rtTok); out["allowed"] == true {
			t.Fatalf("redteam no_touch authorize %s allowed: %v", tool, out)
		}
	}

	// active_tools opt-in off denies authorize and exec (403).
	if err := f.pg.SetBool(settingBountyActiveToolsEnabled, false); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ tool, target string }{
		{"dalfox", dalfoxTarget},
		{"arjun", arjunTarget},
	} {
		_, out := f.toolRequest(t, f.s.toolchainAuthorize, map[string]any{
			"task_id": f.taskID, "tool": tc.tool, "target": tc.target,
		}, token)
		if out["allowed"] != false || !strings.Contains(str(out["reason"]), "active tool wrappers are disabled") {
			t.Fatalf("authorize %s with active_tools off: %v", tc.tool, out)
		}
		status, _ := f.toolRequest(t, f.s.toolchainExec, map[string]any{
			"task_id": f.taskID, "tool": tc.tool, "target": tc.target,
		}, token)
		if status != http.StatusForbidden {
			t.Fatalf("exec %s with active_tools off status=%d want 403", tc.tool, status)
		}
	}
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

func TestP11ToolchainDalfoxArjunExecProxyOutputAndRedaction(t *testing.T) {
	f := newP4Fixture(t)
	p11ToolchainEnabled(t, f)

	binDir := testTempDir(t)
	capDir := testTempDir(t)
	// Fake dalfox: record argv/env, echo proxy on stderr and inside JSON stdout
	// so the test verifies both argv placeholder resolution and token scrubbing.
	dalfoxScript := strings.ReplaceAll(`
printf '%s\n' "$@" > "__CAPDIR__/dalfox.args"
env > "__CAPDIR__/dalfox.env"
proxy=""
prev=""
for a in "$@"; do
  if [ "$prev" = "--proxy" ]; then proxy="$a"; fi
  prev="$a"
done
echo "proxy=$proxy" >&2
printf '{"findings":[{"inject_type":"DOM-XSS","data":"https://example.test/search?q=1","payload":"<script>alert(1)</script>","proof":"%s"}]}\n' "$proxy"
`, "__CAPDIR__", capDir)
	writeP11FakeTool(t, binDir, "dalfox", dalfoxScript)

	// Fake arjun: record argv/env, write JSON to -o file (stdout noise must be
	// ignored), and echo HTTP_PROXY so scrubbing is verified for file+stderr.
	arjunScript := strings.ReplaceAll(`
out=""
prev=""
for a in "$@"; do
  if [ "$prev" = "-o" ]; then out="$a"; fi
  prev="$a"
done
printf '%s\n' "$@" > "__CAPDIR__/arjun.args"
env > "__CAPDIR__/arjun.env"
echo "envproxy=${HTTP_PROXY:-}" >&2
echo "stdout-noise-must-be-ignored"
printf '{"https://example.test/api":{"params":{"GET":["id","sort"],"POST":[]},"debug":"%s"}}' "${HTTP_PROXY:-}" > "$out"
`, "__CAPDIR__", capDir)
	writeP11FakeTool(t, binDir, "arjun", arjunScript)

	oldBin := toolchainBinDir
	toolchainBinDir = binDir
	t.Cleanup(func() { toolchainBinDir = oldBin })

	token, err := f.s.toolTokenFor(f.taskID, 0)
	if err != nil {
		t.Fatal(err)
	}
	dalfoxTarget := "https://" + f.host + "/search?q=1"
	status, out := f.toolRequest(t, f.s.toolchainExec, map[string]any{
		"task_id": f.taskID, "tool": "dalfox", "target": dalfoxTarget,
	}, token)
	if status != http.StatusOK || out["ok"] != true {
		t.Fatalf("dalfox exec failed: status=%d out=%v", status, out)
	}
	dalfoxStdout, _ := out["stdout"].(string)
	dalfoxStderr, _ := out["stderr"].(string)
	if !strings.Contains(dalfoxStdout, `"DOM-XSS"`) || !strings.Contains(dalfoxStdout, `"findings"`) {
		t.Fatalf("dalfox stdout is not JSON findings: %q", dalfoxStdout)
	}
	if !strings.Contains(dalfoxStdout, "[REDACTED]") || !strings.Contains(dalfoxStderr, "[REDACTED]") {
		t.Fatalf("dalfox proxy token was not redacted: stdout=%q stderr=%q", dalfoxStdout, dalfoxStderr)
	}

	dalfoxArgsRaw, err := os.ReadFile(filepath.Join(capDir, "dalfox.args"))
	if err != nil {
		t.Fatal(err)
	}
	dalfoxArgs := strings.Split(strings.TrimSpace(string(dalfoxArgsRaw)), "\n")
	wantPrefix := []string{"scan", dalfoxTarget, "-f", "json", "-S", "--no-color"}
	if len(dalfoxArgs) < len(wantPrefix) || !reflect.DeepEqual(dalfoxArgs[:len(wantPrefix)], wantPrefix) {
		t.Fatalf("dalfox args prefix wrong: %v", dalfoxArgs)
	}
	proxyIdx := -1
	for i, a := range dalfoxArgs {
		if a == "--proxy" && i+1 < len(dalfoxArgs) {
			proxyIdx = i + 1
		}
		if strings.Contains(a, "{{PROXY_URL}}") {
			t.Fatalf("literal proxy placeholder passed to dalfox: %v", dalfoxArgs)
		}
	}
	if proxyIdx < 0 {
		t.Fatalf("dalfox args missing --proxy value: %v", dalfoxArgs)
	}
	dalfoxProxy := dalfoxArgs[proxyIdx]
	if !strings.HasPrefix(dalfoxProxy, "http://task:") || !strings.Contains(dalfoxProxy, "@"+f.s.egressProxy.Addr()) {
		t.Fatalf("dalfox proxy arg malformed: prefix=%q suffixOK=%v", dalfoxProxy[:min(16, len(dalfoxProxy))], strings.Contains(dalfoxProxy, "@"+f.s.egressProxy.Addr()))
	}
	dalfoxSecret := strings.TrimSuffix(strings.TrimPrefix(dalfoxProxy, "http://task:"), "@"+f.s.egressProxy.Addr())
	if dalfoxSecret == "" {
		t.Fatal("dalfox proxy arg has empty token")
	}
	if strings.Contains(dalfoxStdout, dalfoxSecret) || strings.Contains(dalfoxStderr, dalfoxSecret) ||
		strings.Contains(dalfoxStdout, dalfoxProxy) || strings.Contains(dalfoxStderr, dalfoxProxy) {
		t.Fatal("dalfox response exposed the proxy credential")
	}

	status, out = f.toolRequest(t, f.s.toolchainExec, map[string]any{
		"task_id": f.taskID, "tool": "arjun", "target": "https://" + f.host + "/api",
	}, token)
	if status != http.StatusOK || out["ok"] != true {
		t.Fatalf("arjun exec failed: status=%d out=%v", status, out)
	}
	arjunStdout, _ := out["stdout"].(string)
	arjunStderr, _ := out["stderr"].(string)
	if strings.Contains(arjunStdout, "stdout-noise-must-be-ignored") {
		t.Fatalf("arjun stdout was not replaced by arjun.json file: %q", arjunStdout)
	}
	if !strings.Contains(arjunStdout, `"id"`) || !strings.Contains(arjunStdout, `"sort"`) ||
		!strings.Contains(arjunStdout, "[REDACTED]") {
		t.Fatalf("arjun file JSON wrong/redaction missing: %q", arjunStdout)
	}
	if !strings.Contains(arjunStderr, "[REDACTED]") {
		t.Fatalf("arjun stderr proxy not redacted: %q", arjunStderr)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(arjunStdout), &parsed); err != nil {
		t.Fatalf("arjun redacted stdout is not valid JSON: %v (%q)", err, arjunStdout)
	}
	arjunArgsRaw, err := os.ReadFile(filepath.Join(capDir, "arjun.args"))
	if err != nil {
		t.Fatal(err)
	}
	arjunArgs := strings.Split(strings.TrimSpace(string(arjunArgsRaw)), "\n")
	wantArjunPrefix := []string{"-u", "https://" + f.host + "/api", "-o"}
	if len(arjunArgs) < len(wantArjunPrefix)+1 || !reflect.DeepEqual(arjunArgs[:len(wantArjunPrefix)], wantArjunPrefix) {
		t.Fatalf("arjun args wrong: %v", arjunArgs)
	}
	arjunOutPath := arjunArgs[len(wantArjunPrefix)]
	if !strings.HasSuffix(arjunOutPath, string(os.PathSeparator)+"arjun.json") ||
		strings.Contains(arjunOutPath, "{{TMPDIR}}") {
		t.Fatalf("arjun -o path not resolved in temp dir: %q", arjunOutPath)
	}
	if !strings.Contains(strings.Join(arjunArgs, " "), "-q") ||
		!strings.Contains(strings.Join(arjunArgs, " "), "--rate-limit 5") {
		t.Fatalf("arjun safety args missing: %v", arjunArgs)
	}
	arjunEnvRaw, err := os.ReadFile(filepath.Join(capDir, "arjun.env"))
	if err != nil {
		t.Fatal(err)
	}
	arjunEnv := string(arjunEnvRaw)
	if strings.Contains(arjunEnv, "{{PROXY_URL}}") {
		t.Fatal("literal proxy placeholder leaked into arjun env")
	}
	foundHTTPProxy := false
	for _, line := range strings.Split(arjunEnv, "\n") {
		if strings.HasPrefix(line, "HTTP_PROXY=http://task:") && strings.HasSuffix(line, "@"+f.s.egressProxy.Addr()) {
			foundHTTPProxy = true
		}
	}
	if !foundHTTPProxy {
		t.Fatalf("arjun env missing pinned HTTP_PROXY (line present=%v)", strings.Contains(arjunEnv, "HTTP_PROXY="))
	}
	for _, key := range []string{"HTTPS_PROXY=http://task:", "ALL_PROXY=http://task:", "SSL_CERT_FILE="} {
		if !strings.Contains(arjunEnv, key) {
			t.Fatalf("arjun env missing %s", key)
		}
	}
	// The arjun proxy token in env must match a real credential and be redacted
	// from every returned/streamed field.
	for _, line := range strings.Split(arjunEnv, "\n") {
		if strings.HasPrefix(line, "HTTP_PROXY=http://task:") {
			arjunProxy := strings.TrimPrefix(line, "HTTP_PROXY=")
			arjunSecret := strings.TrimSuffix(strings.TrimPrefix(arjunProxy, "http://task:"), "@"+f.s.egressProxy.Addr())
			if arjunSecret == "" {
				t.Fatal("arjun proxy env has empty token")
			}
			if strings.Contains(arjunStdout, arjunSecret) || strings.Contains(arjunStderr, arjunSecret) ||
				strings.Contains(arjunStdout, arjunProxy) || strings.Contains(arjunStderr, arjunProxy) {
				t.Fatal("arjun response exposed the proxy credential")
			}
		}
	}
}

func TestP11ToolchainGuardDalfoxArjunWrapperAllowedRawBlocked(t *testing.T) {
	for _, cmd := range []string{
		`dalfox scan https://example.com`,
		`/opt/artex-tools/bin/dalfox scan https://example.com`,
		`arjun -u https://example.com`,
		`/opt/artex-tools/bin/arjun -u https://example.com`,
		`env FOO=1 dalfox scan https://example.com`,
		`sudo -u x arjun -u https://example.com`,
	} {
		in, _ := json.Marshal(map[string]string{"command": cmd})
		if name, blocked := bountyDirectToolchainInvocation("Bash", in); !blocked {
			t.Fatalf("raw tool invocation %q was not blocked (name=%q)", cmd, name)
		}
	}
	for _, cmd := range []string{
		`artex-bounty-tool dalfox --target https://example.com`,
		`artex-bounty-tool arjun --target https://example.com/api`,
		`/usr/local/bin/artex-bounty-tool dalfox --target https://example.com`,
		`env ARTEX_TASK_ID=1 artex-bounty-tool arjun --target https://example.com/api`,
		`sudo -u x artex-bounty-tool dalfox --target https://example.com`,
	} {
		in, _ := json.Marshal(map[string]string{"command": cmd})
		if name, blocked := bountyDirectToolchainInvocation("Bash", in); blocked {
			t.Fatalf("wrapper invocation %q was wrongly blocked as %q", cmd, name)
		}
	}
}
