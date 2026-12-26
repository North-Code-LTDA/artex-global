package server

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
)

func p12ADFixture(t *testing.T) (*p4Fixture, *db.Task, *egress.Policy) {
	t.Helper()
	f := newP4Fixture(t)
	task, err := f.pg.CreateTaskWithOptions("p12 ad wrappers", "goal", db.TaskCreateOptions{
		EngagementMode: db.EngagementModePentest, CompanyIDs: []int64{f.company},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.m.DeleteTask(strconv.FormatInt(task.ID, 10), DeleteTaskOptions{}) })
	data, err := f.pg.LoadTaskEgressPolicy(task.ID)
	if err != nil || data == nil {
		t.Fatalf("load policy: %v %v", data, err)
	}
	pol := egress.BuildPolicy(data, f.s.egressResolver)
	return f, task, pol
}

func TestP12ADNetworkWrapperArgvValidation(t *testing.T) {
	f, _, pol := p12ADFixture(t)
	ctx := context.Background()
	host := f.host
	pw := "Pass-Test-99"
	hash := "0123456789abcdef0123456789abcdef"

	// nmap argv + option validation.
	args, _, proxy, err := f.s.buildADNetworkArgv(ctx, "nmap", "network", pol, toolchainExecRequest{
		Target: host, Ports: "80,443", ServiceDetect: true, Scripts: "smb-os-discovery,http-title",
	}, host, db.EngagementModePentest, nil)
	if err != nil || proxy {
		t.Fatalf("nmap argv: %v proxy=%v", err, proxy)
	}
	want := []string{"-Pn", "-n", "-oX", "-", "-p", "80,443", "-sV", "--script", "smb-os-discovery,http-title", strings.ToLower(host)}
	if strings.Join(args, "|") != strings.Join(want, "|") {
		t.Fatalf("nmap args=%v want=%v", args, want)
	}
	if _, _, _, err := f.s.buildADNetworkArgv(ctx, "nmap", "network", pol, toolchainExecRequest{
		Target: host, Ports: "80;rm -rf", ServiceDetect: false, Scripts: "",
	}, host, db.EngagementModePentest, nil); err == nil {
		t.Fatal("invalid nmap ports accepted")
	}
	if _, _, _, err := f.s.buildADNetworkArgv(ctx, "nmap", "network", pol, toolchainExecRequest{
		Target: host, Scripts: "bad script!",
	}, host, db.EngagementModePentest, nil); err == nil {
		t.Fatal("invalid nmap script accepted")
	}
	for _, badScript := range []string{"broadcast-arp", "vuln", "default", "dns-brute", "http-brute", "smb-brute", "targets-asn", "http-vuln-"} {
		if _, _, _, err := f.s.buildADNetworkArgv(ctx, "nmap", "network", pol, toolchainExecRequest{
			Target: host, Scripts: badScript,
		}, host, db.EngagementModePentest, nil); err == nil {
			t.Fatalf("unsafe/unsupported nmap script %q accepted", badScript)
		}
	}
	if args, _, _, err := f.s.buildADNetworkArgv(ctx, "nmap", "network", pol, toolchainExecRequest{
		Target: host, Scripts: "http-vuln-cve2017-5638,smb-vuln-ms17-010",
	}, host, db.EngagementModePentest, nil); err != nil || !strings.Contains(strings.Join(args, " "), "http-vuln-cve2017-5638,smb-vuln-ms17-010") {
		t.Fatalf("allowed vuln scripts rejected: args=%v err=%v", args, err)
	}
	if _, _, _, err := f.s.buildADNetworkArgv(ctx, "nmap", "network", pol, toolchainExecRequest{
		Target: "evil.example",
	}, "evil.example", db.EngagementModePentest, nil); err == nil {
		t.Fatal("out-of-scope nmap target accepted")
	}

	// nxc password/hash/DC validation.
	args, _, _, err = f.s.buildADNetworkArgv(ctx, "nxc", "ad", pol, toolchainExecRequest{
		Protocol: "smb", Target: host, Username: "alice", Domain: "CORP", DCIP: host, Command: "whoami",
	}, host, db.EngagementModePentest, map[string]string{"password": pw})
	if err != nil {
		t.Fatalf("nxc argv: %v", err)
	}
	for _, want := range []string{"smb", strings.ToLower(host), "-u", "alice", "-d", "CORP", "-p", pw, "--dc-ip", strings.ToLower(host), "-x", "whoami"} {
		if !strings.Contains(strings.Join(args, " "), want) {
			t.Fatalf("nxc args %v missing %q", args, want)
		}
	}
	args, _, _, err = f.s.buildADNetworkArgv(ctx, "nxc", "ad", pol, toolchainExecRequest{
		Protocol: "ldap", Target: host, Username: "alice",
	}, host, db.EngagementModePentest, map[string]string{"hash": hash})
	if err != nil || !strings.Contains(strings.Join(args, " "), "-H "+hash) {
		t.Fatalf("nxc hash args=%v err=%v", args, err)
	}
	if _, _, _, err := f.s.buildADNetworkArgv(ctx, "nxc", "ad", pol, toolchainExecRequest{
		Protocol: "bogus", Target: host,
	}, host, db.EngagementModePentest, nil); err == nil {
		t.Fatal("nxc bogus protocol accepted")
	}
	if _, _, _, err := f.s.buildADNetworkArgv(ctx, "nxc", "ad", pol, toolchainExecRequest{
		Protocol: "smb", Target: host, Username: "alice",
	}, host, db.EngagementModePentest, map[string]string{"password": pw, "hash": hash}); err == nil {
		t.Fatal("nxc accepted both password and hash")
	}
	if _, _, _, err := f.s.buildADNetworkArgv(ctx, "nxc", "ad", pol, toolchainExecRequest{
		Protocol: "smb", Target: host, Username: "alice",
	}, host, db.EngagementModePentest, map[string]string{"hash": "not-a-hash"}); err == nil {
		t.Fatal("nxc accepted invalid hash format")
	}

	// impacket target spec/password/hash/command requirements.
	args, _, _, err = f.s.buildADNetworkArgv(ctx, "impacket", "ad", pol, toolchainExecRequest{
		Script: "secretsdump", Target: host, Username: "alice", Domain: "CORP", DCIP: host,
	}, host, db.EngagementModePentest, map[string]string{"password": pw})
	if err != nil {
		t.Fatalf("impacket argv: %v", err)
	}
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "-dc-ip "+strings.ToLower(host)) || !strings.Contains(joined, "CORP/alice:"+pw+"@"+strings.ToLower(host)) {
		t.Fatalf("impacket args=%v", args)
	}
	args, _, _, err = f.s.buildADNetworkArgv(ctx, "impacket", "ad", pol, toolchainExecRequest{
		Script: "psexec", Target: host, Username: "alice", Command: "whoami",
	}, host, db.EngagementModePentest, map[string]string{"hash": hash})
	if err != nil || !strings.Contains(strings.Join(args, " "), "-hashes "+hash) || !strings.Contains(strings.Join(args, " "), "alice@"+strings.ToLower(host)) || args[len(args)-1] != "whoami" {
		t.Fatalf("impacket hash args=%v err=%v", args, err)
	}
	if _, _, _, err := f.s.buildADNetworkArgv(ctx, "impacket", "ad", pol, toolchainExecRequest{
		Script: "psexec", Target: host, Username: "alice",
	}, host, db.EngagementModePentest, map[string]string{"password": pw}); err == nil {
		t.Fatal("psexec without command accepted")
	}
	for _, badPw := range []string{"pa:ss", "pa@ss", "pa/ss", "pa ss", "pa\tss"} {
		if _, _, _, err := f.s.buildADNetworkArgv(ctx, "impacket", "ad", pol, toolchainExecRequest{
			Script: "secretsdump", Target: host, Username: "alice",
		}, host, db.EngagementModePentest, map[string]string{"password": badPw}); err == nil {
			t.Fatalf("impacket accepted delimiter password %q", badPw)
		}
	}
	if _, _, _, err := f.s.buildADNetworkArgv(ctx, "impacket", "ad", pol, toolchainExecRequest{
		Script: "bogus", Target: host, Username: "alice",
	}, host, db.EngagementModePentest, map[string]string{"password": pw}); err == nil {
		t.Fatal("bogus impacket script accepted")
	}

	// certipy find/req.
	args, _, _, err = f.s.buildADNetworkArgv(ctx, "certipy", "ad", pol, toolchainExecRequest{
		Action: "find", Target: host, Username: "alice", Domain: "CORP",
	}, host, db.EngagementModePentest, map[string]string{"password": pw})
	if err != nil || !strings.Contains(strings.Join(args, " "), "find -u alice@CORP -p "+pw+" -dc-ip "+strings.ToLower(host)+" -stdout") {
		t.Fatalf("certipy find args=%v err=%v", args, err)
	}
	args, _, _, err = f.s.buildADNetworkArgv(ctx, "certipy", "ad", pol, toolchainExecRequest{
		Action: "req", Target: host, Username: "alice", Domain: "CORP", CA: "CORP-CA", Template: "User",
	}, host, db.EngagementModePentest, map[string]string{"password": pw})
	if err != nil || !strings.Contains(strings.Join(args, " "), "-ca CORP-CA -template User") {
		t.Fatalf("certipy req args=%v err=%v", args, err)
	}
	if _, _, _, err := f.s.buildADNetworkArgv(ctx, "certipy", "ad", pol, toolchainExecRequest{
		Action: "req", Target: host, Username: "alice", Domain: "CORP",
	}, host, db.EngagementModePentest, map[string]string{"password": pw}); err == nil {
		t.Fatal("certipy req without ca/template accepted")
	}

	// bloodhound collector + collection validation.
	args, _, _, err = f.s.buildADNetworkArgv(ctx, "bloodhound", "ad", pol, toolchainExecRequest{
		Target: host, Domain: "CORP", Username: "alice", Collection: "All",
	}, host, db.EngagementModePentest, map[string]string{"password": pw})
	if err != nil || !strings.Contains(strings.Join(args, " "), "-d CORP -u alice -p "+pw+" -ns "+strings.ToLower(host)+" -c All --zip") {
		t.Fatalf("bloodhound args=%v err=%v", args, err)
	}
	if _, _, _, err := f.s.buildADNetworkArgv(ctx, "bloodhound", "ad", pol, toolchainExecRequest{
		Target: host, Domain: "CORP", Username: "alice", Collection: "evil",
	}, host, db.EngagementModePentest, map[string]string{"password": pw}); err == nil {
		t.Fatal("bloodhound invalid collection accepted")
	}

	// enum4linux credentials.
	args, _, _, err = f.s.buildADNetworkArgv(ctx, "enum4linux", "ad", pol, toolchainExecRequest{
		Target: host, Username: "alice",
	}, host, db.EngagementModePentest, map[string]string{"password": pw})
	if err != nil || strings.Join(args, " ") != "-A -u alice -p "+pw+" "+strings.ToLower(host) {
		t.Fatalf("enum4linux args=%v err=%v", args, err)
	}
	if _, _, _, err := f.s.buildADNetworkArgv(ctx, "enum4linux", "ad", pol, toolchainExecRequest{
		Target: host, Username: "alice",
	}, host, db.EngagementModePentest, nil); err == nil {
		t.Fatal("enum4linux username without password accepted")
	}
}

func TestP12ADToolchainAuthorizeModeAndScope(t *testing.T) {
	f := newP4Fixture(t)
	restore := p8SaveCapabilitySetting(t, f)
	t.Cleanup(restore)
	// Pentest task + token.
	task, err := f.pg.CreateTaskWithOptions("p12 ad auth", "goal", db.TaskCreateOptions{
		EngagementMode: db.EngagementModePentest, CompanyIDs: []int64{f.company},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.m.DeleteTask(strconv.FormatInt(task.ID, 10), DeleteTaskOptions{}) })
	ov := f.s.loadCapabilityOverrides()
	p := ov[db.EngagementModePentest]
	if p.Features == nil {
		p.Features = map[string]*bool{}
	}
	yes := true
	p.Features[CapFeatureActiveTools] = &yes
	p.Features[CapFeatureToolchain] = &yes
	p.Features[CapFeatureNetworkSessions] = &yes
	p.Features[CapFeatureRawSockets] = &yes
	ov[db.EngagementModePentest] = p
	if err := f.s.saveCapabilityOverrides(ov); err != nil {
		t.Fatal(err)
	}
	f.s.applyCapabilityHooks()
	tok, err := f.s.toolTokenFor(task.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	// nmap allowed in pentest in-scope.
	st, out := f.toolRequest(t, f.s.toolchainAuthorize, map[string]any{
		"task_id": task.ID, "tool": "nmap", "target": f.host,
	}, tok)
	if st != http.StatusOK || out["allowed"] != true || out["action"] != "network" {
		t.Fatalf("pentest nmap authorize status=%d out=%v", st, out)
	}
	// Out of scope denied.
	if st, out := f.toolRequest(t, f.s.toolchainAuthorize, map[string]any{
		"task_id": task.ID, "tool": "nxc", "target": "evil.example",
	}, tok); st != http.StatusOK || out["allowed"] == true {
		t.Fatalf("out-of-scope nxc authorize status=%d out=%v", st, out)
	}
	// Bounty task denied (proxy-only).
	btok, err := f.s.toolTokenFor(f.taskID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if st, out := f.toolRequest(t, f.s.toolchainAuthorize, map[string]any{
		"task_id": f.taskID, "tool": "nmap", "target": f.host,
	}, btok); st != http.StatusOK || out["allowed"] == true {
		t.Fatalf("bounty nmap authorize status=%d out=%v", st, out)
	}
}

func TestP12NmapAndBloodhoundExecJSONRedactionArtifacts(t *testing.T) {
	f := newP4Fixture(t)
	restore := p8SaveCapabilitySetting(t, f)
	t.Cleanup(restore)
	task, err := f.pg.CreateTaskWithOptions("p12 ad exec", "goal", db.TaskCreateOptions{
		EngagementMode: db.EngagementModePentest, CompanyIDs: []int64{f.company},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.m.DeleteTask(strconv.FormatInt(task.ID, 10), DeleteTaskOptions{}) })
	ov := f.s.loadCapabilityOverrides()
	p := ov[db.EngagementModePentest]
	if p.Features == nil {
		p.Features = map[string]*bool{}
	}
	yes := true
	p.Features[CapFeatureActiveTools] = &yes
	p.Features[CapFeatureToolchain] = &yes
	ov[db.EngagementModePentest] = p
	f.s.saveCapabilityOverrides(ov)
	f.s.applyCapabilityHooks()

	oldBin := toolchainBinDir
	toolchainBinDir = testTempDir(t)
	t.Cleanup(func() { toolchainBinDir = oldBin })
	nmapScript := `#!/bin/sh
cat <<'XML'
<?xml version="1.0"?>
<nmaprun><host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="8080"><state state="open"/><service name="http" product="Test" version="1.2"/></port></ports></host></nmaprun>
XML
`
	if err := os.WriteFile(filepath.Join(toolchainBinDir, "nmap"), []byte(nmapScript), 0o755); err != nil {
		t.Fatal(err)
	}
	tok, err := f.s.toolTokenFor(task.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	req := p12Req(t, http.MethodPost, "/api/toolchain/exec", map[string]any{
		"task_id": task.ID, "tool": "nmap", "target": f.host, "ports": "8080",
	})
	req.Header.Set("X-ARTEX-Tool-Token", tok)
	rec := httptest.NewRecorder()
	f.s.toolchainExec(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("nmap exec status=%d body=%s", rec.Code, rec.Body.String())
	}
	out := p12DecodeRec(t, rec)
	parsed, _ := out["parsed"].(map[string]any)
	if parsed == nil || parsed["host_count"].(float64) != 1 {
		t.Fatalf("nmap parsed missing: %v", out)
	}
	hosts := parsed["hosts"].([]any)
	ports := hosts[0].(map[string]any)["ports"].([]any)
	if len(ports) != 1 || ports[0].(map[string]any)["port"].(float64) != 8080 {
		t.Fatalf("nmap ports parsed=%v", ports)
	}

	// Vault secret + bloodhound fake binary: output redacted, artifact saved.
	status, created := p12CreateVaultSecret(t, f, map[string]any{
		"scope_kind": "task", "scope_id": task.ID, "name": "bh-pass", "value": "BloodHound-Secret-77",
	})
	if status != http.StatusCreated {
		t.Fatalf("vault create status=%d resp=%v", status, created)
	}
	bhScript := `#!/bin/sh
echo "args:$*"
echo "pw:$ARTEX_SECRET_PASSWORD"
echo "zipdata-ok" > out.zip
echo "not-an-artifact" > debug.txt
exit 0
`
	if err := os.WriteFile(filepath.Join(toolchainBinDir, "bloodhound-python"), []byte(bhScript), 0o755); err != nil {
		t.Fatal(err)
	}
	tok2, err := f.s.toolTokenFor(task.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	req2 := p12Req(t, http.MethodPost, "/api/toolchain/exec", map[string]any{
		"task_id": task.ID, "tool": "bloodhound", "target": f.host,
		"domain": "CORP", "username": "alice", "collection": "All",
		"secrets": map[string]string{"password": "vault://bh-pass"},
	})
	req2.Header.Set("X-ARTEX-Tool-Token", tok2)
	rec2 := httptest.NewRecorder()
	f.s.toolchainExec(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("bloodhound exec status=%d body=%s", rec2.Code, rec2.Body.String())
	}
	body := rec2.Body.String()
	if strings.Contains(body, "BloodHound-Secret-77") {
		t.Fatalf("bloodhound output leaked secret: %s", body)
	}
	out2 := p12DecodeRec(t, rec2)
	if !strings.Contains(out2["stdout"].(string), "[REDACTED]") {
		t.Fatalf("bloodhound stdout not redacted: %v", out2["stdout"])
	}
	arts, _ := out2["artifacts"].([]any)
	if len(arts) != 1 {
		t.Fatalf("bloodhound artifacts missing/non-zip included: %v", out2)
	}
	art := arts[0].(map[string]any)
	rel := art["path"].(string)
	if rel != "artifacts/out.zip" {
		t.Fatalf("artifact path=%q", rel)
	}
	saved := filepath.Join(f.s.m.dir, "tasks", strconv.FormatInt(task.ID, 10), rel)
	data, err := os.ReadFile(saved)
	if err != nil || string(data) != "zipdata-ok\n" {
		t.Fatalf("saved artifact=%q err=%v", data, err)
	}
	if info, err := os.Stat(saved); err != nil || info.Mode().Perm() != 0o640 {
		t.Fatalf("artifact mode: %v %v", info, err)
	}
	// Artifact metadata is valid JSON in the response.
	rawJSON, _ := json.Marshal(out2["artifacts"])
	if !strings.Contains(string(rawJSON), `"sha256"`) || !strings.Contains(string(rawJSON), `"size"`) {
		t.Fatalf("artifact metadata=%s", rawJSON)
	}
	// Symlink attack: the sandbox-writable task workspace has artifacts as a
	// symlink to a victim directory; the server must not follow it/write there.
	taskDir := filepath.Join(f.s.m.dir, "tasks", strconv.FormatInt(task.ID, 10))
	if err := os.RemoveAll(filepath.Join(taskDir, "artifacts")); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(testTempDir(t), "victim")
	if err := os.MkdirAll(victim, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(taskDir, "artifacts")); err != nil {
		t.Fatal(err)
	}
	tok3, err := f.s.toolTokenFor(task.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	req3 := p12Req(t, http.MethodPost, "/api/toolchain/exec", map[string]any{
		"task_id": task.ID, "tool": "bloodhound", "target": f.host,
		"domain": "CORP", "username": "alice", "collection": "All",
		"secrets": map[string]string{"password": "vault://bh-pass"},
	})
	req3.Header.Set("X-ARTEX-Tool-Token", tok3)
	rec3 := httptest.NewRecorder()
	f.s.toolchainExec(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Fatalf("symlink test exec status=%d body=%s", rec3.Code, rec3.Body.String())
	}
	out3 := p12DecodeRec(t, rec3)
	if arts, ok := out3["artifacts"].([]any); ok && len(arts) > 0 {
		t.Fatalf("artifacts written despite symlink: %v", out3["artifacts"])
	}
	ventries, _ := os.ReadDir(victim)
	if len(ventries) != 0 {
		t.Fatalf("symlink victim directory written: %v", ventries)
	}
}

func TestP12DirectWrappersRejectForbiddenResolvedHost(t *testing.T) {
	f := newP4Fixture(t)
	coID, _, err := f.pg.Companies().UpsertCompany("P12 Rebind Co", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.pg.Companies().DeleteCompanyWithAssets(coID, true) })
	if _, _, _, errs := f.pg.Companies().AddScope(coID, []string{"rebind.example"}, "p12 rebind scope"); len(errs) > 0 {
		t.Fatalf("AddScope: %v", errs)
	}
	task, err := f.pg.CreateTaskWithOptions("p12 rebind", "goal", db.TaskCreateOptions{
		EngagementMode: db.EngagementModePentest, CompanyIDs: []int64{coID},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.m.DeleteTask(strconv.FormatInt(task.ID, 10), DeleteTaskOptions{}) })
	f.s.egressResolver = fakeEgressResolver{
		"rebind.example": {net.ParseIP("127.0.0.1")},
		"meta.example":   {net.ParseIP("169.254.169.254")},
	}
	data, err := f.pg.LoadTaskEgressPolicy(task.ID)
	if err != nil || data == nil {
		t.Fatalf("policy: %v %v", data, err)
	}
	pol := egress.BuildPolicy(data, f.s.egressResolver)
	ctx := context.Background()
	for _, host := range []string{"rebind.example", "meta.example"} {
		if err := f.s.checkDirectToolchainHost(ctx, pol, db.EngagementModePentest, host, "", ""); err == nil {
			t.Fatalf("direct scope check allowed forbidden resolved host %s", host)
		}
		if _, _, _, err := f.s.buildADNetworkArgv(ctx, "nmap", "network", pol, toolchainExecRequest{Target: host}, host, db.EngagementModePentest, nil); err == nil {
			t.Fatalf("AD wrapper argv accepted forbidden resolved host %s", host)
		}
	}
	// Authorize must deny too (server-side wrappers resolve DNS unconditionally).
	restore := p8SaveCapabilitySetting(t, f)
	t.Cleanup(restore)
	ov := f.s.loadCapabilityOverrides()
	pp := ov[db.EngagementModePentest]
	if pp.Features == nil {
		pp.Features = map[string]*bool{}
	}
	yes := true
	pp.Features[CapFeatureActiveTools] = &yes
	pp.Features[CapFeatureToolchain] = &yes
	ov[db.EngagementModePentest] = pp
	if err := f.s.saveCapabilityOverrides(ov); err != nil {
		t.Fatal(err)
	}
	f.s.applyCapabilityHooks()
	tok, err := f.s.toolTokenFor(task.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	st, out := f.toolRequest(t, f.s.toolchainAuthorize, map[string]any{
		"task_id": task.ID, "tool": "nmap", "target": "rebind.example",
	}, tok)
	if st != http.StatusOK || out["allowed"] == true {
		t.Fatalf("authorize allowed forbidden resolved host status=%d out=%v", st, out)
	}
}
