package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func TestP10BountyDirectToolchainCoversExpandedBinaries(t *testing.T) {
	raw := []string{
		`subfinder -d example.com`, `dnsx -d example.com`, `dalfox url https://x`,
		`gobuster dir -u https://x -w common.txt`, `feroxbuster -u https://x`,
		`arjun -u https://x`, `jwt_tool -t https://x`, `graphql-cop -t https://x`,
		`chisel client x:8080 1:2`, `ligolo-proxy -selfcert`, `ligolo-agent -connect x:11601`,
		`kerbrute userenum --dc dc.x -d x users.txt`, `evil-winrm -i 10.0.0.5`,
		`nxc smb 10.0.0.5`, `netexec smb 10.0.0.5`, `impacket-secretsdump -h`,
		`secretsdump.py -h`, `certipy find -u a -p b -dc-ip 10.0.0.5`,
		`enum4linux-ng 10.0.0.5`, `bloodhound-python -dc 10.0.0.5`,
		`smbclient //10.0.0.5/share -U a`, `smbmap -H 10.0.0.5`,
		`rpcclient -U "" 10.0.0.5`, `ldapsearch -H ldap://10.0.0.5`,
		`hydra -l a -P p.txt 10.0.0.5 ssh`,
	}
	for _, cmd := range raw {
		in, _ := json.Marshal(map[string]string{"command": cmd})
		if name, blocked := bountyDirectToolchainInvocation("Bash", in); !blocked {
			t.Fatalf("bounty raw command %q not blocked (name=%q)", cmd, name)
		}
	}
	// Wrapper invocations remain allowed by the raw-binary scanner (the server
	// authorize allowlist/deny path handles them fail-closed separately).
	for _, cmd := range []string{
		`artex-bounty-tool dalfox --target https://x`,
		`artex-bounty-tool arjun --target https://x`,
		`artex-bounty-tool httpx --target https://x`,
		`echo "dalfox arjun nxc"`,
	} {
		in, _ := json.Marshal(map[string]string{"command": cmd})
		if name, blocked := bountyDirectToolchainInvocation("Bash", in); blocked {
			t.Fatalf("benign/wrapper command %q wrongly blocked as %s", cmd, name)
		}
	}
}

func TestP11NewWrappersAllowedActiveInServerAllowlist(t *testing.T) {
	f := newP4Fixture(t)
	_ = f.pg.SetBool(settingBountyActiveToolsEnabled, true)
	token, err := f.s.toolTokenFor(f.taskID, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"dalfox", "arjun"} {
		status, out := f.toolRequest(t, f.s.toolchainAuthorize, map[string]any{
			"task_id": f.taskID, "tool": tool, "target": "https://" + f.host + "/",
		}, token)
		if status != 200 || out["allowed"] != true || out["action"] != "active" || out["proxy_required"] != true {
			t.Fatalf("server allowlist must allow %s active via proxy: status=%d out=%v", tool, status, out)
		}
		status, out = f.toolRequest(t, f.s.toolchainAuthorize, map[string]any{
			"task_id": f.taskID, "tool": tool, "target": "https://evil.example/",
		}, token)
		if status != 200 || out["allowed"] != false {
			t.Fatalf("server allowlist must deny out-of-scope %s: status=%d out=%v", tool, status, out)
		}
	}
}

func TestP10CheckEgressExpandedNetworkToolsAllModes(t *testing.T) {
	m, err := NewManager(testTempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	suffix := time.Now().UnixNano()
	coID, _, err := m.pg.Companies().UpsertCompany(fmt.Sprintf("P10 Guard Co %d", suffix), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Companies().DeleteCompanyWithAssets(coID, true) })
	if _, _, _, errs := m.pg.Companies().AddScope(coID, []string{"allowed.example", "198.51.100.0/24"}, "p10 guard"); len(errs) > 0 {
		t.Fatalf("AddScope: %v", errs)
	}
	prog, err := m.pg.CreateProgram(db.ProgramCreateInput{CompanyID: coID, Name: "P10 Guard Prog"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteProgram(prog.ID) })
	pol, err := m.pg.CreatePolicy(prog.ID, db.PolicyInput{
		Name:       "P10 Guard Policy",
		Exclusions: []db.PolicyExclusion{{Type: "subdomain", Value: "excluded.allowed.example"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeletePolicy(pol.ID) })
	camp, err := m.pg.CreateCampaign(db.CampaignCreateInput{
		ProgramID: prog.ID, PolicyID: pol.ID, Name: "P10 Guard Camp",
		Budget: db.Budget{TimeSeconds: 3600, MaxTokens: 100000},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteCampaign(camp.ID) })

	pentestTask, err := m.CreateTaskWithOptions("p10 pentest guard", "test", db.TaskCreateOptions{EngagementMode: db.EngagementModePentest})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(pentestTask.ID, DeleteTaskOptions{}) })
	pentestID, _ := strconv.ParseInt(pentestTask.ID, 10, 64)
	if _, err := m.pg.Assets().AddAgentScope(pentestID, "root_domain", "allowed.example", "p10 pentest scope", "manual"); err != nil {
		t.Fatalf("add pentest scope: %v", err)
	}
	redteamTask, err := m.CreateTaskWithOptions("p10 redteam guard", "test", db.TaskCreateOptions{
		EngagementMode: db.EngagementModeRedteam, CompanyIDs: []int64{coID},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(redteamTask.ID, DeleteTaskOptions{}) })
	redteamID, _ := strconv.ParseInt(redteamTask.ID, 10, 64)
	plan, err := m.pg.EnsureRedTeamPlan(redteamID)
	if err != nil || plan == nil {
		t.Fatalf("ensure redteam plan: %v", err)
	}
	plan.RoE.NoTouch = []string{"blocked.allowed.example"}
	if err := m.pg.SaveRedTeamPlan(plan); err != nil {
		t.Fatal(err)
	}
	bountyTask, err := m.CreateTaskWithOptions("p10 bounty guard", "hunt", db.TaskCreateOptions{
		EngagementMode: db.EngagementModeBounty, CampaignID: &camp.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(bountyTask.ID, DeleteTaskOptions{}) })
	bountyID, _ := strconv.ParseInt(bountyTask.ID, 10, 64)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, testTempDir(t), testTempDir(t), testTempDir(t))
	s.egressResolver = fakeEgressResolver{
		"allowed.example":         {net.ParseIP("198.51.100.10")},
		"blocked.allowed.example": {net.ParseIP("198.51.100.11")},
		"evil.example":            {net.ParseIP("203.0.113.9")},
	}
	ctxPentest := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: pentestID, EngagementMode: db.EngagementModePentest})
	ctxRedteam := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: redteamID, EngagementMode: db.EngagementModeRedteam})
	ctxBounty := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: bountyID, EngagementMode: db.EngagementModeBounty})
	cmd := func(c string) json.RawMessage {
		b, _ := json.Marshal(map[string]string{"command": c})
		return b
	}
	inScope := []string{
		`subfinder -d allowed.example`,
		`dnsx -d allowed.example`,
		`evil-winrm -i allowed.example -u admin -p pass`,
		`kerbrute userenum --dc allowed.example -d allowed.example users.txt`,
		`chisel client allowed.example:8080 8080:127.0.0.1:80`,
		`nxc smb allowed.example -u administrator -p pass`,
		`impacket-secretsdump DOMAIN/admin:pass@allowed.example`,
		`dalfox url https://allowed.example/search?q=1`,
		`arjun -u https://allowed.example/api`,
		`artex-bounty-tool dalfox --target https://allowed.example/`,
		`artex-bounty-tool arjun --target https://allowed.example/api`,
		`env -S "subfinder -d allowed.example"`,
		`/opt/artex-tools/bin/subfinder -d allowed.example`,
		`find . -exec /opt/artex-tools/bin/subfinder -d allowed.example \;`,
		`timeout 10 env -S "subfinder -d allowed.example"`,
		`nohup env -S "dnsx -d allowed.example"`,
		`nice -n 5 env -S "evil-winrm -i allowed.example -u admin -p pass"`,
		`stdbuf -o0 env -S "kerbrute userenum --dc allowed.example -d allowed.example users.txt"`,
		`sudo -u x env -S "chisel client allowed.example:8080 8080:127.0.0.1:80"`,
		`env -i env -S "subfinder -d allowed.example"`,
		`xargs -n1 env -S "subfinder -d allowed.example"`,
	}
	outScope := []string{
		`subfinder -d evil.example`,
		`dnsx -d evil.example`,
		`evil-winrm -i 10.0.0.5 -u admin -p pass`,
		`kerbrute userenum --dc dc.evil.example -d evil.example users.txt`,
		`chisel client evil.example:8080 8080:127.0.0.1:80`,
		`nxc smb 10.0.0.5 -u administrator -p pass`,
		`impacket-secretsdump DOMAIN/admin:pass@10.0.0.5`,
		`dalfox url https://evil.example/search?q=1`,
		`arjun -u https://evil.example/api`,
		`artex-bounty-tool dalfox --target https://evil.example/`,
		`artex-bounty-tool arjun --target https://evil.example/api`,
		`proxychains4 -q curl https://evil.example/`,
		`smbclient //10.0.0.5/share -U user`,
		`hydra -l admin -P pass.txt 10.0.0.5 ssh`,
		`env -S "subfinder -d evil.example"`,
		`/opt/artex-tools/bin/subfinder -d evil.example`,
		`find . -exec /opt/artex-tools/bin/subfinder -d evil.example \;`,
		`proxychains4 -q /opt/artex-tools/bin/subfinder -d evil.example`,
		`timeout 10 env -S "subfinder -d evil.example"`,
		`nohup env -S "dnsx -d evil.example"`,
		`nice -n 5 env -S "evil-winrm -i evil.example -u admin -p pass"`,
		`stdbuf -o0 env -S "kerbrute userenum --dc dc.evil.example -d evil.example users.txt"`,
		`sudo -u x env -S "chisel client evil.example:8080 8080:127.0.0.1:80"`,
		`env -i env -S "subfinder -d evil.example"`,
		`xargs -n1 env -S "subfinder -d evil.example"`,
	}
	noTarget := []string{
		`subfinder -dL domains.txt`,
		`dnsx -l hosts.txt`,
		`evil-winrm -u admin -p pass`,
		`chisel server --reverse`,
		`nxc smb -u admin -p pass`,
		`impacket-secretsdump -h`,
		`dalfox file targets.txt`,
		`arjun -w list.txt`,
		`proxychains4 -q`,
		`nxc smb 198.51.100.0/24`,
		`busybox sh -c "subfinder -d evil.example"`,
		`sh -c "subfinder -d evil.example"`,
		`awk 'BEGIN{system("subfinder -d evil.example")}'`,
		`python3 -c "__import__('os').system('subfinder -d evil.example')"`,
		`node -e "require('child_process').execSync('subfinder -d evil.example')"`,
		`perl -e 'system("subfinder -d evil.example")'`,
		`python3 exploit.py --tool subfinder --domain evil.example`,
		`timeout 10 env -S`,
		`timeout 10 env --split-string=`,
		`sudo -u x env -i env -S`,
		`timeout 10 env -S "busybox sh -c 'subfinder -d evil.example'"`,
	}
	for _, c := range inScope {
		for name, runCtx := range map[string]context.Context{"pentest": ctxPentest, "redteam": ctxRedteam} {
			if ok, reason, rel := s.checkEgress(runCtx, "Bash", cmd(c)); !ok {
				t.Fatalf("%s in-scope %q denied: %s", name, c, reason)
			} else if rel != nil {
				rel()
			}
		}
	}
	for _, c := range outScope {
		for name, runCtx := range map[string]context.Context{"pentest": ctxPentest, "redteam": ctxRedteam} {
			if ok, _, _ := s.checkEgress(runCtx, "Bash", cmd(c)); ok {
				t.Fatalf("%s out-of-scope %q allowed", name, c)
			}
		}
		// Bounty: raw named binaries are blocked even for in-scope-looking
		// targets; wrapper form still reaches scope enforcement.
		if ok, reason, _ := s.checkEgress(ctxBounty, "Bash", cmd(c)); ok {
			t.Fatalf("bounty out-of-scope %q allowed", c)
		} else if strings.HasPrefix(c, "subfinder") && !strings.Contains(reason, "artex-bounty-tool") {
			t.Fatalf("bounty raw subfinder reason unexpected: %s", reason)
		}
	}
	for _, c := range noTarget {
		for name, runCtx := range map[string]context.Context{"pentest": ctxPentest, "redteam": ctxRedteam, "bounty": ctxBounty} {
			if ok, _, _ := s.checkEgress(runCtx, "Bash", cmd(c)); ok {
				t.Fatalf("%s no-target %q allowed", name, c)
			}
		}
	}
	// Redteam no_touch host is blocked in-scope.
	if ok, _, _ := s.checkEgress(ctxRedteam, "Bash", cmd(`subfinder -d blocked.allowed.example`)); ok {
		t.Fatal("redteam no_touch host allowed")
	}
}
