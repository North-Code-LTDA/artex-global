package server

import (
	"context"
	"encoding/json"
	"log"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
)

const (
	settingEgressGuardEnabled         = "egress_guard_enabled"
	settingEgressKillSwitch           = "egress_kill_switch"
	settingBountyNonProxyToolsEnabled = "bounty_nonproxy_tools_enabled"
)

// checkEgress is the deterministic RoE/scope/rate/window/method guard wired
// into task guards. It applies only to bounty tasks; pentest/redteam/chat pass
// through untouched. Any lookup/parse error is fail-closed for bounty tasks.
func (s *Server) checkEgress(ctx context.Context, tool string, input json.RawMessage) (bool, string, func()) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return true, "", nil
	}
	ri := agent.RunInfoFrom(ctx)
	taskID := ri.TaskID
	if taskID <= 0 {
		return true, "", nil
	}
	if s.m.pg.GetBool(settingEgressKillSwitch, false) {
		log.Printf("[egress] BLOCK task_id=%d tool=%s reason=kill_switch", taskID, tool)
		return false, "egress kill switch is active: all task egress is blocked", nil
	}
	mode := ri.EngagementMode
	if mode == "" {
		pt, err := s.m.pg.GetTask(taskID)
		if err != nil || pt == nil {
			log.Printf("[egress] BLOCK task_id=%d tool=%s reason=mode_lookup_failed", taskID, tool)
			return false, "egress: unable to determine task engagement mode (fail-closed)", nil
		}
		mode = pt.EngagementMode
	}
	if mode != db.EngagementModeBounty {
		return true, "", nil
	}
	if tool == "WebSearch" || tool == "web_search" {
		log.Printf("[egress] BLOCK task_id=%d tool=%s reason=web_search_not_allowed", taskID, tool)
		return false, "egress: web search is not permitted by the campaign egress policy", nil
	}
	if rawTool, ok := bountyDirectToolchainInvocation(tool, input); ok {
		reason := "egress: direct invocation of bundled recon tool " + rawTool + " is not allowed in bounty mode; use the structured artex-bounty-tool wrapper"
		log.Printf("[egress] BLOCK task_id=%d tool=%s reason=raw_toolchain_binary tool=%s", taskID, tool, rawTool)
		return false, reason, nil
	}
	if !s.m.pg.GetBool(settingEgressGuardEnabled, true) {
		return true, "", nil
	}
	targets, err := egress.ExtractTargets(tool, input)
	if err != nil {
		log.Printf("[egress] BLOCK task_id=%d tool=%s reason=%s", taskID, tool, err.Error())
		return false, err.Error(), nil
	}
	if len(targets) == 0 {
		return true, "", nil
	}
	data, err := s.m.pg.LoadTaskEgressPolicy(taskID)
	if err != nil {
		log.Printf("[egress] BLOCK task_id=%d tool=%s reason=policy_load_failed:%v", taskID, tool, err)
		return false, "egress: failed to load campaign policy/scope", nil
	}
	if data == nil {
		log.Printf("[egress] BLOCK task_id=%d tool=%s reason=no_campaign_policy", taskID, tool)
		return false, "egress: no campaign policy/scope available (fail-closed)", nil
	}
	pol := egress.BuildPolicy(data, s.egressResolver)
	now := time.Now().UTC()
	// Bash/WebFetch HTTP(S) egress goes through the dedicated pinned-IP proxy,
	// which enforces rate/concurrency per actual request. Preflight here still
	// validates scope/exclusions/forbidden IPs/methods/window (and proxy bypass),
	// but must not consume rate/concurrency tokens a second time.
	proxyHandled := egress.IsProxyEgressTool(tool)
	var releases []func()
	releaseAll := func() {
		for _, fn := range releases {
			if fn != nil {
				fn()
			}
		}
	}
	for _, tgt := range targets {
		var dec egress.Decision
		if proxyHandled {
			ips, rerr := egress.ResolveHost(ctx, pol.Resolver, tgt.Host)
			if rerr != nil {
				releaseAll()
				reason := "egress: " + rerr.Error()
				log.Printf("[egress] BLOCK task_id=%d tool=%s method=%s host=%s reason=%s", taskID, tool, tgt.Method, tgt.Host, reason)
				return false, reason, nil
			}
			dec = s.egressEngine.CheckWithIPs(ctx, taskID, pol, tgt, tgt.Method, now, ips, false)
		} else {
			dec = s.egressEngine.Check(ctx, taskID, pol, tgt, tgt.Method, now)
		}
		if !dec.Allowed {
			releaseAll()
			log.Printf("[egress] BLOCK task_id=%d tool=%s method=%s host=%s reason=%s", taskID, tool, tgt.Method, tgt.Host, dec.Reason)
			return false, dec.Reason, nil
		}
		if dec.Release != nil {
			releases = append(releases, dec.Release)
		}
	}
	log.Printf("[egress] ALLOW task_id=%d tool=%s targets=%d", taskID, tool, len(targets))
	var release func()
	if len(releases) > 0 {
		release = releaseAll
	}
	return true, "", release
}

// bountyDirectToolchainInvocation detects an agent Bash command that directly
// executes one of the bundled recon binaries instead of the authorized wrapper.
// The binaries ignore HTTP(S)_PROXY (or need wrapper-enforced proxy/datasource/
// scope flags), so raw invocation is denied in bounty mode as defense in depth.
func bountyDirectToolchainInvocation(tool string, input json.RawMessage) (string, bool) {
	lt := strings.ToLower(strings.TrimSpace(tool))
	if lt != "bash" && !strings.Contains(lt, "shell") {
		return "", false
	}
	var payload struct {
		Command string `json:"command"`
	}
	if err := json.Unmarshal(input, &payload); err != nil || strings.TrimSpace(payload.Command) == "" {
		return "", false
	}
	banned := map[string]bool{
		"subfinder": true, "httpx": true, "katana": true, "gau": true,
		"waybackurls": true, "dnsx": true, "ffuf": true, "nuclei": true, "sqlmap": true,
	}
	// Split shell command into rough segments; inspect the first executable
	// token of each segment (skipping env assignments / env / sudo / xargs).
	repl := strings.NewReplacer(";", "\n", "&&", "\n", "||", "\n", "|", "\n", "`", "\n", "$(", "\n")
	for _, seg := range strings.Split(repl.Replace(payload.Command), "\n") {
		fields := strings.Fields(strings.TrimSpace(seg))
		for i := 0; i < len(fields); i++ {
			f := strings.Trim(fields[i], "\"'(){}")
			if f == "" {
				continue
			}
			if strings.Contains(f, "=") && !strings.HasPrefix(f, "/") && !strings.HasPrefix(f, ".") {
				continue // env assignment
			}
			base := pathBase(f)
			if base == "env" || base == "sudo" || base == "command" || base == "nohup" || base == "time" || base == "xargs" {
				continue
			}
			if banned[base] {
				return base, true
			}
			break
		}
	}
	return "", false
}

func pathBase(p string) string {
	if i := strings.LastIndexAny(p, "/\\"); i >= 0 {
		return strings.ToLower(p[i+1:])
	}
	return strings.ToLower(p)
}
