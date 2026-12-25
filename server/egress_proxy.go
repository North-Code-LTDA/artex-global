package server

import (
	"context"
	"log"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
)

// authorizeEgressProxy is the server-side policy hook for the dedicated
// pinned-IP egress proxy. It resolves the target host exactly once, validates
// the resolved IPs against the task's frozen Policy + live Company scope, and
// returns the exact IP the proxy must dial (no second DNS lookup). Redirect
// targets are validated with the same policy before a 3xx response is relayed.
func (s *Server) authorizeEgressProxy(ctx context.Context, taskID int64, target *url.URL, method string, redirect bool) (egress.ProxyDecision, error) {
	if s == nil || s.m == nil || s.m.pg == nil || target == nil || target.Hostname() == "" {
		return egress.ProxyDecision{Reason: "egress: proxy authorizer unavailable"}, nil
	}
	if target.Scheme != "http" && target.Scheme != "https" {
		return egress.ProxyDecision{Reason: "egress: unsupported proxy target scheme"}, nil
	}
	if s.m.pg.GetBool(settingEgressKillSwitch, false) {
		return egress.ProxyDecision{Reason: "egress kill switch is active: all task egress is blocked"}, nil
	}
	host := strings.ToLower(strings.TrimSuffix(target.Hostname(), "."))
	resolver := s.egressResolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	resolvePin := func() (egress.ProxyDecision, error) {
		ips, err := egress.ResolveHost(ctx, resolver, host)
		if err != nil || len(ips) == 0 {
			if err == nil {
				err = context.DeadlineExceeded
			}
			return egress.ProxyDecision{Reason: "egress: DNS resolution failed for " + host}, nil
		}
		return egress.ProxyDecision{Allowed: true, PinnedIP: ips[0]}, nil
	}
	pt, err := s.m.pg.GetTask(taskID)
	if err != nil || pt == nil {
		return egress.ProxyDecision{Reason: "egress: unable to determine task engagement mode (fail-closed)"}, nil
	}
	if !s.m.pg.GetBool(settingEgressGuardEnabled, true) {
		// Diagnostic mode: policy checks are disabled, but the proxy still pins
		// the exact IP it resolved so tool traffic stays on one address.
		return resolvePin()
	}
	if pt.EngagementMode != db.EngagementModeBounty {
		return resolvePin()
	}
	data, err := s.m.pg.LoadTaskEgressPolicy(taskID)
	if err != nil {
		log.Printf("[egress-proxy] BLOCK task_id=%d host=%s reason=policy_load_failed:%v", taskID, host, err)
		return egress.ProxyDecision{Reason: "egress: failed to load campaign policy/scope"}, nil
	}
	if data == nil {
		log.Printf("[egress-proxy] BLOCK task_id=%d host=%s reason=no_campaign_policy", taskID, host)
		return egress.ProxyDecision{Reason: "egress: no campaign policy/scope available (fail-closed)"}, nil
	}
	pol := egress.BuildPolicy(data, resolver)
	tgt := egress.Target{
		Host: host, Port: target.Port(), Path: target.Path, Raw: target.String(),
		Method: strings.ToUpper(method), URL: target,
	}
	ips, err := egress.ResolveHost(ctx, resolver, host)
	if err != nil || len(ips) == 0 {
		return egress.ProxyDecision{Reason: "egress: DNS resolution failed for " + host}, nil
	}
	now := time.Now().UTC()
	dec := s.egressEngine.CheckWithIPs(ctx, taskID, pol, tgt, method, now, ips, !redirect)
	if !dec.Allowed {
		return egress.ProxyDecision{Reason: dec.Reason}, nil
	}
	if redirect {
		return egress.ProxyDecision{Allowed: true}, nil
	}
	if len(ips) == 0 || ips[0] == nil {
		return egress.ProxyDecision{Reason: "egress: no validated address to pin"}, nil
	}
	return egress.ProxyDecision{Allowed: true, PinnedIP: ips[0], Release: dec.Release}, nil
}

// taskEgressProxyURL returns the per-task authenticated proxy URL and CA path
// for a guarded bounty task. It returns ok=false when no proxy is available.
func (s *Server) taskEgressProxyURL(taskID int64) (string, string, bool) {
	if s == nil || s.egressProxy == nil || taskID <= 0 {
		return "", "", false
	}
	u, err := s.egressProxy.TaskProxyURL(taskID)
	if err != nil {
		log.Printf("[egress-proxy] task %d proxy URL: %v", taskID, err)
		return "", "", false
	}
	return u, s.egressProxy.CAFile(), true
}
