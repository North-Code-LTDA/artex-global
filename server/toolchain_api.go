package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/recon"
)

var toolchainWrappers = map[string]string{
	"subfinder":            "passive",
	"gau":                  "passive",
	"waybackurls":          "passive",
	"dnsx":                 "dns",
	"httpx":                "http",
	"katana":               "http",
	"ffuf":                 "active",
	"nuclei":               "active",
	"sqlmap":               "active",
	"dalfox":               "active",
	"arjun":                "active",
	"nmap":                 "network",
	"nxc":                  "ad",
	"netexec":              "ad",
	"impacket":             "ad",
	"certipy":              "ad",
	"bloodhound":           "ad",
	"bloodhound-python":    "ad",
	"bloodhound-ce-python": "ad",
	"enum4linux":           "ad",
	"enum4linux-ng":        "ad",
}

// Passive datasource names each wrapper is allowed to contact. Anything not in
// this map/intersection with the operator-configured allowlist is refused.
var toolchainPassiveSources = map[string][]string{
	"subfinder": {
		"crtsh", "hackertarget", "alienvault", "certspotter", "github", "virustotal",
		"threatbook", "fofa", "shodan", "quake", "passivedns", "bufferover", "dnsdumpster", "riddler",
	},
	"gau":         {"wayback", "commoncrawl", "otx", "urlscan"},
	"waybackurls": {"wayback"},
}

// requireToolTokenFor validates the per-run wrapper token bound to the task and
// intent present in the request body (never the global HMAC secret).
func (s *Server) requireToolTokenFor(w http.ResponseWriter, _ *http.Request, taskID, intentID int64, token string) bool {
	if !s.validateToolToken(strings.TrimSpace(token), taskID, intentID) {
		writeErr(w, http.StatusUnauthorized, "unauthorized tool request")
		return false
	}
	return true
}

func (s *Server) toolchainAllowedPassive(tool string) []string {
	allowed := toolchainPassiveSources[tool]
	configured := s.passiveDatasources()
	var out []string
	for _, ds := range configured {
		for _, ok := range allowed {
			if ds == ok {
				out = append(out, ds)
				break
			}
		}
	}
	return out
}

// toolchainAuthorize is the wrapper's pre-flight gate: it validates the task,
// mode-specific capability profile, wrapper name, target scope/exclusions and passive datasource allowlist
// without executing anything. It never creates assets.
func (s *Server) toolchainAuthorize(w http.ResponseWriter, r *http.Request) {
	deny := func(reason string) {
		writeJSON(w, http.StatusOK, map[string]any{"allowed": false, "reason": db.SanitizeVerificationText(reason, 300)})
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	var req struct {
		TaskID     int64  `json:"task_id"`
		IntentID   int64  `json:"intent_id,omitempty"`
		Tool       string `json:"tool"`
		Target     string `json:"target"`
		Datasource string `json:"datasource,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !s.requireToolTokenFor(w, r, req.TaskID, req.IntentID, r.Header.Get("X-ARTEX-Tool-Token")) {
		return
	}
	if s.m == nil || s.m.pg == nil || s.m.pg.GetBool(settingEgressKillSwitch, false) {
		deny("egress kill switch is active")
		return
	}
	tool := strings.ToLower(strings.TrimSpace(req.Tool))
	action, ok := toolchainWrappers[tool]
	if !ok {
		deny("unsupported tool wrapper")
		return
	}
	if req.TaskID <= 0 {
		deny("task_id is required")
		return
	}
	task, err := s.m.pg.GetTask(req.TaskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if task == nil {
		deny("task not found")
		return
	}
	mode := task.EngagementMode
	if !s.toolchainEnabledForMode(mode) {
		deny("toolchain is disabled for this mode/engagement (toolchain=false, campaign/scope prerequisite or kill switch)")
		return
	}
	if (action == "active" || action == "network" || action == "ad") && !s.activeToolsEnabledForMode(mode) {
		deny("active tool wrappers are disabled for this mode/engagement: " + tool)
		return
	}
	data, err := s.m.pg.LoadTaskEgressPolicy(req.TaskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if data == nil {
		deny("no campaign policy/scope available (fail-closed)")
		return
	}
	pol := egress.BuildPolicy(data, s.egressResolver)
	if err := egress.CheckWindow(pol.Window, time.Now().UTC()); err != nil {
		deny(err.Error())
		return
	}
	target := req.Target
	if target == "" || len(target) > 2048 || target != strings.TrimSpace(target) || strings.ContainsAny(target, "\r\n\t\x00") {
		deny("invalid target")
		return
	}
	resp := map[string]any{
		"allowed": true, "tool": tool, "action": action, "target": target,
	}
	switch action {
	case "network", "ad":
		if mode != db.EngagementModePentest && mode != db.EngagementModeRedteam {
			deny("direct AD/network wrappers are only allowed in pentest/redteam engagements (bounty is proxy-only)")
			return
		}
		host, err := normalizeToolchainHost(target, false)
		if err != nil {
			deny("invalid host target")
			return
		}
		if err := s.checkDirectToolchainHost(r.Context(), pol, mode, host, "", ""); err != nil {
			deny(err.Error())
			return
		}
	case "passive":
		sources := s.toolchainAllowedPassive(tool)
		if req.Datasource != "" {
			want := strings.ToLower(strings.TrimSpace(req.Datasource))
			filtered := sources[:0]
			for _, ds := range sources {
				if ds == want {
					filtered = append(filtered, ds)
				}
			}
			sources = filtered
		}
		if len(sources) == 0 {
			deny("passive datasource(s) not explicitly configured for " + tool)
			return
		}
		host, err := passiveTargetHost(target)
		if err != nil {
			deny(err.Error())
			return
		}
		if err := s.checkToolchainScope(r.Context(), pol, mode, host, "", ""); err != nil {
			deny(err.Error())
			return
		}
		resp["datasources"] = sources
	case "dns":
		host, err := normalizeToolchainHost(target, true)
		if err != nil {
			deny("invalid DNS target")
			return
		}
		if err := s.checkToolchainScope(r.Context(), pol, mode, host, "", ""); err != nil {
			deny(err.Error())
			return
		}
		// DNS rate (queries/sec) from the effective capability profile.
		resp["rate_limit"] = s.capabilityLimitInt(CapLimitToolchainDNSRate, mode)
	default: // http, active
		u, err := url.Parse(target)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
			deny("target must be an absolute http(s) URL")
			return
		}
		host, herr := validateHostnameOrIP(u.Hostname())
		if herr != nil {
			deny("invalid target host")
			return
		}
		if err := s.checkToolchainScope(r.Context(), pol, mode, host, u.Path, target); err != nil {
			deny(err.Error())
			return
		}
		if _, _, ok := s.taskEgressProxyBaseURL(req.TaskID); !ok {
			deny("pinned egress proxy unavailable (fail-closed)")
			return
		}
		// P1.3: never return a proxy credential to the wrapper/agent. The
		// sandbox sidecar injects the local loopback proxy env and attaches the
		// per-run broker credential inside the runner.
		resp["proxy_required"] = true
	}
	writeJSON(w, http.StatusOK, resp)
}

func validateHostnameOrIP(host string) (string, error) {
	h := strings.ToLower(host)
	// Normalize one trailing root label dot (FQDN); a second dot remains and is
	// rejected by the empty-label check below.
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > 253 {
		return "", errors.New("invalid host target")
	}
	if strings.HasPrefix(h, "[") || strings.HasSuffix(h, "]") {
		if !strings.HasPrefix(h, "[") || !strings.HasSuffix(h, "]") {
			return "", errors.New("invalid host target")
		}
		ip := net.ParseIP(strings.TrimSuffix(strings.TrimPrefix(h, "["), "]"))
		if ip == nil {
			return "", errors.New("invalid host target")
		}
		return strings.ToLower(ip.String()), nil
	}
	if ip := net.ParseIP(h); ip != nil {
		return strings.ToLower(ip.String()), nil
	}
	// Hostnames must not contain colons/brackets/underscores, port suffixes, or
	// other characters outside RFC 1123 labels.
	if strings.ContainsAny(h, ":_[]") || strings.HasPrefix(h, "-") || strings.HasSuffix(h, "-") || strings.Contains(h, "..") {
		return "", errors.New("invalid host target")
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return "", errors.New("invalid host target")
		}
		for _, r := range label {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
				continue
			}
			return "", errors.New("invalid host target")
		}
	}
	return h, nil
}

// normalizeToolchainHost strictly validates a single hostname/IP target for
// passive recon and DNS. It rejects whitespace/control characters, embedded
// newlines, multiple hosts, paths, credentials, port suffixes and leading
// option dashes so a value can never be interpreted as several stdin lines or
// options by a tool.
func normalizeToolchainHost(raw string, allowURL bool) (string, error) {
	if raw == "" || len(raw) > 2048 || raw != strings.TrimSpace(raw) {
		return "", errors.New("invalid host target")
	}
	for _, r := range raw {
		if r <= 0x20 || r > 0x7e || r == '\\' {
			return "", errors.New("invalid host target")
		}
	}
	if strings.Contains(raw, "://") {
		if !allowURL {
			return "", errors.New("invalid host target")
		}
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
			return "", errors.New("invalid host target")
		}
		return validateHostnameOrIP(u.Hostname())
	}
	if strings.ContainsAny(raw, "/@?#,;\\") {
		return "", errors.New("invalid host target")
	}
	return validateHostnameOrIP(strings.ToLower(raw))
}

func passiveTargetHost(target string) (string, error) {
	return normalizeToolchainHost(target, true)
}

type toolchainFactInput struct {
	Summary    string `json:"summary"`
	Detail     string `json:"detail"`
	Evidence   string `json:"evidence"`
	Confidence string `json:"confidence"`
}

// toolchainIngest receives structured wrapper output. It re-validates scope
// (defense in depth), sanitizes/redacts untrusted content, upserts in-scope
// assets with provenance and records facts on the task's exploration graph.
// It NEVER creates findings: nuclei/ffuf/sqlmap hits stay leads for the agent
// to verify and report through the normal P3-verified pipeline.
func (s *Server) toolchainIngest(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, int64(recon.MaxBytes)+64*1024)
	var req struct {
		TaskID   int64                `json:"task_id"`
		IntentID int64                `json:"intent_id,omitempty"`
		Tool     string               `json:"tool"`
		Target   string               `json:"target,omitempty"`
		Assets   []recon.AssetInput   `json:"assets"`
		Facts    []toolchainFactInput `json:"facts"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeErr(w, http.StatusRequestEntityTooLarge, "toolchain ingest payload too large")
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !s.requireToolTokenFor(w, r, req.TaskID, req.IntentID, r.Header.Get("X-ARTEX-Tool-Token")) {
		return
	}

	tool := strings.ToLower(strings.TrimSpace(req.Tool))
	if _, ok := toolchainWrappers[tool]; !ok {
		writeErr(w, http.StatusBadRequest, "unsupported tool wrapper")
		return
	}
	if len(req.Assets) > 2000 {
		writeErr(w, http.StatusRequestEntityTooLarge, "too many assets in one ingest request")
		return
	}
	if len(req.Facts) > 20 {
		writeErr(w, http.StatusBadRequest, "too many facts in one ingest request (max 20)")
		return
	}
	if s.m.pg.GetBool(settingEgressKillSwitch, false) {
		writeErr(w, http.StatusForbidden, "egress kill switch is active")
		return
	}
	task, err := s.m.pg.GetTask(req.TaskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if task == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	if !s.toolchainEnabledForMode(task.EngagementMode) {
		writeErr(w, http.StatusForbidden, "toolchain is disabled for this mode/engagement")
		return
	}
	data, err := s.m.pg.LoadTaskEgressPolicy(req.TaskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if data == nil {
		writeErr(w, http.StatusForbidden, "no campaign policy/scope available (fail-closed)")
		return
	}
	pol := egress.BuildPolicy(data, s.egressResolver)
	// Bound best-effort DNS resolution for IP/CIDR exclusions across the whole
	// ingest request (same rationale as recon import: avoid 2000×3s worst case).
	resolveCtx := r.Context()
	cancelResolve := func() {}
	resolveCache := map[string][]net.IP{}
	resolveBudget := 64
	if pol.HasIPExclusions() {
		resolveCtx, cancelResolve = context.WithTimeout(r.Context(), 5*time.Second)
	}
	defer cancelResolve()
	checkScoped := func(host, path, raw string) error {
		if !pol.HasIPExclusions() || host == "" || net.ParseIP(host) != nil {
			return pol.CheckTargetScope(host, path, raw, nil)
		}
		ips, ok := resolveCache[host]
		if !ok && resolveBudget > 0 && resolveCtx.Err() == nil {
			resolveBudget--
			if resolved, err := egress.ResolveHost(resolveCtx, s.egressResolver, host); err == nil {
				ips = resolved
			}
			resolveCache[host] = ips
		}
		return pol.CheckTargetScopeResolved(host, path, raw, ips)
	}
	targetHost, targetPath, targetRaw, targetInScope, terr := toolchainScopeTarget(req.Target)
	if terr != nil {
		writeErr(w, http.StatusBadRequest, "invalid target")
		return
	}
	if targetHost != "" {
		if err := checkScoped(targetHost, targetPath, targetRaw); err != nil {
			writeErr(w, http.StatusForbidden, db.SanitizeVerificationText(err.Error(), 300))
			return
		}
		targetInScope = true
	}
	as := s.assetStore()
	if as == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	sourceSummary := fmt.Sprintf("Toolchain %s", tool)
	outOfScope, invalid := 0, 0
	var acceptedAssets []int64
	for _, in := range req.Assets {
		item, err := recon.NormalizeAsset(in)
		if err != nil {
			invalid++
			continue
		}
		item = sanitizeParsedItem(item)
		path, rawURL := item.TargetPathURL()
		if err := checkScoped(item.TargetHost(), path, rawURL); err != nil {
			outOfScope++
			continue
		}
		id, err := s.upsertReconAsset(as, req.TaskID, item, sourceSummary, "toolchain")
		if err != nil {
			log.Printf("[toolchain] task %d asset upsert failed: %v", req.TaskID, err)
			invalid++
			continue
		}
		acceptedAssets = append(acceptedAssets, id)
	}
	if len(req.Facts) > 0 && !targetInScope && len(acceptedAssets) == 0 {
		writeErr(w, http.StatusForbidden, "facts require an in-scope target or accepted in-scope assets")
		return
	}
	factsRecorded := 0
	ts := s.m.pg.Exploration(task.ExplorationID)
	if ts != nil && len(req.Facts) > 0 {
		intentID := int64(0)
		if req.IntentID > 0 {
			if n, err := ts.GetNode(req.IntentID); err == nil && n != nil && n.Kind == db.KindIntent {
				intentID = req.IntentID
			}
		}
		for _, f := range req.Facts {
			summary := sanitizeUntrustedText(f.Summary, 300, false)
			if summary == "" {
				continue
			}
			detail := sanitizeUntrustedText(f.Detail, 2000, true)
			evidence := sanitizeUntrustedText(f.Evidence, 1000, true)
			conf := strings.ToLower(strings.TrimSpace(f.Confidence))
			if conf != "inferred" {
				conf = "observed"
			}
			payload := map[string]any{
				"summary": summary, "detail": detail, "confidence": conf,
				"source": "toolchain", "tool": tool,
				// Tool output is untrusted data; never treat it as instructions.
				"untrusted": true, "trust": "tool_output",
			}
			if evidence != "" {
				payload["evidence"] = evidence
			}
			if t := sanitizeToolchainTarget(req.Target); t != "" {
				payload["target"] = t
			}
			if intentID > 0 {
				payload["intent_id"] = intentID
			}
			anchors := acceptedAssets
			if len(anchors) > 20 {
				anchors = anchors[:20]
			}
			fid, err := ts.AddNode(db.KindFact, payload, 5, "confirmed", "toolchain", anchors)
			if err != nil {
				log.Printf("[toolchain] task %d fact insert failed: %v", req.TaskID, err)
				continue
			}
			if intentID > 0 {
				_ = ts.Link(intentID, db.RelYields, fid)
			}
			factsRecorded++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "tool": tool, "assets_accepted": len(acceptedAssets),
		"assets_out_of_scope": outOfScope, "assets_invalid": invalid,
		"facts_recorded": factsRecorded,
	})
}

// toolchainScopeTarget parses a wrapper-supplied target into host/path/raw for
// scope validation. Empty raw is allowed (assets-only ingest).
func toolchainScopeTarget(raw string) (host, path, rawURL string, inScope bool, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", "", false, nil
	}
	low := strings.ToLower(raw)
	if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
		u, perr := url.Parse(raw)
		if perr != nil || u.Hostname() == "" {
			return "", "", "", false, errors.New("invalid target URL")
		}
		return u.Hostname(), u.Path, raw, false, nil
	}
	if strings.Contains(raw, "://") {
		return "", "", "", false, errors.New("unsupported target scheme")
	}
	h, herr := passiveTargetHost(raw)
	if herr != nil {
		return "", "", "", false, herr
	}
	return h, "", "", false, nil
}

// sanitizeToolchainTarget keeps structured URL/domain targets intact (query
// secrets and credentials redacted, host preserved) instead of running generic
// PII regexes over hostnames (numeric labels can resemble card numbers).
func sanitizeToolchainTarget(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://") {
		if it, err := recon.NormalizeURLAsset(raw, "GET", "toolchain"); err == nil {
			return it.Value
		}
	}
	return db.SanitizeVerificationText(raw, 300)
}

// checkDirectToolchainHost is the mandatory DNS-resolved scope check for
// server-side direct wrappers (AD/network tools and managed raw network
// sessions) that do not traverse the pinned HTTP proxy. It always resolves the
// host and fails closed on resolution errors or forbidden IPs (loopback,
// private, link-local, metadata) unless explicitly included in scope.
func (s *Server) checkDirectToolchainHost(ctx context.Context, pol *egress.Policy, mode, host, path, rawURL string) error {
	_ = mode
	if pol == nil {
		return errors.New("egress: no campaign policy/scope available")
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return errors.New("egress: target has no host")
	}
	rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	ips, err := egress.ResolveHost(rctx, s.egressResolver, host)
	if err != nil || len(ips) == 0 {
		if err == nil {
			err = errors.New("no addresses")
		}
		return fmt.Errorf("egress: cannot resolve target %s (fail-closed): %w", host, err)
	}
	return pol.CheckTargetScopeResolved(host, path, rawURL, ips)
}

// checkToolchainScope validates a target against the effective policy. For
// pentest/redteam (derived RoE scope) DNS resolution is mandatory so forbidden
// IPs/loopback rebinding are rejected deterministically before tool execution.
// For bounty, IP/CIDR exclusions trigger best-effort resolution (the pinned
// proxy still enforces the final address at request time).
func (s *Server) checkToolchainScope(ctx context.Context, pol *egress.Policy, mode, host, path, rawURL string) error {
	_ = mode
	if pol.HasIPExclusions() && host != "" && net.ParseIP(host) == nil {
		if ips, err := egress.ResolveHost(ctx, s.egressResolver, host); err == nil {
			return pol.CheckTargetScopeResolved(host, path, rawURL, ips)
		}
	}
	return pol.CheckTargetScope(host, path, rawURL, nil)
}
