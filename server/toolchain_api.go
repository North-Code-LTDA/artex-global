package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/recon"
)

var toolchainWrappers = map[string]string{
	"subfinder":   "passive",
	"gau":         "passive",
	"waybackurls": "passive",
	"dnsx":        "dns",
	"httpx":       "http",
	"katana":      "http",
	"ffuf":        "active",
	"nuclei":      "active",
	"sqlmap":      "active",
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

func (s *Server) requireToolToken(w http.ResponseWriter, r *http.Request) bool {
	token := strings.TrimSpace(r.Header.Get("X-ARTEX-Tool-Token"))
	expected, err := s.toolAPIToken()
	if err != nil || expected == "" || token == "" ||
		subtle.ConstantTimeCompare([]byte(token), []byte(expected)) != 1 {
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
// mode, wrapper name, target scope/exclusions and passive datasource allowlist
// without executing anything. It never creates assets.
func (s *Server) toolchainAuthorize(w http.ResponseWriter, r *http.Request) {
	if !s.requireToolToken(w, r) {
		return
	}
	deny := func(reason string) {
		writeJSON(w, http.StatusOK, map[string]any{"allowed": false, "reason": db.SanitizeVerificationText(reason, 300)})
	}
	if !s.bountyToolchainEnabledBool() {
		deny("bounty toolchain is disabled (bounty_toolchain_enabled=false)")
		return
	}
	if s.m == nil || s.m.pg == nil || s.m.pg.GetBool(settingEgressKillSwitch, false) {
		deny("egress kill switch is active")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	var req struct {
		TaskID     int64  `json:"task_id"`
		Tool       string `json:"tool"`
		Target     string `json:"target"`
		Datasource string `json:"datasource,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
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
	if task.EngagementMode != db.EngagementModeBounty {
		deny("bounty tool wrappers are only allowed for bounty tasks")
		return
	}
	if action == "active" && !s.bountyActiveToolsEnabledBool() {
		deny("active tool wrappers are disabled (bounty_active_tools_enabled=false): " + tool)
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
	target := strings.TrimSpace(req.Target)
	if target == "" || len(target) > 2048 {
		deny("invalid target")
		return
	}
	resp := map[string]any{
		"allowed": true, "tool": tool, "action": action, "target": target,
	}
	switch action {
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
		if err := s.checkToolchainScope(r.Context(), pol, host, "", ""); err != nil {
			deny(err.Error())
			return
		}
		resp["datasources"] = sources
	case "dns":
		host := strings.TrimSpace(target)
		if strings.Contains(host, "://") {
			if u, err := url.Parse(host); err == nil {
				host = u.Hostname()
			}
		}
		if host == "" {
			deny("invalid DNS target")
			return
		}
		if err := s.checkToolchainScope(r.Context(), pol, host, "", ""); err != nil {
			deny(err.Error())
			return
		}
		// Conservative active DNS rate (queries/sec) returned to the wrapper.
		resp["rate_limit"] = 5
	default: // http, active
		u, err := url.Parse(target)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			deny("target must be an absolute http(s) URL")
			return
		}
		if err := s.checkToolchainScope(r.Context(), pol, u.Hostname(), u.Path, target); err != nil {
			deny(err.Error())
			return
		}
		resp["proxy_required"] = true
	}
	writeJSON(w, http.StatusOK, resp)
}

func passiveTargetHost(target string) (string, error) {
	target = strings.TrimSpace(strings.ToLower(target))
	if strings.Contains(target, "://") {
		u, err := url.Parse(target)
		if err != nil || u.Hostname() == "" {
			return "", errors.New("invalid target")
		}
		return u.Hostname(), nil
	}
	if strings.ContainsAny(target, "/ \t\r\n") {
		return "", errors.New("invalid passive target")
	}
	return strings.TrimSuffix(target, "."), nil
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
	if !s.requireToolToken(w, r) {
		return
	}
	if !s.bountyToolchainEnabledBool() {
		writeErr(w, http.StatusForbidden, "bounty toolchain is disabled")
		return
	}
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
		req.Facts = req.Facts[:20]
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
	if task.EngagementMode != db.EngagementModeBounty {
		writeErr(w, http.StatusForbidden, "toolchain ingest requires a bounty task")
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
		if err := s.checkToolchainScope(r.Context(), pol, item.TargetHost(), path, rawURL); err != nil {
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
			summary := db.SanitizeVerificationText(f.Summary, 300)
			if summary == "" {
				continue
			}
			detail := db.SanitizeVerificationMultiline(f.Detail, 2000)
			evidence := db.SanitizeVerificationMultiline(f.Evidence, 1000)
			conf := strings.ToLower(strings.TrimSpace(f.Confidence))
			if conf != "inferred" {
				conf = "observed"
			}
			payload := map[string]any{
				"summary": summary, "detail": detail, "confidence": conf,
				"source": "toolchain", "tool": tool,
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

// checkToolchainScope validates a target against the frozen policy. When the
// policy has IP/CIDR exclusions, best-effort DNS resolution is used so those
// exclusions can be evaluated too (the pinned proxy still enforces the final
// address at request time).
func (s *Server) checkToolchainScope(ctx context.Context, pol *egress.Policy, host, path, rawURL string) error {
	if pol.HasIPExclusions() && host != "" && net.ParseIP(host) == nil {
		if ips, err := egress.ResolveHost(ctx, s.egressResolver, host); err == nil {
			return pol.CheckTargetScopeResolved(host, path, rawURL, ips)
		}
	}
	return pol.CheckTargetScope(host, path, rawURL, nil)
}
