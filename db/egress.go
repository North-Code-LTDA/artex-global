package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"
)

// EgressScope is the positive network allowlist derived from the Program's
// Company (company_scope + company-owned assets). It is never duplicated in a
// Policy.
type EgressScope struct {
	Domains  []string // company_scope domains: exact + subdomains
	Hosts    []string // asset-derived exact hosts only (no wildcard expansion)
	Networks []string
	IPs      []string
}

// EgressPolicyData is the per-task policy snapshot plus the active engagement
// scope used by the deterministic egress guard.
type EgressPolicyData struct {
	Policy    Policy
	CompanyID int64
	Scope     EgressScope
}

func appendUniqueString(dst []string, values ...string) []string {
	for _, raw := range values {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		dup := false
		for _, have := range dst {
			if have == v {
				dup = true
				break
			}
		}
		if !dup {
			dst = append(dst, v)
		}
	}
	return dst
}

// LoadTaskEgressPolicy loads the active deterministic RoE policy/scope for a
// task. Bounty tasks use the frozen campaign policy snapshot + live Company
// scope. Pentest/redteam tasks derive their own unrestricted Policy (no
// inherited bounty methods/rate/window/exclusions) from task_scope,
// tasks.company_id, linked companies (company_scope/assets) and task-linked
// assets. It returns (nil, nil) when no scope has been configured at all
// (fail-closed callers reject network egress/toolchain until scope exists).
type egressCacheEntry struct {
	fingerprint string
	data        *EgressPolicyData
}

type taskLockEntry struct {
	mu   sync.Mutex
	refs int
}

type egressPolicyCache struct {
	mu      sync.Mutex
	entries map[int64]egressCacheEntry
	locks   map[int64]*taskLockEntry
	hits    uint64
	misses  uint64
}

// taskLock serializes LoadTaskEgressPolicy per task while it is in use. The
// returned unlock decrements the waiter reference and removes the per-task
// entry as soon as it becomes idle, so long-lived servers never accumulate an
// unbounded lock map (and cache prune/clear leaves no stale locks behind).
func (c *egressPolicyCache) taskLock(taskID int64) func() {
	c.mu.Lock()
	if c.locks == nil {
		c.locks = map[int64]*taskLockEntry{}
	}
	entry := c.locks[taskID]
	if entry == nil {
		entry = &taskLockEntry{}
		c.locks[taskID] = entry
	}
	entry.refs++
	c.mu.Unlock()
	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		c.mu.Lock()
		entry.refs--
		if entry.refs == 0 && c.locks[taskID] == entry {
			delete(c.locks, taskID)
		}
		c.mu.Unlock()
	}
}

var egressPolicyCaches sync.Map // *DB -> *egressPolicyCache

func (d *DB) taskEgressCache() *egressPolicyCache {
	if v, ok := egressPolicyCaches.Load(d); ok {
		return v.(*egressPolicyCache)
	}
	c := &egressPolicyCache{entries: map[int64]egressCacheEntry{}}
	actual, _ := egressPolicyCaches.LoadOrStore(d, c)
	return actual.(*egressPolicyCache)
}

// taskEgressFingerprint is a single-query digest over every input that can
// change the derived task policy/scope: task mode/company, task_scope,
// task_asset_links, linked/company assets, company_scope, frozen campaign
// policy snapshot/redteam RoE and egress-relevant settings. It is recomputed on
// every load (one cheap round-trip) so any update invalidates the cached policy
// immediately without relying on every mutation path calling an invalidator.
func (d *DB) taskEgressFingerprint(taskID int64) (string, error) {
	var fp string
	err := d.QueryRow(`
SELECT md5(
  COALESCE((SELECT id::text||'|'||COALESCE(engagement_mode,'')||'|'||COALESCE(company_id,0)::text||'|'||COALESCE(deleted_at::text,'') FROM tasks WHERE id=$1),'no-task')
  || '|' || COALESCE((SELECT string_agg(kind||':'||COALESCE(company_id,0)::text||':'||COALESCE(domain,'')||':'||COALESCE(net::text,'')||':'||COALESCE(value,''), ',' ORDER BY id) FROM task_scope WHERE task_id=$1),'')
  || '|' || COALESCE((SELECT string_agg(asset_id::text, ',' ORDER BY asset_id) FROM task_asset_links WHERE task_id=$1),'')
  || '|' || COALESCE((SELECT string_agg(id::text||':'||COALESCE(type,'')||':'||COALESCE(domain,'')||':'||COALESCE(root_domain,'')||':'||COALESCE(url,'')||':'||COALESCE(ip,''), ',' ORDER BY id) FROM assets WHERE EXISTS (SELECT 1 FROM task_asset_links l WHERE l.task_id=$1 AND l.asset_id=assets.id) OR $1 = ANY(task_ids) OR company_id = (SELECT p.company_id FROM task_campaign_state s JOIN campaigns c ON c.id=s.campaign_id JOIN programs p ON p.id=c.program_id WHERE s.task_id=$1)),'')
  || '|' || COALESCE((SELECT string_agg(company_id::text||':'||kind||':'||COALESCE(domain,'')||':'||COALESCE(net::text,'')||':'||COALESCE(value,''), ',' ORDER BY id) FROM company_scope WHERE company_id IN (SELECT COALESCE(company_id,0) FROM tasks WHERE id=$1 UNION SELECT company_id FROM task_scope WHERE task_id=$1 AND kind='company' AND company_id IS NOT NULL UNION SELECT p.company_id FROM task_campaign_state s JOIN campaigns c ON c.id=s.campaign_id JOIN programs p ON p.id=c.program_id WHERE s.task_id=$1)),'')
  || '|' || COALESCE((SELECT policy_snapshot::text FROM task_campaign_state WHERE task_id=$1),'')
  || '|' || COALESCE((SELECT roe::text FROM redteam_plans WHERE task_id=$1),'')
  || '|' || COALESCE((SELECT md5(string_agg(key||'='||value, ',' ORDER BY key)) FROM settings WHERE key IN ('egress_guard_enabled','egress_kill_switch','campaign_enabled')),'')
)`, taskID).Scan(&fp)
	return fp, err
}

// cloneEgressPolicyData returns a complete independent copy (JSON round-trip)
// so callers mutating nested slices (TestAccounts, KnownIssues, SubmissionTemplate
// etc.) can never corrupt the cached policy.
func cloneEgressPolicyData(in *EgressPolicyData) *EgressPolicyData {
	if in == nil {
		return nil
	}
	raw, err := json.Marshal(in)
	if err == nil {
		var out EgressPolicyData
		if uerr := json.Unmarshal(raw, &out); uerr == nil {
			return &out
		}
	}
	// Defensive fallback if a policy ever contains data that cannot round-trip.
	out := &EgressPolicyData{CompanyID: in.CompanyID}
	out.Scope = in.Scope
	out.Policy = in.Policy
	return out
}

// EgressPolicyCacheStats exposes cache hit/miss counters for tests/diagnostics.
func (d *DB) EgressPolicyCacheStats() (hits, misses uint64) {
	c := d.taskEgressCache()
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits, c.misses
}

func (d *DB) loadTaskEgressPolicyFresh(taskID int64) (*EgressPolicyData, error) {
	var mode string
	err := d.QueryRow(`SELECT COALESCE(engagement_mode,'pentest') FROM tasks WHERE id=$1 AND deleted_at IS NULL`, taskID).Scan(&mode)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return d.loadTaskCampaignEgressPolicy(taskID)
	case err != nil:
		return nil, err
	case mode == EngagementModePentest || mode == EngagementModeRedteam:
		return d.loadTaskRoEPolicy(taskID, mode)
	default:
		return d.loadTaskCampaignEgressPolicy(taskID)
	}
}

func (d *DB) LoadTaskEgressPolicy(taskID int64) (*EgressPolicyData, error) {
	if taskID <= 0 {
		return nil, nil
	}
	cache := d.taskEgressCache()
	unlock := cache.taskLock(taskID)
	defer unlock()
	for attempt := 0; ; attempt++ {
		fp, ferr := d.taskEgressFingerprint(taskID)
		if ferr != nil {
			return nil, ferr
		}
		cache.mu.Lock()
		if entry, ok := cache.entries[taskID]; ok && entry.fingerprint == fp {
			cache.hits++
			data := cloneEgressPolicyData(entry.data)
			cache.mu.Unlock()
			return data, nil
		}
		cache.mu.Unlock()

		data, err := d.loadTaskEgressPolicyFresh(taskID)
		if err != nil {
			return nil, err
		}
		// Recompute the fingerprint after the load; if a concurrent write changed
		// any input, retry before inserting so we never cache a mixed snapshot.
		fp2, ferr := d.taskEgressFingerprint(taskID)
		if ferr != nil {
			return nil, ferr
		}
		if fp2 != fp {
			if attempt < 5 {
				continue
			}
			// Continuous concurrent writes prevented a stable fingerprint; never
			// insert/return a snapshot under a divergent fingerprint (fail-closed).
			return nil, fmt.Errorf("egress: concurrent policy changes did not stabilize for task %d", taskID)
		}
		cache.mu.Lock()
		cache.misses++
		if cache.entries == nil {
			cache.entries = map[int64]egressCacheEntry{}
		}
		if len(cache.entries) > 4096 {
			cache.entries = map[int64]egressCacheEntry{}
			for id, le := range cache.locks {
				if le.refs == 0 {
					delete(cache.locks, id)
				}
			}
		}
		if data != nil {
			cache.entries[taskID] = egressCacheEntry{fingerprint: fp2, data: cloneEgressPolicyData(data)}
		} else {
			delete(cache.entries, taskID)
		}
		cache.mu.Unlock()
		return data, nil
	}
}

// loadTaskCampaignEgressPolicy loads the frozen Policy snapshot and the live
// Company scope for a bounty task. It returns (nil, nil) for tasks without
// campaign state.
func (d *DB) loadTaskCampaignEgressPolicy(taskID int64) (*EgressPolicyData, error) {
	var polRaw []byte
	var companyID int64
	err := d.QueryRow(`
SELECT s.policy_snapshot, p.company_id
FROM task_campaign_state s
JOIN campaigns c ON c.id = s.campaign_id
JOIN programs p ON p.id = c.program_id
WHERE s.task_id = $1`, taskID).Scan(&polRaw, &companyID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var pol Policy
	if len(polRaw) > 0 {
		if err := json.Unmarshal(polRaw, &pol); err != nil {
			return nil, err
		}
	}
	data := &EgressPolicyData{Policy: pol, CompanyID: companyID}
	rows, err := d.Query(`SELECT kind, COALESCE(domain,''), COALESCE(net::text,''), COALESCE(value,'') FROM company_scope WHERE company_id=$1`, companyID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var kind, domain, netStr, value string
		if err := rows.Scan(&kind, &domain, &netStr, &value); err != nil {
			rows.Close()
			return nil, err
		}
		switch kind {
		case "domain":
			data.Scope.Domains = appendUniqueString(data.Scope.Domains, domain)
		case "ip", "cidr":
			data.Scope.Networks = appendUniqueString(data.Scope.Networks, netStr)
		}
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = d.Query(`SELECT type, COALESCE(domain,''), COALESCE(url,''), COALESCE(ip,'') FROM assets WHERE company_id=$1`, companyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var typ, domain, rawURL, ip string
		if err := rows.Scan(&typ, &domain, &rawURL, &ip); err != nil {
			return nil, err
		}
		data.Scope = addRoEAsset(data.Scope, typ, domain, "", rawURL, ip)
	}
	return data, rows.Err()
}

func addRoEAsset(scope EgressScope, typ, domain, rootDomain, rawURL, ip string) EgressScope {
	if ip != "" {
		if parsed := net.ParseIP(strings.TrimSpace(ip)); parsed != nil {
			scope.IPs = appendUniqueString(scope.IPs, parsed.String())
		}
	}
	for _, raw := range []string{rootDomain, domain} {
		raw = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if raw == "" {
			continue
		}
		if parsed := net.ParseIP(raw); parsed != nil {
			scope.IPs = appendUniqueString(scope.IPs, parsed.String())
			continue
		}
		if typ == "root_domain" {
			scope.Domains = appendUniqueString(scope.Domains, raw)
		} else {
			scope.Hosts = appendUniqueString(scope.Hosts, raw)
		}
	}
	if rawURL != "" {
		if u, err := url.Parse(strings.TrimSpace(rawURL)); err == nil && u.Hostname() != "" {
			host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
			if parsed := net.ParseIP(host); parsed != nil {
				scope.IPs = appendUniqueString(scope.IPs, parsed.String())
			} else if host != "" {
				scope.Hosts = appendUniqueString(scope.Hosts, host)
			}
		}
	}
	return scope
}

func (scope EgressScope) empty() bool {
	return len(scope.Domains) == 0 && len(scope.Hosts) == 0 && len(scope.Networks) == 0 && len(scope.IPs) == 0
}

func validNoTouchHostname(h string) bool {
	h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
	if h == "" || len(h) > 253 || strings.ContainsAny(h, "[]/:* \\") {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-') {
				return false
			}
		}
	}
	return true
}

// noTouchPolicyExclusion maps one validated redteam no_touch entry to the
// deterministic PolicyExclusion form. Unmappable entries return an error so
// the caller fails closed instead of silently weakening the RoE.
func noTouchPolicyExclusion(raw string) (PolicyExclusion, error) {
	e := strings.TrimSpace(raw)
	if e == "" || len(e) > 200 || strings.ContainsAny(e, " \t\r\n") {
		return PolicyExclusion{}, errors.New("invalid no_touch entry")
	}
	if strings.Contains(e, ":/") && !strings.Contains(e, "://") {
		return PolicyExclusion{}, errors.New("malformed no_touch URL")
	}
	if strings.Contains(e, "://") || strings.HasPrefix(e, "//") {
		rawURL := e
		if strings.HasPrefix(rawURL, "//") {
			rawURL = "https:" + rawURL
		}
		u, err := url.Parse(rawURL)
		if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return PolicyExclusion{}, errors.New("invalid no_touch URL")
		}
		host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
		if net.ParseIP(host) == nil && !validNoTouchHostname(host) {
			return PolicyExclusion{}, errors.New("invalid no_touch URL host")
		}
		// P10: align with redteam.MatchNoTouch — a no_touch URL blocks the entire
		// host (and subdomains) regardless of path/port/scheme. Paths are ignored
		// so no path variant can bypass the exclusion; never-touch paths cannot be
		// whitelisted by URL path. IP-literal URLs map to an IP exclusion.
		if ip := net.ParseIP(host); ip != nil {
			return PolicyExclusion{Type: "ip", Value: ip.String()}, nil
		}
		return PolicyExclusion{Type: "wildcard", Value: host}, nil
	}
	if strings.HasPrefix(e, "*.") {
		h := strings.TrimSuffix(strings.ToLower(strings.TrimPrefix(e, "*.")), ".")
		if !validNoTouchHostname(h) {
			return PolicyExclusion{}, errors.New("invalid no_touch wildcard")
		}
		return PolicyExclusion{Type: "wildcard", Value: h}, nil
	}
	candidate := e
	if strings.HasPrefix(candidate, "[") {
		if strings.HasSuffix(candidate, "]") {
			candidate = strings.TrimSuffix(strings.TrimPrefix(candidate, "["), "]")
		} else if h, _, err := net.SplitHostPort(candidate); err == nil {
			candidate = h
		} else {
			return PolicyExclusion{}, errors.New("invalid no_touch entry")
		}
	} else if strings.Count(candidate, ":") == 1 {
		if h, _, err := net.SplitHostPort(candidate); err == nil {
			candidate = h
		}
	}
	if _, n, err := net.ParseCIDR(candidate); err == nil {
		return PolicyExclusion{Type: "cidr", Value: n.String()}, nil
	}
	if ip := net.ParseIP(candidate); ip != nil {
		return PolicyExclusion{Type: "ip", Value: ip.String()}, nil
	}
	h := strings.TrimSuffix(strings.ToLower(candidate), ".")
	if !validNoTouchHostname(h) {
		return PolicyExclusion{}, errors.New("invalid no_touch host")
	}
	// MatchNoTouch host rules match the host and its subdomains; wildcard
	// exclusions have identical semantics in exclusionMatches.
	return PolicyExclusion{Type: "wildcard", Value: h}, nil
}

func policyWindowFromRedTeamRoE(roe RedTeamRoE) (PolicyWindow, error) {
	w := PolicyWindow{
		Timezone: strings.TrimSpace(roe.Timezone),
		StartAt:  strings.TrimSpace(roe.WindowStart),
		EndAt:    strings.TrimSpace(roe.WindowEnd),
	}
	if w.Timezone == "" {
		w.Timezone = "UTC"
	} else {
		if w.Timezone == "Local" {
			return PolicyWindow{}, errors.New("invalid roe timezone")
		}
		if _, err := time.LoadLocation(w.Timezone); err != nil {
			return PolicyWindow{}, errors.New("invalid roe timezone")
		}
	}
	var start, end time.Time
	if w.StartAt != "" {
		t, err := time.Parse(time.RFC3339, w.StartAt)
		if err != nil {
			return PolicyWindow{}, errors.New("invalid roe window_start")
		}
		start = t
	}
	if w.EndAt != "" {
		t, err := time.Parse(time.RFC3339, w.EndAt)
		if err != nil {
			return PolicyWindow{}, errors.New("invalid roe window_end")
		}
		end = t
	}
	if !start.IsZero() && !end.IsZero() && !end.After(start) {
		return PolicyWindow{}, errors.New("roe window_end must be after window_start")
	}
	return w, nil
}

// loadTaskRoEPolicy derives the task's own RoE for pentest/redteam:
//   - pentest: zero artificial restrictions; positive scope from task_scope,
//     linked companies' company_scope and explicitly linked assets only.
//   - redteam: same scope + redteam_plans.roe mapped to Policy exclusions
//     (no_touch) and Policy.Window (window_start/window_end/timezone).
//
// Keyword/ICP scope entries and unlinked company assets are intentionally NOT
// broadened into network scope (fail-closed). Returns (nil, nil) when no
// network scope exists; unmappable redteam RoE rules return an error (fail-closed).
func (d *DB) loadTaskRoEPolicy(taskID int64, mode string) (*EgressPolicyData, error) {
	data := &EgressPolicyData{}
	companySet := map[int64]bool{}

	rows, err := d.Query(`SELECT kind, COALESCE(company_id,0), COALESCE(domain,''), COALESCE(net::text,'')
FROM task_scope WHERE task_id=$1`, taskID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var kind, domain, netStr string
		var companyID int64
		if err := rows.Scan(&kind, &companyID, &domain, &netStr); err != nil {
			rows.Close()
			return nil, err
		}
		switch kind {
		case "company":
			if companyID > 0 {
				companySet[companyID] = true
			}
		case "root_domain":
			domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
			if domain != "" {
				data.Scope.Domains = appendUniqueString(data.Scope.Domains, domain)
			}
		case "subdomain":
			domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
			if domain != "" {
				data.Scope.Hosts = appendUniqueString(data.Scope.Hosts, domain)
			}
		case "ip", "cidr":
			if netStr != "" {
				data.Scope.Networks = appendUniqueString(data.Scope.Networks, netStr)
			}
		}
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var legacyCompany int64
	if err := d.QueryRow(`SELECT COALESCE(company_id,0) FROM tasks WHERE id=$1 AND deleted_at IS NULL`, taskID).Scan(&legacyCompany); err == nil && legacyCompany > 0 {
		companySet[legacyCompany] = true
	} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	companyIDs := make([]int64, 0, len(companySet))
	for id := range companySet {
		companyIDs = append(companyIDs, id)
	}
	if len(companyIDs) > 0 {
		data.CompanyID = companyIDs[0]
		crows, err := d.Query(`SELECT kind, COALESCE(domain,''), COALESCE(net::text,'') FROM company_scope WHERE company_id = ANY($1::bigint[])`, companyIDs)
		if err != nil {
			return nil, err
		}
		for crows.Next() {
			var kind, domain, netStr string
			if err := crows.Scan(&kind, &domain, &netStr); err != nil {
				crows.Close()
				return nil, err
			}
			switch kind {
			case "domain":
				domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
				if domain != "" {
					data.Scope.Domains = appendUniqueString(data.Scope.Domains, domain)
				}
			case "ip", "cidr":
				if netStr != "" {
					data.Scope.Networks = appendUniqueString(data.Scope.Networks, netStr)
				}
			}
		}
		if err := crows.Close(); err != nil {
			return nil, err
		}
		if err := crows.Err(); err != nil {
			return nil, err
		}
	}

	// Only assets explicitly linked to the task (task_asset_links or the
	// approved legacy assets.task_ids association) join network scope. Assets
	// merely belonging to a company or matching a generic keyword/ICP are never
	// pulled in.
	arows, err := d.Query(`SELECT a.type, COALESCE(a.domain,''), COALESCE(a.root_domain,''), COALESCE(a.url,''), COALESCE(a.ip,'')
FROM assets a
WHERE EXISTS (SELECT 1 FROM task_asset_links l WHERE l.task_id=$1 AND l.asset_id=a.id)
   OR $1 = ANY(a.task_ids)`, taskID)
	if err != nil {
		return nil, err
	}
	for arows.Next() {
		var typ, domain, rootDomain, rawURL, ip string
		if err := arows.Scan(&typ, &domain, &rootDomain, &rawURL, &ip); err != nil {
			arows.Close()
			return nil, err
		}
		data.Scope = addRoEAsset(data.Scope, typ, domain, rootDomain, rawURL, ip)
	}
	if err := arows.Close(); err != nil {
		return nil, err
	}
	if err := arows.Err(); err != nil {
		return nil, err
	}
	if data.Scope.empty() {
		return nil, nil
	}

	if mode == EngagementModeRedteam {
		var roeRaw []byte
		err := d.QueryRow(`SELECT roe FROM redteam_plans WHERE task_id=$1`, taskID).Scan(&roeRaw)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		if len(roeRaw) > 0 && string(roeRaw) != "{}" {
			var roe RedTeamRoE
			if err := json.Unmarshal(roeRaw, &roe); err != nil {
				return nil, errors.New("invalid redteam roe")
			}
			for _, raw := range roe.NoTouch {
				ex, err := noTouchPolicyExclusion(raw)
				if err != nil {
					return nil, err
				}
				data.Policy.Exclusions = append(data.Policy.Exclusions, ex)
			}
			win, err := policyWindowFromRedTeamRoE(roe)
			if err != nil {
				return nil, err
			}
			data.Policy.Window = win
		}
	}
	return data, nil
}
