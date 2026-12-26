package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"strings"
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
func (d *DB) LoadTaskEgressPolicy(taskID int64) (*EgressPolicyData, error) {
	if taskID <= 0 {
		return nil, nil
	}
	var mode string
	err := d.QueryRow(`SELECT COALESCE(engagement_mode,'pentest') FROM tasks WHERE id=$1 AND deleted_at IS NULL`, taskID).Scan(&mode)
	if errors.Is(err, sql.ErrNoRows) {
		return d.loadTaskCampaignEgressPolicy(taskID)
	}
	if err != nil {
		return nil, err
	}
	switch mode {
	case EngagementModePentest, EngagementModeRedteam:
		return d.loadTaskRoEPolicy(taskID)
	case EngagementModeBounty:
		return d.loadTaskCampaignEgressPolicy(taskID)
	default:
		return d.loadTaskCampaignEgressPolicy(taskID)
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

// loadTaskRoEPolicy derives an unrestricted policy for pentest/redteam from
// explicit task/company scope and linked assets. Fails closed (nil) when no
// scope exists.
func (d *DB) loadTaskRoEPolicy(taskID int64) (*EgressPolicyData, error) {
	data := &EgressPolicyData{}
	companySet := map[int64]bool{}
	var keywordValues, icpValues []string

	rows, err := d.Query(`SELECT kind, COALESCE(company_id,0), COALESCE(domain,''), COALESCE(net::text,''), COALESCE(value,'')
FROM task_scope WHERE task_id=$1`, taskID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var kind, domain, netStr, value string
		var companyID int64
		if err := rows.Scan(&kind, &companyID, &domain, &netStr, &value); err != nil {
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
		case "icp":
			value = NormalizeICP(value)
			if value != "" {
				icpValues = appendUniqueString(icpValues, value)
			}
		case "keyword":
			value = strings.ToLower(strings.TrimSpace(value))
			if value != "" {
				keywordValues = appendUniqueString(keywordValues, value)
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
		crows, err := d.Query(`SELECT kind, COALESCE(domain,''), COALESCE(net::text,''), COALESCE(value,'') FROM company_scope WHERE company_id = ANY($1::bigint[])`, companyIDs)
		if err != nil {
			return nil, err
		}
		for crows.Next() {
			var kind, domain, netStr, value string
			if err := crows.Scan(&kind, &domain, &netStr, &value); err != nil {
				crows.Close()
				return nil, err
			}
			switch kind {
			case "domain":
				data.Scope.Domains = appendUniqueString(data.Scope.Domains, strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), ".")))
			case "ip", "cidr":
				data.Scope.Networks = appendUniqueString(data.Scope.Networks, netStr)
			case "icp":
				icpValues = appendUniqueString(icpValues, NormalizeICP(value))
			case "keyword":
				keywordValues = appendUniqueString(keywordValues, strings.ToLower(strings.TrimSpace(value)))
			}
		}
		if err := crows.Close(); err != nil {
			return nil, err
		}
		if err := crows.Err(); err != nil {
			return nil, err
		}
	}

	// Assets explicitly linked to the task or belonging to attached companies.
	// Include legacy assets.task_ids arrays as well as task_asset_links.
	arows, err := d.Query(`SELECT a.type, COALESCE(a.domain,''), COALESCE(a.root_domain,''), COALESCE(a.url,''), COALESCE(a.ip,'')
FROM assets a
WHERE EXISTS (SELECT 1 FROM task_asset_links l WHERE l.task_id=$1 AND l.asset_id=a.id)
   OR $1 = ANY(a.task_ids)
   OR (cardinality($2::bigint[]) > 0 AND a.company_id = ANY($2::bigint[]))`, taskID, companyIDs)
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
	for _, icp := range icpValues {
		mrows, err := d.Query(`SELECT a.type, COALESCE(a.domain,''), COALESCE(a.root_domain,''), COALESCE(a.url,''), COALESCE(a.ip,'')
FROM assets a
WHERE regexp_replace(lower(COALESCE(a.icp,'')), '[[:space:]]+', '', 'g') = $1
   OR regexp_replace(lower(COALESCE(a.app_icp,'')), '[[:space:]]+', '', 'g') = $1`, icp)
		if err != nil {
			return nil, err
		}
		for mrows.Next() {
			var typ, domain, rootDomain, rawURL, ip string
			if err := mrows.Scan(&typ, &domain, &rootDomain, &rawURL, &ip); err != nil {
				mrows.Close()
				return nil, err
			}
			data.Scope = addRoEAsset(data.Scope, typ, domain, rootDomain, rawURL, ip)
		}
		_ = mrows.Close()
		if err := mrows.Err(); err != nil {
			return nil, err
		}
	}
	for _, kw := range keywordValues {
		krows, err := d.Query(`SELECT a.type, COALESCE(a.domain,''), COALESCE(a.root_domain,''), COALESCE(a.url,''), COALESCE(a.ip,'')
FROM assets a
WHERE lower(COALESCE(a.domain,'')) LIKE '%' || $1 || '%'
   OR lower(COALESCE(a.app_name,'')) LIKE '%' || $1 || '%'
   OR lower(COALESCE(a.url,'')) LIKE '%' || $1 || '%'`, kw)
		if err != nil {
			return nil, err
		}
		for krows.Next() {
			var typ, domain, rootDomain, rawURL, ip string
			if err := krows.Scan(&typ, &domain, &rootDomain, &rawURL, &ip); err != nil {
				krows.Close()
				return nil, err
			}
			data.Scope = addRoEAsset(data.Scope, typ, domain, rootDomain, rawURL, ip)
		}
		_ = krows.Close()
		if err := krows.Err(); err != nil {
			return nil, err
		}
	}
	if data.Scope.empty() {
		return nil, nil
	}
	return data, nil
}
