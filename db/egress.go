package db

import (
	"database/sql"
	"encoding/json"
	"errors"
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

// EgressPolicyData is the per-task policy snapshot plus the Company scope used
// by the deterministic egress guard.
type EgressPolicyData struct {
	Policy    Policy
	CompanyID int64
	Scope     EgressScope
}

// LoadTaskEgressPolicy loads the frozen Policy snapshot and the live Company
// scope for a bounty task. It returns (nil, nil) for tasks without campaign state.
func (d *DB) LoadTaskEgressPolicy(taskID int64) (*EgressPolicyData, error) {
	if taskID <= 0 {
		return nil, nil
	}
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
			if domain != "" {
				data.Scope.Domains = append(data.Scope.Domains, domain)
			}
		case "ip", "cidr":
			if netStr != "" {
				data.Scope.Networks = append(data.Scope.Networks, netStr)
			}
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
		if domain != "" && typ != "ip" {
			data.Scope.Hosts = append(data.Scope.Hosts, strings.ToLower(strings.TrimSuffix(domain, ".")))
		}
		if ip != "" {
			data.Scope.IPs = append(data.Scope.IPs, ip)
		}
		if rawURL != "" {
			if u, err := url.Parse(rawURL); err == nil && u.Hostname() != "" {
				data.Scope.Hosts = append(data.Scope.Hosts, strings.ToLower(u.Hostname()))
			}
		}
	}
	return data, rows.Err()
}
