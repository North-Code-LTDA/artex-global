package egress

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/Autumn-27/artex/db"
)

type rawTestResolver map[string][]string

func (r rawTestResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	out := []net.IPAddr{}
	for _, s := range r[host] {
		if ip := net.ParseIP(s); ip != nil {
			out = append(out, net.IPAddr{IP: ip})
		}
	}
	if len(out) == 0 {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return out, nil
}

func directScopeContains(cidrs []string, rawIP string) bool {
	ip := netip.MustParseAddr(rawIP)
	for _, c := range cidrs {
		if p, err := netip.ParsePrefix(c); err == nil && p.Contains(ip) {
			return true
		}
	}
	return false
}

func TestP11DirectScopeCIDRsAllowsOnlyResolvedScopeMinusExclusions(t *testing.T) {
	res := rawTestResolver{
		"app.allowed.example": {"198.51.100.20"},
		"blocked.example":     {"198.51.100.10"},
	}
	data := &db.EgressPolicyData{
		Scope: db.EgressScope{
			Networks: []string{"198.51.100.0/24"},
			Hosts:    []string{"app.allowed.example"},
		},
		Policy: db.Policy{Exclusions: []db.PolicyExclusion{{Type: "subdomain", Value: "blocked.example"}}},
	}
	out, err := DirectScopeCIDRs(context.Background(), data, res, 64)
	if err != nil {
		t.Fatalf("DirectScopeCIDRs: %v", err)
	}
	if !directScopeContains(out, "198.51.100.20") || !directScopeContains(out, "198.51.100.1") {
		t.Fatalf("in-scope IPs missing from %v", out)
	}
	if directScopeContains(out, "198.51.100.10") {
		t.Fatalf("excluded host IP leaked in raw allowlist: %v", out)
	}
	if directScopeContains(out, "203.0.113.5") {
		t.Fatalf("out-of-scope IP allowed: %v", out)
	}
	// Host-only scope resolves to exact IPs.
	data2 := &db.EgressPolicyData{Scope: db.EgressScope{Hosts: []string{"app.allowed.example"}}}
	out2, err := DirectScopeCIDRs(context.Background(), data2, res, 64)
	if err != nil || len(out2) != 1 || out2[0] != "198.51.100.20/32" {
		t.Fatalf("host-only raw scope wrong: %v err=%v", out2, err)
	}
}

func TestP11DirectScopeCIDRsFailClosedOnUnenforceablePolicies(t *testing.T) {
	res := rawTestResolver{"blocked.example": {"198.51.100.10"}, "app.allowed.example": {"198.51.100.20"}}
	base := []db.PolicyExclusion{
		{Type: "url", Value: "https://app.allowed.example/admin"},
		{Type: "wildcard", Value: "*.blocked.example"},
		{Type: "other", Value: "some-pattern"},
	}
	for _, ex := range base {
		data := &db.EgressPolicyData{
			Scope:  db.EgressScope{Hosts: []string{"app.allowed.example"}},
			Policy: db.Policy{Exclusions: []db.PolicyExclusion{ex}},
		}
		if out, err := DirectScopeCIDRs(context.Background(), data, res, 64); err == nil {
			t.Fatalf("exclusion %+v should fail closed for raw sockets, got %v", ex, out)
		}
	}
	// Unresolvable scope host or exclusion host fails closed.
	if _, err := DirectScopeCIDRs(context.Background(), &db.EgressPolicyData{Scope: db.EgressScope{Hosts: []string{"missing.example"}}}, res, 64); err == nil {
		t.Fatal("unresolvable scope host accepted")
	}
	if _, err := DirectScopeCIDRs(context.Background(), &db.EgressPolicyData{
		Scope:  db.EgressScope{IPs: []string{"198.51.100.20"}},
		Policy: db.Policy{Exclusions: []db.PolicyExclusion{{Type: "subdomain", Value: "missing.example"}}},
	}, res, 64); err == nil {
		t.Fatal("unresolvable exclusion host accepted")
	}
	// No scope targets / all excluded fails closed.
	if _, err := DirectScopeCIDRs(context.Background(), &db.EgressPolicyData{
		Scope:  db.EgressScope{IPs: []string{"198.51.100.20"}},
		Policy: db.Policy{Exclusions: []db.PolicyExclusion{{Type: "ip", Value: "198.51.100.20"}}},
	}, res, 64); err == nil {
		t.Fatal("fully excluded raw scope accepted")
	}
	if _, err := DirectScopeCIDRs(context.Background(), nil, res, 64); err == nil {
		t.Fatal("nil policy accepted")
	}
}

func TestP11DirectScopeCIDRsSubtractionAndIPv6(t *testing.T) {
	res := rawTestResolver{}
	data := &db.EgressPolicyData{
		Scope: db.EgressScope{Networks: []string{"10.0.0.0/30", "2001:db8::/126"}},
		Policy: db.Policy{Exclusions: []db.PolicyExclusion{
			{Type: "ip", Value: "10.0.0.2"},
			{Type: "cidr", Value: "2001:db8::2/128"},
		}},
	}
	out, err := DirectScopeCIDRs(context.Background(), data, res, 64)
	if err != nil {
		t.Fatalf("subtract: %v", err)
	}
	if !directScopeContains(out, "10.0.0.0") || directScopeContains(out, "10.0.0.2") {
		t.Fatalf("IPv4 subtraction wrong: %v", out)
	}
	if !directScopeContains(out, "2001:db8::1") || directScopeContains(out, "2001:db8::2") {
		t.Fatalf("IPv6 subtraction wrong: %v", out)
	}
}

func TestP12DirectScopeCIDRsRejectsForbiddenResolvedIPsUnlessExplicit(t *testing.T) {
	res := rawTestResolver{
		"rebind.example":   {"127.0.0.1"},
		"metadata.example": {"169.254.169.254"},
		"mixed.example":    {"198.51.100.20", "10.0.0.5"},
	}
	for _, host := range []string{"rebind.example", "metadata.example", "mixed.example"} {
		data := &db.EgressPolicyData{Scope: db.EgressScope{Hosts: []string{host}}}
		if out, err := DirectScopeCIDRs(context.Background(), data, res, 64); err == nil {
			t.Fatalf("forbidden resolved IP for %s accepted in raw allowlist: %v", host, out)
		}
	}
	// Explicit scope IP/CIDR authorizes loopback/private as before.
	data := &db.EgressPolicyData{
		Scope:  db.EgressScope{Hosts: []string{"rebind.example"}, Networks: []string{"127.0.0.1/32"}},
		Policy: db.Policy{},
	}
	out, err := DirectScopeCIDRs(context.Background(), data, res, 64)
	if err != nil || !directScopeContains(out, "127.0.0.1") {
		t.Fatalf("explicit loopback scope failed: %v err=%v", out, err)
	}
	data2 := &db.EgressPolicyData{
		Scope: db.EgressScope{Hosts: []string{"metadata.example"}, IPs: []string{"169.254.169.254"}},
	}
	out2, err := DirectScopeCIDRs(context.Background(), data2, res, 64)
	if err != nil || !directScopeContains(out2, "169.254.169.254") {
		t.Fatalf("explicit metadata scope failed: %v err=%v", out2, err)
	}
}
