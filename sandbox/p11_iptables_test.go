package sandbox

import "testing"

func TestP11ParseDirectCIDRsValidatesAndDeduplicates(t *testing.T) {
	got, err := parseDirectCIDRs([]string{"198.51.100.7", "198.51.100.0/24", "2001:db8::1", "2001:db8::/64", "198.51.100.7/32"})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(got) != 4 {
		t.Fatalf("dedup expected 4, got %+v", got)
	}
	if got[0].prefix != "198.51.100.7/32" || got[0].v6 || got[1].prefix != "198.51.100.0/24" || got[1].v6 {
		t.Fatalf("IPv4 canonicalization wrong: %+v", got)
	}
	if got[2].prefix != "2001:db8::1/128" || !got[2].v6 || got[3].prefix != "2001:db8::/64" || !got[3].v6 {
		t.Fatalf("IPv6 canonicalization wrong: %+v", got)
	}
	bad := [][]string{
		{"198.51.100.0/24 extra"},
		{" 198.51.100.0/24"},
		{"198.51.100.0/24\n"},
		{"not-a-cidr"},
	}
	for _, in := range bad {
		if _, err := parseDirectCIDRs(in); err == nil {
			t.Fatalf("invalid direct CIDR %q accepted", in[0])
		}
	}
	many := make([]string, maxDirectCIDRs+1)
	for i := range many {
		many[i] = "198.51.100.1"
	}
	if _, err := parseDirectCIDRs(many); err == nil {
		t.Fatal("oversized direct CIDR list accepted")
	}
}

func TestP11IPv6DefaultRouteDetection(t *testing.T) {
	loOnly := "00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000000 00000000 00000001 lo\n" +
		"00000000000000000000000000000001 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000000 00000000 00000001 lo\n"
	if ipv6DefaultRouteIn(loOnly) {
		t.Fatal("loopback-only IPv6 routes reported as default route")
	}
	withDefault := loOnly + "00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 00000400 00000000 00000000 00000003 eth0\n"
	if !ipv6DefaultRouteIn(withDefault) {
		t.Fatal("IPv6 default route on eth0 not detected")
	}
	if ipv6DefaultRouteIn("") {
		t.Fatal("empty route table reported as default route")
	}
}
