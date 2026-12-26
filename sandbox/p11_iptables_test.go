package sandbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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

func TestP12LockdownShieldInstalledBeforeMainFlush(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "iptables.log")
	marker := filepath.Join(dir, "shield")
	fake := filepath.Join(dir, "iptables")
	script := "#!/bin/sh\nshift 2\n" +
		"if [ \"$1\" = \"-C\" ]; then\n" +
		"  if [ \"$4\" = \"ARTEX_SANDBOX_LOCK\" ]; then [ -f \"" + marker + "\" ] && exit 0 || exit 1; fi\n" +
		"  exit 0\n" +
		"fi\n" +
		"if [ \"$1\" = \"-I\" ] && [ \"$5\" = \"ARTEX_SANDBOX_LOCK\" ]; then touch \"" + marker + "\"; fi\n" +
		"if [ \"$1\" = \"-D\" ] && [ \"$4\" = \"ARTEX_SANDBOX_LOCK\" ]; then rm -f \"" + marker + "\"; fi\n" +
		"echo \"$@\" >> \"" + logPath + "\"\nexit 0\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	m := &iptablesManager{ip4: fake, ipv6OK: false}
	if err := m.lockdown(); err != nil {
		t.Fatalf("lockdown: %v", err)
	}
	if !m.locked {
		t.Fatal("manager not locked after lockdown")
	}
	if err := m.addRun(20001, 1234, 0, nil, nil); err == nil {
		t.Fatal("addRun accepted while locked")
	}
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	shieldJump, mainFlush := -1, -1
	for i, l := range lines {
		if l == "-I OUTPUT 1 -j ARTEX_SANDBOX_LOCK" && shieldJump < 0 {
			shieldJump = i
		}
		if l == "-F ARTEX_SANDBOX" && mainFlush < 0 {
			mainFlush = i
		}
	}
	if shieldJump < 0 || mainFlush < 0 || shieldJump >= mainFlush {
		t.Fatalf("lockdown shield not installed before main chain flush (jump=%d flush=%d): %v", shieldJump, mainFlush, lines)
	}
	if err := m.resume(); err != nil {
		t.Fatalf("resume: %v", err)
	}
	if m.locked {
		t.Fatal("manager still locked after resume")
	}
	raw, _ = os.ReadFile(logPath)
	if !strings.Contains(string(raw), "-D OUTPUT -j ARTEX_SANDBOX_LOCK") {
		t.Fatalf("resume did not remove shield jump: %s", raw)
	}
}
