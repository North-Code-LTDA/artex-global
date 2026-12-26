package sandbox

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
)

const (
	iptablesChain     = "ARTEX_SANDBOX"
	iptablesLockChain = "ARTEX_SANDBOX_LOCK"
)

// iptablesManager owns the dedicated OUTPUT chain. Rule layout:
//
//  1. uid 0 (runner) RETURN (root keeps internal-network/API access)
//  2. per-run uid ACCEPT to its own loopback proxy/API ports
//  3. catch-all REJECT for every non-root uid
//
// Per-run accepts are inserted at position 2 so the catch-all stays last; an
// escaped process whose UID rule was removed falls into the catch-all and can
// never touch the network again.
type iptablesManager struct {
	mu     sync.Mutex
	ip4    string
	ip6    string
	ipv6OK bool
	locked bool
}

func findIPTables(name string) string {
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	for _, p := range []string{"/usr/sbin/" + name, "/sbin/" + name} {
		if _, err := exec.LookPath(p); err == nil {
			return p
		}
	}
	return ""
}

func newIPTablesManager() (*iptablesManager, error) {
	m := &iptablesManager{ip4: findIPTables("iptables")}
	if m.ip4 == "" {
		return nil, fmt.Errorf("sandbox: iptables binary not found (required for egress isolation)")
	}
	m.ip6 = findIPTables("ip6tables")
	if err := m.setup(); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *iptablesManager) run(bin string, args ...string) (string, error) {
	args = append([]string{"-w", "5"}, args...)
	cmd := exec.Command(bin, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %w: %s", bin, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func (m *iptablesManager) setupChain(bin string) error {
	// Ignore "already exists" on -N; always flush/reset our chain.
	_, _ = m.run(bin, "-N", iptablesChain)
	if _, err := m.run(bin, "-F", iptablesChain); err != nil {
		return err
	}
	if _, err := m.run(bin, "-C", "OUTPUT", "-j", iptablesChain); err != nil {
		if _, ierr := m.run(bin, "-I", "OUTPUT", "1", "-j", iptablesChain); ierr != nil {
			return ierr
		}
	}
	if _, err := m.run(bin, "-A", iptablesChain, "-m", "owner", "--uid-owner", "0", "-j", "RETURN"); err != nil {
		return err
	}
	if _, err := m.run(bin, "-A", iptablesChain, "-j", "REJECT", "--reject-with", "icmp-port-unreachable"); err != nil {
		return err
	}
	return nil
}

func (m *iptablesManager) setup() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	// Clean any stale lockdown shield from a prior process in this netns before
	// serving; the main chain is rebuilt below anyway.
	_ = m.removeShield(m.ip4)
	if m.ip6 != "" {
		_ = m.removeShield(m.ip6)
	}
	if err := m.setupChain(m.ip4); err != nil {
		return fmt.Errorf("sandbox: iptables setup: %w", err)
	}
	m.ipv6OK = false
	if m.ip6 != "" {
		if err := m.setupChain(m.ip6); err == nil {
			m.ipv6OK = true
		}
	}
	// Fail closed if the container actually has an IPv6 default route but
	// ip6tables isolation is unavailable: non-root run UIDs would otherwise
	// bypass the proxy/raw allowlist over IPv6. When no IPv6 route exists
	// (the normal Docker default network), IPv4 + the absent route is safe.
	if !m.ipv6OK && ipv6DefaultRouteUsable() {
		return fmt.Errorf("sandbox: IPv6 default route present but ip6tables isolation unavailable (fail-closed)")
	}
	return nil
}

// ipv6DefaultRouteUsable reports whether /proc/net/ipv6_route contains a
// default route (::/0) on a non-loopback interface. It is a small parser kept
// separate for unit tests.
func ipv6DefaultRouteUsable() bool {
	raw, err := os.ReadFile("/proc/net/ipv6_route")
	if err != nil {
		return false
	}
	return ipv6DefaultRouteIn(string(raw))
}

func ipv6DefaultRouteIn(data string) bool {
	for _, line := range strings.Split(data, "\n") {
		f := strings.Fields(line)
		if len(f) < 10 {
			continue
		}
		if f[0] != "00000000000000000000000000000000" || f[1] != "00" {
			continue
		}
		if f[9] != "lo" {
			return true
		}
	}
	return false
}

// directCIDR is a validated raw-socket destination prefix.
type directCIDR struct {
	prefix string
	v6     bool
}

const maxDirectCIDRs = 512

func parseDirectCIDRs(in []string) ([]directCIDR, error) {
	if len(in) == 0 {
		return nil, nil
	}
	if len(in) > maxDirectCIDRs {
		return nil, fmt.Errorf("too many direct CIDRs (%d > %d)", len(in), maxDirectCIDRs)
	}
	seen := map[string]bool{}
	out := make([]directCIDR, 0, len(in))
	for _, raw := range in {
		v := strings.TrimSpace(raw)
		if v == "" || v != raw || strings.ContainsAny(v, " \t\r\n") {
			return nil, fmt.Errorf("invalid direct CIDR %q", raw)
		}
		var prefix string
		isV6 := false
		if ip := net.ParseIP(v); ip != nil {
			if ip.To4() != nil {
				prefix = ip.To4().String() + "/32"
			} else {
				prefix = ip.String() + "/128"
				isV6 = true
			}
		} else if _, n, err := net.ParseCIDR(v); err == nil {
			prefix = n.String()
			isV6 = n.IP.To4() == nil
		} else {
			return nil, fmt.Errorf("invalid direct CIDR %q", raw)
		}
		if seen[prefix] {
			continue
		}
		seen[prefix] = true
		out = append(out, directCIDR{prefix: prefix, v6: isV6})
	}
	return out, nil
}

const maxLoopbackPorts = 16

// normalizeLoopbackPorts validates task-owned pivot loopback ports.
func normalizeLoopbackPorts(in []int) ([]int, error) {
	if len(in) == 0 {
		return nil, nil
	}
	if len(in) > maxLoopbackPorts {
		return nil, fmt.Errorf("too many loopback ports (%d > %d)", len(in), maxLoopbackPorts)
	}
	seen := map[int]bool{}
	out := make([]int, 0, len(in))
	for _, p := range in {
		if p <= 0 || p > 65535 {
			return nil, fmt.Errorf("invalid loopback port %d", p)
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	sort.Ints(out)
	return out, nil
}

// addRun restricts uid to 127.0.0.1:<proxyPort> and 127.0.0.1:<apiPort> (apiPort
// may be 0 when toolchain is disabled), plus explicit DirectCIDRs when the
// operator enabled raw_sockets for the task/user scope (also allows the Docker
// embedded DNS 127.0.0.11:53 so raw tools can resolve names; DNS answers still
// cannot widen the iptables destination allowlist) and task-owned managed
// network-session loopback ports (P12). Every rule is owner-matched to the
// run's unique outer UID; cleanup removes all of them.
func (m *iptablesManager) addRun(uid, proxyPort, apiPort int, directCIDRs []string, loopbackPorts []int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.locked {
		return fmt.Errorf("sandbox network locked down (kill switch)")
	}
	uidS := strconv.Itoa(uid)
	portS := strconv.Itoa(proxyPort)
	addAccept := func(bin string, args ...string) error {
		_, err := m.run(bin, append([]string{"-I", iptablesChain, "2"}, args...)...)
		return err
	}
	rollback := func() {
		_ = m.removeRunLocked(uid, proxyPort, apiPort, directCIDRs, loopbackPorts)
	}
	if err := addAccept(m.ip4, "-m", "owner", "--uid-owner", uidS,
		"-d", "127.0.0.1/32", "-p", "tcp", "--dport", portS, "-j", "ACCEPT"); err != nil {
		return fmt.Errorf("sandbox: iptables allow proxy: %w", err)
	}
	// Replies on already-established inbound connections (e.g. a managed
	// listener/pivot accepting a connection from a later run's allowed
	// LoopbackPort) must be able to leave the run UID; NEW outbound loopback
	// connections remain subject to the explicit port/CIDR allowlist+catch-all.
	// This makes the OUTPUT-only owner-match firewall work for bidirectional
	// loopback services without opening new destinations.
	if err := addAccept(m.ip4, "-m", "owner", "--uid-owner", uidS,
		"-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"); err != nil {
		rollback()
		return fmt.Errorf("sandbox: iptables allow established replies: %w", err)
	}
	if apiPort > 0 {
		if err := addAccept(m.ip4, "-m", "owner", "--uid-owner", uidS,
			"-d", "127.0.0.1/32", "-p", "tcp", "--dport", strconv.Itoa(apiPort), "-j", "ACCEPT"); err != nil {
			rollback()
			return fmt.Errorf("sandbox: iptables allow api: %w", err)
		}
	}
	ports, perr := normalizeLoopbackPorts(loopbackPorts)
	if perr != nil {
		rollback()
		return fmt.Errorf("sandbox: loopback ports: %w", perr)
	}
	for _, p := range ports {
		if p == proxyPort || (apiPort > 0 && p == apiPort) {
			continue // already allowed above; avoid duplicate identical rules
		}
		if err := addAccept(m.ip4, "-m", "owner", "--uid-owner", uidS,
			"-d", "127.0.0.1/32", "-p", "tcp", "--dport", strconv.Itoa(p), "-j", "ACCEPT"); err != nil {
			rollback()
			return fmt.Errorf("sandbox: iptables allow loopback port %d: %w", p, err)
		}
	}
	direct, err := parseDirectCIDRs(directCIDRs)
	if err != nil {
		rollback()
		return fmt.Errorf("sandbox: iptables direct scope: %w", err)
	}
	if len(direct) > 0 {
		for _, d := range direct {
			bin := m.ip4
			if d.v6 {
				if !m.ipv6OK || m.ip6 == "" {
					rollback()
					return fmt.Errorf("sandbox: IPv6 direct CIDR %s requested but ip6tables isolation unavailable", d.prefix)
				}
				bin = m.ip6
			}
			if err := addAccept(bin, "-m", "owner", "--uid-owner", uidS,
				"-d", d.prefix, "-j", "ACCEPT"); err != nil {
				rollback()
				return fmt.Errorf("sandbox: iptables direct CIDR %s: %w", d.prefix, err)
			}
		}
		// Docker embedded DNS on 127.0.0.11 (UDP+TCP 53) for name resolution.
		for _, proto := range []string{"udp", "tcp"} {
			if err := addAccept(m.ip4, "-m", "owner", "--uid-owner", uidS,
				"-d", "127.0.0.11/32", "-p", proto, "--dport", "53", "-j", "ACCEPT"); err != nil {
				rollback()
				return fmt.Errorf("sandbox: iptables direct DNS (%s): %w", proto, err)
			}
		}
	}
	return nil
}

func (m *iptablesManager) removeRun(uid, proxyPort, apiPort int, directCIDRs []string, loopbackPorts []int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.removeRunLocked(uid, proxyPort, apiPort, directCIDRs, loopbackPorts)
}

func ruleAbsentErr(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "bad rule") || strings.Contains(s, "does a matching rule exist")
}

func (m *iptablesManager) removeRunLocked(uid, proxyPort, apiPort int, directCIDRs []string, loopbackPorts []int) error {
	uidS := strconv.Itoa(uid)
	var firstErr error
	delRule := func(bin string, args []string) {
		if bin == "" {
			return
		}
		for i := 0; i < 4; i++ {
			_, err := m.run(bin, append([]string{"-D", iptablesChain}, args...)...)
			if err == nil {
				continue // deleted one; loop until no matching rule remains
			}
			if ruleAbsentErr(err) {
				return
			}
			if firstErr == nil {
				firstErr = err
			}
			return
		}
		if firstErr == nil {
			firstErr = fmt.Errorf("too many duplicate iptables rules for uid %s (%s)", uidS, strings.Join(args, " "))
		}
	}
	delPort := func(port int) {
		if port <= 0 {
			return
		}
		delRule(m.ip4, []string{"-m", "owner", "--uid-owner", uidS,
			"-d", "127.0.0.1/32", "-p", "tcp", "--dport", strconv.Itoa(port), "-j", "ACCEPT"})
	}
	delPort(proxyPort)
	delPort(apiPort)
	delRule(m.ip4, []string{"-m", "owner", "--uid-owner", uidS,
		"-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"})
	if ports, perr := normalizeLoopbackPorts(loopbackPorts); perr == nil {
		for _, p := range ports {
			if p == proxyPort || (apiPort > 0 && p == apiPort) {
				continue
			}
			delPort(p)
		}
	}
	direct, _ := parseDirectCIDRs(directCIDRs)
	if len(direct) > 0 {
		for _, d := range direct {
			bin := m.ip4
			if d.v6 {
				bin = m.ip6
			}
			delRule(bin, []string{"-m", "owner", "--uid-owner", uidS,
				"-d", d.prefix, "-j", "ACCEPT"})
		}
		for _, proto := range []string{"udp", "tcp"} {
			delRule(m.ip4, []string{"-m", "owner", "--uid-owner", uidS,
				"-d", "127.0.0.11/32", "-p", proto, "--dport", "53", "-j", "ACCEPT"})
		}
	}
	return firstErr
}

func iptablesAbsentChainErr(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "no chain/target/match") ||
		strings.Contains(low, "does not exist") ||
		strings.Contains(low, "bad rule") ||
		strings.Contains(low, "does a matching rule exist")
}

// ensureShield installs (once per lockdown) a jump at OUTPUT position 1 to a
// chain that only lets root RETURN and rejects every other UID. Building the
// chain before inserting the jump guarantees there is no window where the main
// chain is empty/unprotected during lockdown.
func (m *iptablesManager) ensureShield(bin string) error {
	if _, err := m.run(bin, "-C", "OUTPUT", "-j", iptablesLockChain); err == nil {
		return nil
	}
	_, _ = m.run(bin, "-F", iptablesLockChain)
	_, _ = m.run(bin, "-X", iptablesLockChain)
	if _, err := m.run(bin, "-N", iptablesLockChain); err != nil {
		return fmt.Errorf("create lockdown shield chain: %w", err)
	}
	cleanup := func() {
		_, _ = m.run(bin, "-F", iptablesLockChain)
		_, _ = m.run(bin, "-X", iptablesLockChain)
	}
	if _, err := m.run(bin, "-A", iptablesLockChain, "-m", "owner", "--uid-owner", "0", "-j", "RETURN"); err != nil {
		cleanup()
		return fmt.Errorf("lockdown shield root rule: %w", err)
	}
	if _, err := m.run(bin, "-A", iptablesLockChain, "-j", "REJECT", "--reject-with", "icmp-port-unreachable"); err != nil {
		cleanup()
		return fmt.Errorf("lockdown shield reject rule: %w", err)
	}
	if _, err := m.run(bin, "-I", "OUTPUT", "1", "-j", iptablesLockChain); err != nil {
		cleanup()
		return fmt.Errorf("lockdown shield jump: %w", err)
	}
	return nil
}

// removeShield removes the lockdown shield jump/chain if present.
func (m *iptablesManager) removeShield(bin string) error {
	if bin == "" {
		return nil
	}
	var lastErr error
	for i := 0; i < 4; i++ {
		if _, err := m.run(bin, "-D", "OUTPUT", "-j", iptablesLockChain); err != nil {
			if !iptablesAbsentChainErr(err) {
				lastErr = err
			}
			break
		}
	}
	if _, err := m.run(bin, "-F", iptablesLockChain); err != nil && !iptablesAbsentChainErr(err) && lastErr == nil {
		lastErr = err
	}
	if _, err := m.run(bin, "-X", iptablesLockChain); err != nil && !iptablesAbsentChainErr(err) && lastErr == nil {
		lastErr = err
	}
	return lastErr
}

// rebuildMainChain flushes/rebuilds the main isolation chain while a lockdown
// shield (when present) protects non-root traffic; it never inserts a jump
// before the shield at OUTPUT position 1.
func (m *iptablesManager) rebuildMainChain(bin string) error {
	_, _ = m.run(bin, "-N", iptablesChain)
	if _, err := m.run(bin, "-F", iptablesChain); err != nil {
		return err
	}
	if _, err := m.run(bin, "-A", iptablesChain, "-m", "owner", "--uid-owner", "0", "-j", "RETURN"); err != nil {
		return err
	}
	if _, err := m.run(bin, "-A", iptablesChain, "-j", "REJECT", "--reject-with", "icmp-port-unreachable"); err != nil {
		return err
	}
	if _, err := m.run(bin, "-C", "OUTPUT", "-j", iptablesChain); err != nil {
		// Shield jump (if installed) is position 1; keep the main chain after it.
		pos := "2"
		if _, cerr := m.run(bin, "-C", "OUTPUT", "-j", iptablesLockChain); cerr != nil {
			pos = "1"
		}
		if _, err := m.run(bin, "-I", "OUTPUT", pos, "-j", iptablesChain); err != nil {
			return err
		}
	}
	return nil
}

// lockdown installs an atomic reject shield for non-root UIDs and rebuilds the
// main isolation chain with only root RETURN + catch-all REJECT. The shield is
// inserted only after its rules exist, so there is no empty-chain fail-open
// window; active runs are terminated by the runner while the shield is active.
func (m *iptablesManager) lockdown() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.locked = true
	if err := m.ensureShield(m.ip4); err != nil {
		return fmt.Errorf("sandbox: iptables lockdown: %w", err)
	}
	if m.ipv6OK && m.ip6 != "" {
		if err := m.ensureShield(m.ip6); err != nil {
			return fmt.Errorf("sandbox: ip6tables lockdown: %w", err)
		}
	}
	if err := m.rebuildMainChain(m.ip4); err != nil {
		return fmt.Errorf("sandbox: iptables lockdown rebuild: %w", err)
	}
	if m.ipv6OK && m.ip6 != "" {
		if err := m.rebuildMainChain(m.ip6); err != nil {
			return fmt.Errorf("sandbox: ip6tables lockdown rebuild: %w", err)
		}
	}
	return nil
}

// resume removes the lockdown shield and clears the sticky lockdown flag after
// the operator disables the kill switch. On shield-removal failure the manager
// stays locked (fail-closed).
func (m *iptablesManager) resume() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.removeShield(m.ip4); err != nil {
		return fmt.Errorf("sandbox: iptables resume: %w", err)
	}
	if m.ipv6OK && m.ip6 != "" {
		if err := m.removeShield(m.ip6); err != nil {
			return fmt.Errorf("sandbox: ip6tables resume: %w", err)
		}
	}
	m.locked = false
	return nil
}

func (m *iptablesManager) close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, bin := range []string{m.ip4, m.ip6} {
		if bin == "" {
			continue
		}
		_ = m.removeShield(bin)
		for i := 0; i < 4; i++ {
			if _, err := m.run(bin, "-D", "OUTPUT", "-j", iptablesChain); err != nil {
				break
			}
		}
		_, _ = m.run(bin, "-F", iptablesChain)
		_, _ = m.run(bin, "-X", iptablesChain)
	}
}
