package sandbox

import (
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"sync"
)

const iptablesChain = "ARTEX_SANDBOX"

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
	if err := m.setupChain(m.ip4); err != nil {
		return fmt.Errorf("sandbox: iptables setup: %w", err)
	}
	m.ipv6OK = false
	if m.ip6 != "" {
		if err := m.setupChain(m.ip6); err == nil {
			m.ipv6OK = true
		}
		// If IPv6 is unavailable in the kernel/container, IPv4 rules still
		// isolate the sandbox. If IPv6 later becomes usable with no rules,
		// Docker's default network has no IPv6 route anyway.
	}
	return nil
}

// addRun restricts uid to 127.0.0.1:<proxyPort> and 127.0.0.1:<apiPort> (apiPort
// may be 0 when toolchain is disabled).
func (m *iptablesManager) addRun(uid, proxyPort, apiPort int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	uidS := strconv.Itoa(uid)
	portS := strconv.Itoa(proxyPort)
	if _, err := m.run(m.ip4, "-I", iptablesChain, "2", "-m", "owner", "--uid-owner", uidS,
		"-d", "127.0.0.1/32", "-p", "tcp", "--dport", portS, "-j", "ACCEPT"); err != nil {
		return fmt.Errorf("sandbox: iptables allow proxy: %w", err)
	}
	if apiPort > 0 {
		if _, err := m.run(m.ip4, "-I", iptablesChain, "2", "-m", "owner", "--uid-owner", uidS,
			"-d", "127.0.0.1/32", "-p", "tcp", "--dport", strconv.Itoa(apiPort), "-j", "ACCEPT"); err != nil {
			if rerr := m.removeRunLocked(uid, proxyPort, 0); rerr != nil {
				return fmt.Errorf("sandbox: iptables allow api failed (%v); rollback failed (%v)", err, rerr)
			}
			return fmt.Errorf("sandbox: iptables allow api: %w", err)
		}
	}
	return nil
}

func (m *iptablesManager) removeRun(uid, proxyPort, apiPort int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.removeRunLocked(uid, proxyPort, apiPort)
}

func ruleAbsentErr(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "bad rule") || strings.Contains(s, "does a matching rule exist")
}

func (m *iptablesManager) removeRunLocked(uid, proxyPort, apiPort int) error {
	uidS := strconv.Itoa(uid)
	var firstErr error
	del := func(port int) {
		if port <= 0 {
			return
		}
		args := []string{"-D", iptablesChain, "-m", "owner", "--uid-owner", uidS,
			"-d", "127.0.0.1/32", "-p", "tcp", "--dport", strconv.Itoa(port), "-j", "ACCEPT"}
		for i := 0; i < 4; i++ {
			_, err := m.run(m.ip4, args...)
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
			firstErr = fmt.Errorf("too many duplicate iptables ACCEPT rules for uid %s port %d", uidS, port)
		}
	}
	del(proxyPort)
	del(apiPort)
	return firstErr
}

func (m *iptablesManager) close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, bin := range []string{m.ip4, m.ip6} {
		if bin == "" {
			continue
		}
		for i := 0; i < 4; i++ {
			if _, err := m.run(bin, "-D", "OUTPUT", "-j", iptablesChain); err != nil {
				break
			}
		}
		_, _ = m.run(bin, "-F", iptablesChain)
		_, _ = m.run(bin, "-X", iptablesChain)
	}
}
