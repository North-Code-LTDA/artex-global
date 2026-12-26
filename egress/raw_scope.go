package egress

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// DirectScopeCIDRs derives the destination CIDRs/prefixes that a sandboxed raw
// socket (non-proxy) run may reach when the operator explicitly enabled the
// raw_sockets capability for the mode. It is fail-closed:
//   - path-specific / opaque exclusions cannot be enforced without L7, so raw
//     sockets are refused when such exclusions exist;
//   - excluded hosts/domains are resolved and subtracted from the allowed
//     prefixes (unresolvable or wildcard exclusions refuse raw sockets);
//   - all scope hosts/domains are resolved server-side; only the resolved IPs
//     (and explicit scope IPs/CIDRs) are allowed, so DNS-rebinding to another
//     address cannot widen the kernel allowlist.
//
// The kernel iptables owner-match rules are the hard barrier; this helper only
// computes the allowlist from the task's effective scope/RoE policy.
func DirectScopeCIDRs(ctx context.Context, data *db.EgressPolicyData, resolver Resolver, maxPrefixes int) ([]string, error) {
	if data == nil {
		return nil, errors.New("raw scope: no engagement policy/scope (fail-closed)")
	}
	if maxPrefixes <= 0 {
		maxPrefixes = 512
	}
	var exclusions []db.PolicyExclusion
	exclPrefixes := []netip.Prefix{}
	addExclIP := func(ip net.IP) {
		if ip == nil {
			return
		}
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			return
		}
		addr = addr.Unmap()
		bits := 32
		if addr.Is6() {
			bits = 128
		}
		exclPrefixes = appendExclPrefix(exclPrefixes, netip.PrefixFrom(addr, bits))
	}
	resolveExclHost := func(host string) error {
		host = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(host, ".")))
		if host == "" {
			return errors.New("raw scope: empty exclusion host")
		}
		ips, err := ResolveHost(ctx, resolver, host)
		if err != nil || len(ips) == 0 {
			if err == nil {
				err = errors.New("no addresses")
			}
			return fmt.Errorf("raw scope: cannot resolve excluded host %q for raw-socket enforcement: %w", host, err)
		}
		for _, ip := range ips {
			addExclIP(ip)
		}
		return nil
	}
	for _, ex := range data.Policy.Exclusions {
		v := strings.TrimSpace(ex.Value)
		switch ex.Type {
		case "root_domain", "subdomain", "wildcard":
			// Wildcard exclusions cannot be exhaustively resolved for raw IP
			// filtering; refuse raw sockets rather than risk touching them.
			host := strings.TrimPrefix(strings.ToLower(strings.TrimSuffix(v, ".")), "*.")
			if ex.Type == "wildcard" || strings.Contains(v, "*") {
				return nil, fmt.Errorf("raw scope: wildcard exclusion %q cannot be enforced for raw sockets (use explicit host/IP/CIDR exclusions or keep raw_sockets off)", v)
			}
			if err := resolveExclHost(host); err != nil {
				return nil, err
			}
			exclusions = append(exclusions, ex)
		case "domain", "host":
			if err := resolveExclHost(v); err != nil {
				return nil, err
			}
			exclusions = append(exclusions, ex)
		case "url":
			u, err := url.Parse(v)
			if err != nil || u.Hostname() == "" {
				return nil, fmt.Errorf("raw scope: invalid url exclusion %q", v)
			}
			p := normalizeExclusionPath(u.Path)
			if p != "/" {
				return nil, fmt.Errorf("raw scope: path-specific exclusion %q cannot be enforced for raw sockets", v)
			}
			if err := resolveExclHost(u.Hostname()); err != nil {
				return nil, err
			}
			exclusions = append(exclusions, ex)
		case "ip":
			ip := net.ParseIP(v)
			if ip == nil {
				return nil, fmt.Errorf("raw scope: invalid ip exclusion %q", v)
			}
			addExclIP(ip)
			exclusions = append(exclusions, ex)
		case "cidr":
			_, n, err := net.ParseCIDR(v)
			if err != nil {
				return nil, fmt.Errorf("raw scope: invalid cidr exclusion %q", v)
			}
			pfx, err := netip.ParsePrefix(n.String())
			if err != nil {
				return nil, fmt.Errorf("raw scope: invalid cidr exclusion %q", v)
			}
			exclPrefixes = appendExclPrefix(exclPrefixes, pfx)
			exclusions = append(exclusions, ex)
		default:
			return nil, fmt.Errorf("raw scope: exclusion type %q cannot be enforced for raw sockets", ex.Type)
		}
	}

	var allowed []netip.Prefix
	addAllowed := func(pfx netip.Prefix) {
		pfx = pfx.Masked()
		allowed = append(allowed, pfx)
	}
	// Explicit IPs and CIDRs.
	for _, raw := range data.Scope.Networks {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("raw scope: invalid scope network %q", raw)
		}
		addAllowed(pfx)
	}
	for _, raw := range data.Scope.IPs {
		ip := net.ParseIP(strings.TrimSpace(raw))
		if ip == nil {
			return nil, fmt.Errorf("raw scope: invalid scope ip %q", raw)
		}
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			return nil, fmt.Errorf("raw scope: invalid scope ip %q", raw)
		}
		addr = addr.Unmap()
		bits := 32
		if addr.Is6() {
			bits = 128
		}
		addAllowed(netip.PrefixFrom(addr, bits))
	}
	// Scope hosts and domains: resolve server-side into exact IP prefixes.
	nameAllowed := func(name string) error {
		name = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(name, ".")))
		if name == "" {
			return nil
		}
		for _, ex := range exclusions {
			// Name exclusions are also resolved/subtracted below; this check
			// avoids resolving a host that is excluded as a whole name.
			if ex.Type == "root_domain" || ex.Type == "subdomain" || ex.Type == "domain" || ex.Type == "host" {
				lv := strings.TrimPrefix(strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ex.Value), ".")), "*.")
				if name == lv || strings.HasSuffix(name, "."+lv) {
					return nil
				}
			}
			if ex.Type == "url" {
				if u, err := url.Parse(strings.TrimSpace(ex.Value)); err == nil && strings.ToLower(strings.TrimSuffix(u.Hostname(), ".")) == name {
					return nil
				}
			}
		}
		ips, err := ResolveHost(ctx, resolver, name)
		if err != nil || len(ips) == 0 {
			if err == nil {
				err = errors.New("no addresses")
			}
			return fmt.Errorf("raw scope: cannot resolve scope host %q: %w", name, err)
		}
		for _, ip := range ips {
			if isForbiddenIP(ip) && !rawIPExplicitlyInScope(ip, data.Scope) {
				return fmt.Errorf("raw scope: scope host %q resolves to forbidden address %s (add an explicit scoped IP/CIDR or keep raw_sockets off)", name, ip.String())
			}
			addr, ok := netip.AddrFromSlice(ip)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			bits := 32
			if addr.Is6() {
				bits = 128
			}
			addAllowed(netip.PrefixFrom(addr, bits))
		}
		return nil
	}
	for _, h := range data.Scope.Hosts {
		if err := nameAllowed(h); err != nil {
			return nil, err
		}
	}
	for _, d := range data.Scope.Domains {
		// Company/wildcard domain scope: only the apex is pre-resolved. New
		// subdomains resolving to other IPs stay blocked (fail-closed) unless
		// their host/IP is explicitly in scope.
		if err := nameAllowed(strings.TrimPrefix(strings.TrimSpace(d), "*.")); err != nil {
			return nil, err
		}
	}
	if len(allowed) == 0 {
		return nil, errors.New("raw scope: no resolvable in-scope IP/CIDR targets for raw sockets")
	}
	// Subtract exclusion prefixes.
	for _, ex := range exclPrefixes {
		next := make([]netip.Prefix, 0, len(allowed))
		for _, p := range allowed {
			next = append(next, subtractPrefix(p, ex.Masked())...)
		}
		allowed = next
		if len(allowed) == 0 {
			break
		}
	}
	seen := map[netip.Prefix]bool{}
	outPfx := make([]netip.Prefix, 0, len(allowed))
	for _, p := range allowed {
		p = p.Masked()
		if !p.IsValid() || seen[p] {
			continue
		}
		seen[p] = true
		// An all-zeros prefix is equivalent to unrestricted raw egress; that
		// can only be intended by an explicit scope network and remains within
		// the operator's authorization, but require it to be explicit (it is:
		// it came from scope/IP/CIDR only).
		outPfx = append(outPfx, p)
	}
	// Merge adjacent/covered prefixes to keep the iptables rule count small.
	outPfx = mergePrefixes(outPfx)
	if len(outPfx) == 0 {
		return nil, errors.New("raw scope: exclusions removed every in-scope prefix")
	}
	if len(outPfx) > maxPrefixes {
		return nil, fmt.Errorf("raw scope: %d prefixes exceed the %d rule limit; narrow the task scope or keep raw_sockets off", len(outPfx), maxPrefixes)
	}
	out := make([]string, 0, len(outPfx))
	for _, p := range outPfx {
		out = append(out, p.String())
	}
	sort.Strings(out)
	return out, nil
}

// rawIPExplicitlyInScope reports whether ip is explicitly listed in the
// scope IPs/networks (an explicit operator authorization that overrides the
// forbidden-address default for private/loopback/link-local/metadata ranges).
func rawIPExplicitlyInScope(ip net.IP, scope db.EgressScope) bool {
	if ip == nil {
		return false
	}
	for _, raw := range scope.IPs {
		if x := net.ParseIP(strings.TrimSpace(raw)); x != nil && x.Equal(ip) {
			return true
		}
	}
	for _, raw := range scope.Networks {
		if _, n, err := net.ParseCIDR(strings.TrimSpace(raw)); err == nil && n.Contains(ip) {
			return true
		}
	}
	return false
}

func appendExclPrefix(dst []netip.Prefix, p netip.Prefix) []netip.Prefix {
	p = p.Masked()
	for _, e := range dst {
		if e == p {
			return dst
		}
	}
	return append(dst, p)
}

// subtractPrefix removes ex from base, splitting base into the minimal set of
// prefixes that do not overlap ex.
func subtractPrefix(base, ex netip.Prefix) []netip.Prefix {
	if !base.IsValid() || !ex.IsValid() || base.Addr().Is4() != ex.Addr().Is4() {
		return []netip.Prefix{base}
	}
	if !base.Overlaps(ex) {
		return []netip.Prefix{base}
	}
	if ex.Bits() <= base.Bits() && ex.Contains(base.Addr()) {
		return nil // base fully excluded
	}
	if base.Bits() >= 128 || (base.Addr().Is4() && base.Bits() >= 32) {
		return nil // single address covered by ex
	}
	bits := base.Bits() + 1
	left := netip.PrefixFrom(base.Addr(), bits).Masked()
	rightAddr := base.Addr()
	// flip the bit at position bits-1
	b := rightAddr.AsSlice()
	byteIdx := (bits - 1) / 8
	bitMask := byte(1 << (7 - uint((bits-1)%8)))
	b[byteIdx] |= bitMask
	right, ok := netip.AddrFromSlice(b)
	if !ok {
		return []netip.Prefix{base}
	}
	right = right.Unmap()
	// For IPv4 slices, netip.AddrFromSlice may produce IPv4-in-IPv6; Unmap handles.
	rightPrefix := netip.PrefixFrom(right, bits).Masked()
	var out []netip.Prefix
	out = append(out, subtractPrefix(left, ex)...)
	out = append(out, subtractPrefix(rightPrefix, ex)...)
	return out
}

func mergePrefixes(in []netip.Prefix) []netip.Prefix {
	// Drop duplicates and prefixes covered by a shorter prefix, then merge
	// sibling prefixes bottom-up.
	seen := map[netip.Prefix]bool{}
	var uniq []netip.Prefix
	for _, p := range in {
		p = p.Masked()
		if seen[p] {
			continue
		}
		seen[p] = true
		uniq = append(uniq, p)
	}
	// Remove covered.
	var kept []netip.Prefix
	for _, p := range uniq {
		covered := false
		for _, q := range uniq {
			if q.Bits() < p.Bits() && q.Contains(p.Addr()) {
				covered = true
				break
			}
		}
		if !covered {
			kept = append(kept, p)
		}
	}
	// Merge siblings recursively.
	for {
		m := map[netip.Prefix]bool{}
		for _, p := range kept {
			m[p] = true
		}
		next := map[netip.Prefix]bool{}
		changed := false
		for _, p := range kept {
			if next[p] {
				continue
			}
			if p.Bits() == 0 {
				next[p] = true
				continue
			}
			parent := p.Masked().Bits()
			siblingAddr := p.Addr()
			b := siblingAddr.AsSlice()
			bit := parent - 1
			byteIdx := bit / 8
			mask := byte(1 << (7 - uint(bit%8)))
			b[byteIdx] ^= mask
			sib, ok := netip.AddrFromSlice(b)
			if ok {
				sib = sib.Unmap()
				sp := netip.PrefixFrom(sib, p.Bits()).Masked()
				if m[sp] && !next[sp] {
					par := netip.PrefixFrom(p.Addr(), parent).Masked()
					if par.IsValid() {
						next[par] = true
						changed = true
						continue
					}
				}
			}
			next[p] = true
		}
		out := make([]netip.Prefix, 0, len(next))
		for p := range next {
			out = append(out, p)
		}
		kept = out
		if !changed {
			break
		}
	}
	sort.Slice(kept, func(i, j int) bool {
		if kept[i].Bits() != kept[j].Bits() {
			return kept[i].Bits() < kept[j].Bits()
		}
		return kept[i].Addr().Less(kept[j].Addr())
	})
	return kept
}
