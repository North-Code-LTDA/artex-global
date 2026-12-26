// Package egress implements the deterministic P1 policy layer for bounty
// egress: positive scope (Company), exclusions, private/metadata IP blocking,
// DNS resolution checks, HTTP method allowlist, time window and in-memory rate
// limiting. It is intentionally independent of the LLM judge.
package egress

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
)

var urlRe = regexp.MustCompile(`https?://[^\s"'<>\)\]]+`)

type Resolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

type Scope struct {
	Domains  []string
	Hosts    []string
	Networks []*net.IPNet
	IPs      []net.IP
}

type Policy struct {
	Scope          Scope
	Exclusions     []db.PolicyExclusion
	AllowedMethods *[]string
	Window         db.PolicyWindow
	RateLimits     []db.RateLimitRule
	Resolver       Resolver
}

type Target struct {
	URL    *url.URL
	Host   string
	Port   string
	Method string
	Path   string
	Raw    string
}

type Decision struct {
	Allowed bool
	Reason  string
	Release func()
}

type Engine struct {
	mu    sync.Mutex
	state map[int64]*taskState
}

type taskState struct {
	buckets  map[string]*tokenBucket
	inflight map[string]int
}

type tokenBucket struct {
	tokens float64
	last   time.Time
}

func NewEngine() *Engine { return &Engine{state: map[int64]*taskState{}} }

func BuildPolicy(data *db.EgressPolicyData, resolver Resolver) *Policy {
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	p := &Policy{Exclusions: data.Policy.Exclusions, AllowedMethods: data.Policy.AllowedMethods,
		Window: data.Policy.Window, RateLimits: data.Policy.RateLimits, Resolver: resolver}
	for _, h := range data.Scope.Hosts {
		h = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(h, ".")))
		if h != "" {
			p.Scope.Hosts = append(p.Scope.Hosts, h)
		}
	}
	for _, d := range data.Scope.Domains {
		d = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(d, ".")))
		d = strings.TrimPrefix(d, "*.")
		if d != "" {
			p.Scope.Domains = append(p.Scope.Domains, d)
		}
	}
	for _, cidr := range data.Scope.Networks {
		if _, n, err := net.ParseCIDR(strings.TrimSpace(cidr)); err == nil {
			p.Scope.Networks = append(p.Scope.Networks, n)
		} else if ip := net.ParseIP(strings.TrimSpace(cidr)); ip != nil {
			p.Scope.IPs = append(p.Scope.IPs, ip)
		}
	}
	for _, raw := range data.Scope.IPs {
		if ip := net.ParseIP(strings.TrimSpace(raw)); ip != nil {
			p.Scope.IPs = append(p.Scope.IPs, ip)
		}
	}
	return p
}

func (e *Engine) getState(taskID int64) *taskState {
	st := e.state[taskID]
	if st == nil {
		st = &taskState{buckets: map[string]*tokenBucket{}, inflight: map[string]int{}}
		e.state[taskID] = st
	}
	return st
}

// Check validates one Target against policy and rate limits. It returns a
// release callback when a max_concurrent slot was acquired.
func (e *Engine) Check(ctx context.Context, taskID int64, p *Policy, t Target, method string, now time.Time) Decision {
	if p == nil {
		return Decision{Reason: "egress: no campaign policy/scope available"}
	}
	method = normalizeMethod(method, t.Method)
	if t.Host == "" {
		return Decision{Reason: "egress: target has no host"}
	}
	if err := validateWindowAndMethod(p, t, method, now); err != nil {
		return Decision{Reason: err.Error()}
	}
	host := strings.ToLower(strings.TrimSuffix(t.Host, "."))
	ips, err := ResolveHost(ctx, p.Resolver, host)
	if err != nil {
		return Decision{Reason: "egress: " + err.Error()}
	}
	return e.CheckWithIPs(ctx, taskID, p, t, method, now, ips, true)
}

// CheckWithIPs validates a target using an already-resolved IP set. The egress
// proxy uses this to validate and dial the exact IPs that were checked, closing
// the DNS-rebinding TOCTOU window between preflight validation and connect.
// When applyRate is false only scope/exclusions/forbidden-IP/window/method are
// enforced (used to validate redirect targets; the followed request still goes
// through the full rate-limited check).
func (e *Engine) CheckWithIPs(ctx context.Context, taskID int64, p *Policy, t Target, method string, now time.Time, ips []net.IP, applyRate bool) Decision {
	if p == nil {
		return Decision{Reason: "egress: no campaign policy/scope available"}
	}
	method = normalizeMethod(method, t.Method)
	if t.Host == "" {
		return Decision{Reason: "egress: target has no host"}
	}
	if err := validateWindowAndMethod(p, t, method, now); err != nil {
		return Decision{Reason: err.Error()}
	}
	host := strings.ToLower(strings.TrimSuffix(t.Host, "."))
	if len(ips) == 0 {
		return Decision{Reason: "egress: DNS resolution returned no addresses"}
	}
	for _, ip := range ips {
		if ip == nil {
			return Decision{Reason: "egress: DNS resolution returned an invalid address"}
		}
	}
	for _, ex := range p.Exclusions {
		if exclusionMatches(ex, host, t.Path, t.Raw, ips) {
			return Decision{Reason: fmt.Sprintf("egress: target %s matches policy exclusion (%s)", host, ex.Type)}
		}
	}
	domainAllowed := false
	for _, h := range p.Scope.Hosts {
		if host == h {
			domainAllowed = true
			break
		}
	}
	if !domainAllowed {
		for _, d := range p.Scope.Domains {
			if host == d || strings.HasSuffix(host, "."+d) {
				domainAllowed = true
				break
			}
		}
	}
	allIPsInScope := true
	for _, ip := range ips {
		if !ipInScope(ip, p.Scope) {
			allIPsInScope = false
			break
		}
	}
	if !domainAllowed && !allIPsInScope {
		return Decision{Reason: fmt.Sprintf("egress: target %s is outside the authorized Company scope", host)}
	}
	for _, ip := range ips {
		if isForbiddenIP(ip) && !ipInScope(ip, p.Scope) {
			return Decision{Reason: fmt.Sprintf("egress: target %s resolves to forbidden address %s", host, ip)}
		}
	}
	if !applyRate {
		return Decision{Allowed: true}
	}

	// Rate limits / concurrency (token bucket with fractional rate support).
	e.mu.Lock()
	defer e.mu.Unlock()
	st := e.getState(taskID)
	var releases []func()
	for _, rule := range p.RateLimits {
		if !rateRuleMatches(rule, host, t.Path) {
			continue
		}
		key := rateRuleKey(rule, host, t.Path)
		if rule.RequestsPerSecond != nil && *rule.RequestsPerSecond > 0 {
			if !allowBucket(st, key+":s", *rule.RequestsPerSecond, now) {
				return Decision{Reason: fmt.Sprintf("egress: rate limit exceeded (%.3g req/s) for %s", *rule.RequestsPerSecond, host)}
			}
		}
		if rule.RequestsPerMinute != nil && *rule.RequestsPerMinute > 0 {
			if !allowBucket(st, key+":m", *rule.RequestsPerMinute/60.0, now) {
				return Decision{Reason: fmt.Sprintf("egress: rate limit exceeded (%.3g req/min) for %s", *rule.RequestsPerMinute, host)}
			}
		}
		if rule.MaxConcurrent != nil && *rule.MaxConcurrent > 0 {
			if st.inflight[key] >= *rule.MaxConcurrent {
				return Decision{Reason: fmt.Sprintf("egress: concurrency limit exceeded (%d) for %s", *rule.MaxConcurrent, host)}
			}
			st.inflight[key]++
			keyCopy := key
			var once sync.Once
			releases = append(releases, func() {
				once.Do(func() {
					e.mu.Lock()
					if st.inflight[keyCopy] > 0 {
						st.inflight[keyCopy]--
					}
					e.mu.Unlock()
				})
			})
		}
	}
	var release func()
	if len(releases) > 0 {
		var once sync.Once
		release = func() {
			once.Do(func() {
				for _, fn := range releases {
					fn()
				}
			})
		}
	}
	return Decision{Allowed: true, Release: release}
}

func normalizeMethod(method, fallback string) string {
	if method == "" {
		method = fallback
	}
	if method == "" {
		method = "GET"
	}
	return strings.ToUpper(method)
}

func validateWindowAndMethod(p *Policy, t Target, method string, now time.Time) error {
	if err := checkWindow(p.Window, now); err != nil {
		return err
	}
	if p.AllowedMethods != nil {
		ok := false
		for _, m := range *p.AllowedMethods {
			if strings.EqualFold(strings.TrimSpace(m), method) {
				ok = true
				break
			}
		}
		if !ok {
			return fmt.Errorf("egress: method %s is not allowed by policy", method)
		}
	}
	return nil
}

// ResolveHost resolves a hostname once via the configured resolver (or the
// system resolver) and returns all IPs. Literal IPs bypass DNS.
func ResolveHost(ctx context.Context, r Resolver, host string) ([]net.IP, error) {
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	if r == nil {
		r = net.DefaultResolver
	}
	return resolveHost(ctx, r, host)
}

func rateRuleKey(rule db.RateLimitRule, host, path string) string {
	scope := rule.TargetValue
	if rule.Target == "host" {
		scope = host
	} else if rule.Target == "path_prefix" {
		scope = path
	}
	return fmt.Sprintf("%s|%s|%v|%v|%v", rule.Target, scope, ptrFloat(rule.RequestsPerSecond), ptrFloat(rule.RequestsPerMinute), ptrInt(rule.MaxConcurrent))
}
func ptrFloat(v *float64) float64 {
	if v == nil {
		return 0
	}
	return *v
}
func ptrInt(v *int) int {
	if v == nil {
		return 0
	}
	return *v
}

func allowBucket(st *taskState, key string, ratePerSec float64, now time.Time) bool {
	if ratePerSec <= 0 {
		return true
	}
	b := st.buckets[key]
	capacity := ratePerSec
	if capacity < 1 {
		capacity = 1
	}
	if b == nil {
		st.buckets[key] = &tokenBucket{tokens: capacity - 1, last: now}
		return true
	}
	elapsed := now.Sub(b.last).Seconds()
	if elapsed < 0 {
		elapsed = 0
	}
	b.tokens += elapsed * ratePerSec
	if b.tokens > capacity {
		b.tokens = capacity
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens -= 1
	return true
}

func rateRuleMatches(rule db.RateLimitRule, host, path string) bool {
	switch rule.Target {
	case "global", "":
		return true
	case "host":
		v := strings.ToLower(strings.TrimSpace(rule.TargetValue))
		v = strings.TrimPrefix(v, "*.")
		return host == v || strings.HasSuffix(host, "."+v)
	case "path_prefix":
		return strings.HasPrefix(path, rule.TargetValue)
	default:
		return false
	}
}

func resolveHost(ctx context.Context, r Resolver, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	lctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	addrs, err := r.LookupIPAddr(lctx, host)
	if err != nil {
		return nil, fmt.Errorf("DNS resolution failed for %s: %v", host, err)
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		if a.IP != nil {
			ips = append(ips, a.IP)
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("DNS resolution returned no addresses for %s", host)
	}
	return ips, nil
}

// CheckTargetScope validates a candidate host/domain/IP/URL against the
// policy's positive scope + exclusions without DNS resolution or rate limits.
// It is used by recon ingestion (preview/commit) and toolchain authorization to
// ensure imported or tool-reported targets never expand the authorized scope.
// For hostnames only the literal host is checked (the pinned egress proxy still
// resolves and validates every IP before any actual request). For literal IPs
// the IP must be explicitly in scope and allowed.
func (p *Policy) CheckTargetScope(host, path, rawURL string, ip net.IP) error {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if ip == nil && host != "" {
		if literal := net.ParseIP(strings.Trim(host, "[]")); literal != nil {
			ip = literal
		}
	}
	if ip != nil {
		return p.CheckTargetScopeResolved(host, path, rawURL, []net.IP{ip})
	}
	return p.CheckTargetScopeResolved(host, path, rawURL, nil)
}

// CheckTargetScopeResolved is CheckTargetScope with optional best-effort DNS
// answers. When ips is empty only the literal host/path is validated; when
// resolved IPs are supplied, IP/CIDR exclusions and forbidden-address checks
// are evaluated against them too (domain-in-scope still allows an in-scope
// host whose resolved IP is outside unless excluded/forbidden).
func (p *Policy) CheckTargetScopeResolved(host, path, rawURL string, ips []net.IP) error {
	if p == nil {
		return fmt.Errorf("egress: no campaign policy/scope available")
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" && len(ips) > 0 && ips[0] != nil {
		host = ips[0].String()
	}
	if host == "" {
		return fmt.Errorf("egress: target has no host")
	}
	literalIP := net.ParseIP(strings.Trim(host, "[]"))
	if literalIP != nil {
		ips = []net.IP{literalIP}
	}
	if len(ips) == 0 {
		for _, ex := range p.Exclusions {
			if exclusionMatches(ex, host, path, rawURL, nil) {
				return fmt.Errorf("egress: target %s matches policy exclusion (%s)", host, ex.Type)
			}
		}
		domainAllowed := false
		for _, h := range p.Scope.Hosts {
			if host == h {
				domainAllowed = true
				break
			}
		}
		if !domainAllowed {
			for _, d := range p.Scope.Domains {
				if host == d || strings.HasSuffix(host, "."+d) {
					domainAllowed = true
					break
				}
			}
		}
		if !domainAllowed {
			return fmt.Errorf("egress: target %s is outside the authorized Company scope", host)
		}
		return nil
	}
	cleanIPs := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		if ip != nil {
			cleanIPs = append(cleanIPs, ip)
		}
	}
	if len(cleanIPs) == 0 {
		return p.CheckTargetScopeResolved(host, path, rawURL, nil)
	}
	for _, ex := range p.Exclusions {
		if exclusionMatches(ex, host, path, rawURL, cleanIPs) {
			return fmt.Errorf("egress: target %s matches policy exclusion (%s)", host, ex.Type)
		}
	}
	if literalIP != nil {
		ip := cleanIPs[0]
		if isForbiddenIP(ip) && !ipInScope(ip, p.Scope) {
			return fmt.Errorf("egress: target %s is a forbidden address", host)
		}
		if !ipInScope(ip, p.Scope) {
			return fmt.Errorf("egress: target %s is outside the authorized Company scope", host)
		}
		return nil
	}
	domainAllowed := false
	for _, h := range p.Scope.Hosts {
		if host == h {
			domainAllowed = true
			break
		}
	}
	if !domainAllowed {
		for _, d := range p.Scope.Domains {
			if host == d || strings.HasSuffix(host, "."+d) {
				domainAllowed = true
				break
			}
		}
	}
	allIPsInScope := true
	for _, ip := range cleanIPs {
		if !ipInScope(ip, p.Scope) {
			allIPsInScope = false
			break
		}
	}
	if !domainAllowed && !allIPsInScope {
		return fmt.Errorf("egress: target %s is outside the authorized Company scope", host)
	}
	for _, ip := range cleanIPs {
		if isForbiddenIP(ip) && !ipInScope(ip, p.Scope) {
			return fmt.Errorf("egress: target %s resolves to forbidden address %s", host, ip)
		}
	}
	return nil
}

// HasIPExclusions reports whether the policy has IP/CIDR exclusions whose
// evaluation requires resolved addresses.
func (p *Policy) HasIPExclusions() bool {
	if p == nil {
		return false
	}
	for _, ex := range p.Exclusions {
		if ex.Type == "ip" || ex.Type == "cidr" {
			return true
		}
	}
	return false
}

func ipInScope(ip net.IP, s Scope) bool {
	for _, x := range s.IPs {
		if x.Equal(ip) {
			return true
		}
	}
	for _, n := range s.Networks {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func isForbiddenIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	// Cloud metadata endpoints.
	meta := net.ParseIP("169.254.169.254")
	if ip.Equal(meta) {
		return true
	}
	for _, cidr := range forbiddenCIDRs {
		if cidr.Contains(ip) {
			return true
		}
	}
	return false
}

var forbiddenCIDRs = func() []*net.IPNet {
	raw := []string{"0.0.0.0/8", "100.64.0.0/10", "100.100.100.200/32", "169.254.0.0/16", "192.0.0.0/24", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32"}
	out := make([]*net.IPNet, 0, len(raw))
	for _, r := range raw {
		if _, n, err := net.ParseCIDR(r); err == nil {
			out = append(out, n)
		}
	}
	return out
}()

// normalizeExclusionPath canonicalizes URL paths so encoded/dot-segment/slash
// variants cannot bypass a path-prefix exclusion. Empty path means root.
func normalizeExclusionPath(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "/"
	}
	if unescaped, err := url.PathUnescape(p); err == nil {
		p = unescaped
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = path.Clean(p)
	if p == "." {
		return "/"
	}
	return p
}

func exclusionMatches(ex db.PolicyExclusion, host, path, rawURL string, ips []net.IP) bool {
	v := strings.TrimSpace(ex.Value)
	if v == "" {
		return false
	}
	lv := strings.ToLower(strings.TrimSuffix(v, "."))
	switch ex.Type {
	case "root_domain", "subdomain", "wildcard":
		lv = strings.TrimPrefix(lv, "*.")
		if host == lv || strings.HasSuffix(host, "."+lv) {
			return true
		}
	case "ip":
		if ip := net.ParseIP(v); ip != nil {
			for _, r := range ips {
				if r.Equal(ip) {
					return true
				}
			}
		}
	case "cidr":
		if _, n, err := net.ParseCIDR(v); err == nil {
			for _, r := range ips {
				if n.Contains(r) {
					return true
				}
			}
		}
	case "url":
		lu, err := url.Parse(v)
		if err != nil || lu.Hostname() == "" {
			return false
		}
		exHost := strings.ToLower(strings.TrimSuffix(lu.Hostname(), "."))
		if exHost == strings.ToLower(strings.TrimSuffix(host, ".")) {
			exPath := normalizeExclusionPath(lu.Path)
			if exPath == "/" {
				return true
			}
			targetPath := path
			if strings.TrimSpace(targetPath) == "" && strings.TrimSpace(rawURL) != "" {
				if tu, terr := url.Parse(strings.TrimSpace(rawURL)); terr == nil {
					targetPath = tu.Path
				}
			}
			tp := normalizeExclusionPath(targetPath)
			if tp == exPath || strings.HasPrefix(tp, exPath+"/") {
				return true
			}
		}
	case "other":
		if strings.Contains(strings.ToLower(rawURL), lv) || strings.Contains(host, lv) {
			return true
		}
	}
	return false
}

// CheckWindow validates an engagement testing window (no-op when unrestricted).
func CheckWindow(w db.PolicyWindow, now time.Time) error { return checkWindow(w, now) }

func checkWindow(w db.PolicyWindow, now time.Time) error {
	if w.StartAt != "" {
		t, err := time.Parse(time.RFC3339, w.StartAt)
		if err != nil {
			return errors.New("egress: invalid policy window start_at")
		}
		if now.Before(t) {
			return errors.New("egress: outside authorized window (start_at)")
		}
	}
	if w.EndAt != "" {
		t, err := time.Parse(time.RFC3339, w.EndAt)
		if err != nil {
			return errors.New("egress: invalid policy window end_at")
		}
		if now.After(t) {
			return errors.New("egress: outside authorized window (end_at)")
		}
	}
	tz := strings.TrimSpace(w.Timezone)
	if tz == "" {
		tz = "UTC"
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return fmt.Errorf("egress: invalid policy timezone %q", tz)
	}
	locNow := now.In(loc)
	if len(w.DaysOfWeek) > 0 {
		day := strings.ToLower(locNow.Weekday().String()[:3])
		ok := false
		for _, d := range w.DaysOfWeek {
			if strings.EqualFold(strings.TrimSpace(d), day) {
				ok = true
				break
			}
		}
		if !ok {
			return fmt.Errorf("egress: outside authorized window (day %s)", day)
		}
	}
	if w.DailyStart != "" || w.DailyEnd != "" {
		startMin, ok1 := parseHHMM(w.DailyStart)
		endMin, ok2 := parseHHMM(w.DailyEnd)
		if !ok1 || !ok2 {
			return errors.New("egress: invalid policy daily window")
		}
		cur := locNow.Hour()*60 + locNow.Minute()
		if startMin <= endMin {
			if cur < startMin || cur > endMin {
				return errors.New("egress: outside authorized window (daily)")
			}
		} else if cur < startMin && cur > endMin {
			return errors.New("egress: outside authorized window (daily overnight)")
		}
	}
	return nil
}

func parseHHMM(s string) (int, bool) {
	parts := strings.Split(strings.TrimSpace(s), ":")
	if len(parts) != 2 {
		return 0, false
	}
	h, err1 := strconv.Atoi(parts[0])
	m, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, false
	}
	return h*60 + m, true
}

var networkBinaryRe = regexp.MustCompile(`(?i)^(curl|wget|nc|ncat|netcat|socat|ssh|scp|sftp|telnet|ping|nmap|masscan|dig|nslookup|host|openssl|subfinder|dnsx|httpx|katana|nuclei|ffuf|sqlmap|gau|waybackurls|dalfox|arjun|gobuster|feroxbuster|kerbrute|chisel|ligolo-proxy|ligolo-agent|nxc|netexec|evil-winrm|smbclient|smbmap|rpcclient|ldapsearch|ldapwhoami|ldapmodify|ldapdelete|ldapadd|ldapcompare|ldapmodrdn|ldappasswd|ldapurl|hydra|proxychains4|proxychains|enum4linux-ng|bloodhound-python|certipy)$`)
var legacyNetworkBinaryRe = regexp.MustCompile(`(?i)^(curl|wget|nc|ncat|netcat|ssh|scp|sftp|telnet|ping|nmap|masscan|dig|nslookup|host|openssl)$`)
var impacketScriptRe = regexp.MustCompile(`(?i)^(impacket-[a-z0-9_.-]+|(secretsdump|psexec|wmiexec|smbexec|atexec|samrdump|lookupsid|getnpusers|getuserspns|gettgt|getst|raisechild|ntlmrelayx|rpcdump|rpcmap|mssqlclient|mssqlinstance|smbclient|goldenpac|finddelegation|dacledit|owneredit|rbcd|ticketer|ticketconverter|dpapi|dpapidump|smbserver|wmiquery|registry-read).py)$`)
var scriptNetworkRe = regexp.MustCompile(`(?i)\b(python3?|node|nodejs|perl|ruby|php)\b.*(socket|http\.client|http\.server|urllib|requests|httpx|aiohttp|fetch\s*\(|https?://|subprocess|os\.system|popen|__import__|importlib|child_process|execc?sync|spawnsync|dgram|net\.connect|dns\.|system\s*\(|exec\s*\(|eval\s*\()`)
var toolMentionRe = regexp.MustCompile(`(?i)(/opt/artex-tools/bin|/opt/sqlmap|\b(impacket-[a-z0-9_.-]+|subfinder|dnsx|httpx|katana|nuclei|ffuf|sqlmap|gau|waybackurls|dalfox|arjun|gobuster|feroxbuster|kerbrute|chisel|ligolo-proxy|ligolo-agent|nxc|netexec|evil-winrm|smbclient|smbmap|rpcclient|ldapsearch|ldapwhoami|hydra|proxychains4?|enum4linux-ng|bloodhound-python|certipy|secretsdump|psexec|wmiexec|ntlmrelayx)\b)`)
var interpreterInlineRe = regexp.MustCompile(`(?i)^(?:-[cCeErRpP]$|--eval(?:=|$)|-[cCeErRpP].+)`)
var awkExecRe = regexp.MustCompile(`(?i)\b(awk|gawk|mawk|nawk)\b.*(system\s*\(|\|\s*getline|print[^;\n]*\||@load\b)`)
var proxyBypassRe = regexp.MustCompile(`(?i)(--noproxy|--proxy\s+["']{0,1}\s*["']{0,1}(\s|$)|no_proxy\s*=|(?:http|https|all)_proxy\s*=\s*["']{0,1}\s*["']{0,1}(\s|;|$)|unset\s+[^\n]*(http_proxy|https_proxy|all_proxy)|env\s+(-u|--unset)(=|\s)+[^\n]*(http_proxy|https_proxy|all_proxy))`)
var shellEscapeRe = regexp.MustCompile(`(?i)(/dev/(tcp|udp)|(?:^|[^A-Za-z0-9_-])(?:busybox\s+)?(?:/[\w./-]*/)?(?:sh|bash|dash|zsh|ash|ksh)\s+-c\b|(?:^|[^A-Za-z0-9_-])eval\s+)`)
var shellSplitRe = regexp.MustCompile(`\s*(?:&&|\|\||[;|\n])\s*`)
var hostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

var fileExtensions = map[string]bool{
	"py": true, "go": true, "json": true, "sh": true, "txt": true, "js": true, "ts": true, "tsx": true,
	"jsx": true, "md": true, "html": true, "htm": true, "yaml": true, "yml": true, "toml": true,
	"conf": true, "cfg": true, "ini": true, "log": true, "xml": true, "csv": true, "zip": true,
	"tar": true, "gz": true, "zst": true, "jpg": true, "jpeg": true, "png": true, "gif": true, "svg": true,
	"exe": true, "bin": true, "out": true, "db": true, "sqlite": true, "lock": true, "mod": true, "sum": true,
	"php": true, "rb": true, "pl": true, "c": true, "h": true, "cpp": true, "java": true, "class": true, "jar": true,
}

// IsShellEgressTool reports whether toolName is one of the shell-command
// surfaces whose commands are parsed for network targets.
func IsShellEgressTool(toolName string) bool {
	switch strings.ToLower(strings.TrimSpace(toolName)) {
	case "bash", "shell_open", "shell_send", "shell":
		return true
	default:
		return false
	}
}

// IsProxyEgressTool reports whether the tool's HTTP(S) egress is routed through
// the dedicated pinned-IP proxy (so rate/concurrency must be enforced there, not
// duplicated in the preflight hook).
func IsProxyEgressTool(toolName string) bool {
	if IsShellEgressTool(toolName) {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(toolName)) {
	case "webfetch", "web_fetch":
		return true
	default:
		return false
	}
}

// ExtractTargets extracts network targets and detects obvious proxy-bypass
// attempts from a tool input. An error means the input must be denied
// fail-closed (bounty mode only; server decides applicability).
func ExtractTargets(toolName string, input []byte) ([]Target, error) {
	var raw any
	if len(input) > 0 {
		if err := json.Unmarshal(input, &raw); err != nil {
			raw = string(input)
		}
	}
	var targets []Target
	var shellTexts []string
	var methodDefault string
	var findMethod func(any)
	findMethod = func(v any) {
		if methodDefault != "" {
			return
		}
		switch x := v.(type) {
		case map[string]any:
			for k, val := range x {
				if strings.EqualFold(k, "method") {
					if s, ok := val.(string); ok && strings.TrimSpace(s) != "" {
						methodDefault = strings.ToUpper(strings.TrimSpace(s))
						return
					}
				}
				findMethod(val)
			}
		case []any:
			for _, val := range x {
				findMethod(val)
			}
		}
	}
	findMethod(raw)
	seenStrings := map[string]bool{}
	isShellTool := IsShellEgressTool(toolName)
	var walk func(v any, key string)
	walk = func(v any, key string) {
		switch x := v.(type) {
		case map[string]any:
			for k, val := range x {
				lk := strings.ToLower(k)
				if lk == "method" {
					if s, ok := val.(string); ok && methodDefault == "" {
						methodDefault = strings.ToUpper(strings.TrimSpace(s))
					}
				}
				walk(val, lk)
			}
		case []any:
			for _, val := range x {
				walk(val, key)
			}
		case string:
			if x == "" {
				return
			}
			if key == "url" || key == "uri" || key == "endpoint" || key == "target" || key == "target_url" {
				if t, ok := targetFromString(x, firstNonEmpty(methodDefault, "GET")); ok {
					targets = append(targets, t)
				}
			} else if key == "host" || key == "hostname" || key == "domain" || key == "ip" || key == "address" || key == "server" || key == "proxy" {
				h := strings.TrimSpace(x)
				if strings.HasPrefix(strings.ToLower(h), "http://") || strings.HasPrefix(strings.ToLower(h), "https://") {
					if t, ok := targetFromString(h, firstNonEmpty(methodDefault, "GET")); ok {
						targets = append(targets, t)
					}
				} else if strings.Contains(h, "://") {
					// skip non-http schemes as targets
				} else {
					hhost, hport, hpath := splitHostToken(h)
					if hhost != "" {
						targets = append(targets, Target{Host: strings.ToLower(strings.TrimSuffix(hhost, ".")), Port: hport, Path: hpath, Method: firstNonEmpty(methodDefault, "GET"), Raw: x})
					}
				}
			}
			if isShellTool || key == "command" || key == "cmd" || key == "shell" || key == "script" || key == "text" && isShellTool {
				if !seenStrings[x] {
					seenStrings[x] = true
					shellTexts = append(shellTexts, x)
				}
			}
		}
	}
	walk(raw, "")
	if isShellTool && len(input) > 0 && len(shellTexts) == 0 {
		shellTexts = append(shellTexts, string(input))
	}
	allShell := strings.Join(shellTexts, "\n")
	if allShell != "" {
		if proxyBypassRe.MatchString(allShell) {
			return nil, errors.New("egress: proxy bypass attempt is not allowed in bounty mode")
		}
		if shellEscapeRe.MatchString(allShell) {
			return nil, errors.New("egress: shell -c/eval or /dev/tcp bypass is not allowed in bounty mode")
		}
		if awkExecRe.MatchString(allShell) {
			return nil, errors.New("egress: awk system/pipe/load execution is not allowed in bounty mode")
		}
		// URLs anywhere in shell text are also validated (assignments, subshells).
		for _, m := range urlRe.FindAllString(allShell, -1) {
			if t, ok := targetFromString(m, "GET"); ok {
				targets = append(targets, t)
			}
		}
		for _, seg := range splitShellSegments(allShell) {
			segTargets, hasNet, err := parseShellSegment(seg, methodDefault)
			if err != nil {
				return nil, err
			}
			if hasNet && len(segTargets) == 0 {
				return nil, errors.New("egress: network-capable shell command without a determinable target is blocked")
			}
			targets = append(targets, segTargets...)
		}
	}
	if !isShellTool {
		// For non-shell tools scan remaining free-text values for URLs too.
		var walkText func(v any)
		walkText = func(v any) {
			switch x := v.(type) {
			case map[string]any:
				for _, val := range x {
					walkText(val)
				}
			case []any:
				for _, val := range x {
					walkText(val)
				}
			case string:
				for _, m := range urlRe.FindAllString(x, -1) {
					if t, ok := targetFromString(m, firstNonEmpty(methodDefault, "GET")); ok {
						targets = append(targets, t)
					}
				}
			}
		}
		walkText(raw)
	}
	if (toolName == "WebFetch" || toolName == "web_fetch") && len(targets) == 0 {
		return nil, errors.New("egress: WebFetch requires a URL target")
	}
	// P11: MCP/browser tools without a URL argument (tabs/snapshot/tools list)
	// are allowed preflight; their actual stdio process runs in the rootless
	// sandbox and every network request is validated by the pinned egress proxy.
	return dedupeTargets(targets), nil
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func trimShellToken(tok string) string {
	return strings.Trim(tok, `"'()`)
}

// shellWords tokenizes a shell-like string preserving quoted whitespace.
func shellWords(s string) []string {
	var out []string
	var cur strings.Builder
	started := false
	inSingle, inDouble := false, false
	flush := func() {
		if started {
			out = append(out, cur.String())
			cur.Reset()
			started = false
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' && !inSingle && i+1 < len(s) {
			i++
			cur.WriteByte(s[i])
			started = true
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			started = true
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			started = true
			continue
		}
		if !inSingle && !inDouble && (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
			flush()
			continue
		}
		cur.WriteByte(c)
		started = true
	}
	flush()
	return out
}

// splitShellSegments splits a shell line on top-level command separators while
// preserving quoted strings (needed for env -S "...; ...").
func splitShellSegments(s string) []string {
	var out []string
	var cur strings.Builder
	inSingle, inDouble := false, false
	flush := func() {
		seg := strings.TrimSpace(cur.String())
		if seg != "" {
			out = append(out, seg)
		}
		cur.Reset()
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' && !inSingle && i+1 < len(s) {
			cur.WriteByte(c)
			i++
			cur.WriteByte(s[i])
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			cur.WriteByte(c)
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			cur.WriteByte(c)
			continue
		}
		if !inSingle && !inDouble {
			if c == '\n' || c == ';' || c == '|' {
				if (c == '|' || c == ';') && i+1 < len(s) && s[i+1] == c {
					i++
				}
				flush()
				continue
			}
			if c == '&' {
				if i+1 < len(s) && s[i+1] == '&' {
					i++
					flush()
					continue
				}
				if i > 0 && s[i-1] == '>' {
					cur.WriteByte(c)
					continue
				}
				flush()
				continue
			}
		}
		cur.WriteByte(c)
	}
	flush()
	return out
}

func isInterpreterBase(base string) bool {
	switch base {
	case "python", "python3", "perl", "ruby", "node", "nodejs", "php":
		return true
	}
	return false
}

func interpreterInlineFlag(args []string) bool {
	for _, raw := range args {
		tok := trimShellToken(raw)
		if tok == "" {
			continue
		}
		if interpreterInlineRe.MatchString(tok) {
			return true
		}
	}
	return false
}

// envSplitInvocation finds an env invocation in command position after any
// chain of common prefixes (timeout/sudo/nice/stdbuf/nohup/xargs/env/busybox/
// etc.) and returns the string passed to -S/--split-string. When found=false
// but an env -S/--split-string token exists after an unknown prefix, ok=false
// signals fail-closed (ambiguous expansion).
func envSplitInvocation(seg string) (found bool, inner string, ok bool) {
	words := shellWords(seg)
	skipVal := func(j int, valOpts map[string]bool) int {
		if j >= len(words) {
			return j
		}
		w := strings.TrimSpace(words[j])
		name, _, hasEq := strings.Cut(w, "=")
		if strings.HasPrefix(name, "--") {
			name = strings.ToLower(name)
		}
		j++
		if !hasEq && valOpts[name] && j < len(words) {
			j++
		}
		return j
	}
	envHasSplit := func(start int) bool {
		for k := start + 1; k < len(words); k++ {
			w := words[k]
			if w == "" || isFlagAssignment(w) {
				continue
			}
			if w == "--" {
				return false
			}
			if w == "-S" || w == "--split-string" || strings.HasPrefix(w, "-S") && !strings.HasPrefix(w, "--") || strings.HasPrefix(strings.ToLower(w), "--split-string=") {
				return true
			}
			if strings.HasPrefix(w, "-") {
				continue
			}
			return false
		}
		return false
	}
	i := 0
	for i < len(words) {
		t := strings.TrimSpace(words[i])
		if t == "" || isFlagAssignment(t) {
			i++
			continue
		}
		base := baseTokenName(t)
		if base == "env" {
			j := i + 1
			var parts []string
			split := false
			missing := false
			for j < len(words) {
				w := words[j]
				if w == "" {
					j++
					continue
				}
				if !split && isFlagAssignment(w) {
					j++
					continue
				}
				if !split && w == "--" {
					j++
					break
				}
				if split {
					parts = append(parts, w)
					j++
					continue
				}
				if w == "-S" || w == "--split-string" {
					if j+1 >= len(words) || strings.TrimSpace(words[j+1]) == "" {
						return true, "", false
					}
					parts = append(parts, words[j+1])
					split = true
					j += 2
					continue
				}
				if strings.HasPrefix(w, "-S") && !strings.HasPrefix(w, "--") {
					v := strings.TrimPrefix(w[2:], "=")
					if strings.TrimSpace(v) == "" {
						return true, "", false
					}
					parts = append(parts, v)
					split = true
					j++
					continue
				}
				if strings.HasPrefix(strings.ToLower(w), "--split-string=") {
					v := w[len("--split-string="):]
					if strings.TrimSpace(v) == "" {
						return true, "", false
					}
					parts = append(parts, v)
					split = true
					j++
					continue
				}
				if w == "-u" || w == "--unset" || w == "-C" || w == "--chdir" {
					j += 2
					continue
				}
				if strings.HasPrefix(w, "-") {
					j++
					continue
				}
				break
			}
			if split {
				inner := strings.TrimSpace(strings.Join(parts, " "))
				if inner == "" || missing {
					return true, "", false
				}
				return true, inner, true
			}
			if j < len(words) {
				i = j
				continue
			}
			return false, "", true
		}
		i++
		switch base {
		case "env":
			// handled above
		case "sudo":
			for i < len(words) {
				x := strings.TrimSpace(words[i])
				if x == "--" {
					i++
					break
				}
				if !strings.HasPrefix(x, "-") {
					break
				}
				i = skipVal(i, map[string]bool{
					"-u": true, "--user": true, "-g": true, "--group": true, "-h": true, "--host": true,
					"-p": true, "--prompt": true, "-C": true, "--close-from": true, "-D": true, "--chdir": true,
					"-r": true, "--role": true, "-t": true, "--type": true, "-U": true, "--other-user": true,
					"-T": true, "--command-timeout": true, "-R": true,
				})
			}
		case "doas":
			for i < len(words) {
				x := strings.TrimSpace(words[i])
				if x == "--" {
					i++
					break
				}
				if !strings.HasPrefix(x, "-") {
					break
				}
				i = skipVal(i, map[string]bool{"-u": true, "-C": true})
			}
		case "timeout":
			for i < len(words) {
				x := strings.TrimSpace(words[i])
				if x == "--" {
					i++
					break
				}
				if !strings.HasPrefix(x, "-") {
					break
				}
				i = skipVal(i, map[string]bool{"-s": true, "--signal": true, "-k": true, "--kill-after": true})
			}
			if i < len(words) {
				i++ // duration
			}
		case "time":
			for i < len(words) {
				x := strings.TrimSpace(words[i])
				if !strings.HasPrefix(x, "-") {
					break
				}
				i = skipVal(i, map[string]bool{"-f": true, "--format": true, "-o": true, "--output": true})
			}
		case "nice":
			for i < len(words) {
				x := strings.TrimSpace(words[i])
				if !strings.HasPrefix(x, "-") {
					break
				}
				i = skipVal(i, map[string]bool{"-n": true, "--adjustment": true})
			}
		case "ionice":
			for i < len(words) {
				x := strings.TrimSpace(words[i])
				if !strings.HasPrefix(x, "-") {
					break
				}
				i = skipVal(i, map[string]bool{"-c": true, "-n": true, "-p": true, "-P": true, "-u": true})
			}
		case "stdbuf":
			for i < len(words) {
				x := strings.TrimSpace(words[i])
				if !strings.HasPrefix(x, "-") {
					break
				}
				i = skipVal(i, map[string]bool{"-i": true, "-o": true, "-e": true, "--input": true, "--output": true, "--error": true})
			}
		case "exec":
			for i < len(words) {
				x := strings.TrimSpace(words[i])
				if !strings.HasPrefix(x, "-") {
					break
				}
				i = skipVal(i, map[string]bool{"-a": true})
			}
		case "command":
			for i < len(words) {
				x := strings.TrimSpace(words[i])
				if x == "-v" || x == "-V" {
					return false, "", true
				}
				if strings.HasPrefix(x, "-") {
					i++
					continue
				}
				break
			}
		case "nohup", "setsid", "unbuffer", "builtin":
			for i < len(words) && strings.HasPrefix(strings.TrimSpace(words[i]), "-") {
				i++
			}
		case "xargs":
			for i < len(words) {
				x := strings.TrimSpace(words[i])
				if !strings.HasPrefix(x, "-") {
					break
				}
				i = skipVal(i, map[string]bool{
					"-I": true, "-i": true, "-L": true, "-l": true, "-n": true, "-P": true, "-s": true,
					"-d": true, "-E": true, "-e": true, "-a": true, "--replace": true, "--max-args": true,
					"--max-procs": true, "--max-lines": true, "--max-chars": true, "--delimiter": true,
					"--eof": true, "--arg-file": true,
				})
			}
		case "busybox":
			// next token is the applet
		default:
			// Unknown prefix/command: if a later env -S token exists, fail
			// closed instead of silently allowing it.
			for k := range words {
				if baseTokenName(words[k]) == "env" && envHasSplit(k) {
					return true, "", false
				}
			}
			return false, "", true
		}
	}
	return false, "", true
}

// findExecCommand extracts commands passed to find -exec/-execdir/-ok/-okdir.
func findExecCommand(tokens []string) (string, bool) {
	hasFind := false
	for _, t := range tokens {
		if baseTokenName(t) == "find" {
			hasFind = true
			break
		}
	}
	if !hasFind {
		return "", false
	}
	var cmds []string
	for i := 0; i < len(tokens); i++ {
		t := trimShellToken(tokens[i])
		switch t {
		case "-exec", "-execdir", "-ok", "-okdir":
			var parts []string
			for j := i + 1; j < len(tokens); j++ {
				x := tokens[j]
				if x == ";" || x == `\;` || x == "+" {
					break
				}
				parts = append(parts, x)
			}
			if len(parts) > 0 {
				cmds = append(cmds, strings.Join(parts, " "))
			}
		}
	}
	return strings.Join(cmds, " ; "), len(cmds) > 0
}

func baseTokenName(tok string) string {
	t := trimShellToken(tok)
	if i := strings.LastIndexAny(t, `/\`); i >= 0 {
		t = t[i+1:]
	}
	return strings.ToLower(t)
}

func isFlagAssignment(t string) bool {
	return strings.Contains(t, "=") && !strings.HasPrefix(t, "-")
}

// findShellNetworkCommand locates the actual command token (after env/sudo/
// timeout/xargs/etc. prefixes) and reports a network-capable binary or a
// Python invocation of an Impacket script. Non-network commands return -1 so
// benign mentions in arguments (e.g. grep nuclei notes.txt) are not flagged.
func findShellNetworkCommand(tokens []string) (string, int) {
	skipOptVal := func(i *int, args []string, valOpts map[string]bool) {
		if *i >= len(args) {
			return
		}
		t := trimShellToken(args[*i])
		name, _, hasEq := strings.Cut(t, "=")
		if strings.HasPrefix(name, "--") {
			name = strings.ToLower(name)
		}
		*i++
		if !hasEq && valOpts[name] && *i < len(args) {
			*i++
		}
	}
	i := 0
	for i < len(tokens) {
		t := trimShellToken(tokens[i])
		if t == "" || isFlagAssignment(t) {
			i++
			continue
		}
		base := baseTokenName(t)
		if base == "python" || base == "python3" {
			if i+1 < len(tokens) && impacketScriptRe.MatchString(baseTokenName(tokens[i+1])) {
				return baseTokenName(tokens[i+1]), i + 1
			}
			return base, i
		}
		if networkBinaryRe.MatchString(base) || impacketScriptRe.MatchString(base) {
			return base, i
		}
		if isInterpreterBase(base) {
			return base, i
		}
		i++
		switch base {
		case "env":
			for i < len(tokens) {
				x := trimShellToken(tokens[i])
				if x == "" || isFlagAssignment(x) {
					i++
					continue
				}
				if x == "--" {
					i++
					break
				}
				if strings.HasPrefix(x, "-") {
					if x == "-u" || x == "--unset" || x == "-C" || x == "--chdir" || x == "-S" || x == "--split-string" {
						i += 2
					} else {
						i++
					}
					continue
				}
				break
			}
		case "sudo":
			for i < len(tokens) {
				x := trimShellToken(tokens[i])
				if x == "--" {
					i++
					break
				}
				if !strings.HasPrefix(x, "-") {
					break
				}
				skipOptVal(&i, tokens, map[string]bool{
					"-u": true, "--user": true, "-g": true, "--group": true, "-h": true, "--host": true,
					"-p": true, "--prompt": true, "-C": true, "--close-from": true, "-D": true, "--chdir": true,
					"-r": true, "--role": true, "-t": true, "--type": true, "-U": true, "--other-user": true,
					"-T": true, "--command-timeout": true, "-R": true,
				})
			}
		case "doas":
			for i < len(tokens) {
				x := trimShellToken(tokens[i])
				if x == "--" {
					i++
					break
				}
				if !strings.HasPrefix(x, "-") {
					break
				}
				skipOptVal(&i, tokens, map[string]bool{"-u": true, "-C": true})
			}
		case "timeout":
			for i < len(tokens) {
				x := trimShellToken(tokens[i])
				if x == "--" {
					i++
					break
				}
				if !strings.HasPrefix(x, "-") {
					break
				}
				skipOptVal(&i, tokens, map[string]bool{"-s": true, "--signal": true, "-k": true, "--kill-after": true})
			}
			if i < len(tokens) { // duration
				i++
			}
		case "time":
			for i < len(tokens) {
				x := trimShellToken(tokens[i])
				if !strings.HasPrefix(x, "-") {
					break
				}
				skipOptVal(&i, tokens, map[string]bool{"-f": true, "--format": true, "-o": true, "--output": true})
			}
		case "nice":
			for i < len(tokens) {
				x := trimShellToken(tokens[i])
				if !strings.HasPrefix(x, "-") {
					break
				}
				skipOptVal(&i, tokens, map[string]bool{"-n": true, "--adjustment": true})
			}
		case "ionice":
			for i < len(tokens) {
				x := trimShellToken(tokens[i])
				if !strings.HasPrefix(x, "-") {
					break
				}
				skipOptVal(&i, tokens, map[string]bool{"-c": true, "-n": true, "-p": true, "-P": true, "-u": true})
			}
		case "stdbuf":
			for i < len(tokens) {
				x := trimShellToken(tokens[i])
				if !strings.HasPrefix(x, "-") {
					break
				}
				skipOptVal(&i, tokens, map[string]bool{"-i": true, "-o": true, "-e": true, "--input": true, "--output": true, "--error": true})
			}
		case "exec":
			for i < len(tokens) {
				x := trimShellToken(tokens[i])
				if !strings.HasPrefix(x, "-") {
					break
				}
				skipOptVal(&i, tokens, map[string]bool{"-a": true})
			}
		case "command":
			for i < len(tokens) {
				x := trimShellToken(tokens[i])
				if x == "-v" || x == "-V" {
					return "", -1
				}
				if strings.HasPrefix(x, "-") {
					i++
					continue
				}
				break
			}
		case "nohup", "setsid", "unbuffer", "builtin":
			for i < len(tokens) && strings.HasPrefix(trimShellToken(tokens[i]), "-") {
				i++
			}
		case "xargs":
			for i < len(tokens) {
				x := trimShellToken(tokens[i])
				if !strings.HasPrefix(x, "-") {
					break
				}
				skipOptVal(&i, tokens, map[string]bool{
					"-I": true, "-i": true, "-L": true, "-l": true, "-n": true, "-P": true, "-s": true,
					"-d": true, "-E": true, "-e": true, "-a": true, "--replace": true, "--max-args": true,
					"--max-procs": true, "--max-lines": true, "--max-chars": true, "--delimiter": true,
					"--eof": true, "--arg-file": true,
				})
			}
		case "busybox":
			// next token is the busybox applet
		default:
			return "", -1
		}
	}
	return "", -1
}

type networkArgSpec struct {
	targetFlags map[string]bool
	valueFlags  map[string]bool
	positional  bool
}

func flagSet(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		if strings.HasPrefix(n, "--") {
			n = strings.ToLower(n)
		}
		m[n] = true
	}
	return m
}

func networkArgSpecFor(bin string) networkArgSpec {
	switch bin {
	case "subfinder":
		return networkArgSpec{flagSet("-d", "--domain"), flagSet("-dL", "--list", "-o", "-oJ", "-oD", "-s", "--sources", "-t", "-timeout", "-rate-limit", "-retries", "-config", "-pc"), false}
	case "dnsx":
		return networkArgSpec{flagSet("-d", "--domain"), flagSet("-l", "--list", "-w", "-r", "-rate-limit", "-t", "-threads", "-timeout", "-retries", "-o", "-output", "-resolvers"), true}
	case "httpx":
		return networkArgSpec{flagSet("-u", "--target", "--url"), flagSet("-l", "--list", "-o", "-output", "-H", "-header", "-x", "-proxy", "-timeout", "-retries", "-threads", "-t", "-rate-limit", "-rl", "-wc", "-w", "-max-width", "-mc", "-match-code", "-fc", "-filter-code", "-ms", "-match-string", "-fs", "-filter-string"), true}
	case "katana":
		return networkArgSpec{flagSet("-u", "--url"), flagSet("-l", "--list", "-o", "-output", "-H", "-header", "-x", "-proxy", "-d", "-depth", "-timeout", "-retries", "-c", "-concurrency", "-rl", "-rate-limit", "-fs", "-field-scope", "-extension", "-w", "-wordlist", "-aff"), true}
	case "nuclei":
		return networkArgSpec{flagSet("-u", "--target", "--url"), flagSet("-l", "--list", "-o", "-output", "-t", "-templates", "-w", "-workflow", "-H", "-header", "-proxy", "-timeout", "-retries", "-rate-limit", "-rl", "-c", "-concurrency", "-severity", "-tags", "-etags", "-exclude-tags", "-template-id", "-include-templates", "-exclude-templates", "-f", "-config", "-resolvers", "-trace-timeout"), true}
	case "ffuf":
		return networkArgSpec{flagSet("-u", "--url"), flagSet("-w", "-wordlist", "-o", "-output", "-H", "-header", "-b", "-cookie", "-x", "-proxy", "-t", "-threads", "-rate", "-timeout", "-recursion-depth", "-d", "-data", "-X", "-request", "-mode", "-enc", "-input-cmd", "-input-num", "-request-proto", "-fc", "-mc", "-fs", "-ms", "-fw"), false}
	case "sqlmap":
		return networkArgSpec{flagSet("-u", "--url"), flagSet("-r", "--request-file", "-p", "--param", "--data", "--cookie", "--headers", "--proxy", "--level", "--risk", "--threads", "--timeout", "--retries", "--output-dir", "--dbms", "--technique", "--user-agent", "--referer", "--tamper", "--os", "--cookie-del"), true}
	case "gau":
		return networkArgSpec{flagSet("--domain"), flagSet("--providers", "--threads", "--timeout", "--retries", "--blacklist", "--o", "--output", "--fc", "--mc"), true}
	case "waybackurls":
		return networkArgSpec{nil, flagSet("-d"), true}
	case "dalfox":
		return networkArgSpec{flagSet("-u", "--url", "--target"), flagSet("-o", "--output", "-f", "--format", "--proxy", "-p", "--param", "--workers", "--rate-limit", "-b", "--blind", "--custom-payload", "--config", "-H", "--header", "--cookie", "--user-agent", "--method", "--data", "--target-file"), true}
	case "arjun":
		return networkArgSpec{flagSet("-u", "--url"), flagSet("-o", "-oJ", "-oT", "-oB", "-d", "-t", "-w", "-m", "-c", "-H", "--headers", "--proxy", "--timeout", "-T"), true}
	case "gobuster":
		return networkArgSpec{flagSet("-u", "--url", "-d", "--domain"), flagSet("-w", "--wordlist", "-o", "--output", "-t", "--threads", "-x", "--extensions", "-H", "--header", "-c", "--cookie", "-p", "--proxy", "-r", "--resolver", "--timeout", "-l", "--limit", "-s", "--delay", "--exclude-length", "-b", "--exclude"), false}
	case "feroxbuster":
		return networkArgSpec{flagSet("-u", "--url"), flagSet("-w", "--wordlist", "-o", "--output", "-t", "--threads", "-d", "--depth", "-x", "--extensions", "-H", "--headers", "-b", "--cookies", "-p", "--proxy", "-s", "--status-codes", "-C", "--filter-status", "--rate-limit", "--timeout", "--resumes", "--scan-limit", "--parallel"), true}
	case "kerbrute":
		return networkArgSpec{flagSet("--dc", "-d", "--domain"), flagSet("--dc", "-d", "--domain", "--output", "-o", "--threads", "-t", "--delay", "--hash-file", "--user-file", "--passwords"), false}
	case "chisel":
		return networkArgSpec{flagSet("--proxy"), flagSet("--auth", "--header", "--proxy", "--socks5", "--keepalive", "--max-retry-count", "--max-retry-interval", "--tls-ca-cert", "--tls-ca-cert-fingerprint", "--tls-client-cert", "--tls-client-key", "--tls-domain", "--pidfile", "--port"), true}
	case "ligolo-proxy":
		return networkArgSpec{flagSet("-connect", "--connect"), flagSet("-laddr", "--laddr", "-certfile", "-keyfile", "-config", "-allow-domains"), false}
	case "ligolo-agent":
		return networkArgSpec{flagSet("-connect", "--connect"), flagSet("-connect", "--connect", "-socks-user", "-socks-pass"), false}
	case "nxc", "netexec":
		return networkArgSpec{flagSet("-d", "--domain", "--target", "-t"), flagSet("-u", "--username", "-p", "--password", "-H", "--hashes", "-d", "--domain", "-M", "--module", "--options", "--port", "--timeout", "--threads", "-t", "--jitter", "-o", "--output", "--log", "--dns-server", "--exclude-hosts", "--exclude-shares", "--smb-server-port", "--laps", "--rid-brute-max", "-x", "--exec-method", "--server", "--share", "--put-file", "--get-file", "--dir", "--base-name", "--pattern", "--regex", "--content", "--filter", "--max-size", "--min-size", "--depth", "--vhost", "--subdomain", "--ps-version", "--codec", "--exec-timeout"), true}
	case "evil-winrm":
		return networkArgSpec{flagSet("-i", "--ip", "-r", "--realm"), flagSet("-u", "-p", "-H", "-s", "-e", "-c", "-k", "-P", "-l", "-a", "--uri", "--port", "-n"), true}
	case "smbclient":
		return networkArgSpec{flagSet("-L", "--list", "-I"), flagSet("-U", "--user", "-W", "--workgroup", "-d", "-m", "-b", "-T", "-D", "-c", "-A", "-s", "-O", "-E", "-R", "-M", "-p", "--port", "-n"), true}
	case "smbmap":
		return networkArgSpec{flagSet("-H", "--host", "-d", "--domain"), flagSet("-u", "--username", "-p", "--password", "-P", "--port", "--timeout", "--depth", "--exclude", "--include", "--filter", "--dir", "--read", "--upload", "--download", "--delete", "--pattern", "--regex", "--content", "--exclude-share", "--exclude-files", "--host-file"), false}
	case "rpcclient":
		return networkArgSpec{flagSet("-I"), flagSet("-U", "--user", "-W", "--workgroup", "-d", "-p", "-c", "-s", "-A", "-I"), true}
	case "ldapsearch", "ldapwhoami", "ldapmodify", "ldapdelete", "ldapadd", "ldapcompare", "ldapmodrdn", "ldappasswd", "ldapurl":
		return networkArgSpec{flagSet("-H", "-h", "--host"), flagSet("-p", "-D", "-w", "-W", "-y", "-Y", "-b", "-s", "-S", "-f", "-l", "-o", "-P", "-e", "-z", "-M", "-X", "-E", "-n", "-U"), false}
	case "hydra":
		return networkArgSpec{nil, flagSet("-s", "-l", "-L", "-p", "-P", "-C", "-M", "-m", "-e", "-o", "-t", "-T", "-w", "-W", "-g", "-x", "-y", "-c", "-K", "-k"), true}
	case "enum4linux-ng":
		return networkArgSpec{flagSet("-H", "--host", "-d", "--domain"), flagSet("-u", "-p", "-d", "--domain", "-o", "-w"), true}
	case "bloodhound-python":
		return networkArgSpec{flagSet("--dc", "-dc", "--ns", "-d", "--domain"), flagSet("-u", "--username", "-p", "--password", "-d", "--domain", "-c", "--collectionmethod", "--hashes"), false}
	case "certipy":
		return networkArgSpec{flagSet("-target", "--target", "-dc-ip", "--dc-ip", "-ns", "--ns", "-d", "--domain"), flagSet("-u", "--username", "-p", "--password", "-hashes", "-ss", "-old", "-new", "-template", "-ca", "-file", "-out", "-timeout", "-scheme", "-port"), false}
	}
	if impacketScriptRe.MatchString(bin) {
		return networkArgSpec{flagSet("-dc-ip", "--dc-ip", "-target", "--target"), flagSet("-u", "--user", "-username", "-p", "--password", "-hashes", "-aesKey", "-dc-host", "-domain", "-d", "-outputfile", "-command", "-service", "-method", "-share", "-path", "-file", "-codec", "-exec-method", "-port", "-timeout", "-protocol"), true}
	}
	return networkArgSpec{nil, nil, true}
}

func collectNetworkArgTargets(args []string, spec networkArgSpec) []string {
	var dests []string
	add := func(v string) {
		v = trimShellToken(v)
		if v == "" || strings.HasPrefix(v, "$") || strings.Contains(v, "$(") || strings.Contains(v, "`") {
			return
		}
		dests = append(dests, v)
	}
	for i := 0; i < len(args); i++ {
		tok := trimShellToken(args[i])
		if tok == "" {
			continue
		}
		if tok == "--" {
			if spec.positional {
				for j := i + 1; j < len(args); j++ {
					add(args[j])
				}
			}
			break
		}
		if strings.HasPrefix(tok, "-") {
			name, val, hasEq := strings.Cut(tok, "=")
			if strings.HasPrefix(name, "--") {
				name = strings.ToLower(name)
			}
			if spec.targetFlags[name] {
				if hasEq {
					add(val)
				} else if i+1 < len(args) {
					i++
					add(args[i])
				}
				continue
			}
			if spec.valueFlags[name] {
				if !hasEq && i+1 < len(args) {
					i++
				}
				continue
			}
			continue
		}
		if spec.positional {
			add(tok)
		}
	}
	return dests
}

func socatTargets(args []string) []string {
	var dests []string
	for _, raw := range args {
		tok := trimShellToken(raw)
		if tok == "" || !strings.Contains(tok, ":") {
			continue
		}
		up := strings.ToUpper(tok)
		for _, prefix := range []string{"TCP6:", "TCP4:", "TCP:", "UDP6:", "UDP4:", "UDP:", "OPENSSL:", "SSL:", "SOCKS4A:", "SOCKS4:", "SOCKS5:", "PROXY:", "HTTP:", "HTTPS:"} {
			if strings.HasPrefix(up, prefix) {
				rest := tok[len(prefix):]
				if i := strings.IndexByte(rest, ','); i >= 0 {
					rest = rest[:i]
				}
				dests = append(dests, rest)
				break
			}
		}
	}
	return dests
}

func parseExtendedNetworkTargets(bin string, args []string, method string) []Target {
	var dests []string
	if bin == "socat" {
		dests = socatTargets(args)
	} else {
		dests = collectNetworkArgTargets(args, networkArgSpecFor(bin))
	}
	var out []Target
	for _, raw := range dests {
		for _, part := range strings.Split(raw, ",") {
			part = trimShellToken(part)
			if part == "" {
				continue
			}
			if t, ok := targetFromAnyString(part, method); ok {
				out = append(out, t)
			}
		}
	}
	return out
}

func targetFromAnyString(s, defaultMethod string) (Target, bool) {
	s = strings.TrimSpace(strings.Trim(s, `"'(),`))
	if s == "" || strings.ContainsAny(s, "\r\n\t") {
		return Target{}, false
	}
	if _, _, err := net.ParseCIDR(s); err == nil {
		return Target{}, false
	}
	if strings.HasPrefix(strings.ToLower(s), "http://") || strings.HasPrefix(strings.ToLower(s), "https://") {
		return targetFromString(s, defaultMethod)
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" {
			return Target{}, false
		}
		host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		if net.ParseIP(host) == nil && !looksLikeHost(host) {
			return Target{}, false
		}
		return Target{Host: host, Port: u.Port(), Path: u.Path, Method: defaultMethod, Raw: s}, true
	}
	if at := strings.LastIndex(s, "@"); at >= 0 && at+1 < len(s) {
		if t, ok := targetFromAnyString(s[at+1:], defaultMethod); ok {
			return t, true
		}
	}
	s = strings.TrimPrefix(s, "//")
	if t, ok := targetFromString(s, defaultMethod); ok {
		return t, true
	}
	return Target{}, false
}

func parseShellTextSegments(text, method string, depth int) ([]Target, bool, error) {
	var all []Target
	hasNet := false
	for _, seg := range splitShellSegments(text) {
		segTargets, segNet, err := parseShellSegmentDepth(seg, method, depth)
		if err != nil {
			return nil, true, err
		}
		if segNet && len(segTargets) == 0 {
			return nil, true, errors.New("egress: network-capable shell command without a determinable target is blocked")
		}
		all = append(all, segTargets...)
		hasNet = hasNet || segNet
	}
	return all, hasNet, nil
}

func parseShellSegment(seg string, fallbackMethod string) ([]Target, bool, error) {
	return parseShellSegmentDepth(seg, fallbackMethod, 0)
}

func parseShellSegmentDepth(seg string, fallbackMethod string, depth int) ([]Target, bool, error) {
	if depth > 8 {
		return nil, true, errors.New("egress: nested shell expansion limit exceeded")
	}
	seg = strings.TrimSpace(seg)
	if seg == "" {
		return nil, false, nil
	}
	tokens := strings.Fields(strings.NewReplacer(";", " ", "&&", " ", "||", " ", "|", " ").Replace(seg))
	method := strings.ToUpper(fallbackMethod)
	if method == "" {
		method = "GET"
	}
	if found, inner, ok := envSplitInvocation(seg); found {
		if !ok || strings.TrimSpace(inner) == "" {
			return nil, true, errors.New("egress: ambiguous or empty env -S/--split-string expansion is blocked")
		}
		tgs, hn, err := parseShellTextSegments(inner, method, depth+1)
		if err != nil {
			return nil, true, err
		}
		if hn && len(tgs) == 0 {
			return nil, true, errors.New("egress: network-capable shell command without a determinable target is blocked")
		}
		return tgs, hn, nil
	}
	if inner, ok := findExecCommand(tokens); ok {
		tgs, hn, err := parseShellTextSegments(inner, method, depth+1)
		if err != nil {
			return nil, true, err
		}
		if hn || len(tgs) > 0 {
			return tgs, true, nil
		}
	}
	methodExplicit := false
	bin, startIdx := findShellNetworkCommand(tokens)
	if startIdx < 0 {
		return nil, scriptNetworkRe.MatchString(seg), nil
	}
	if isInterpreterBase(bin) {
		args := tokens[startIdx+1:]
		if interpreterInlineFlag(args) || scriptNetworkRe.MatchString(seg) || toolMentionRe.MatchString(seg) {
			return nil, true, nil
		}
		return nil, false, nil
	}
	args := tokens[startIdx+1:]
	if bin == "proxychains4" || bin == "proxychains" {
		i := 0
		for i < len(args) {
			x := trimShellToken(args[i])
			if x == "--" {
				i++
				break
			}
			if strings.HasPrefix(x, "-") {
				name, _, hasEq := strings.Cut(x, "=")
				if strings.HasPrefix(name, "--") {
					name = strings.ToLower(name)
				}
				if !hasEq && (name == "-f" || name == "--config") && i+1 < len(args) {
					i += 2
				} else {
					i++
				}
				continue
			}
			break
		}
		if i < len(args) {
			inner, hasNet, err := parseShellSegmentDepth(strings.Join(args[i:], " "), method, depth+1)
			if err != nil {
				return nil, true, err
			}
			if len(inner) > 0 {
				return inner, true, nil
			}
			_ = hasNet
		}
		return nil, true, nil
	}
	if !legacyNetworkBinaryRe.MatchString(bin) {
		return parseExtendedNetworkTargets(bin, args, method), true, nil
	}
	var dests []string
	needVal := map[string]bool{
		"-H": true, "--header": true, "-o": true, "--output": true, "-u": true, "--user": true,
		"-A": true, "--user-agent": true, "-e": true, "--referer": true, "-b": true, "--cookie": true,
		"-c": true, "--cookie-jar": true, "-x": true, "--proxy": true, "--connect-timeout": true,
		"-m": true, "--max-time": true, "--resolve": true, "-T": true, "--upload-file": true,
		"--post-data": true, "--post-file": true, "--cert": true, "--key": true, "--cacert": true,
		"-E": true, "--data-raw": true, "--data-binary": true, "--data-urlencode": true,
		"--retry": true, "-w": true, "--write-out": true, "--form-string": true,
	}
	postFlags := map[string]bool{"-d": true, "--data": true, "--data-raw": true, "--data-binary": true, "--data-urlencode": true, "-F": true, "--form": true, "--form-string": true, "--post-data": true, "--post-file": true}
	for i := 0; i < len(args); i++ {
		tok := strings.Trim(args[i], `"'()`)
		if tok == "" {
			continue
		}
		if tok == "--" {
			for j := i + 1; j < len(args); j++ {
				dests = append(dests, strings.Trim(args[j], `"'()`))
			}
			break
		}
		if strings.HasPrefix(tok, "-") {
			name, val, hasEq := strings.Cut(tok, "=")
			if name == "-X" || name == "--request" || name == "--method" {
				if hasEq {
					method, methodExplicit = strings.ToUpper(val), true
				} else if i+1 < len(args) {
					i++
					method, methodExplicit = strings.ToUpper(strings.Trim(args[i], `"'()`)), true
				}
				continue
			}
			if strings.HasPrefix(name, "-X") && len(name) > 2 && !strings.HasPrefix(name, "--") {
				method, methodExplicit = strings.ToUpper(name[2:]), true
				continue
			}
			if name == "--url" {
				if hasEq {
					dests = append(dests, val)
				} else if i+1 < len(args) {
					i++
					dests = append(dests, strings.Trim(args[i], `"'()`))
				}
				continue
			}
			if postFlags[name] || (strings.HasPrefix(tok, "-d") && len(tok) > 2) || (strings.HasPrefix(tok, "-F") && len(tok) > 2) {
				if !methodExplicit && method == "GET" {
					method = "POST"
				}
				// -d=value, -dvalue or -d value consume payload, not a target.
				if (name == "-d" || name == "-F") && !hasEq && len(tok) == 2 && i+1 < len(args) {
					i++
				}
				continue
			}
			if name == "-I" || name == "--head" {
				if !methodExplicit {
					method = "HEAD"
				}
				continue
			}
			if name == "-T" || name == "--upload-file" {
				if !methodExplicit {
					method = "PUT"
				}
			}
			if needVal[name] && !hasEq {
				if i+1 < len(args) {
					i++
				}
				continue
			}
			continue
		}
		dests = append(dests, tok)
	}
	var targets []Target
	for _, cand := range dests {
		if cand == "" || strings.HasPrefix(cand, "$") || strings.Contains(cand, "$(") || strings.Contains(cand, "`") {
			continue
		}
		if at := strings.LastIndex(cand, "@"); at >= 0 && (bin == "ssh" || bin == "scp" || bin == "sftp") {
			cand = cand[at+1:]
		}
		if t, ok := targetFromString(cand, method); ok {
			targets = append(targets, t)
		}
	}
	return targets, true, nil
}

func targetFromString(s, defaultMethod string) (Target, bool) {
	s = strings.TrimSpace(strings.Trim(s, `"'()[],`))
	if s == "" {
		return Target{}, false
	}
	// CIDR/range tokens are not silently reduced to their network base IP
	// (that would let a scan widen beyond an in-scope host); fail closed.
	if _, _, err := net.ParseCIDR(s); err == nil {
		return Target{}, false
	}
	if strings.HasPrefix(strings.ToLower(s), "http://") || strings.HasPrefix(strings.ToLower(s), "https://") {
		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" {
			return Target{}, false
		}
		return Target{URL: u, Host: strings.ToLower(u.Hostname()), Port: u.Port(), Method: defaultMethod, Path: u.Path, Raw: s}, true
	}
	host, port, path := splitHostToken(s)
	if host == "" || !looksLikeHost(host) {
		return Target{}, false
	}
	return Target{Host: strings.ToLower(host), Port: port, Path: path, Method: defaultMethod, Raw: s}, true
}

func splitHostToken(tok string) (host, port, path string) {
	if i := strings.Index(tok, "/"); i >= 0 {
		path = tok[i:]
		tok = tok[:i]
	}
	if h, p, err := net.SplitHostPort(tok); err == nil {
		return strings.Trim(h, "[]"), p, path
	}
	return strings.Trim(tok, "[]"), "", path
}

func looksLikeHost(tok string) bool {
	if tok == "" || strings.ContainsAny(tok, `$={}\`) {
		return false
	}
	if ip := net.ParseIP(strings.Trim(tok, "[]")); ip != nil {
		return true
	}
	h := tok
	if i := strings.Index(h, "/"); i >= 0 {
		h = h[:i]
	}
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	if strings.EqualFold(h, "localhost") {
		return true
	}
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	if !hostRe.MatchString(h) {
		return false
	}
	parts := strings.Split(h, ".")
	last := parts[len(parts)-1]
	if fileExtensions[last] || len(last) < 2 {
		return false
	}
	return true
}

func dedupeTargets(in []Target) []Target {
	order := make([]string, 0, len(in))
	byKey := map[string]Target{}
	for _, t := range in {
		if t.Host == "" {
			continue
		}
		t.Host = strings.ToLower(t.Host)
		if t.Method == "" {
			t.Method = "GET"
		}
		t.Method = strings.ToUpper(t.Method)
		k := t.Host + "|" + t.Port + "|" + t.Path
		if old, ok := byKey[k]; ok {
			// Prefer an explicit non-GET method when duplicate targets arise from
			// URL regex + shell option parsing.
			if old.Method == "GET" && t.Method != "GET" {
				byKey[k] = t
			}
			continue
		}
		order = append(order, k)
		byKey[k] = t
	}
	out := make([]Target, 0, len(order))
	for _, k := range order {
		out = append(out, byKey[k])
	}
	return out
}
