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
	hits     map[string][]time.Time
	inflight map[string]int
}

func NewEngine() *Engine { return &Engine{state: map[int64]*taskState{}} }

func BuildPolicy(data *db.EgressPolicyData, resolver Resolver) *Policy {
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	p := &Policy{Exclusions: data.Policy.Exclusions, AllowedMethods: data.Policy.AllowedMethods,
		Window: data.Policy.Window, RateLimits: data.Policy.RateLimits, Resolver: resolver}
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
		st = &taskState{hits: map[string][]time.Time{}, inflight: map[string]int{}}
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
	if method == "" {
		method = t.Method
	}
	if method == "" {
		method = "GET"
	}
	method = strings.ToUpper(method)
	if t.Host == "" {
		return Decision{Reason: "egress: target has no host"}
	}
	if err := checkWindow(p.Window, now); err != nil {
		return Decision{Reason: err.Error()}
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
			return Decision{Reason: fmt.Sprintf("egress: method %s is not allowed by policy", method)}
		}
	}
	host := strings.ToLower(strings.TrimSuffix(t.Host, "."))
	ips, err := resolveHost(ctx, p.Resolver, host)
	if err != nil {
		return Decision{Reason: "egress: " + err.Error()}
	}
	for _, ex := range p.Exclusions {
		if exclusionMatches(ex, host, t.Path, t.Raw, ips) {
			return Decision{Reason: fmt.Sprintf("egress: target %s matches policy exclusion (%s)", host, ex.Type)}
		}
	}
	domainAllowed := false
	for _, d := range p.Scope.Domains {
		if host == d || strings.HasSuffix(host, "."+d) {
			domainAllowed = true
			break
		}
	}
	allIPsInScope := len(ips) > 0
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
	if len(ips) == 0 {
		return Decision{Reason: "egress: DNS resolution returned no addresses"}
	}

	// Rate limits / concurrency.
	e.mu.Lock()
	defer e.mu.Unlock()
	st := e.getState(taskID)
	var releases []func()
	allowed := true
	var reason string
	for _, rule := range p.RateLimits {
		if !rateRuleMatches(rule, host, t.Path) {
			continue
		}
		key := rateRuleKey(rule)
		if rule.RequestsPerSecond != nil && *rule.RequestsPerSecond > 0 {
			limit := int(*rule.RequestsPerSecond)
			if float64(int(*rule.RequestsPerSecond)) < *rule.RequestsPerSecond && limit == 0 {
				limit = 1
			}
			cutoff := now.Add(-time.Second)
			kept := st.hits[key][:0]
			for _, ts := range st.hits[key] {
				if ts.After(cutoff) {
					kept = append(kept, ts)
				}
			}
			st.hits[key] = kept
			if len(kept) >= limit {
				allowed, reason = false, fmt.Sprintf("egress: rate limit exceeded (%d req/s) for %s", limit, host)
				break
			}
		}
		if rule.RequestsPerMinute != nil && *rule.RequestsPerMinute > 0 {
			limit := int(*rule.RequestsPerMinute)
			if float64(int(*rule.RequestsPerMinute)) < *rule.RequestsPerMinute && limit == 0 {
				limit = 1
			}
			cutoff := now.Add(-time.Minute)
			kept := st.hits[key+":m"][:0]
			for _, ts := range st.hits[key+":m"] {
				if ts.After(cutoff) {
					kept = append(kept, ts)
				}
			}
			st.hits[key+":m"] = kept
			if len(kept) >= limit {
				allowed, reason = false, fmt.Sprintf("egress: rate limit exceeded (%d req/min) for %s", limit, host)
				break
			}
		}
		if rule.MaxConcurrent != nil && *rule.MaxConcurrent > 0 {
			if st.inflight[key] >= *rule.MaxConcurrent {
				allowed, reason = false, fmt.Sprintf("egress: concurrency limit exceeded (%d) for %s", *rule.MaxConcurrent, host)
				break
			}
		}
	}
	if !allowed {
		return Decision{Reason: reason}
	}
	for _, rule := range p.RateLimits {
		if !rateRuleMatches(rule, host, t.Path) {
			continue
		}
		key := rateRuleKey(rule)
		if (rule.RequestsPerSecond != nil && *rule.RequestsPerSecond > 0) ||
			(rule.RequestsPerMinute != nil && *rule.RequestsPerMinute > 0) {
			st.hits[key] = append(st.hits[key], now)
			st.hits[key+":m"] = append(st.hits[key+":m"], now)
		}
		if rule.MaxConcurrent != nil && *rule.MaxConcurrent > 0 {
			st.inflight[key]++
			var once sync.Once
			keyCopy := key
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

func rateRuleKey(rule db.RateLimitRule) string {
	return fmt.Sprintf("%s|%s|%v|%v|%v", rule.Target, rule.TargetValue, ptrFloat(rule.RequestsPerSecond), ptrFloat(rule.RequestsPerMinute), ptrInt(rule.MaxConcurrent))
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
	if ip.To4() != nil && ip.Equal(net.ParseIP("100.100.100.200")) {
		return true
	}
	return false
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
		if strings.EqualFold(lu.Hostname(), host) {
			if lu.Path == "" || lu.Path == "/" || strings.HasPrefix(path, strings.TrimSuffix(lu.Path, "/")) {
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

func checkWindow(w db.PolicyWindow, now time.Time) error {
	if w.StartAt != "" {
		t, err := time.Parse(time.RFC3339, w.StartAt)
		if err == nil && now.Before(t) {
			return errors.New("egress: outside authorized window (start_at)")
		}
	}
	if w.EndAt != "" {
		t, err := time.Parse(time.RFC3339, w.EndAt)
		if err == nil && now.After(t) {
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
	if w.DailyStart != "" && w.DailyEnd != "" {
		startMin, ok1 := parseHHMM(w.DailyStart)
		endMin, ok2 := parseHHMM(w.DailyEnd)
		if ok1 && ok2 {
			cur := locNow.Hour()*60 + locNow.Minute()
			if startMin <= endMin {
				if cur < startMin || cur > endMin {
					return errors.New("egress: outside authorized window (daily)")
				}
			} else if cur < startMin && cur > endMin {
				return errors.New("egress: outside authorized window (daily overnight)")
			}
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

var networkBinaries = regexp.MustCompile(`(^|[\s;&|])(curl|wget|nc|ncat|netcat|socat|ssh|scp|sftp|telnet|ping|nmap|masscan|dig|nslookup|host|openssl)(\s|$)`)
var scriptNetworkRe = regexp.MustCompile(`(?i)(python3?|node|perl|ruby|php).*(socket|http\.client|urllib|requests|httpx|aiohttp|fetch\s*\(|https?://)`)
var proxyBypassRe = regexp.MustCompile(`(?i)(--noproxy|no_proxy\s*=|unset\s+[^\n]*(http_proxy|https_proxy|all_proxy)|env\s+-u\s+[^\n]*(http_proxy|https_proxy|all_proxy)|curl\s+[^\n]*\s-x\s*["']{0,1}\s*["']{0,1}(\s|$))`)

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
	var stringsToScan []string
	seenStrings := map[string]bool{}
	var walk func(v any, key string)
	walk = func(v any, key string) {
		switch x := v.(type) {
		case map[string]any:
			for k, val := range x {
				walk(val, strings.ToLower(k))
			}
		case []any:
			for _, val := range x {
				walk(val, key)
			}
		case string:
			if x == "" || seenStrings[x] {
				return
			}
			seenStrings[x] = true
			stringsToScan = append(stringsToScan, x)
			if key == "url" || key == "uri" || key == "endpoint" || key == "target" || key == "target_url" {
				if t, ok := targetFromString(x, "GET"); ok {
					targets = append(targets, t)
				}
			} else if key == "host" || key == "hostname" || key == "domain" {
				targets = append(targets, Target{Host: strings.ToLower(strings.TrimSuffix(x, ".")), Method: "GET", Raw: x})
			}
		}
	}
	walk(raw, "")
	allText := strings.Join(stringsToScan, "\n")
	shellTool := toolName == "Bash" || toolName == "shell_open" || toolName == "shell_send" || toolName == "bash" || toolName == "shell"
	// Non-shell tools: scan any string value for URLs (method defaults GET; JSON
	// method fields are not modeled beyond explicit url/endpoint extraction).
	if !shellTool {
		for _, m := range urlRe.FindAllString(allText, -1) {
			if t, ok := targetFromString(m, "GET"); ok {
				targets = append(targets, t)
			}
		}
	}
	if shellTool {
		if proxyBypassRe.MatchString(allText) {
			return nil, errors.New("egress: proxy bypass attempt is not allowed in bounty mode")
		}
		targets = append(targets, shellTargets(allText)...)
		if isNetworkCapableShell(allText) && len(targets) == 0 {
			return nil, errors.New("egress: network-capable shell command without a determinable target is blocked in bounty mode")
		}
	}
	if toolName == "WebFetch" || toolName == "web_fetch" {
		if len(targets) == 0 {
			return nil, errors.New("egress: WebFetch requires a URL target")
		}
	}
	return dedupeTargets(targets), nil
}

func isNetworkCapableShell(cmd string) bool {
	if networkBinaries.MatchString(cmd) {
		return true
	}
	return scriptNetworkRe.MatchString(cmd)
}

func shellTargets(cmd string) []Target {
	// Tokenize enough for common curl/wget/nc/ssh/nmap patterns; robust quoting is
	// out of scope here because undeterminable commands fail closed.
	tokens := strings.Fields(strings.NewReplacer(";", " ; ", "&&", " && ", "||", " || ", "|", " | ", "\n", " ").Replace(cmd))
	var out []Target
	curMethod := "GET"
	nextMethod := false
	collectNext := false
	for _, tok := range tokens {
		tok = strings.Trim(tok, `"'()`)
		if tok == "" {
			continue
		}
		if nextMethod {
			curMethod = strings.ToUpper(tok)
			nextMethod = false
			continue
		}
		if tok == "-X" || tok == "--request" || tok == "--method" {
			nextMethod = true
			continue
		}
		if strings.HasPrefix(tok, "-X") && len(tok) > 2 {
			curMethod = strings.ToUpper(strings.TrimPrefix(tok, "-X"))
			continue
		}
		if tok == "--" {
			collectNext = true
			continue
		}
		if strings.HasPrefix(tok, "-") {
			continue
		}
		if t, ok := targetFromString(tok, curMethod); ok {
			out = append(out, t)
			collectNext = false
			continue
		}
		// Bare hostname/IP tokens following a network binary or -- .
		if collectNext || looksLikeHost(tok) {
			host, port, path := splitHostToken(tok)
			if host != "" {
				out = append(out, Target{Host: host, Port: port, Path: path, Method: curMethod, Raw: tok})
			}
		}
	}
	return out
}

func targetFromString(s, defaultMethod string) (Target, bool) {
	s = strings.TrimSpace(strings.Trim(s, `"'()[],`))
	if s == "" {
		return Target{}, false
	}
	if strings.HasPrefix(strings.ToLower(s), "http://") || strings.HasPrefix(strings.ToLower(s), "https://") {
		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" {
			return Target{}, false
		}
		return Target{URL: u, Host: strings.ToLower(u.Hostname()), Port: u.Port(), Method: defaultMethod, Path: u.Path, Raw: s}, true
	}
	// bare host[:port][/path]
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
	if strings.EqualFold(tok, "localhost") {
		return true
	}
	h := tok
	if i := strings.Index(h, "/"); i >= 0 {
		h = h[:i]
	}
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	// Require a dot and a plausible TLD-ish last label, avoiding filenames.
	parts := strings.Split(h, ".")
	if len(parts) < 2 {
		return false
	}
	last := parts[len(parts)-1]
	if last == "" || strings.ContainsAny(last, "_-") {
		return false
	}
	return true
}

func dedupeTargets(in []Target) []Target {
	seen := map[string]bool{}
	out := in[:0]
	for _, t := range in {
		k := strings.ToLower(t.Host) + "|" + t.Port + "|" + t.Method + "|" + t.Path
		if t.Host == "" || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, t)
	}
	return out
}
