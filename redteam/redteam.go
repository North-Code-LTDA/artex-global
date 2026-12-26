// Package redteam contains pure P7 domain validation, ATT&CK catalog/mapping,
// no-touch matching, budget/usage accounting and report rendering.
package redteam

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

var (
	Phases          = []string{"recon", "initial_access", "pivot", "objective"}
	Statuses        = []string{"active", "paused", "completed", "stopped"}
	TechStatuses    = []string{"planned", "executed", "detected", "failed", "rolled_back"}
	GraphKinds      = []string{"credential", "pivot", "loot", "target", "identity"}
	CleanupStatuses = []string{"pending", "done", "verified"}
	Tactics         = []string{
		"reconnaissance", "resource_development", "initial_access", "execution",
		"persistence", "privilege_escalation", "defense_evasion", "credential_access",
		"discovery", "lateral_movement", "collection", "command_and_control",
		"exfiltration", "impact",
	}
)

var (
	reTechnique = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)
	reDeconf    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,99}$`)
	reSecretRef = regexp.MustCompile(`^(vault|secret|ref|credential|cred|kms|keychain)://[A-Za-z0-9][A-Za-z0-9._/#-]{0,180}$`)
	// secretFreeTextRe rejects credentials in free-form redteam text (notes,
	// labels, targets, cleanup, objectives/RoE/OPSEC). It extends the existing
	// attribute check with userinfo@host, opaque-scheme user:pass and common tokens.
	secretFreeTextRe = regexp.MustCompile(`(?i)(eyJ[A-Za-z0-9_-]{8,}\.|-----BEGIN [A-Z ]*PRIVATE KEY-----|\b(password|passwd|passcode|secret|token|api[_-]?key|apikey|authorization|cookie|session|bearer)\s*["']?\s*[:=](?:[^/]|$)|\bBearer\s+[A-Za-z0-9._~+/-]{8,}|\b(ghp_|gho_|github_pat_|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{16,}|xox[baprs]-)|\b[a-z][a-z0-9+.-]*://[^/\s@]*:[^/\s@]*@|\b(?:vault|secret|ref|credential|cred|kms|keychain)://[^/\s]*:[^/\s]*|\b[A-Za-z0-9._%+-]+:[^\s@/]{3,}@[A-Za-z0-9.-]+)`)
	// secretAssignRe redacts the whole value of key=value / key: value pairs.
	secretAssignRe = regexp.MustCompile(`(?i)\b(password|passwd|passcode|secret|token|api[_-]?key|apikey|authorization|cookie|session|bearer)\s*["']?\s*[:=](?:[^/]|$)\s*[^\s,;\"']+`)
)

type CatalogEntry struct {
	TechniqueID string `json:"technique_id"`
	Name        string `json:"name"`
	Tactic      string `json:"tactic"`
	Phase       string `json:"phase"`
	Description string `json:"description"`
}

var Catalog = []CatalogEntry{
	{"T1595", "Active Scanning", "reconnaissance", "recon", "Authorized active scanning of in-scope assets."},
	{"T1592", "Gather Victim Host Information", "reconnaissance", "recon", "Fingerprint hosts/software."},
	{"T1589", "Gather Victim Identity Information", "reconnaissance", "recon", "Collect identity/account information."},
	{"T1190", "Exploit Public-Facing Application", "initial_access", "initial_access", "Exploit an authorized exposed service."},
	{"T1078", "Valid Accounts", "initial_access", "initial_access", "Use authorized test credentials."},
	{"T1110", "Brute Force", "credential_access", "initial_access", "Authorized credential testing within guard/rate limits."},
	{"T1566", "Phishing", "initial_access", "initial_access", "Authorized phishing simulation only."},
	{"T1059", "Command and Scripting Interpreter", "execution", "initial_access", "Execute commands/scripts on a controlled host."},
	{"T1068", "Exploitation for Privilege Escalation", "privilege_escalation", "initial_access", "Escalate privileges on a controlled host."},
	{"T1021", "Remote Services", "lateral_movement", "pivot", "Move laterally via authorized remote services."},
	{"T1550", "Use Alternate Authentication Material", "lateral_movement", "pivot", "Pivot with captured authorized material."},
	{"T1005", "Data from Local System", "collection", "objective", "Collect authorized proof/loot from a controlled host."},
	{"T1560", "Archive Collected Data", "collection", "objective", "Archive proof/loot for the report."},
	{"T1041", "Exfiltration Over C2 Channel", "exfiltration", "objective", "Exfiltrate proof only over an authorized channel."},
	{"T1486", "Data Encrypted for Impact", "impact", "objective", "Destructive simulation only on an isolated authorized range."},
}

var tacticPhase = map[string]string{
	"reconnaissance": "recon", "resource_development": "recon",
	"initial_access": "initial_access", "execution": "initial_access",
	"persistence": "initial_access", "privilege_escalation": "initial_access",
	"credential_access": "initial_access", "discovery": "initial_access",
	"defense_evasion":  "initial_access",
	"lateral_movement": "pivot", "command_and_control": "pivot",
	"collection": "objective", "exfiltration": "objective", "impact": "objective",
}

func ValidTactic(t string) bool {
	_, ok := tacticPhase[strings.ToLower(strings.TrimSpace(t))]
	return ok
}

// TacticPhaseMap returns a copy of the complete tactic -> default phase map.
func TacticPhaseMap() map[string]string {
	out := make(map[string]string, len(tacticPhase))
	for k, v := range tacticPhase {
		out[k] = v
	}
	return out
}

func PhaseIndex(p string) int {
	for i, v := range Phases {
		if v == p {
			return i
		}
	}
	return -1
}

func ValidPhase(p string) bool { return PhaseIndex(p) >= 0 }

func ValidStatus(s string) bool { return contains(Statuses, s) }

func ValidatePhaseTransition(from, to string) error {
	if !ValidPhase(from) || !ValidPhase(to) {
		return errors.New("invalid redteam phase")
	}
	if PhaseIndex(to) < PhaseIndex(from) {
		return fmt.Errorf("phase cannot move backwards from %s to %s", from, to)
	}
	return nil
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func cleanText(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r == 0 || r == '\r' || r == '\n' || (r < 0x20 && r != '\t') || r == 0x7f {
			return false
		}
	}
	return true
}

func ValidatePlan(p *db.RedTeamPlan) error {
	if p == nil {
		return errors.New("plan is required")
	}
	if !ValidPhase(p.Phase) {
		return errors.New("invalid redteam phase")
	}
	if !ValidStatus(p.Status) {
		return errors.New("invalid redteam status")
	}
	if len(p.Objectives) > 50 {
		return errors.New("too many objectives")
	}
	seen := map[string]bool{}
	for i, o := range p.Objectives {
		o = strings.TrimSpace(o)
		if o == "" || utf8.RuneCountInString(o) > 500 || !cleanText(o) {
			return errors.New("invalid objective")
		}
		if err := rejectSecret("objective", o); err != nil {
			return err
		}
		if seen[o] {
			return errors.New("duplicate objective")
		}
		seen[o] = true
		p.Objectives[i] = o
	}
	if p.RoE.NoTouch == nil {
		p.RoE.NoTouch = []string{}
	}
	if len(p.RoE.NoTouch) > 100 {
		return errors.New("too many no_touch entries")
	}
	for i, n := range p.RoE.NoTouch {
		n = strings.TrimSpace(n)
		if _, _, _, _, err := normalizeNoTouchRule(n); err != nil {
			return errors.New("invalid no_touch entry")
		}
		p.RoE.NoTouch[i] = n
	}
	if p.RoE.Notes != "" && (utf8.RuneCountInString(p.RoE.Notes) > 2000 || !cleanText(p.RoE.Notes)) {
		return errors.New("invalid roe notes")
	}
	if err := rejectSecret("roe.notes", p.RoE.Notes); err != nil {
		return err
	}
	var start, end time.Time
	var err error
	if p.RoE.WindowStart != "" {
		start, err = time.Parse(time.RFC3339, strings.TrimSpace(p.RoE.WindowStart))
		if err != nil {
			return errors.New("roe.window_start must be RFC3339")
		}
	}
	if p.RoE.WindowEnd != "" {
		end, err = time.Parse(time.RFC3339, strings.TrimSpace(p.RoE.WindowEnd))
		if err != nil {
			return errors.New("roe.window_end must be RFC3339")
		}
	}
	if !start.IsZero() && !end.IsZero() && !end.After(start) {
		return errors.New("roe.window_end must be after window_start")
	}
	if tz := strings.TrimSpace(p.RoE.Timezone); tz != "" {
		if tz == "Local" {
			return errors.New("roe.timezone must be an IANA timezone")
		}
		if _, err := time.LoadLocation(tz); err != nil {
			return errors.New("roe.timezone must be a valid IANA timezone")
		}
		p.RoE.Timezone = tz
	}
	switch strings.ToLower(strings.TrimSpace(p.OpSec.Level)) {
	case "low", "medium", "high":
	default:
		return errors.New("opsec.level must be low, medium or high")
	}
	if p.OpSec.Notes != "" && (utf8.RuneCountInString(p.OpSec.Notes) > 2000 || !cleanText(p.OpSec.Notes)) {
		return errors.New("invalid opsec notes")
	}
	if err := rejectSecret("opsec.notes", p.OpSec.Notes); err != nil {
		return err
	}
	for name, v := range map[string]int{"max_actions": p.Budget.MaxActions, "max_techniques": p.Budget.MaxTechniques, "max_findings": p.Budget.MaxFindings} {
		if v < 0 || v > 100000 {
			return fmt.Errorf("budget.%s must be between 0 and 100000", name)
		}
	}
	if p.Deconfliction != "" {
		p.Deconfliction = strings.TrimSpace(p.Deconfliction)
		if !reDeconf.MatchString(p.Deconfliction) {
			return errors.New("deconfliction must match [A-Za-z0-9._:/-]{1,100}")
		}
		if err := rejectSecret("deconfliction", p.Deconfliction); err != nil {
			return err
		}
	}
	return nil
}

func LookupTechnique(id string) (CatalogEntry, bool) {
	id = strings.ToUpper(strings.TrimSpace(id))
	for _, e := range Catalog {
		if e.TechniqueID == id {
			return e, true
		}
	}
	return CatalogEntry{}, false
}

// NormalizeTechnique validates an ATT&CK technique id/tactic/phase. Known ids
// resolve their tactic/phase defaults from the catalog; unknown but well-formed
// ids require an explicit valid tactic.
func NormalizeTechnique(id, tactic, phase, status, target, notes string, noTouch []string) (string, string, string, string, string, string, error) {
	id = strings.ToUpper(strings.TrimSpace(id))
	if !reTechnique.MatchString(id) {
		return "", "", "", "", "", "", errors.New("technique_id must match T1234 or T1234.567")
	}
	tactic = strings.ToLower(strings.TrimSpace(tactic))
	phase = strings.ToLower(strings.TrimSpace(phase))
	status = strings.ToLower(strings.TrimSpace(status))
	if status == "" {
		status = "planned"
	}
	if !contains(TechStatuses, status) {
		return "", "", "", "", "", "", errors.New("invalid technique status")
	}
	if entry, ok := LookupTechnique(id); ok {
		if tactic == "" {
			tactic = entry.Tactic
		}
		if phase == "" {
			phase = entry.Phase
		}
	}
	if tactic == "" || !ValidTactic(tactic) {
		return "", "", "", "", "", "", errors.New("valid tactic is required")
	}
	if phase == "" {
		phase = tacticPhase[tactic]
	}
	if !ValidPhase(phase) {
		return "", "", "", "", "", "", errors.New("invalid technique phase")
	}
	if phase != tacticPhase[tactic] {
		return "", "", "", "", "", "", fmt.Errorf("phase %s does not match tactic %s", phase, tactic)
	}
	target = strings.TrimSpace(target)
	if target != "" {
		if len(target) > 500 || !cleanText(target) {
			return "", "", "", "", "", "", errors.New("invalid technique target")
		}
		if _, _, _, perr := parseTargetStrict(target); perr != nil {
			return "", "", "", "", "", "", errors.New("invalid technique target")
		}
		if err := rejectSecret("technique target", target); err != nil {
			return "", "", "", "", "", "", err
		}
		if matched, entry := MatchNoTouch(noTouch, target); matched {
			return "", "", "", "", "", "", fmt.Errorf("target matches no-touch rule %q", entry)
		}
	}
	notes = strings.TrimSpace(notes)
	if len(notes) > 2000 || !cleanText(notes) {
		return "", "", "", "", "", "", errors.New("invalid technique notes")
	}
	if err := rejectSecret("technique notes", notes); err != nil {
		return "", "", "", "", "", "", err
	}
	return id, tactic, phase, status, target, notes, nil
}

// parseTargetStrict extracts a hostname or IP from an absolute URL, scheme-
// relative URL, host[:port], IP or CIDR. Ambiguous/malformed forms are rejected
// (fail-closed) instead of being treated as a non-matching host.
func parseTargetStrict(target string) (host string, ip net.IP, cidr *net.IPNet, err error) {
	t := strings.TrimSpace(target)
	if t == "" || len(t) > 500 || !cleanText(t) || strings.ContainsAny(t, " \t") {
		return "", nil, nil, errors.New("invalid target")
	}
	if strings.Contains(t, ":/") && !strings.Contains(t, "://") {
		return "", nil, nil, errors.New("malformed target URL")
	}
	if !strings.Contains(t, "://") && !strings.HasPrefix(t, "//") && !strings.HasPrefix(t, "/") {
		if ipp, netw, cerr := net.ParseCIDR(t); cerr == nil {
			return "", ipp, netw, nil
		}
	}
	if strings.HasPrefix(t, "//") {
		t = "http:" + t
	}
	if strings.Contains(t, "://") {
		u, uerr := url.Parse(t)
		if uerr != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
			return "", nil, nil, errors.New("invalid target URL")
		}
		t = u.Hostname()
	} else if strings.HasPrefix(t, "/") {
		return "", nil, nil, errors.New("relative target path is ambiguous")
	} else if i := strings.IndexAny(t, "/?#"); i >= 0 {
		t = t[:i]
	}
	// Strip optional port; bracketed IPv6.
	if strings.HasPrefix(t, "[") {
		if !strings.HasSuffix(t, "]") {
			h, _, serr := net.SplitHostPort(t)
			if serr != nil {
				return "", nil, nil, errors.New("invalid target host")
			}
			t = h
		} else {
			t = strings.TrimSuffix(strings.TrimPrefix(t, "["), "]")
		}
	} else if strings.Count(t, ":") == 1 {
		if h, _, serr := net.SplitHostPort(t); serr == nil {
			t = h
		} else {
			// host:non-port shape is ambiguous; reject below unless valid IP/CIDR.
			if !strings.Contains(t, "/") && net.ParseIP(t) == nil {
				return "", nil, nil, errors.New("invalid target host/port")
			}
		}
	}
	if strings.Contains(t, "/") {
		if ipp, netw, cerr := net.ParseCIDR(t); cerr == nil {
			return "", ipp, netw, nil
		}
	}
	h := strings.TrimSuffix(strings.ToLower(t), ".")
	if p := net.ParseIP(h); p != nil {
		return h, p, nil, nil
	}
	h = strings.Trim(h, "[]")
	if p := net.ParseIP(h); p != nil {
		return h, p, nil, nil
	}
	if h == "" || strings.ContainsAny(h, " []") {
		return "", nil, nil, errors.New("invalid target host")
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || strings.ContainsAny(label, "_:/\\") {
			return "", nil, nil, errors.New("invalid target host")
		}
		for _, r := range label {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
				continue
			}
			return "", nil, nil, errors.New("invalid target host")
		}
	}
	return h, nil, nil, nil
}

// normalizeNoTouchRule validates a no-touch entry and returns its normalized
// host / IP / CIDR. Malformed rules are rejected when saving the plan.
func normalizeNoTouchRule(raw string) (kind, value string, ip net.IP, cidr *net.IPNet, err error) {
	e := strings.TrimSpace(raw)
	if e == "" || len(e) > 200 || !cleanText(e) || strings.ContainsAny(e, " \t") {
		return "", "", nil, nil, errors.New("invalid no_touch entry")
	}
	if strings.Contains(e, ":/") && !strings.Contains(e, "://") {
		return "", "", nil, nil, errors.New("malformed no_touch URL")
	}
	if strings.Contains(e, "://") || strings.HasPrefix(e, "//") {
		h, hip, _, perr := parseTargetStrict(e)
		if perr != nil {
			return "", "", nil, nil, errors.New("invalid no_touch URL")
		}
		if hip != nil {
			return "ip", h, hip, nil, nil
		}
		return "host", h, nil, nil, nil
	}
	if strings.HasPrefix(e, "*.") {
		h := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(e, "*."), "."))
		if h == "" || strings.ContainsAny(h, "[]/:") {
			return "", "", nil, nil, errors.New("invalid no_touch wildcard")
		}
		if _, _, _, herr := parseTargetStrict(h); herr != nil {
			return "", "", nil, nil, errors.New("invalid no_touch wildcard")
		}
		return "wildcard", h, nil, nil, nil
	}
	// Strip optional brackets/port for IP/host entries.
	candidate := e
	if strings.HasPrefix(candidate, "[") {
		if strings.HasSuffix(candidate, "]") {
			candidate = strings.TrimSuffix(strings.TrimPrefix(candidate, "["), "]")
		} else if h, _, serr := net.SplitHostPort(candidate); serr == nil {
			candidate = h
		} else {
			return "", "", nil, nil, errors.New("invalid no_touch entry")
		}
	} else if strings.Count(candidate, ":") == 1 {
		if h, _, serr := net.SplitHostPort(candidate); serr == nil {
			candidate = h
		}
	}
	if ipp, netw, cerr := net.ParseCIDR(candidate); cerr == nil {
		return "cidr", candidate, ipp, netw, nil
	}
	if p := net.ParseIP(candidate); p != nil {
		return "ip", strings.ToLower(candidate), p, nil, nil
	}
	h := strings.TrimSuffix(strings.ToLower(candidate), ".")
	if h == "" || strings.ContainsAny(h, "[]/:*") {
		return "", "", nil, nil, errors.New("invalid no_touch entry")
	}
	if _, _, _, herr := parseTargetStrict(h); herr != nil {
		return "", "", nil, nil, errors.New("invalid no_touch entry")
	}
	return "host", h, nil, nil, nil
}

// MatchNoTouch reports whether target matches any no-touch rule. Invalid or
// ambiguous targets match fail-closed; malformed rules are ignored (plans are
// validated before storage).
func MatchNoTouch(entries []string, target string) (bool, string) {
	host, ip, tnet, err := parseTargetStrict(target)
	if err != nil {
		return true, "invalid target"
	}
	for _, raw := range entries {
		kind, val, rip, rnet, nerr := normalizeNoTouchRule(raw)
		if nerr != nil {
			continue
		}
		switch kind {
		case "cidr":
			if ip != nil && rnet.Contains(ip) {
				return true, raw
			}
			if tnet != nil && (rnet.Contains(tnet.IP) || tnet.Contains(rnet.IP)) {
				return true, raw
			}
		case "ip":
			if ip != nil && rip != nil && rip.Equal(ip) {
				return true, raw
			}
		case "wildcard":
			if host != "" && ip == nil && (host == val || strings.HasSuffix(host, "."+val)) {
				return true, raw
			}
		case "host":
			if host != "" && (host == val || strings.HasSuffix(host, "."+val)) {
				return true, raw
			}
		}
	}
	return false, ""
}

var (
	sensitiveAttrRe = regexp.MustCompile(`(?i)(password|passwd|passcode|pass|pwd|secret|token|cookie|authorization|auth|api[_-]?key|private[_-]?key|credential|cred|creds|session|bearer|jwt|recovery|pin)`)
	secretValueRe   = regexp.MustCompile(`(?i)(eyJ[A-Za-z0-9_-]{8,}\.|-----BEGIN [A-Z ]*PRIVATE KEY-----|\b(password|passwd|passcode|secret|token|api[_-]?key)\s*["']?\s*[:=](?:[^/]|$)|\bBearer\s+[A-Za-z0-9._~+/-]{8,}|\b(ghp_|gho_|github_pat_|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{16,}|xox[baprs]-))`)
)

// ContainsSecret reports whether free text contains a raw credential/secret
// pattern that must never be persisted or injected into a prompt/transcript.
func ContainsSecret(s string) bool {
	return secretFreeTextRe.MatchString(s) || secretValueRe.MatchString(s)
}

// RedactSecrets replaces detected secret substrings with [REDACTED].
func RedactSecrets(s string) string {
	s = secretAssignRe.ReplaceAllString(s, "[REDACTED]")
	s = secretFreeTextRe.ReplaceAllString(s, "[REDACTED]")
	return secretValueRe.ReplaceAllString(s, "[REDACTED]")
}

// ValidSecretRef reports whether ref is an opaque secret reference (allowed
// scheme + path chars only, no userinfo/user:pass, no @ or colon after scheme).
func ValidSecretRef(ref string) bool {
	ref = strings.TrimSpace(ref)
	if ref == "" || !reSecretRef.MatchString(ref) {
		return false
	}
	i := strings.Index(ref, "://")
	if i < 0 {
		return false
	}
	// Check only the opaque path after the allowed scheme so scheme names like
	// secret:// are not mistaken for key:value secrets.
	return !ContainsSecret(ref[i+3:])
}

func rejectSecret(field, value string) error {
	if ContainsSecret(value) {
		return fmt.Errorf("%s must not contain raw secrets (use an opaque secret_ref)", field)
	}
	return nil
}

func ValidateGraphNode(kind, label, confidence, secretRef string, attrs map[string]any) error {
	if !contains(GraphKinds, kind) {
		return errors.New("invalid graph node kind")
	}
	label = strings.TrimSpace(label)
	if label == "" || utf8.RuneCountInString(label) > 200 || !cleanText(label) {
		return errors.New("invalid graph node label")
	}
	if err := rejectSecret("graph node label", label); err != nil {
		return err
	}
	if !contains([]string{"low", "medium", "high"}, confidence) {
		return errors.New("confidence must be low, medium or high")
	}
	secretRef = strings.TrimSpace(secretRef)
	if kind == "credential" && secretRef == "" {
		return errors.New("credential nodes require an opaque secret_ref (never a raw secret)")
	}
	if secretRef != "" && !ValidSecretRef(secretRef) {
		return errors.New("secret_ref must be an opaque reference like vault://eng/cred-01 (no credentials, user:pass, @ or colon after scheme)")
	}
	if attrs == nil {
		attrs = map[string]any{}
	}
	if len(attrs) > 32 {
		return errors.New("too many node attributes")
	}
	for k, v := range attrs {
		if !cleanText(k) || len(k) > 100 || sensitiveAttrRe.MatchString(k) {
			return fmt.Errorf("attribute %q is not allowed (use secret_ref for secret references)", k)
		}
		if err := validateAttrValue(v, 0); err != nil {
			return fmt.Errorf("attribute %q: %w", k, err)
		}
	}
	if raw, err := marshalJSON(attrs); err != nil || len(raw) > 8192 {
		return errors.New("node attributes too large or invalid")
	}
	return nil
}

// validateAttrValue limits attributes to shallow scalar values and rejects
// anything that looks like a raw credential. Nested containers are refused so
// secrets cannot hide under neutral keys.
func validateAttrValue(v any, depth int) error {
	if depth > 0 {
		return errors.New("nested attributes are not allowed")
	}
	switch x := v.(type) {
	case nil, bool:
		return nil
	case float64:
		return nil
	case int, int64:
		return nil
	case string:
		if !cleanText(x) || len(x) > 500 {
			return errors.New("invalid string value")
		}
		if ContainsSecret(x) {
			return errors.New("value looks like a raw secret; store only a reference")
		}
		return nil
	default:
		return errors.New("only scalar attribute values are allowed")
	}
}

func marshalJSON(v any) ([]byte, error) {
	return jsonMarshal(v)
}

func ValidateCleanup(action, target, status, note string) error {
	action = strings.TrimSpace(action)
	if action == "" || len(action) > 300 || !cleanText(action) {
		return errors.New("cleanup action is required (max 300 chars)")
	}
	if len(target) > 500 || !cleanText(target) {
		return errors.New("invalid cleanup target")
	}
	if err := rejectSecret("cleanup action", action); err != nil {
		return err
	}
	if err := rejectSecret("cleanup target", target); err != nil {
		return err
	}
	if status == "" {
		status = "pending"
	}
	if !contains(CleanupStatuses, status) {
		return errors.New("cleanup status must be pending, done or verified")
	}
	if len(note) > 1000 || !cleanText(note) {
		return errors.New("invalid cleanup note")
	}
	if err := rejectSecret("cleanup note", note); err != nil {
		return err
	}
	return nil
}

type Usage struct {
	Techniques      int `json:"techniques"`
	Actions         int `json:"actions"`
	Findings        int `json:"findings"`
	CleanupTotal    int `json:"cleanup_total"`
	CleanupPending  int `json:"cleanup_pending"`
	CleanupVerified int `json:"cleanup_verified"`
	GraphNodes      int `json:"graph_nodes"`
}

func ComputeUsage(p *db.RedTeamPlan, techniques []*db.RedTeamTechnique, cleanup []*db.RedTeamCleanupItem, nodes int, findings int) Usage {
	u := Usage{Techniques: len(techniques), Findings: findings, CleanupTotal: len(cleanup), GraphNodes: nodes}
	for _, t := range techniques {
		if t.Status != "rolled_back" {
			u.Actions++
		}
	}
	for _, c := range cleanup {
		if c.Status == "verified" {
			u.CleanupVerified++
		} else if c.Status != "done" {
			u.CleanupPending++
		}
	}
	return u
}

func BudgetExceeded(plan *db.RedTeamPlan, u Usage) error {
	if plan == nil {
		return nil
	}
	if plan.Budget.MaxTechniques > 0 && u.Techniques > plan.Budget.MaxTechniques {
		return fmt.Errorf("budget max_techniques (%d) exceeded", plan.Budget.MaxTechniques)
	}
	if plan.Budget.MaxActions > 0 && u.Actions > plan.Budget.MaxActions {
		return fmt.Errorf("budget max_actions (%d) exceeded", plan.Budget.MaxActions)
	}
	if plan.Budget.MaxFindings > 0 && u.Findings > plan.Budget.MaxFindings {
		return fmt.Errorf("budget max_findings (%d) exceeded", plan.Budget.MaxFindings)
	}
	return nil
}

// ValidateCompletion enforces the cleanup gate: all cleanup items must be
// verified and, when cleanup is required and techniques exist, at least one
// cleanup item must be recorded.
func ValidateCompletion(plan *db.RedTeamPlan, techniques []*db.RedTeamTechnique, cleanup []*db.RedTeamCleanupItem) error {
	if plan == nil {
		return errors.New("plan is required")
	}
	if !plan.OpSec.CleanupRequired {
		return nil
	}
	if len(techniques) > 0 && len(cleanup) == 0 {
		return errors.New("cleanup items are required before completing the engagement")
	}
	for _, c := range cleanup {
		if c.Status != "verified" {
			return fmt.Errorf("cleanup item #%d is %s (must be verified)", c.ID, c.Status)
		}
	}
	return nil
}

func sortedKeys(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func Summary(plan *db.RedTeamPlan, techniques []*db.RedTeamTechnique, nodes []*db.RedTeamNode, cleanup []*db.RedTeamCleanupItem, findings int) map[string]any {
	u := ComputeUsage(plan, techniques, cleanup, len(nodes), findings)
	byTactic := map[string]int{}
	byStatus := map[string]int{}
	for _, t := range techniques {
		byTactic[t.Tactic]++
		byStatus[t.Status]++
	}
	return map[string]any{
		"phase": plan.Phase, "status": plan.Status, "deconfliction": plan.Deconfliction,
		"techniques_by_tactic": byTactic, "techniques_by_status": byStatus,
		"usage": u, "budget": plan.Budget, "opsec": plan.OpSec, "roe": plan.RoE,
		"cleanup_ready_for_completion": ValidateCompletion(plan, techniques, cleanup) == nil,
	}
}

func RenderMarkdown(plan *db.RedTeamPlan, techniques []*db.RedTeamTechnique, nodes []*db.RedTeamNode, cleanup []*db.RedTeamCleanupItem, findings int) string {
	u := ComputeUsage(plan, techniques, cleanup, len(nodes), findings)
	var b strings.Builder
	esc := mdEscape
	fmt.Fprintf(&b, "# Relatório Red Team — Task #%d\n\n", plan.TaskID)
	fmt.Fprintf(&b, "- **Fase:** %s\n- **Status:** %s\n- **Deconfliction:** %s\n", esc(plan.Phase), esc(plan.Status), esc(valueOrDash(plan.Deconfliction)))
	fmt.Fprintf(&b, "- **OPSEC:** %s (redaction=%v, cleanup_required=%v)\n", esc(plan.OpSec.Level), plan.OpSec.EvidenceRedaction, plan.OpSec.CleanupRequired)
	fmt.Fprintf(&b, "- **Janela RoE:** %s → %s (%s)\n", esc(valueOrDash(plan.RoE.WindowStart)), esc(valueOrDash(plan.RoE.WindowEnd)), esc(valueOrDash(plan.RoE.Timezone)))
	fmt.Fprintf(&b, "- **No-touch:** %s\n", esc(valueOrDash(strings.Join(plan.RoE.NoTouch, ", "))))
	fmt.Fprintf(&b, "- **Orçamento:** ações %d/%d · técnicas %d/%d · findings %d/%d\n", u.Actions, plan.Budget.MaxActions, u.Techniques, plan.Budget.MaxTechniques, findings, plan.Budget.MaxFindings)
	if plan.RoE.Notes != "" {
		fmt.Fprintf(&b, "- **Notas RoE:** %s\n", esc(plan.RoE.Notes))
	}
	if plan.OpSec.Notes != "" {
		fmt.Fprintf(&b, "- **Notas OPSEC:** %s\n", esc(plan.OpSec.Notes))
	}
	b.WriteString("\n## Objetivos\n\n")
	if len(plan.Objectives) == 0 {
		b.WriteString("(nenhum objetivo registrado)\n")
	} else {
		for _, o := range plan.Objectives {
			fmt.Fprintf(&b, "- %s\n", esc(o))
		}
	}
	b.WriteString("\n## ATT&CK / Técnicas\n\n")
	if len(techniques) == 0 {
		b.WriteString("(nenhuma técnica registrada)\n")
	} else {
		b.WriteString("| ID | Tática | Fase | Status | Alvo | Notas |\n|---|---|---|---|---|---|\n")
		for _, t := range techniques {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n", esc(t.TechniqueID), esc(t.Tactic), esc(t.Phase), esc(t.Status), esc(valueOrDash(t.Target)), esc(t.Notes))
		}
	}
	b.WriteString("\n## Grafo de credenciais / pivôs / loot\n\n")
	if len(nodes) == 0 {
		b.WriteString("(nenhum nó registrado)\n")
	} else {
		b.WriteString("| ID | Tipo | Rótulo | Pai | Confiança | Referência |\n|---|---|---|---|---|---|\n")
		for _, n := range nodes {
			parent := "—"
			if n.ParentID != nil {
				parent = fmt.Sprintf("#%d", *n.ParentID)
			}
			fmt.Fprintf(&b, "| #%d | %s | %s | %s | %s | %s |\n", n.ID, esc(n.Kind), esc(n.Label), parent, esc(n.Confidence), esc(valueOrDash(n.SecretRef)))
		}
	}
	b.WriteString("\n## Limpeza\n\n")
	if len(cleanup) == 0 {
		b.WriteString("(nenhum item de limpeza)\n")
	} else {
		b.WriteString("| ID | Ação | Alvo | Status | Nota |\n|---|---|---|---|---|\n")
		for _, c := range cleanup {
			fmt.Fprintf(&b, "| #%d | %s | %s | %s | %s |\n", c.ID, esc(c.Action), esc(valueOrDash(c.Target)), esc(c.Status), esc(c.Note))
		}
	}
	fmt.Fprintf(&b, "\n## Findings relacionados\n\nTotal de findings na task: **%d**\n", findings)
	return b.String()
}
func valueOrDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "—"
	}
	return s
}

func mdEscape(s string) string {
	r := strings.NewReplacer("\\", "\\\\", "|", "\\|", "<", "&lt;", ">", "&gt;", "&", "&amp;",
		"`", "\\`", "*", "\\*", "_", "\\_", "[", "\\[", "]", "\\]", "(", "\\(", ")", "\\)", "#", "\\#")
	return r.Replace(strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " "))
}
