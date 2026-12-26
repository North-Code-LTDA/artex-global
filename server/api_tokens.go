package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	apiTokenPrefix     = "artex_pat_"
	apiTokenDefaultTTL = 24 * time.Hour
	apiTokenMinTTL     = time.Minute
	apiTokenMaxTTL     = 30 * 24 * time.Hour
)

var validAPITokenScopes = []string{
	"read", "tasks:write", "campaigns:write", "findings:write",
	"evidence:read", "export:write", "config:read", "config:write",
	"eval:read", "eval:write", "redteam:write",
}

type apiTokenPrincipal struct {
	ID     int64
	Name   string
	Scopes map[string]bool
}

type apiTokenCtxKey struct{}

func apiTokenFromContext(ctx context.Context) *apiTokenPrincipal {
	p, _ := ctx.Value(apiTokenCtxKey{}).(*apiTokenPrincipal)
	return p
}

func validAPITokenScope(s string) bool {
	for _, v := range validAPITokenScopes {
		if s == v {
			return true
		}
	}
	return false
}

func normalizeAPITokenScopes(in []string) ([]string, error) {
	seen := map[string]bool{}
	out := []string{}
	for _, raw := range in {
		s := strings.ToLower(strings.TrimSpace(raw))
		if !validAPITokenScope(s) {
			return nil, errors.New("invalid scope")
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("at least one scope is required")
	}
	return out, nil
}

func newAPITokenValue() (plain, prefix, hash string, err error) {
	buf := make([]byte, 32)
	if _, err = rand.Read(buf); err != nil {
		return "", "", "", err
	}
	plain = apiTokenPrefix + base64.RawURLEncoding.EncodeToString(buf)
	prefix = plain[:len(apiTokenPrefix)+4]
	sum := sha256.Sum256([]byte(plain))
	hash = hex.EncodeToString(sum[:])
	return plain, prefix, hash, nil
}

func tokenHasScope(p *apiTokenPrincipal, scope string) bool {
	return p != nil && p.Scopes[scope]
}

// apiTokenScopeForRequest maps an HTTP method/path to the exact scope required
// for an API-token request. Unknown paths are denied (default-deny). Admin
// endpoints such as /api/api-tokens, /api/settings, skills/MCP admin, etc. are
// intentionally not exposed to API tokens.
func apiTokenScopeForRequest(method, path string) (string, bool) {
	segs := strings.Split(strings.Trim(path, "/"), "/")
	if len(segs) < 2 || segs[0] != "api" {
		return "", false
	}
	if segs[1] == "config" {
		if len(segs) == 3 && method == http.MethodGet && segs[2] == "export" {
			return "config:read", true
		}
		if len(segs) == 3 && method == http.MethodPost && segs[2] == "import" {
			return "config:write", true
		}
		return "", false
	}
	if segs[1] == "eval" {
		if len(segs) == 3 && method == http.MethodGet && (segs[2] == "suites" || segs[2] == "runs") {
			return "eval:read", true
		}
		if len(segs) == 4 && method == http.MethodGet && segs[2] == "runs" {
			return "eval:read", true
		}
		if len(segs) == 3 && method == http.MethodPost && segs[2] == "runs" {
			return "eval:write", true
		}
		return "", false
	}
	if method == http.MethodGet {
		if len(segs) == 3 && segs[1] == "redteam" && segs[2] == "attack-catalog" {
			return "read", true
		}
		if len(segs) >= 4 && segs[1] == "tasks" && segs[3] == "redteam" {
			return "read", true
		}
		if len(segs) >= 4 && segs[1] == "tasks" && segs[3] == "network-sessions" {
			return "read", true
		}
		// Legacy findings export can bundle evidence/reports; never expose it to
		// a plain read token.
		if len(segs) == 4 && segs[1] == "exploration" && segs[2] == "findings" && segs[3] == "export" {
			return "evidence:read", true
		}
		if segs[1] == "findings" && len(segs) >= 4 {
			switch segs[3] {
			case "submissions", "attachments", "report":
				return "read", true
			case "evidence":
				// preview / bundles list / download
				return "evidence:read", true
			case "export":
				if len(segs) == 5 && segs[4] == "download" {
					return "evidence:read", true
				}
			}
		}
		if segs[1] == "campaigns" && len(segs) == 5 && segs[3] == "export" && segs[4] == "download" {
			return "evidence:read", true
		}
		if len(segs) == 2 && (segs[1] == "programs" || segs[1] == "campaigns" || segs[1] == "tasks") {
			return "read", true
		}
		if len(segs) == 3 && segs[1] == "budget" && segs[2] == "estimates" {
			return "read", true
		}
		if len(segs) == 3 && (segs[1] == "programs" || segs[1] == "campaigns" || segs[1] == "tasks" || segs[1] == "policies") {
			return "read", true
		}
		if len(segs) == 4 && segs[1] == "programs" && (segs[3] == "policies" || segs[3] == "memory" || segs[3] == "findings") {
			return "read", true
		}
		if len(segs) == 4 && segs[1] == "campaigns" && (segs[3] == "usage" || segs[3] == "submissions" || segs[3] == "report" || segs[3] == "findings" || segs[3] == "tasks") {
			return "read", true
		}
		if len(segs) == 4 && segs[1] == "tasks" && segs[3] == "campaign-state" {
			return "read", true
		}
		if len(segs) >= 3 && segs[1] == "exploration" && segs[2] == "findings" {
			if len(segs) <= 4 || (len(segs) == 5 && segs[4] == "verifications") {
				return "read", true
			}
		}
		return "", false
	}
	// Mutations.
	if len(segs) >= 4 && segs[1] == "tasks" && segs[3] == "redteam" {
		return "redteam:write", true
	}
	if len(segs) >= 4 && segs[1] == "tasks" && segs[3] == "network-sessions" {
		return "redteam:write", true
	}
	if segs[1] == "tasks" {
		if len(segs) == 2 && method == http.MethodPost {
			return "tasks:write", true
		}
		if len(segs) == 3 && (method == http.MethodPatch || method == http.MethodDelete) {
			return "tasks:write", true
		}
		if len(segs) == 4 && segs[3] == "campaign" && method == http.MethodPut {
			return "tasks:write", true
		}
		if len(segs) == 5 && segs[3] == "campaign" && segs[4] == "resume" && method == http.MethodPost {
			return "tasks:write", true
		}
		if len(segs) == 4 && segs[2] == "control" && segs[3] == "batch" && method == http.MethodPost {
			return "tasks:write", true
		}
		return "", false
	}
	if segs[1] == "campaigns" && len(segs) == 4 && segs[3] == "export" && method == http.MethodPost {
		return "export:write", true
	}
	if segs[1] == "findings" && len(segs) >= 4 {
		switch segs[3] {
		case "submissions", "attachments", "evidence", "traffic":
			return "findings:write", true
		case "export":
			return "export:write", true
		}
	}
	if segs[1] == "programs" || segs[1] == "policies" || segs[1] == "campaigns" || segs[1] == "memory" {
		return "campaigns:write", true
	}
	if len(segs) >= 3 && segs[1] == "exploration" && segs[2] == "findings" {
		if len(segs) == 4 && (method == http.MethodPatch || method == http.MethodDelete) {
			return "findings:write", true
		}
		if len(segs) == 5 && segs[4] == "verifications" && method == http.MethodPost {
			return "findings:write", true
		}
		if len(segs) == 6 && segs[4] == "verifications" && segs[5] == "decision" && method == http.MethodPost {
			return "findings:write", true
		}
		return "", false
	}
	if segs[1] == "submissions" && len(segs) == 3 && (method == http.MethodPatch || method == http.MethodDelete) {
		return "findings:write", true
	}
	return "", false
}
func (s *Server) handleAPITokenAuth(w http.ResponseWriter, r *http.Request, tok string, h http.Handler) bool {
	if !strings.HasPrefix(tok, apiTokenPrefix) {
		return false
	}
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return true
	}
	sum := sha256.Sum256([]byte(tok))
	now := time.Now().UTC()
	t, err := s.m.pg.AuthenticateAPIToken(r.Context(), hex.EncodeToString(sum[:]), now)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "authentication unavailable")
		return true
	}
	if t == nil {
		writeErr(w, http.StatusUnauthorized, authErrTokenInvalid)
		return true
	}
	principal := &apiTokenPrincipal{ID: t.ID, Name: t.Name, Scopes: map[string]bool{}}
	for _, sc := range t.Scopes {
		principal.Scopes[sc] = true
	}
	scope, ok := apiTokenScopeForRequest(r.Method, r.URL.Path)
	// MCP enforces per-tool scopes inside the JSON-RPC handler; any valid token
	// may reach it so read-only tokens can use read tools without write scopes.
	if r.Method == http.MethodPost && r.URL.Path == "/api/mcp-server" && len(principal.Scopes) > 0 {
		ok = true
		scope = "mcp"
	}
	if !ok || (scope != "mcp" && !tokenHasScope(principal, scope)) {
		_ = s.m.pg.AuditAPIToken(r.Context(), &t.ID, "denied", r.Method, r.URL.Path, http.StatusForbidden, "scope="+scope)
		writeErr(w, http.StatusForbidden, "API token lacks required scope")
		return true
	}
	_ = s.m.pg.AuditAPIToken(r.Context(), &t.ID, "use", r.Method, r.URL.Path, 0, "scope="+scope)
	ctx := context.WithValue(r.Context(), apiTokenCtxKey{}, principal)
	h.ServeHTTP(w, r.WithContext(ctx))
	return true
}

func (s *Server) listAPITokens(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	list, err := pg.ListAPITokens(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"tokens": list, "available_scopes": validAPITokenScopes})
}

func (s *Server) createAPIToken(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Name       string   `json:"name"`
		Scopes     []string `json:"scopes"`
		TTLSeconds int64    `json:"ttl_seconds"`
	}
	if err := newJSONDecoder(io.LimitReader(r.Body, 64<<10), &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || len(req.Name) > 100 {
		writeErr(w, 400, "name must be 1-100 characters")
		return
	}
	scopes, err := normalizeAPITokenScopes(req.Scopes)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	minSec, _ := s.capabilityGlobalMinLimitValue(CapLimitAPITokenMinTTL)
	maxSec, _ := s.capabilityGlobalMinLimitValue(CapLimitAPITokenMaxTTL)
	defSec, _ := s.capabilityGlobalMinLimitValue(CapLimitAPITokenDefaultTTL)
	if minSec <= 0 {
		minSec = int64(apiTokenMinTTL / time.Second)
	}
	if maxSec <= 0 {
		maxSec = int64(apiTokenMaxTTL / time.Second)
	}
	if defSec <= 0 {
		defSec = int64(apiTokenDefaultTTL / time.Second)
	}
	if maxSec < minSec {
		maxSec = minSec
	}
	if defSec < minSec {
		defSec = minSec
	} else if defSec > maxSec {
		defSec = maxSec
	}
	ttl := time.Duration(defSec) * time.Second
	if req.TTLSeconds != 0 {
		// Validate in seconds before duration multiplication to avoid int64
		// overflow wrapping an absurd value into the accepted range.
		if req.TTLSeconds < minSec || req.TTLSeconds > maxSec {
			writeErr(w, 400, fmt.Sprintf("ttl_seconds must be between %d and %d", minSec, maxSec))
			return
		}
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}
	plain, prefix, hash, err := newAPITokenValue()
	if err != nil {
		writeErr(w, 500, "failed to generate token")
		return
	}
	now := time.Now().UTC()
	expires := now.Add(ttl)
	t, err := pg.CreateAPIToken(r.Context(), req.Name, prefix, hash, scopes, expires)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	_ = pg.AuditAPIToken(r.Context(), &t.ID, "create", "", "", 0, "scopes="+strings.Join(scopes, ",")+" ttl_seconds="+strconv.FormatInt(req.TTLSeconds, 10))
	writeJSON(w, 201, map[string]any{"token": plain, "api_token": t})
}

func (s *Server) revokeAPIToken(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := parsePositivePathID(w, r, "id")
	if !ok {
		return
	}
	t, err := pg.RevokeAPIToken(r.Context(), id, time.Now().UTC())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if t == nil {
		writeErr(w, 404, "API token not found")
		return
	}
	_ = pg.AuditAPIToken(r.Context(), &t.ID, "revoke", "", "", 0, "")
	writeJSON(w, 200, map[string]any{"api_token": t})
}

func (s *Server) listAPITokenAudit(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := parsePositivePathID(w, r, "id")
	if !ok {
		return
	}
	t, err := pg.GetAPIToken(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if t == nil {
		writeErr(w, 404, "API token not found")
		return
	}
	limit := 50
	list, err := pg.ListAPITokenAudit(r.Context(), id, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"audit": list, "total": len(list)})
}
