package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/vault"
)

var vaultKindRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)

func (s *Server) vaultActor(r *http.Request) string {
	if p := apiTokenFromContext(r.Context()); p != nil {
		return "api-token:" + p.Name
	}
	return "admin"
}

func (s *Server) vaultScopeExists(ctx context.Context, pg *db.DB, kind string, id int64) bool {
	switch kind {
	case vault.ScopeGlobal:
		return id == 0
	case vault.ScopeTask:
		t, err := pg.GetTask(id)
		return err == nil && t != nil
	case vault.ScopeCampaign:
		c, err := pg.GetCampaign(id)
		return err == nil && c != nil
	case vault.ScopeProgram:
		p, err := pg.GetProgram(id)
		return err == nil && p != nil
	case vault.ScopeCompany:
		c, err := pg.Companies().GetCompany(id)
		return err == nil && c != nil
	default:
		return false
	}
}

func validateVaultKind(raw string) (string, error) {
	k := strings.ToLower(strings.TrimSpace(raw))
	if k == "" {
		k = "generic"
	}
	if !vaultKindRe.MatchString(k) {
		return "", errors.New("secret kind must match [a-z][a-z0-9_-]{0,31}")
	}
	return k, nil
}

func validateVaultDescription(raw string) (string, error) {
	d := strings.TrimSpace(raw)
	if len(d) > 500 {
		return "", errors.New("secret description too long (max 500)")
	}
	return d, nil
}

func validateVaultMetadata(meta map[string]any) (map[string]any, error) {
	if meta == nil {
		return map[string]any{}, nil
	}
	raw, err := json.Marshal(meta)
	if err != nil || len(raw) > 4096 {
		return nil, errors.New("secret metadata must be a JSON object up to 4096 bytes")
	}
	return meta, nil
}

func validateVaultValue(raw string) ([]byte, error) {
	if len(raw) == 0 {
		return nil, errors.New("secret value is required")
	}
	if len(raw) > 64<<10 {
		return nil, errors.New("secret value too large (max 64 KiB)")
	}
	return []byte(raw), nil
}

func parseVaultExpires(raw string, allowEmpty bool) (*time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		if allowEmpty {
			return nil, nil
		}
		return nil, errors.New("expires_at is required")
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return nil, errors.New("expires_at must be RFC3339")
	}
	if !t.After(time.Now()) {
		return nil, errors.New("expires_at must be in the future")
	}
	return &t, nil
}

func (s *Server) getVaultStatus(w http.ResponseWriter, r *http.Request) {
	configured := false
	if s.vaultKeyReady() == nil {
		configured = true
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "configured": configured, "algorithm": "AES-256-GCM",
		"key_version": vault.KeyVersion,
	})
}

func (s *Server) listVaultSecrets(w http.ResponseWriter, r *http.Request) {
	if err := s.vaultKeyReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	q := r.URL.Query()
	scopeKind := strings.ToLower(strings.TrimSpace(q.Get("scope_kind")))
	var scopeID int64
	if scopeKind != "" {
		rawID := strings.TrimSpace(q.Get("scope_id"))
		if scopeKind == vault.ScopeGlobal {
			scopeID = 0
		} else {
			v, err := strconv.ParseInt(rawID, 10, 64)
			if err != nil || v <= 0 {
				writeErr(w, http.StatusBadRequest, "scope_id must be a positive integer for this scope")
				return
			}
			scopeID = v
		}
		if err := vault.ValidateScope(scopeKind, scopeID); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	includeRevoked := q.Get("include_revoked") == "true" || q.Get("include_revoked") == "1"
	limit := 200
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v <= 0 || v > 500 {
			writeErr(w, http.StatusBadRequest, "limit must be between 1 and 500")
			return
		}
		limit = v
	}
	list, err := s.m.pg.ListVaultSecrets(scopeKind, scopeID, includeRevoked, limit)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"secrets": list, "count": len(list)})
}

func (s *Server) createVaultSecret(w http.ResponseWriter, r *http.Request) {
	if err := s.vaultKeyReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	var req struct {
		ScopeKind   string         `json:"scope_kind"`
		ScopeID     int64          `json:"scope_id"`
		Name        string         `json:"name"`
		Kind        string         `json:"kind"`
		Description string         `json:"description"`
		Metadata    map[string]any `json:"metadata"`
		Value       string         `json:"value"`
		ExpiresAt   string         `json:"expires_at"`
	}
	if err := newJSONDecoder(r.Body, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid vault secret payload: "+err.Error())
		return
	}
	scopeKind := strings.ToLower(strings.TrimSpace(req.ScopeKind))
	if err := vault.ValidateScope(scopeKind, req.ScopeID); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !s.vaultScopeExists(r.Context(), s.m.pg, scopeKind, req.ScopeID) {
		writeErr(w, http.StatusBadRequest, "vault scope target does not exist")
		return
	}
	name, err := vault.NormalizeName(req.Name)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	kind, err := validateVaultKind(req.Kind)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	desc, err := validateVaultDescription(req.Description)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	meta, err := validateVaultMetadata(req.Metadata)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	plain, err := validateVaultValue(req.Value)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var expires *time.Time
	if strings.TrimSpace(req.ExpiresAt) != "" {
		expires, err = parseVaultExpires(req.ExpiresAt, true)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	aad := vault.AAD(scopeKind, req.ScopeID, name, 1)
	cipher, nonce, err := vault.Encrypt(s.vaultKey, plain, aad)
	for i := range plain {
		plain[i] = 0
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "vault encryption failed")
		return
	}
	created, err := s.m.pg.CreateVaultSecret(&db.VaultSecret{
		ScopeKind: scopeKind, ScopeID: req.ScopeID, Name: name, Kind: kind,
		Description: desc, Metadata: meta, Ciphertext: cipher, Nonce: nonce,
		KeyVersion: vault.KeyVersion, Version: 1, ExpiresAt: expires,
	})
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	actor := s.vaultActor(r)
	if err := s.appendVaultAudit(r.Context(), &created.ID, 0, actor, "create", "ok",
		"scope="+scopeKind+"/"+strconv.FormatInt(req.ScopeID, 10)+" name="+name+" kind="+kind); err != nil {
		// Metadata was created; report the audit failure explicitly rather than
		// pretending the operation was audited.
		writeErr(w, http.StatusInternalServerError, "vault secret created but audit write failed")
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) patchVaultSecret(w http.ResponseWriter, r *http.Request) {
	if err := s.vaultKeyReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	id, ok := parsePositivePathID(w, r, "id")
	if !ok {
		return
	}
	existing, err := s.m.pg.GetVaultSecret(id)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	if existing == nil {
		writeErr(w, http.StatusNotFound, "vault secret not found")
		return
	}
	if existing.RevokedAt != nil {
		writeErr(w, http.StatusConflict, "revoked vault secret cannot be updated")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	var req struct {
		Kind        *string        `json:"kind"`
		Description *string        `json:"description"`
		Metadata    map[string]any `json:"metadata"`
		Value       *string        `json:"value"`
		ExpiresAt   *string        `json:"expires_at"`
	}
	if err := newJSONDecoder(r.Body, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid vault update payload: "+err.Error())
		return
	}
	kind := existing.Kind
	if req.Kind != nil {
		kind, err = validateVaultKind(*req.Kind)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	desc := existing.Description
	if req.Description != nil {
		desc, err = validateVaultDescription(*req.Description)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	meta := existing.Metadata
	if req.Metadata != nil {
		meta, err = validateVaultMetadata(req.Metadata)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	expires := existing.ExpiresAt
	if req.ExpiresAt != nil {
		if strings.TrimSpace(*req.ExpiresAt) == "" {
			expires = nil
		} else {
			expires, err = parseVaultExpires(*req.ExpiresAt, false)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
		}
	}
	rotate := req.Value != nil && *req.Value != ""
	cipher, nonce := existing.Ciphertext, existing.Nonce
	version := existing.Version
	action := "update"
	if req.Value != nil && *req.Value == "" {
		writeErr(w, http.StatusBadRequest, "secret value cannot be empty; omit value to keep it")
		return
	}
	if rotate {
		plain, verr := validateVaultValue(*req.Value)
		if verr != nil {
			writeErr(w, http.StatusBadRequest, verr.Error())
			return
		}
		version = existing.Version + 1
		aad := vault.AAD(existing.ScopeKind, existing.ScopeID, existing.Name, version)
		cipher, nonce, err = vault.Encrypt(s.vaultKey, plain, aad)
		for i := range plain {
			plain[i] = 0
		}
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "vault encryption failed")
			return
		}
		action = "rotate"
	}
	updated, err := s.m.pg.UpdateVaultSecret(id, kind, desc, meta, expires, cipher, nonce, version, vault.KeyVersion, rotate)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	if err := s.appendVaultAudit(r.Context(), &updated.ID, 0, s.vaultActor(r), action, "ok",
		"scope="+updated.ScopeKind+"/"+strconv.FormatInt(updated.ScopeID, 10)+" name="+updated.Name+" version="+strconv.Itoa(updated.Version)); err != nil {
		writeErr(w, http.StatusInternalServerError, "vault secret updated but audit write failed")
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) revokeVaultSecret(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePositivePathID(w, r, "id")
	if !ok {
		return
	}
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	existing, err := s.m.pg.GetVaultSecret(id)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	if existing == nil {
		writeErr(w, http.StatusNotFound, "vault secret not found")
		return
	}
	updated, err := s.m.pg.RevokeVaultSecret(id)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	if err := s.appendVaultAudit(r.Context(), &updated.ID, 0, s.vaultActor(r), "revoke", "ok",
		"scope="+updated.ScopeKind+"/"+strconv.FormatInt(updated.ScopeID, 10)+" name="+updated.Name); err != nil {
		writeErr(w, http.StatusInternalServerError, "vault secret revoked but audit write failed")
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) deleteVaultSecret(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePositivePathID(w, r, "id")
	if !ok {
		return
	}
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	existing, err := s.m.pg.GetVaultSecret(id)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	if existing == nil {
		writeErr(w, http.StatusNotFound, "vault secret not found")
		return
	}
	if err := s.m.pg.DeleteVaultSecret(id); err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	if err := s.appendVaultAudit(r.Context(), nil, 0, s.vaultActor(r), "delete", "ok",
		"id="+strconv.FormatInt(id, 10)+" scope="+existing.ScopeKind+"/"+strconv.FormatInt(existing.ScopeID, 10)+" name="+existing.Name); err != nil {
		writeErr(w, http.StatusInternalServerError, "vault secret deleted but audit write failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
}

func (s *Server) listVaultAudit(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	q := r.URL.Query()
	var secretID, taskID int64
	var err error
	if raw := strings.TrimSpace(q.Get("secret_id")); raw != "" {
		secretID, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || secretID <= 0 {
			writeErr(w, http.StatusBadRequest, "invalid secret_id")
			return
		}
	}
	if raw := strings.TrimSpace(q.Get("task_id")); raw != "" {
		taskID, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || taskID <= 0 {
			writeErr(w, http.StatusBadRequest, "invalid task_id")
			return
		}
	}
	limit := 200
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		v, e := strconv.Atoi(raw)
		if e != nil || v <= 0 || v > 500 {
			writeErr(w, http.StatusBadRequest, "limit must be between 1 and 500")
			return
		}
		limit = v
	}
	entries, err := s.m.pg.ListVaultAudit(secretID, taskID, limit)
	if err != nil {
		writeCampaignDBErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"audit": entries, "count": len(entries)})
}

// vaultResolveForKey resolves one vault:// reference for API tooling/tests.
func (s *Server) vaultResolveForKey(ctx context.Context, taskID int64, ref, actor, purpose string) (string, error) {
	res, err := s.vaultResolveSecret(ctx, taskID, ref, actor, purpose)
	if err != nil {
		return "", err
	}
	return res.Value, nil
}
