package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/vault"
)

// vaultResolvedSecret holds an ephemeral plaintext secret value for a single
// injection boundary. Callers must redact Value from any output and must never
// log, persist or return it to the model.
type vaultResolvedSecret struct {
	Secret    *db.VaultSecret
	Value     string
	Canonical string
}

func vaultAuditSanitize(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	if rs := []rune(s); len(rs) > 300 {
		s = string(rs[:300])
	}
	return s
}

// appendVaultAudit writes one vault audit row. Callers resolving/injecting
// secrets treat an audit failure as fail-closed.
func (s *Server) appendVaultAudit(ctx context.Context, secretID *int64, taskID int64, actor, action, result, detail string) error {
	if s == nil || s.m == nil || s.m.pg == nil {
		return errors.New("vault audit unavailable")
	}
	if strings.TrimSpace(actor) == "" {
		actor = "system"
	}
	if result == "" {
		result = "ok"
	}
	return s.m.pg.AppendVaultAudit(&db.VaultAudit{
		SecretID: secretID, TaskID: taskID, Actor: vaultAuditSanitize(actor),
		Action: vaultAuditSanitize(action), Result: vaultAuditSanitize(result),
		Detail: vaultAuditSanitize(detail),
	})
}

func (s *Server) vaultKeyReady() error {
	if s == nil || s.m == nil || s.m.pg == nil {
		return errors.New("database unavailable")
	}
	if len(s.vaultKey) != vault.KeySize {
		if strings.TrimSpace(s.vaultKeyErr) != "" {
			return fmt.Errorf("vault unavailable (fail-closed): %s", s.vaultKeyErr)
		}
		return errors.New("vault key unavailable (fail-closed)")
	}
	return nil
}

// vaultResolveSecret resolves a vault:// reference against the task's
// effective scope lineage and audits the attempt. Any decrypt/revocation/
// expiry/scope/audit failure fails closed and returns no plaintext.
func (s *Server) vaultResolveSecret(ctx context.Context, taskID int64, rawRef, actor, purpose string) (*vaultResolvedSecret, error) {
	if err := s.vaultKeyReady(); err != nil {
		return nil, err
	}
	if taskID <= 0 {
		return nil, errors.New("vault resolution requires a task")
	}
	rawRef = strings.TrimSpace(rawRef)
	if rawRef == "" {
		return nil, errors.New("vault reference is required")
	}
	deny := func(secretID *int64, detail string) error {
		_ = s.appendVaultAudit(ctx, secretID, taskID, actor, "inject", "denied", purpose+": "+detail)
		return errors.New("vault secret denied: " + detail)
	}
	ref, err := vault.ParseRef(rawRef)
	if err != nil {
		return nil, deny(nil, "invalid or unsupported vault reference (only vault:// is resolved by the local vault)")
	}
	scopes, err := s.m.pg.TaskVaultScopes(taskID)
	if err != nil {
		_ = s.appendVaultAudit(ctx, nil, taskID, actor, "inject", "denied", purpose+": task scope unavailable")
		return nil, errors.New("vault task scope unavailable (fail-closed)")
	}
	var secret *db.VaultSecret
	if ref.Explicit {
		allowed := false
		for _, sc := range scopes {
			if sc.Kind == ref.ScopeKind && sc.ID == ref.ScopeID {
				allowed = true
				break
			}
		}
		if !allowed {
			return nil, deny(nil, "explicit vault scope is outside this task lineage")
		}
		secret, err = s.m.pg.FindVaultSecret(ref.ScopeKind, ref.ScopeID, ref.Name)
		if err != nil {
			return nil, deny(nil, "vault lookup failed")
		}
		if secret == nil {
			return nil, deny(nil, "vault secret not found")
		}
	} else {
		for _, sc := range scopes {
			found, ferr := s.m.pg.FindVaultSecret(sc.Kind, sc.ID, ref.Name)
			if ferr != nil {
				return nil, deny(nil, "vault lookup failed")
			}
			if found != nil {
				secret = found
				break
			}
		}
		if secret == nil {
			return nil, deny(nil, "vault secret not found in task lineage")
		}
	}
	now := time.Now()
	if secret.RevokedAt != nil {
		return nil, deny(&secret.ID, "vault secret is revoked")
	}
	if secret.ExpiresAt != nil && !secret.ExpiresAt.After(now) {
		return nil, deny(&secret.ID, "vault secret is expired")
	}
	aad := vault.AAD(secret.ScopeKind, secret.ScopeID, secret.Name, secret.Version)
	plain, derr := vault.Decrypt(s.vaultKey, secret.Ciphertext, secret.Nonce, aad)
	if derr != nil {
		return nil, deny(&secret.ID, "vault decryption/authentication failed")
	}
	detail := purpose + ": ref=" + ref.Canonical() + " name=" + secret.Name
	if err := s.appendVaultAudit(ctx, &secret.ID, taskID, actor, "inject", "ok", detail); err != nil {
		// Fail closed: never hand out a secret whose access was not audited.
		for i := range plain {
			plain[i] = 0
		}
		return nil, errors.New("vault audit write failed (fail-closed)")
	}
	_ = s.m.pg.MarkVaultSecretUsed(secret.ID)
	return &vaultResolvedSecret{Secret: secret, Value: string(plain), Canonical: ref.Canonical()}, nil
}

// resolveVaultSecretMap resolves a bounded map of injection key -> vault ref.
// Any error aborts the whole injection (no partial secret set). The caller is
// responsible for redacting the returned values and for zeroing references.
func (s *Server) resolveVaultSecretMap(ctx context.Context, taskID int64, refs map[string]string, actor, purpose string) (map[string]string, []string, error) {
	values := map[string]string{}
	if len(refs) == 0 {
		return values, nil, nil
	}
	if len(refs) > 8 {
		return nil, nil, errors.New("too many injected secrets (max 8)")
	}
	secrets := make([]string, 0, len(refs))
	for rawKey, rawRef := range refs {
		key, err := vault.NormalizeEnvKey(rawKey)
		if err != nil {
			return nil, nil, err
		}
		if _, dup := values[key]; dup {
			return nil, nil, errors.New("duplicate secret injection key")
		}
		res, err := s.vaultResolveSecret(ctx, taskID, rawRef, actor, purpose)
		if err != nil {
			return nil, nil, err
		}
		values[key] = res.Value
		secrets = append(secrets, res.Value)
	}
	return values, secrets, nil
}
