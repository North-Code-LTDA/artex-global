package vault

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestP12VaultRefsScopesAndNames(t *testing.T) {
	if name, err := NormalizeName("  Cred-01 "); err != nil || name != "cred-01" {
		t.Fatalf("NormalizeName=%q,%v", name, err)
	}
	for _, bad := range []string{"", "../x", "a/b", "-bad", strings.Repeat("a", 65), "has space"} {
		if _, err := NormalizeName(bad); err == nil {
			t.Fatalf("bad name %q accepted", bad)
		}
	}
	for _, kind := range []string{ScopeCompany, ScopeProgram, ScopeCampaign, ScopeTask} {
		if err := ValidateScope(kind, 7); err != nil {
			t.Fatalf("scope %s: %v", kind, err)
		}
		if err := ValidateScope(kind, 0); err == nil {
			t.Fatalf("scope %s id 0 accepted", kind)
		}
	}
	if err := ValidateScope(ScopeGlobal, 0); err != nil {
		t.Fatal(err)
	}
	if err := ValidateScope(ScopeGlobal, 1); err == nil {
		t.Fatal("global id 1 accepted")
	}

	cases := []struct {
		raw      string
		explicit bool
		kind     string
		id       int64
		name     string
	}{
		{"vault://cred1", false, "", 0, "cred1"},
		{"VAULT://Cred1", false, "", 0, "cred1"},
		{"vault://task/12/cred-1", true, ScopeTask, 12, "cred-1"},
		{"vault://campaign/3/c", true, ScopeCampaign, 3, "c"},
		{"vault://company/4/db-pass", true, ScopeCompany, 4, "db-pass"},
		{"vault://global/shared", true, ScopeGlobal, 0, "shared"},
	}
	for _, tc := range cases {
		ref, err := ParseRef(tc.raw)
		if err != nil {
			t.Fatalf("ParseRef(%q): %v", tc.raw, err)
		}
		if ref.Explicit != tc.explicit || ref.ScopeKind != tc.kind || ref.ScopeID != tc.id || ref.Name != tc.name {
			t.Fatalf("ParseRef(%q)=%+v", tc.raw, ref)
		}
		if tc.explicit {
			if _, err := ParseRef(ref.Canonical()); err != nil {
				t.Fatalf("canonical %q failed: %v", ref.Canonical(), err)
			}
		}
	}
	for _, bad := range []string{
		"", "secret://x", "vault://", "vault://a/b", "vault://task/0/x",
		"vault://task/-1/x", "vault://global/3/x", "vault://eng/1/x",
		"vault://task/1/x/y", "vault://user:pass@host/x", "vault://x?token=1",
		"vault://x#frag", "vault://../x", "vault://task//x",
	} {
		if _, err := ParseRef(bad); err == nil {
			t.Fatalf("bad ref %q accepted", bad)
		}
	}
	if suf, err := NormalizeEnvKey("Password_1"); err != nil || suf != "PASSWORD_1" {
		t.Fatalf("NormalizeEnvKey=%q,%v", suf, err)
	}
	for _, bad := range []string{"1pass", "pass-word", "", "has space"} {
		if _, err := NormalizeEnvKey(bad); err == nil {
			t.Fatalf("bad env key %q accepted", bad)
		}
	}
}

func TestP12VaultEncryptAADAndKeyFile(t *testing.T) {
	dir := t.TempDir()
	keyDir := filepath.Join(dir, "runtime", "vault")
	key, err := LoadOrCreateKey(keyDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(key) != KeySize {
		t.Fatalf("key len=%d", len(key))
	}
	info, err := os.Lstat(filepath.Join(keyDir, KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("key mode=%o", info.Mode().Perm())
	}
	if dinfo, err := os.Lstat(keyDir); err != nil || dinfo.Mode().Perm() != 0o700 {
		t.Fatalf("key dir mode=%v err=%v", dinfo, err)
	}
	again, err := LoadOrCreateKey(keyDir)
	if err != nil || !bytes.Equal(again, key) {
		t.Fatalf("reload key mismatch: %v", err)
	}
	// Permissive directory fails closed (no silent chmod).
	if err := os.Chmod(keyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateKey(keyDir); err == nil {
		t.Fatal("0755 key dir accepted")
	}
	if err := os.Chmod(keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Permissive key file fails closed.
	if err := os.Chmod(filepath.Join(keyDir, KeyFile), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateKey(keyDir); err == nil {
		t.Fatal("0644 key file accepted")
	}
	if err := os.Chmod(filepath.Join(keyDir, KeyFile), 0o600); err != nil {
		t.Fatal(err)
	}

	aad := AAD(ScopeTask, 12, "cred", 1)
	plain := []byte("s3cret-value-\x00\xff")
	ct, nonce, err := Encrypt(key, plain, aad)
	if err != nil {
		t.Fatal(err)
	}
	ct2, nonce2, err := Encrypt(key, plain, aad)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(nonce, nonce2) || bytes.Equal(ct, ct2) {
		t.Fatal("nonce reuse or deterministic ciphertext")
	}
	got, err := Decrypt(key, ct, nonce, aad)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("decrypt=%q,%v", got, err)
	}
	// AAD mismatch (scope/name/version swap) fails closed.
	for _, badAAD := range []string{
		AAD(ScopeTask, 13, "cred", 1),
		AAD(ScopeTask, 12, "other", 1),
		AAD(ScopeTask, 12, "cred", 2),
		AAD(ScopeProgram, 12, "cred", 1),
	} {
		if _, err := Decrypt(key, ct, nonce, badAAD); err == nil {
			t.Fatalf("AAD %q accepted", badAAD)
		}
	}
	// Tampered ciphertext/nonce fails.
	tampered := append([]byte(nil), ct...)
	tampered[0] ^= 0xff
	if _, err := Decrypt(key, tampered, nonce, aad); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}
	if _, err := Decrypt(key, ct, nonce[:len(nonce)-1], aad); err == nil {
		t.Fatal("short nonce accepted")
	}
	// Key parsing accepts hex/base64 and rejects wrong sizes.
	hexKey := strings.Repeat("ab", 32)
	if b, err := ParseKey(hexKey); err != nil || len(b) != 32 {
		t.Fatalf("hex key: %v", err)
	}
	if _, err := ParseKey("short"); err == nil {
		t.Fatal("short key accepted")
	}
}

func TestP12VaultRedact(t *testing.T) {
	in := "user=alice password=hunter2 token=abc123 url=/x"
	out := Redact(in, []string{"hunter2", "abc123", "hunter2", ""})
	if strings.Contains(out, "hunter2") || strings.Contains(out, "abc123") {
		t.Fatalf("redaction leaked: %q", out)
	}
	if !strings.Contains(out, "user=alice") {
		t.Fatalf("redaction damaged unrelated text: %q", out)
	}
	if !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("missing marker: %q", out)
	}
	if got := Redact("", []string{"x"}); got != "" {
		t.Fatalf("empty=%q", got)
	}
	if got := Redact("abc", nil); got != "abc" {
		t.Fatalf("nil=%q", got)
	}
}
