// Package vault implements the encrypted scoped secret store primitives
// (P12): AES-256-GCM encryption with identity-bound AAD, a root-only master
// key outside the sandbox share, vault:// reference parsing and output
// redaction. Plaintext secret values are never persisted or returned by the
// vault metadata APIs; only the injection boundary resolves them ephemerally.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

const (
	ScopeGlobal   = "global"
	ScopeCompany  = "company"
	ScopeProgram  = "program"
	ScopeCampaign = "campaign"
	ScopeTask     = "task"

	KeyVersion = 1
	KeySize    = 32
	KeyEnv     = "ARTEX_VAULT_KEY"
	KeyFile    = "master.key"
)

var (
	nameRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	scopeRe   = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	envKeyRe  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	refScheme = "vault://"
)

// Ref is a parsed vault:// reference. Explicit refs bind a scope kind/id;
// implicit refs (vault://<name>) are resolved against a task's effective scope
// lineage.
type Ref struct {
	Raw       string
	Explicit  bool
	ScopeKind string
	ScopeID   int64
	Name      string
}

// Canonical returns the normalized reference.
func (r Ref) Canonical() string {
	if !r.Explicit {
		return refScheme + r.Name
	}
	if r.ScopeKind == ScopeGlobal {
		return refScheme + ScopeGlobal + "/" + r.Name
	}
	return refScheme + r.ScopeKind + "/" + strconv.FormatInt(r.ScopeID, 10) + "/" + r.Name
}

// NormalizeName validates and normalizes a secret name.
func NormalizeName(raw string) (string, error) {
	name := strings.ToLower(strings.TrimSpace(raw))
	if !nameRe.MatchString(name) {
		return "", errors.New("secret name must match [a-z0-9][a-z0-9._-]{0,63}")
	}
	return name, nil
}

// ValidateScope validates a scope kind/id pair.
func ValidateScope(kind string, id int64) error {
	kind = strings.ToLower(strings.TrimSpace(kind))
	switch kind {
	case ScopeGlobal:
		if id != 0 {
			return errors.New("global scope must use id 0")
		}
		return nil
	case ScopeCompany, ScopeProgram, ScopeCampaign, ScopeTask:
		if id <= 0 {
			return errors.New("non-global scope requires a positive id")
		}
		return nil
	default:
		return errors.New("invalid vault scope kind")
	}
}

// NormalizeEnvKey validates an injection key and returns the uppercase env
// suffix (ARTEX_SECRET_<SUFFIX>).
func NormalizeEnvKey(raw string) (string, error) {
	key := strings.ToLower(strings.TrimSpace(raw))
	if !envKeyRe.MatchString(key) {
		return "", errors.New("secret key must match [a-z][a-z0-9_]{0,31}")
	}
	return strings.ToUpper(key), nil
}

// ValidEnvKey reports whether a raw env key is allowed.
func ValidEnvKey(raw string) bool {
	_, err := NormalizeEnvKey(raw)
	return err == nil
}

// ParseRef parses only the local vault scheme. Other opaque schemes are not
// resolved by this package (they remain external operator references).
func ParseRef(raw string) (Ref, error) {
	s := strings.TrimSpace(raw)
	if len(s) == 0 || len(s) > 256 {
		return Ref{}, errors.New("invalid vault reference")
	}
	low := strings.ToLower(s)
	if !strings.HasPrefix(low, refScheme) {
		return Ref{}, errors.New("not a vault:// reference")
	}
	rest := s[len(refScheme):]
	if rest == "" || strings.ContainsAny(rest, "?#@: \t\r\n\\") {
		return Ref{}, errors.New("invalid vault reference")
	}
	parts := strings.Split(rest, "/")
	for _, p := range parts {
		if p == "" {
			return Ref{}, errors.New("invalid vault reference")
		}
	}
	if len(parts) == 1 {
		name, err := NormalizeName(parts[0])
		if err != nil {
			return Ref{}, err
		}
		return Ref{Raw: s, Name: name}, nil
	}
	kind := strings.ToLower(parts[0])
	if !scopeRe.MatchString(kind) {
		return Ref{}, errors.New("invalid vault reference scope")
	}
	if len(parts) == 2 && kind == ScopeGlobal {
		name, err := NormalizeName(parts[1])
		if err != nil {
			return Ref{}, err
		}
		return Ref{Raw: s, Explicit: true, ScopeKind: ScopeGlobal, Name: name}, nil
	}
	if len(parts) != 3 {
		return Ref{}, errors.New("invalid vault reference (expected vault://name or vault://<scope>/<id>/<name>)")
	}
	id, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || id <= 0 {
		return Ref{}, errors.New("invalid vault reference scope id")
	}
	if err := ValidateScope(kind, id); err != nil {
		return Ref{}, err
	}
	name, err := NormalizeName(parts[2])
	if err != nil {
		return Ref{}, err
	}
	return Ref{Raw: s, Explicit: true, ScopeKind: kind, ScopeID: id, Name: name}, nil
}

// AAD binds ciphertext to its identity/version so moving a row to another
// scope/name/version fails authentication.
func AAD(scopeKind string, scopeID int64, name string, version int) string {
	return fmt.Sprintf("artex-vault-v%d|%s|%d|%s|%d", KeyVersion, scopeKind, scopeID, name, version)
}

// ParseKey decodes a 32-byte master key from hex or standard/URL base64.
func ParseKey(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("empty vault key")
	}
	if len(s) == 64 {
		if b, err := hex.DecodeString(s); err == nil && len(b) == KeySize {
			return b, nil
		}
	}
	candidates := []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	}
	for _, enc := range candidates {
		if b, err := enc.DecodeString(s); err == nil && len(b) == KeySize {
			return b, nil
		}
	}
	return nil, errors.New("vault key must encode exactly 32 bytes (hex or base64)")
}

func keyPath(keyDir string) string {
	return filepath.Join(filepath.Clean(keyDir), KeyFile)
}

// LoadOrCreateKey returns the 32-byte master key. ARTEX_VAULT_KEY overrides the
// root-only key file; otherwise it is loaded from keyDir/master.key (0600 in a
// 0700 dir), generating a random key atomically on first boot. Any permission,
// symlink or format problem fails closed.
func LoadOrCreateKey(keyDir string) ([]byte, error) {
	if env := strings.TrimSpace(os.Getenv(KeyEnv)); env != "" {
		return ParseKey(env)
	}
	dir := strings.TrimSpace(keyDir)
	if dir == "" {
		return nil, errors.New("vault key dir is empty")
	}
	dir = filepath.Clean(dir)
	if err := ensurePrivateDir(dir); err != nil {
		return nil, err
	}
	path := keyPath(dir)
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, errors.New("vault key path is not a regular file")
		}
		if info.Mode().Perm()&0o077 != 0 {
			return nil, errors.New("vault key file permissions must be 0600")
		}
		if st, ok := info.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Geteuid() {
			return nil, errors.New("vault key file owner must match the server user")
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read vault key: %w", err)
		}
		return ParseKey(string(raw))
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("stat vault key: %w", err)
	}
	buf := make([]byte, KeySize)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return nil, fmt.Errorf("generate vault key: %w", err)
	}
	encoded := hex.EncodeToString(buf) + "\n"
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if os.IsExist(err) {
			// Another boot won the race; load the winner.
			return LoadOrCreateKey(keyDir)
		}
		return nil, fmt.Errorf("create vault key: %w", err)
	}
	if _, err := f.WriteString(encoded); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, fmt.Errorf("write vault key: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, fmt.Errorf("sync vault key: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return nil, fmt.Errorf("close vault key: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return nil, err
	}
	return buf, nil
}

func ensurePrivateDir(dir string) error {
	if info, err := os.Lstat(dir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return errors.New("vault key dir is not a directory")
		}
		if st, ok := info.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Geteuid() {
			return errors.New("vault key dir owner must match the server user")
		}
		if info.Mode().Perm()&0o077 != 0 {
			return errors.New("vault key dir permissions must be 0700 (fail-closed)")
		}
		return nil
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("stat vault key dir: %w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create vault key dir: %w", err)
	}
	return os.Chmod(dir, 0o700)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, errors.New("invalid vault key length")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Encrypt seals plaintext with AES-256-GCM and a random 96-bit nonce.
func Encrypt(key, plaintext []byte, aad string) (ciphertext, nonce []byte, err error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, err
	}
	ciphertext = gcm.Seal(nil, nonce, plaintext, []byte(aad))
	return ciphertext, nonce, nil
}

// Decrypt opens ciphertext and authenticates both it and its AAD.
func Decrypt(key, ciphertext, nonce []byte, aad string) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() || len(ciphertext) < gcm.Overhead() {
		return nil, errors.New("invalid vault ciphertext")
	}
	plain, err := gcm.Open(nil, nonce, ciphertext, []byte(aad))
	if err != nil {
		return nil, errors.New("vault authentication failed")
	}
	return plain, nil
}

// Redact replaces any exact occurrence of each secret value with [REDACTED].
// Longer secrets are replaced first to avoid partial leftovers.
func Redact(text string, secrets []string) string {
	if text == "" || len(secrets) == 0 {
		return text
	}
	uniq := make([]string, 0, len(secrets))
	seen := map[string]bool{}
	for _, s := range secrets {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		uniq = append(uniq, s)
	}
	sort.Slice(uniq, func(i, j int) bool { return len(uniq[i]) > len(uniq[j]) })
	out := text
	for _, s := range uniq {
		out = strings.ReplaceAll(out, s, "[REDACTED]")
	}
	return out
}

// RedactBytes is Redact for byte slices.
func RedactBytes(data []byte, secrets []string) []byte {
	if len(data) == 0 || len(secrets) == 0 {
		return data
	}
	return []byte(Redact(string(data), secrets))
}
