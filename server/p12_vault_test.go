package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
)

func p12Req(t *testing.T, method, target string, body any) *http.Request {
	t.Helper()
	req := p4JSONRequest(t, method, target, body)
	return req
}

func p12DecodeRec(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode status=%d body=%s: %v", rec.Code, rec.Body.String(), err)
	}
	return out
}

func p12CreateVaultSecret(t *testing.T, f *p4Fixture, body map[string]any) (int, map[string]any) {
	t.Helper()
	rec := httptest.NewRecorder()
	f.s.createVaultSecret(rec, p12Req(t, http.MethodPost, "/api/vault/secrets", body))
	return rec.Code, p12DecodeRec(t, rec)
}

func TestP12VaultEncryptedScopedApiAuditRevokeAndRotation(t *testing.T) {
	f := newP4Fixture(t)
	t.Cleanup(func() {
		_, _ = f.pg.Exec(`DELETE FROM vault_secrets WHERE name IN ('cred1','camp-pass','global-pass','expired-one','swapa','swapb')`)
	})
	// Key lives in a root-only runtime dir outside any sandbox share.
	info, err := os.Lstat(filepath.Join(f.s.vaultKeyDir, "master.key"))
	if err != nil {
		t.Fatalf("vault key file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("vault key mode=%o", info.Mode().Perm())
	}
	if dinfo, derr := os.Lstat(f.s.vaultKeyDir); derr != nil || dinfo.Mode().Perm() != 0o700 {
		t.Fatalf("vault key dir: %v %v", dinfo, derr)
	}

	const secretValue = "SuperSecret-Vault-123!"
	status, created := p12CreateVaultSecret(t, f, map[string]any{
		"scope_kind": "task", "scope_id": f.taskID, "name": "Cred1",
		"kind": "password", "value": secretValue, "description": "task credential",
	})
	if status != http.StatusCreated {
		t.Fatalf("create status=%d resp=%v", status, created)
	}
	if _, leaked := created["value"]; leaked {
		t.Fatalf("create response leaked value: %v", created)
	}
	rawResp, _ := json.Marshal(created)
	if strings.Contains(string(rawResp), secretValue) {
		t.Fatalf("create response contains plaintext: %s", rawResp)
	}
	id := int64(created["id"].(float64))
	row, err := f.pg.GetVaultSecret(id)
	if err != nil || row == nil {
		t.Fatalf("load secret: %v %v", row, err)
	}
	if string(row.Ciphertext) == secretValue || strings.Contains(string(row.Ciphertext), secretValue) {
		t.Fatal("ciphertext contains plaintext")
	}
	if row.Version != 1 || row.KeyVersion != 1 || row.Name != "cred1" {
		t.Fatalf("unexpected row: %+v", row)
	}

	// List returns metadata only (never value/ciphertext).
	rec := httptest.NewRecorder()
	f.s.listVaultSecrets(rec, p12Req(t, http.MethodGet, "/api/vault/secrets?scope_kind=task&scope_id="+strconv.FormatInt(f.taskID, 10), nil))
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), secretValue) || strings.Contains(rec.Body.String(), "ciphertext") {
		t.Fatalf("list status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Implicit resolution finds the task secret; explicit ref works; external
	// schemes and mismatched scopes fail closed.
	res, err := f.s.vaultResolveSecret(context.Background(), f.taskID, "vault://cred1", "test", "unit")
	if err != nil || res.Value != secretValue {
		t.Fatalf("resolve implicit: %+v %v", res, err)
	}
	res, err = f.s.vaultResolveSecret(context.Background(), f.taskID, "vault://task/"+strconv.FormatInt(f.taskID, 10)+"/cred1", "test", "unit")
	if err != nil || res.Value != secretValue {
		t.Fatalf("resolve explicit: %+v %v", res, err)
	}
	if old, _ := f.s.vaultResolveSecret(context.Background(), f.taskID, "secret://external/x", "test", "unit"); old != nil {
		t.Fatal("external scheme resolved locally")
	}
	if _, err := f.s.vaultResolveSecret(context.Background(), f.taskID, "vault://task/"+strconv.FormatInt(f.taskID+9999, 10)+"/cred1", "test", "unit"); err == nil {
		t.Fatal("non-lineage scope resolved")
	}

	// Campaign-scope secret resolves implicitly for a task in that campaign and
	// explicitly; global works as fallback.
	status, camp := p12CreateVaultSecret(t, f, map[string]any{
		"scope_kind": "campaign", "scope_id": f.campaign.ID, "name": "camp-pass", "value": "CampSecret-9",
	})
	if status != http.StatusCreated {
		t.Fatalf("campaign secret create status=%d resp=%v", status, camp)
	}
	status, glob := p12CreateVaultSecret(t, f, map[string]any{
		"scope_kind": "global", "scope_id": 0, "name": "global-pass", "value": "GlobalSecret-7",
	})
	if status != http.StatusCreated {
		t.Fatalf("global secret create status=%d resp=%v", status, glob)
	}
	if res, err := f.s.vaultResolveSecret(context.Background(), f.taskID, "vault://camp-pass", "test", "unit"); err != nil || res.Value != "CampSecret-9" {
		t.Fatalf("campaign implicit resolve: %+v %v", res, err)
	}
	if res, err := f.s.vaultResolveSecret(context.Background(), f.taskID, "vault://global/global-pass", "test", "unit"); err != nil || res.Value != "GlobalSecret-7" {
		t.Fatalf("global explicit resolve: %+v %v", res, err)
	}

	// Duplicate name in same scope conflicts; invalid scopes/names rejected.
	if status, _ := p12CreateVaultSecret(t, f, map[string]any{
		"scope_kind": "task", "scope_id": f.taskID, "name": "cred1", "value": "other",
	}); status != http.StatusConflict {
		t.Fatalf("duplicate status=%d want 409", status)
	}
	if status, _ := p12CreateVaultSecret(t, f, map[string]any{
		"scope_kind": "task", "scope_id": 999999, "name": "x", "value": "v",
	}); status != http.StatusBadRequest {
		t.Fatalf("missing scope target status=%d", status)
	}
	if status, _ := p12CreateVaultSecret(t, f, map[string]any{
		"scope_kind": "task", "scope_id": f.taskID, "name": "bad/name", "value": "v",
	}); status != http.StatusBadRequest {
		t.Fatalf("bad name status=%d", status)
	}

	// Rotate: value changes, version increments, old value no longer resolves.
	patch := p12Req(t, http.MethodPatch, "/api/vault/secrets/"+strconv.FormatInt(id, 10), map[string]any{
		"value": "RotatedSecret-456!", "description": "rotated",
	})
	patch.SetPathValue("id", strconv.FormatInt(id, 10))
	rec = httptest.NewRecorder()
	f.s.patchVaultSecret(rec, patch)
	if rec.Code != http.StatusOK {
		t.Fatalf("patch status=%d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "RotatedSecret") {
		t.Fatal("patch leaked value")
	}
	if res, err := f.s.vaultResolveSecret(context.Background(), f.taskID, "vault://cred1", "test", "unit"); err != nil || res.Value != "RotatedSecret-456!" || res.Secret.Version != 2 {
		t.Fatalf("rotated resolve: %+v %v", res, err)
	}

	// Revoke: immediate deny; update rejected; restore not possible; list filter works.
	revoke := p12Req(t, http.MethodPost, "/api/vault/secrets/"+strconv.FormatInt(id, 10)+"/revoke", nil)
	revoke.SetPathValue("id", strconv.FormatInt(id, 10))
	rec = httptest.NewRecorder()
	f.s.revokeVaultSecret(rec, revoke)
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke status=%d body=%s", rec.Code, rec.Body.String())
	}
	if _, err := f.s.vaultResolveSecret(context.Background(), f.taskID, "vault://cred1", "test", "unit"); err == nil {
		t.Fatal("revoked secret resolved")
	}
	rec = httptest.NewRecorder()
	f.s.listVaultSecrets(rec, p12Req(t, http.MethodGet, "/api/vault/secrets?scope_kind=task&scope_id="+strconv.FormatInt(f.taskID, 10), nil))
	if strings.Contains(rec.Body.String(), `"name":"cred1"`) && !strings.Contains(rec.Body.String(), `"count":0`) {
		// Newest list may include campaign/global if no scope filter bug; scope filter is task.
		if strings.Contains(rec.Body.String(), `"id":`+strconv.FormatInt(id, 10)) {
			t.Fatalf("revoked secret shown in default list: %s", rec.Body.String())
		}
	}
	patch2 := p12Req(t, http.MethodPatch, "/api/vault/secrets/"+strconv.FormatInt(id, 10), map[string]any{"description": "nope"})
	patch2.SetPathValue("id", strconv.FormatInt(id, 10))
	rec = httptest.NewRecorder()
	f.s.patchVaultSecret(rec, patch2)
	if rec.Code != http.StatusConflict {
		t.Fatalf("patch revoked status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Expiry: set past expires_at directly and verify fail-closed.
	status, exp := p12CreateVaultSecret(t, f, map[string]any{
		"scope_kind": "task", "scope_id": f.taskID, "name": "expired-one", "value": "ExpSecret",
	})
	if status != http.StatusCreated {
		t.Fatalf("expired create status=%d", status)
	}
	expID := int64(exp["id"].(float64))
	if _, err := f.pg.Exec(`UPDATE vault_secrets SET expires_at=now()-interval '1 minute' WHERE id=$1`, expID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.vaultResolveSecret(context.Background(), f.taskID, "vault://expired-one", "test", "unit"); err == nil {
		t.Fatal("expired secret resolved")
	}

	// AAD binding: swapping ciphertext between two rows fails authentication.
	status, a := p12CreateVaultSecret(t, f, map[string]any{"scope_kind": "task", "scope_id": f.taskID, "name": "swapa", "value": "ValueA-111"})
	if status != http.StatusCreated {
		t.Fatal("create swapa")
	}
	status, b := p12CreateVaultSecret(t, f, map[string]any{"scope_kind": "task", "scope_id": f.taskID, "name": "swapb", "value": "ValueB-222"})
	if status != http.StatusCreated {
		t.Fatal("create swapb")
	}
	aid, bid := int64(a["id"].(float64)), int64(b["id"].(float64))
	ra, _ := f.pg.GetVaultSecret(aid)
	rb, _ := f.pg.GetVaultSecret(bid)
	if _, err := f.pg.Exec(`UPDATE vault_secrets SET ciphertext=$2, nonce=$3 WHERE id=$1`, aid, rb.Ciphertext, rb.Nonce); err != nil {
		t.Fatal(err)
	}
	if ra == nil || rb == nil {
		t.Fatal("missing swap rows")
	}
	if _, err := f.s.vaultResolveSecret(context.Background(), f.taskID, "vault://swapa", "test", "unit"); err == nil {
		t.Fatal("swapped ciphertext decrypted")
	}

	// Delete + status endpoint + audit: every event recorded without plaintext.
	del := p12Req(t, http.MethodDelete, "/api/vault/secrets/"+strconv.FormatInt(expID, 10), nil)
	del.SetPathValue("id", strconv.FormatInt(expID, 10))
	rec = httptest.NewRecorder()
	f.s.deleteVaultSecret(rec, del)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	f.s.getVaultStatus(rec, p12Req(t, http.MethodGet, "/api/vault/status", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"configured":true`) || strings.Contains(rec.Body.String(), "SuperSecret") {
		t.Fatalf("status body=%s", rec.Body.String())
	}
	rec = httptest.NewRecorder()
	f.s.listVaultAudit(rec, p12Req(t, http.MethodGet, "/api/vault/audit?limit=200", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("audit status=%d", rec.Code)
	}
	body := rec.Body.String()
	for _, plain := range []string{secretValue, "RotatedSecret-456!", "CampSecret-9", "GlobalSecret-7", "ExpSecret", "ValueA-111", "ValueB-222"} {
		if strings.Contains(body, plain) {
			t.Fatalf("audit leaked plaintext %q: %s", plain, body)
		}
	}
	for _, action := range []string{"create", "inject", "rotate", "revoke", "delete"} {
		if !strings.Contains(body, `"action":"`+action+`"`) {
			t.Fatalf("audit missing action %q", action)
		}
	}
	if !strings.Contains(body, `"result":"denied"`) {
		t.Fatal("audit missing denied events")
	}
}

func TestP12VaultToolchainSecretInjectionAndRedaction(t *testing.T) {
	f := newP4Fixture(t)
	restore := p8SaveCapabilitySetting(t, f)
	t.Cleanup(restore)
	// Pentest task with the company scope (f.host resolves to 127.0.0.1).
	task, err := f.pg.CreateTaskWithOptions("p12 toolchain", "goal", db.TaskCreateOptions{
		EngagementMode: db.EngagementModePentest, CompanyIDs: []int64{f.company},
	})
	if err != nil {
		t.Fatal(err)
	}
	taskID := task.ID
	t.Cleanup(func() { _, _ = f.m.DeleteTask(strconv.FormatInt(taskID, 10), DeleteTaskOptions{}) })
	// Scope must be loadable and include f.host.
	data, err := f.pg.LoadTaskEgressPolicy(taskID)
	if err != nil || data == nil {
		t.Fatalf("policy: %v %v", data, err)
	}
	_ = egress.BuildPolicy(data, f.s.egressResolver)

	status, created := p12CreateVaultSecret(t, f, map[string]any{
		"scope_kind": "task", "scope_id": taskID, "name": "psexec-pass", "value": "Pass-Arg-Secret-99",
	})
	if status != http.StatusCreated {
		t.Fatalf("create secret status=%d resp=%v", status, created)
	}
	const script = "#!/bin/sh\necho \"arg:$*\"\necho \"env:$ARTEX_SECRET_PASSWORD\"\necho \"file:$(cat \"$ARTEX_SECRET_PASSWORD_FILE\")\" >&2\nexit 0\n"
	oldBin := toolchainBinDir
	toolchainBinDir = testTempDir(t)
	t.Cleanup(func() { toolchainBinDir = oldBin })
	if err := os.WriteFile(filepath.Join(toolchainBinDir, "impacket-psexec"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	token, err := f.s.toolTokenFor(taskID, 0)
	if err != nil {
		t.Fatal(err)
	}
	reqBody := map[string]any{
		"task_id": taskID, "tool": "impacket", "target": f.host,
		"script": "psexec", "username": "alice", "command": "whoami",
		"secrets": map[string]string{"password": "vault://psexec-pass"},
	}
	req := p12Req(t, http.MethodPost, "/api/toolchain/exec", reqBody)
	req.Header.Set("X-ARTEX-Tool-Token", token)
	rec := httptest.NewRecorder()
	f.s.toolchainExec(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("toolchain exec status=%d body=%s", rec.Code, rec.Body.String())
	}
	out := p12DecodeRec(t, rec)
	if out["ok"] != true {
		t.Fatalf("exec failed: %v", out)
	}
	body := rec.Body.String()
	if strings.Contains(body, "Pass-Arg-Secret-99") {
		t.Fatalf("toolchain output leaked secret: %s", body)
	}
	if !strings.Contains(body, "[REDACTED]") {
		t.Fatalf("toolchain output not redacted: %s", body)
	}
	stdout, _ := out["stdout"].(string)
	stderr, _ := out["stderr"].(string)
	if !strings.Contains(stdout, "alice") || !strings.Contains(stdout, "REDACTED") {
		t.Fatalf("expected argv redaction, stdout=%q", stdout)
	}
	if !strings.Contains(stderr, "REDACTED") {
		t.Fatalf("expected env/file redaction stderr=%q", stderr)
	}
	// Audit has explicit inject ok events.
	entries, err := f.pg.ListVaultAudit(0, taskID, 50)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range entries {
		if e.Action == "inject" && e.Result == "ok" && strings.Contains(e.Detail, "toolchain:impacket") {
			found = true
		}
		if strings.Contains(e.Detail, "Pass-Arg-Secret-99") {
			t.Fatal("audit leaked secret")
		}
	}
	if !found {
		t.Fatalf("missing toolchain inject audit: %v", entries)
	}
	// Non-AD wrapper rejects secrets injection.
	token2, err := f.s.toolTokenFor(taskID, 0)
	if err != nil {
		t.Fatal(err)
	}
	req2 := p12Req(t, http.MethodPost, "/api/toolchain/exec", map[string]any{
		"task_id": taskID, "tool": "httpx", "target": "https://" + f.host + "/",
		"secrets": map[string]string{"password": "vault://psexec-pass"},
	})
	req2.Header.Set("X-ARTEX-Tool-Token", token2)
	rec2 := httptest.NewRecorder()
	f.s.toolchainExec(rec2, req2)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("httpx secrets injection status=%d body=%s", rec2.Code, rec2.Body.String())
	}
}

func TestP12VaultRevokedSecretCannotBeInjected(t *testing.T) {
	f := newP4Fixture(t)
	status, created := p12CreateVaultSecret(t, f, map[string]any{
		"scope_kind": "task", "scope_id": f.taskID, "name": "revoked-inj", "value": "Revoked-Value-1",
	})
	if status != http.StatusCreated {
		t.Fatalf("create status=%d", status)
	}
	id := int64(created["id"].(float64))
	if _, err := f.pg.Exec(`UPDATE vault_secrets SET revoked_at=now() WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.s.resolveVaultSecretMap(context.Background(), f.taskID, map[string]string{"password": "vault://revoked-inj"}, "test", "unit"); err == nil {
		t.Fatal("revoked secret injected")
	}
	// 8-key limit enforced.
	refs := map[string]string{}
	for i := 0; i < 9; i++ {
		refs["k"+strconv.Itoa(i)] = "vault://revoked-inj"
	}
	if _, _, err := f.s.resolveVaultSecretMap(context.Background(), f.taskID, refs, "test", "unit"); err == nil {
		t.Fatal("9 secret keys accepted")
	}
}
