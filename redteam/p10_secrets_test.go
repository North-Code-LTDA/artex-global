package redteam

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestP10SecretValidationAndRedaction(t *testing.T) {
	secrets := []string{
		"password=Sup3rSecreta", "token: abcdef123456", "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig",
		"https://user:pass@example.com/path", "vault://user:SenhaReal", "ghp_123456789012345678901234567890123456",
		"AKIAIOSFODNN7EXAMPLE", "sk-1234567890abcdefghijklmnop", "xoxb-1234-5678-abcdef", "user:SenhaReal@host",
		"-----BEGIN RSA PRIVATE KEY-----",
	}
	for _, sec := range secrets {
		if !ContainsSecret(sec) {
			t.Fatalf("secret not detected: %q", sec)
		}
		red := RedactSecrets("note " + sec + " end")
		if strings.Contains(red, sec) || !strings.Contains(red, "[REDACTED]") {
			t.Fatalf("secret not redacted: %q -> %q", sec, red)
		}
		if err := ValidateCleanup("remove upload", "app.example", "pending", sec); err == nil {
			t.Fatalf("cleanup note secret accepted: %q", sec)
		}
		if _, _, _, _, _, _, err := NormalizeTechnique("T1078", "", "", "", "https://app.example/login", sec, nil); err == nil {
			t.Fatalf("technique notes secret accepted: %q", sec)
		}
	}
	// Valid opaque refs accepted; credential-bearing refs rejected.
	for _, ok := range []string{"vault://eng/cred-01", "secret://team/ref_1", "kms://projects/p/keys/k", "ref://scope#item"} {
		if !ValidSecretRef(ok) {
			t.Fatalf("valid opaque ref rejected: %q", ok)
		}
		if err := ValidateGraphNode("credential", "acct", "high", ok, nil); err != nil {
			t.Fatalf("valid ref node rejected %q: %v", ok, err)
		}
	}
	for _, bad := range []string{"vault://user:pass@host/cred", "vault://user:SenhaReal", "vault://eng/cred?token=abc", "https://host/cred", "hunter2"} {
		if ValidSecretRef(bad) {
			t.Fatalf("bad secret_ref accepted as opaque: %q", bad)
		}
		if err := ValidateGraphNode("credential", "acct", "high", bad, nil); err == nil {
			t.Fatalf("bad secret_ref node accepted: %q", bad)
		}
	}
	// Label secret rejected.
	if err := ValidateGraphNode("loot", "password=hunter2", "high", "vault://eng/loot1", nil); err == nil {
		t.Fatal("graph label with secret accepted")
	}
	// Plan free text: objectives/roe notes/opsec notes.
	plan := &db.RedTeamPlan{
		TaskID: 1, Phase: "recon", Status: "active", Objectives: []string{"obj password=hunter2"},
		RoE: db.RedTeamRoE{NoTouch: []string{}}, OpSec: db.RedTeamOpSec{Level: "medium"},
	}
	if err := ValidatePlan(plan); err == nil {
		t.Fatal("objective with secret accepted")
	}
	plan.Objectives = []string{"valid objective"}
	plan.RoE.Notes = "token=abcdef123456"
	if err := ValidatePlan(plan); err == nil {
		t.Fatal("roe notes secret accepted")
	}
	plan.RoE.Notes = ""
	plan.OpSec.Notes = "https://user:pass@example.com/x"
	if err := ValidatePlan(plan); err == nil {
		t.Fatal("opsec notes userinfo secret accepted")
	}
	plan.OpSec.Notes = "minimize noise"
	if err := ValidatePlan(plan); err != nil {
		t.Fatalf("valid plan rejected: %v", err)
	}
	// Attributes also detect expanded secret forms.
	if err := ValidateGraphNode("loot", "loot", "high", "vault://eng/loot1", map[string]any{"value": "user:pass@host"}); err == nil {
		t.Fatal("attribute value with user:pass@ accepted")
	}
}
