package sandbox

import (
	"reflect"
	"strings"
	"testing"
)

func TestP12LoopbackPortsAndGrantSecrets(t *testing.T) {
	if ports, err := normalizeLoopbackPorts(nil); err != nil || ports != nil {
		t.Fatalf("empty ports: %v %v", ports, err)
	}
	if ports, err := normalizeLoopbackPorts([]int{24000, 24001, 24000}); err != nil || !reflect.DeepEqual(ports, []int{24000, 24001}) {
		t.Fatalf("dedupe/sort: %v %v", ports, err)
	}
	for _, bad := range [][]int{{0}, {65536}, {-1}, make([]int, 17)} {
		if _, err := normalizeLoopbackPorts(bad); err == nil {
			t.Fatalf("bad loopback ports %v accepted", bad)
		}
	}
	if err := validateGrantSecrets(map[string]string{"PASSWORD": "s3cret"}); err != nil {
		t.Fatalf("valid grant secret rejected: %v", err)
	}
	for _, bad := range []map[string]string{
		{"lower": "x"},
		{"1BAD": "x"},
		{"PASSWORD": ""},
		{"PASSWORD": "has\x00nul"},
		{"PASSWORD": strings.Repeat("a", 64<<10+1)},
		{"PASSWORD": "x", "KEY": "y", "TOKEN": "z", "A": "1", "B": "2", "C": "3", "D": "4", "E": "5", "F": "6"},
	} {
		if err := validateGrantSecrets(bad); err == nil {
			t.Fatalf("bad grant secrets accepted: %v", bad)
		}
	}
	g := &Grant{RunID: "abc", TaskID: 7, Secrets: map[string]string{
		"PASSWORD": "s3cret-value",
		"KEY":      "ssh-key-material",
	}}
	env := buildChildEnv(g, []string{"ARTEX_ENGAGEMENT_MODE=redteam", "ARTEX_SECRET_FAKE=ignored", "ARTEX_SECRET_PASSWORD=evil"}, 1234, 0)
	foundPw, foundKey := false, false
	for _, kv := range env {
		if kv == "ARTEX_SECRET_PASSWORD=s3cret-value" {
			foundPw = true
		}
		if kv == "ARTEX_SECRET_KEY=ssh-key-material" {
			foundKey = true
		}
		if strings.Contains(kv, "evil") {
			t.Fatalf("caller-supplied secret env leaked into child env: %q", kv)
		}
	}
	if !foundPw || !foundKey {
		t.Fatalf("grant secrets missing from child env: %v", env)
	}
	if vals := grantSecretValues(g); len(vals) != 2 {
		t.Fatalf("grantSecretValues=%v", vals)
	}
}
