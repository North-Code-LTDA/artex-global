package agent

import (
	"strings"
	"testing"
)

func TestDisplayProxyAddrStripsCredentials(t *testing.T) {
	if got := displayProxyAddr("http://task:supersecrettoken@127.0.0.1:4567"); got != "http://127.0.0.1:4567" {
		t.Fatalf("displayProxyAddr = %q", got)
	}
	if got := displayProxyAddr("http://127.0.0.1:8788"); got != "http://127.0.0.1:8788" {
		t.Fatalf("displayProxyAddr altered plain URL: %q", got)
	}
	prev := PromptOverride
	PromptOverride = func(string) (string, bool) {
		return "{{if .ProxyAddr}}走代理 {{.ProxyAddr}}{{else}}手动{{end}}", true
	}
	t.Cleanup(func() { PromptOverride = prev })
	out := workerSystem("http://task:supersecrettoken@127.0.0.1:4567", "/ca.pem", "/data", "/run")
	if strings.Contains(out, "supersecrettoken") {
		t.Fatal("worker system prompt leaked proxy credentials")
	}
	if !strings.Contains(out, "127.0.0.1:4567") {
		t.Fatal("worker system prompt lost proxy address")
	}
}

func TestProxyEnvClearsNoProxy(t *testing.T) {
	t.Setenv("NO_PROXY", "*")
	t.Setenv("no_proxy", "allowed.example")
	env := proxyEnv("http://task:tok@127.0.0.1:1234", "/ca.pem")
	hasNO, hasNo := false, false
	for _, kv := range env {
		if kv == "NO_PROXY=" {
			hasNO = true
		}
		if kv == "no_proxy=" {
			hasNo = true
		}
	}
	if !hasNO || !hasNo {
		t.Fatalf("proxyEnv must clear inherited NO_PROXY/no_proxy: %v", env)
	}
}
