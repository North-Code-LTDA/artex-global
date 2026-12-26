package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestArtexctlDownloadExportConfigEvalAndSafety(t *testing.T) {
	const token = "artex_pat_testtoken"
	var imported []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, `{"error":"unauthorized"}`, 401)
			return
		}
		switch {
		case r.Method == "GET" && r.URL.Path == "/api/programs":
			_, _ = io.WriteString(w, `{"programs":[{"id":1,"name":"P"}],"total":1}`)
		case r.Method == "GET" && r.URL.Path == "/api/exploration/findings/7":
			_, _ = io.WriteString(w, `{"id":7,"name":"F"}`)
		case r.Method == "GET" && r.URL.Path == "/api/campaigns/5/findings":
			_, _ = io.WriteString(w, `{"campaign_id":5,"findings":[{"id":7}],"total":1}`)
		case r.Method == "GET" && r.URL.Path == "/api/campaigns/5/tasks":
			_, _ = io.WriteString(w, `{"campaign_id":5,"tasks":[],"total":0}`)
		case r.Method == "GET" && r.URL.Path == "/api/findings/7/evidence/bundles/2/download":
			_, _ = io.WriteString(w, "zipdata-v2")
		case r.Method == "GET" && r.URL.Path == "/api/campaigns/5/export/download":
			if r.URL.Query().Get("format") != "md" {
				http.Error(w, "bad format", 400)
				return
			}
			_, _ = io.WriteString(w, "# campaign markdown")
		case r.Method == "GET" && r.URL.Path == "/api/findings/7/export/download":
			_, _ = io.WriteString(w, `{"finding":7}`)
		case r.Method == "GET" && r.URL.Path == "/api/config/export":
			_, _ = io.WriteString(w, `{"schema_version":1,"prompts":[],"report_templates":{},"skills":[]}`)
		case r.Method == "POST" && r.URL.Path == "/api/config/import":
			raw, _ := io.ReadAll(r.Body)
			imported = raw
			_, _ = io.WriteString(w, `{"ok":true,"skills_applied":1}`)
		case r.Method == "GET" && r.URL.Path == "/api/eval/suites":
			_, _ = io.WriteString(w, `{"suites":[{"slug":"juice-shop"}]}`)
		case r.Method == "GET" && r.URL.Path == "/api/eval/runs":
			if r.URL.Query().Get("campaign_id") != "5" {
				http.Error(w, "bad query", 400)
				return
			}
			_, _ = io.WriteString(w, `{"runs":[],"total":0}`)
		case r.Method == "POST" && r.URL.Path == "/api/eval/runs":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["suite"] != "juice-shop" || body["campaign_id"].(float64) != 5 || body["authorize_local"] != true || body["target_url"] != "http://127.0.0.1:3000" {
				http.Error(w, "bad eval payload", 400)
				return
			}
			w.WriteHeader(201)
			_, _ = io.WriteString(w, `{"id":9,"suite":"juice-shop"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	root := t.TempDir()
	env := map[string]string{"ARTEX_URL": srv.URL, "ARTEX_API_TOKEN": token, "ARTEX_BOUNTY_ROOT": root}
	runCLI := func(args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		code := run(args, func(k string) string { return env[k] }, &out, &errb)
		return code, out.String(), errb.String()
	}

	if code, out, _ := runCLI("programs", "list"); code != 0 || !strings.Contains(out, `"P"`) {
		t.Fatalf("programs list code=%d out=%q", code, out)
	}
	if code, out, _ := runCLI("findings", "get", "7"); code != 0 || !strings.Contains(out, `"F"`) {
		t.Fatalf("findings get code=%d out=%q", code, out)
	}
	if code, out, _ := runCLI("findings", "list", "--campaign", "5"); code != 0 || !strings.Contains(out, `"campaign_id":5`) {
		t.Fatalf("findings list campaign code=%d out=%q", code, out)
	}
	if code, out, _ := runCLI("tasks", "list", "--campaign", "5"); code != 0 || !strings.Contains(out, `"campaign_id":5`) {
		t.Fatalf("tasks list campaign code=%d out=%q", code, out)
	}
	// Evidence download: saved atomically under root/program/campaign/evidence, 0600.
	code, out, errb := runCLI("evidence", "download", "--finding", "7", "--bundle", "2", "--program", "prog", "--campaign", "camp")
	if code != 0 {
		t.Fatalf("evidence download code=%d err=%q", code, errb)
	}
	dest := filepath.Join(root, "prog", "camp", "evidence", "finding-7-v2.zip")
	if strings.TrimSpace(out) != dest {
		t.Fatalf("download output=%q want %q", out, dest)
	}
	b, err := os.ReadFile(dest)
	if err != nil || string(b) != "zipdata-v2" {
		t.Fatalf("downloaded=%q err=%v", b, err)
	}
	fi, _ := os.Stat(dest)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("download mode=%v want 0600", fi.Mode().Perm())
	}
	if code, _, _ := runCLI("evidence", "download", "--finding", "7", "--bundle", "2", "--program", "prog", "--campaign", "camp"); code == 0 {
		t.Fatal("download overwrote existing file without --force")
	}
	if code, _, errb := runCLI("evidence", "download", "--finding", "7", "--bundle", "2", "--program", "prog", "--campaign", "camp", "--force"); code != 0 {
		t.Fatalf("download --force failed: %s", errb)
	}
	// Export campaign markdown and finding JSON.
	if code, out, errb := runCLI("export", "campaign", "--id", "5", "--program", "prog", "--campaign", "camp", "--format", "md"); code != 0 {
		t.Fatalf("export campaign failed: %s", errb)
	} else {
		p := filepath.Join(root, "prog", "camp", "exports", "campaign-5.md")
		if strings.TrimSpace(out) != p {
			t.Fatalf("export campaign out=%q want %q", out, p)
		}
		if raw, _ := os.ReadFile(p); string(raw) != "# campaign markdown" {
			t.Fatalf("campaign export content=%q", raw)
		}
	}
	if code, _, errb := runCLI("export", "finding", "--id", "7", "--program", "prog", "--campaign", "camp"); code != 0 {
		t.Fatalf("export finding failed: %s", errb)
	} else if raw, _ := os.ReadFile(filepath.Join(root, "prog", "camp", "exports", "finding-7.json")); string(raw) != `{"finding":7}` {
		t.Fatalf("finding export content=%q", raw)
	}

	// Invalid slugs / traversal are rejected before any request/write.
	for _, bad := range [][]string{
		{"evidence", "download", "--finding", "7", "--bundle", "2", "--program", "../evil", "--campaign", "camp"},
		{"evidence", "download", "--finding", "7", "--bundle", "2", "--program", "prog", "--campaign", "a/b"},
	} {
		if code, _, _ := runCLI(bad...); code == 0 {
			t.Fatalf("bad slug accepted: %v", bad)
		}
	}
	// Symlink component under bounty root is refused.
	outside := t.TempDir()
	root2 := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root2, "prog"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root2, "prog", "camp")); err != nil {
		t.Fatal(err)
	}
	env["ARTEX_BOUNTY_ROOT"] = root2
	if code, _, _ := runCLI("evidence", "download", "--finding", "7", "--bundle", "2", "--program", "prog", "--campaign", "camp"); code == 0 {
		t.Fatal("download through symlink component accepted")
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Fatalf("symlink escape wrote outside: %v", entries)
	}
	env["ARTEX_BOUNTY_ROOT"] = root

	// Config export to file + import posts the exact bundle.
	cfgPath := filepath.Join(t.TempDir(), "artex-config.json")
	if code, _, errb := runCLI("config", "export", "--file", cfgPath); code != 0 {
		t.Fatalf("config export failed: %s", errb)
	}
	raw, _ := os.ReadFile(cfgPath)
	if !strings.Contains(string(raw), `"schema_version":1`) {
		t.Fatalf("config export file=%q", raw)
	}
	if fi, err := os.Stat(cfgPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("config export mode=%v err=%v, want 0600", fi.Mode().Perm(), err)
	}
	// Existing file: refused without --force (content/mode preserved), replaced atomically with --force.
	if err := os.WriteFile(cfgPath, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cfgPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCLI("config", "export", "--file", cfgPath); code == 0 {
		t.Fatal("config export overwrote existing file without --force")
	}
	if b, _ := os.ReadFile(cfgPath); string(b) != "old" {
		t.Fatalf("existing file modified without --force: %q", b)
	}
	if fi, _ := os.Stat(cfgPath); fi.Mode().Perm() != 0o644 {
		t.Fatalf("existing file mode changed without --force: %v", fi.Mode().Perm())
	}
	if code, _, errb := runCLI("config", "export", "--file", cfgPath, "--force"); code != 0 {
		t.Fatalf("config export --force failed: %s", errb)
	}
	if b, _ := os.ReadFile(cfgPath); !strings.Contains(string(b), `"schema_version":1`) {
		t.Fatalf("config export --force content=%q", b)
	}
	if fi, _ := os.Stat(cfgPath); fi.Mode().Perm() != 0o600 {
		t.Fatalf("config export --force mode=%v, want 0600", fi.Mode().Perm())
	}
	// Symlink target is refused even with --force.
	symTarget := filepath.Join(t.TempDir(), "target.json")
	if err := os.WriteFile(symTarget, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	symLink := filepath.Join(t.TempDir(), "link.json")
	if err := os.Symlink(symTarget, symLink); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCLI("config", "export", "--file", symLink, "--force"); code == 0 {
		t.Fatal("config export wrote through symlink")
	}
	if b, _ := os.ReadFile(symTarget); string(b) != "keep" {
		t.Fatalf("symlink target modified: %q", b)
	}
	if code, out, errb := runCLI("config", "import", "--file", cfgPath); code != 0 || !strings.Contains(out, `"skills_applied":1`) {
		t.Fatalf("config import code=%d out=%q err=%q", code, out, errb)
	}
	if !bytes.Contains(imported, []byte(`"schema_version":1`)) {
		t.Fatalf("config import body=%q", imported)
	}

	// Eval commands.
	if code, out, _ := runCLI("eval", "suites"); code != 0 || !strings.Contains(out, "juice-shop") {
		t.Fatalf("eval suites code=%d out=%q", code, out)
	}
	if code, out, _ := runCLI("eval", "runs", "--campaign", "5"); code != 0 || !strings.Contains(out, `"runs"`) {
		t.Fatalf("eval runs code=%d out=%q", code, out)
	}
	if code, out, errb := runCLI("eval", "run", "--suite", "juice-shop", "--campaign", "5", "--target", "http://127.0.0.1:3000", "--authorize-local"); code != 0 || !strings.Contains(out, `"id":9`) {
		t.Fatalf("eval run code=%d out=%q err=%q", code, out, errb)
	}
	// Missing token fails cleanly without a request.
	env["ARTEX_API_TOKEN"] = ""
	if code, _, errb := runCLI("programs", "list"); code == 0 || !strings.Contains(errb, "ARTEX_API_TOKEN") {
		t.Fatalf("missing token code=%d err=%q", code, errb)
	}
}
