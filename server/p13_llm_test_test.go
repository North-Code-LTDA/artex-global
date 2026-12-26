package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestP13TestLLMProfileIDUsesStoredConfig(t *testing.T) {
	f := newP4Fixture(t)
	var gotAuth, gotSession, gotModel, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotSession = r.Header.Get("x-opencode-session")
		gotPath = r.URL.Path
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		gotModel, _ = body["model"].(string)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"c1","object":"chat.completion","created":1,"model":"m1","choices":[{"index":0,"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}],"usage":{"prompt_tokens":5,"completion_tokens":2,"total_tokens":7}}`)
	}))
	defer srv.Close()
	id, err := f.pg.SaveProfile(&db.LLMProfile{
		Name: fmt.Sprintf("p13-test-profile-%d", time.Now().UnixNano()), Format: "openai", BaseURL: srv.URL, Model: "m1",
		Streaming: false, SessionHeaderKey: "x-opencode-session", APIKey: "secret-test-key",
	})
	if err != nil {
		t.Fatalf("save profile: %v", err)
	}
	t.Cleanup(func() { _ = f.pg.DeleteProfile(id) })
	jwt, err := signJWT(f.s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	rec, out := p8Do(t, f, http.MethodPost, "/api/llm/test", map[string]any{"profile_id": id}, jwt)
	if rec.Code != http.StatusOK || out["ok"] != true {
		t.Fatalf("POST /api/llm/test profile_id status=%d body=%s", rec.Code, rec.Body.String())
	}
	if gotAuth != "Bearer secret-test-key" || gotModel != "m1" || gotSession == "" || gotPath != "/chat/completions" {
		t.Fatalf("stored profile config not applied: auth=%q model=%q session=%q path=%q", gotAuth, gotModel, gotSession, gotPath)
	}
	recBad, outBad := p8Do(t, f, http.MethodPost, "/api/llm/test", map[string]any{"profile_id": int64(999999999)}, jwt)
	if recBad.Code != http.StatusOK || outBad["ok"] != false {
		t.Fatalf("missing profile_id must fail explicitly: status=%d body=%s", recBad.Code, recBad.Body.String())
	}
}
