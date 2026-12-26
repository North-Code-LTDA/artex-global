package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

func TestP11WebSearchProxyAuthAllowlistAndUpstream(t *testing.T) {
	var upstreamHits atomic.Int64
	var lastHost atomic.Value
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		lastHost.Store(r.Host)
		if r.Method == http.MethodConnect {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "search-upstream-ok:"+r.URL.Host)
	}))
	defer upstream.Close()

	m := &Manager{webSearchOn: true, webSearchBackend: "ddgs", webSearchProxy: upstream.URL}
	s := &Server{m: m}
	g, err := newWebSearchProxy(s)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()

	proxyURL, err := url.Parse(g.ProxyURL())
	if err != nil {
		t.Fatal(err)
	}
	// Unauthenticated direct request must get 407.
	req, _ := http.NewRequest(http.MethodGet, "http://html.duckduckgo.com/html/", nil)
	rawClient := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: proxyURL.Host})}}
	// ProxyURL without creds would also be unauthenticated; add no auth header.
	resp, err := rawClient.Do(req)
	if err != nil {
		t.Fatalf("unauth request: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("unauth status=%d want 407", resp.StatusCode)
	}

	// Authenticated allowed host goes through the operator upstream proxy only.
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	resp, err = client.Get("http://html.duckduckgo.com/html/?q=test")
	if err != nil {
		t.Fatalf("allowed request: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), "search-upstream-ok") {
		t.Fatalf("allowed response: %d %q", resp.StatusCode, body)
	}
	if upstreamHits.Load() == 0 {
		t.Fatal("upstream web_search_proxy was not used")
	}

	// Disallowed target host is rejected before touching the upstream.
	before := upstreamHits.Load()
	resp, err = client.Get("http://evil.example/steal")
	if err != nil {
		t.Fatalf("disallowed request: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("disallowed status=%d want 403", resp.StatusCode)
	}
	if upstreamHits.Load() != before {
		t.Fatal("disallowed host reached upstream proxy")
	}
	// Disallowed CONNECT host is rejected (raw CONNECT through proxy).
	proxyURL2 := *proxyURL
	proxyURL2.User = url.UserPassword("artex-search", g.token)
	tr := &http.Transport{Proxy: http.ProxyURL(&proxyURL2)}
	_ = tr
	creq, _ := http.NewRequest(http.MethodConnect, "http://evil.example:443", nil)
	_ = creq
	// Use direct raw request to guard with valid auth for CONNECT evil.example.
	connReq, _ := http.NewRequest(http.MethodConnect, "http://"+proxyURL.Host, nil)
	_ = connReq
	// Simpler: issue authenticated CONNECT via helper transport proxy to guard.
	pr, _ := url.Parse(g.ProxyURL())
	cl := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pr), ForceAttemptHTTP2: false}}
	// TLS to evil.example through guard must fail with policy block before DNS.
	if _, err := cl.Get("https://evil.example/"); err == nil {
		t.Fatal("disallowed HTTPS CONNECT unexpectedly succeeded")
	}
	if upstreamHits.Load() != before {
		t.Fatal("disallowed HTTPS CONNECT reached upstream proxy")
	}
}
