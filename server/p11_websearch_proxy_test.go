package server

import (
	"bufio"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

func TestP11WebSearchProxyAuthAllowlistUpstreamAndConnect(t *testing.T) {
	var upstreamHits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		if r.Method == http.MethodConnect {
			hj, ok := w.(http.Hijacker)
			if !ok {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			c, rw, err := hj.Hijack()
			if err != nil {
				return
			}
			defer c.Close()
			_, _ = rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
			_ = rw.Flush()
			line, _ := rw.ReadString('\n')
			_, _ = io.WriteString(c, "upstream-tunnel:"+line)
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

	// Raw CONNECT helper on the guard's loopback address.
	connect := func(host, auth string) string {
		t.Helper()
		conn, derr := net.Dial("tcp", proxyURL.Host)
		if derr != nil {
			t.Fatalf("dial guard: %v", derr)
		}
		defer conn.Close()
		hdrs := "CONNECT " + host + " HTTP/1.1\r\nHost: " + host + "\r\n"
		if auth != "" {
			hdrs += "Proxy-Authorization: Basic " + auth + "\r\n"
		}
		hdrs += "\r\n"
		if _, werr := io.WriteString(conn, hdrs); werr != nil {
			t.Fatalf("write CONNECT: %v", werr)
		}
		br := bufio.NewReader(conn)
		line, rerr := br.ReadString('\n')
		if rerr != nil {
			t.Fatalf("read CONNECT status: %v", rerr)
		}
		for {
			h, herr := br.ReadString('\n')
			if herr != nil {
				t.Fatalf("read CONNECT headers: %v", herr)
			}
			if strings.TrimSpace(h) == "" {
				break
			}
		}
		return strings.TrimSpace(line)
	}
	auth := base64.StdEncoding.EncodeToString([]byte("artex-search:" + g.token))
	// Disallowed CONNECT is rejected without upstream traffic.
	before = upstreamHits.Load()
	status := connect("evil.example:443", auth)
	if !strings.Contains(status, "403") {
		t.Fatalf("disallowed CONNECT status=%q want 403", status)
	}
	if upstreamHits.Load() != before {
		t.Fatal("disallowed CONNECT reached upstream proxy")
	}
	// Allowed host on a non-backend port is also rejected.
	if status := connect("html.duckduckgo.com:8443", auth); !strings.Contains(status, "403") {
		t.Fatalf("disallowed CONNECT port status=%q want 403", status)
	}
	// Allowed CONNECT tunnels through the operator upstream proxy.
	status = connect("html.duckduckgo.com:443", auth)
	if !strings.Contains(status, "200") {
		t.Fatalf("allowed CONNECT status=%q want 200", status)
	}
	// Re-dial for payload exchange (helper closed the first conn): do it inline.
	conn, derr := net.Dial("tcp", proxyURL.Host)
	if derr != nil {
		t.Fatal(derr)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "CONNECT html.duckduckgo.com:443 HTTP/1.1\r\nHost: html.duckduckgo.com:443\r\nProxy-Authorization: Basic "+auth+"\r\n\r\n")
	br2 := bufio.NewReader(conn)
	line2, _ := br2.ReadString('\n')
	if !strings.Contains(line2, "200") {
		t.Fatalf("CONNECT status=%q", line2)
	}
	for {
		h, herr := br2.ReadString('\n')
		if herr != nil {
			t.Fatal(herr)
		}
		if strings.TrimSpace(h) == "" {
			break
		}
	}
	_, _ = io.WriteString(conn, "hello\n")
	echo, eerr := br2.ReadString('\n')
	if eerr != nil || !strings.Contains(echo, "upstream-tunnel:hello") {
		t.Fatalf("CONNECT tunnel echo=%q err=%v", echo, eerr)
	}
}
