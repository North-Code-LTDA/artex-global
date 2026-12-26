package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"golang.org/x/net/html"
)

// issueEgressProxyCredential creates a short-lived credential URL for
// server-side tools (WebFetch, custom HTTP tools) that call the local pinned
// egress proxy. The caller must invoke cleanup to revoke it.
func (s *Server) issueEgressProxyCredential(taskID int64, ttl time.Duration) (string, func(), error) {
	if s == nil || s.egressProxy == nil {
		return "", nil, errors.New("egress proxy unavailable")
	}
	if taskID <= 0 {
		return "", nil, errors.New("invalid task")
	}
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	token, err := s.egressProxy.IssueToken(taskID, ttl)
	if err != nil {
		return "", nil, err
	}
	u, err := url.Parse("http://" + s.egressProxy.Addr())
	if err != nil {
		s.egressProxy.RevokeToken(token)
		return "", nil, err
	}
	u.User = url.UserPassword("task", token)
	return u.String(), func() { s.egressProxy.RevokeToken(token) }, nil
}

// bountyProxyClient returns an HTTP client bound to the pinned egress proxy for
// one task/request. It intentionally has no direct/no-proxy fallback.
func (s *Server) bountyProxyClient(ctx context.Context, taskID int64, timeout time.Duration) (*http.Client, func(), error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, nil, errors.New("egress proxy unavailable")
	}
	if s.m.pg.GetBool(settingEgressKillSwitch, false) {
		return nil, nil, errors.New("egress kill switch is active")
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ttl := timeout + 20*time.Second
	if ttl < 45*time.Second {
		ttl = 45 * time.Second
	}
	if ttl > 2*time.Minute {
		ttl = 2 * time.Minute
	}
	credURL, revoke, err := s.issueEgressProxyCredential(taskID, ttl)
	if err != nil {
		return nil, nil, err
	}
	pu, err := url.Parse(credURL)
	if err != nil {
		revoke()
		return nil, nil, err
	}
	pool := x509.NewCertPool()
	caPath := s.egressProxy.CAFile()
	caPEM, err := os.ReadFile(caPath)
	if err != nil || !pool.AppendCertsFromPEM(caPEM) {
		revoke()
		return nil, nil, errors.New("egress proxy CA unavailable")
	}
	tr := &http.Transport{
		Proxy:                 http.ProxyURL(pu),
		TLSClientConfig:       &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:     false,
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 25 * time.Second,
	}
	client := &http.Client{Transport: tr, Timeout: timeout}
	cleanup := func() {
		tr.CloseIdleConnections()
		revoke()
	}
	return client, cleanup, nil
}

// agentBountyFetch implements the sandboxed WebFetch hook: GET only through the
// pinned egress proxy, no direct retry, bounded output. Returns text/markdown-ish
// content with a small status header.
func (s *Server) agentBountyFetch(ctx context.Context, req agent.SandboxFetchRequest) (string, error) {
	ri := agent.RunInfoFrom(ctx)
	if ri.TaskID <= 0 || !agent.RequiresSandbox(ri.EngagementMode) {
		return "", errors.New("bounty fetch requires a campaign task")
	}
	raw := strings.TrimSpace(req.URL)
	if raw == "" || len(raw) > 4096 || strings.ContainsAny(raw, "\r\n\x00") {
		return "", errors.New("invalid URL")
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		return "", errors.New("url must be an absolute http(s) URL without credentials")
	}
	client, cleanup, err := s.bountyProxyClient(ctx, ri.TaskID, 30*time.Second)
	if err != nil {
		return "", err
	}
	defer cleanup()
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(cctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", err
	}
	httpReq.Header.Set("User-Agent", "artex-sandbox-webfetch/1")
	resp, err := client.Do(httpReq)
	if err != nil {
		return "", fmt.Errorf("fetch failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return "", err
	}
	header := fmt.Sprintf("[%d %s] %s\n", resp.StatusCode, http.StatusText(resp.StatusCode), u.String())
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		header += "Content-Type: " + ct + "\n"
	}
	if sv := resp.Header.Get("Server"); sv != "" {
		header += "Server: " + sv + "\n"
	}
	var out string
	if strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "html") || bytes.Contains(bytes.ToLower(body[:min(len(body), 1024)]), []byte("<html")) {
		out = htmlVisibleText(body)
		if req.Extract {
			if extra := htmlReconExtract(body); extra != "" {
				out += "\n\n" + extra
			}
		}
	} else {
		out = string(body)
	}
	full := header + strings.TrimSpace(out)
	const maxOut = 50000
	if len(full) > maxOut {
		full = full[:maxOut] + "\n...[truncated]"
	}
	return full, nil
}

// bountyHTTPRequest is used by custom HTTP tools in bounty mode: it forces the
// pinned egress proxy (ignoring direct/proxy overrides) and never retries direct.
func (s *Server) bountyHTTPRequest(ctx context.Context, method, rawURL string, headers map[string]string, body []byte, timeout time.Duration) (int, []byte, error) {
	ri := agent.RunInfoFrom(ctx)
	if ri.TaskID <= 0 || !agent.RequiresSandbox(ri.EngagementMode) {
		return 0, nil, errors.New("bounty http tool requires a campaign task")
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		return 0, nil, errors.New("url must be an absolute http(s) URL without credentials")
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	client, cleanup, err := s.bountyProxyClient(ctx, ri.TaskID, timeout)
	if err != nil {
		return 0, nil, err
	}
	defer cleanup()
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var rdr io.Reader
	if len(body) > 0 {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(cctx, method, u.String(), rdr)
	if err != nil {
		return 0, nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	rb, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, rb, err
	}
	return resp.StatusCode, rb, nil
}

func htmlVisibleText(body []byte) string {
	doc, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		return string(body)
	}
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			switch n.Data {
			case "script", "style", "noscript", "svg", "template":
				return
			case "p", "div", "section", "article", "br", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6":
				b.WriteByte('\n')
			}
		}
		if n.Type == html.TextNode {
			b.WriteString(n.Data)
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	text := strings.Join(strings.Fields(b.String()), " ")
	if len(text) > 48000 {
		text = text[:48000] + "…"
	}
	return text
}

func htmlReconExtract(body []byte) string {
	z := html.NewTokenizer(bytes.NewReader(body))
	var lines []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || len(lines) >= 120 {
			return
		}
		if len(s) > 240 {
			s = s[:240]
		}
		lines = append(lines, s)
	}
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			break
		}
		switch tt {
		case html.CommentToken:
			add("<!-- " + string(z.Text()) + " -->")
		case html.StartTagToken, html.SelfClosingTagToken:
			name, hasAttr := z.TagName()
			switch string(name) {
			case "script":
				for hasAttr {
					var k, v []byte
					k, v, hasAttr = z.TagAttr()
					if string(k) == "src" {
						add("script src=" + string(v))
					}
				}
			case "form":
				var action, method string
				for hasAttr {
					var k, v []byte
					k, v, hasAttr = z.TagAttr()
					switch string(k) {
					case "action":
						action = string(v)
					case "method":
						method = string(v)
					}
				}
				add("form " + method + " " + action)
			case "input":
				var name, typ string
				for hasAttr {
					var k, v []byte
					k, v, hasAttr = z.TagAttr()
					switch string(k) {
					case "name":
						name = string(v)
					case "type":
						typ = string(v)
					}
				}
				if name != "" || typ != "" {
					add("input name=" + name + " type=" + typ)
				}
			case "meta":
				var name, prop, content string
				for hasAttr {
					var k, v []byte
					k, v, hasAttr = z.TagAttr()
					switch string(k) {
					case "name":
						name = string(v)
					case "property":
						prop = string(v)
					case "content":
						content = string(v)
					}
				}
				if name != "" || prop != "" {
					add("meta " + name + prop + "=" + content)
				}
			default:
				for hasAttr {
					_, _, hasAttr = z.TagAttr()
				}
			}
		}
	}
	if len(lines) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("## Recon extract\n")
	for _, ln := range lines {
		b.WriteString("- ")
		b.WriteString(ln)
		b.WriteByte('\n')
	}
	return b.String()
}
