package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client talks to the sandbox runner over its local Unix domain socket.
type Client struct {
	socketPath string
	http       *http.Client
}

// NewClient builds a runner client. An empty socket path yields a client whose
// calls fail closed with an explicit error.
func NewClient(socketPath string) *Client {
	path := strings.TrimSpace(socketPath)
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			if path == "" {
				return nil, errors.New("sandbox: runner socket is not configured")
			}
			d := &net.Dialer{Timeout: 5 * time.Second}
			return d.DialContext(ctx, "unix", path)
		},
		DisableKeepAlives: true,
	}
	return &Client{socketPath: path, http: &http.Client{Transport: tr}}
}

// SocketPath reports the configured Unix socket path.
func (c *Client) SocketPath() string {
	if c == nil {
		return ""
	}
	return c.socketPath
}

type serverError struct {
	Error string `json:"error"`
}

func (c *Client) do(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	if c == nil || strings.TrimSpace(c.socketPath) == "" {
		return nil, errors.New("sandbox: runner socket is not configured (fail-closed)")
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://unix"+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("sandbox: runner unavailable: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var se serverError
		_ = json.Unmarshal(raw, &se)
		msg := strings.TrimSpace(se.Error)
		if msg == "" {
			msg = strings.TrimSpace(string(raw))
		}
		if len(msg) > 400 {
			msg = msg[:400]
		}
		return nil, fmt.Errorf("sandbox: runner rejected request (HTTP %d): %s", resp.StatusCode, msg)
	}
	return raw, nil
}

// Health verifies the runner socket answers without executing a command.
func (c *Client) Health(ctx context.Context) error {
	_, err := c.do(ctx, http.MethodGet, "/v1/health", nil)
	return err
}

// Exec executes one command in the isolated sidecar.
func (c *Client) Exec(ctx context.Context, req ExecRequest) (ExecResult, error) {
	raw, err := json.Marshal(req)
	if err != nil {
		return ExecResult{}, err
	}
	body, err := c.do(ctx, http.MethodPost, "/v1/exec", raw)
	if err != nil {
		return ExecResult{}, err
	}
	var out ExecResult
	if err := json.Unmarshal(body, &out); err != nil {
		return ExecResult{}, fmt.Errorf("sandbox: invalid runner response: %w", err)
	}
	return out, nil
}

// StartSession starts a long-lived stdio session in the isolated sidecar. Like
// Exec it consumes a one-shot per-run grant and carries no credentials.
func (c *Client) StartSession(ctx context.Context, req SessionStartRequest) (SessionStartResponse, error) {
	var out SessionStartResponse
	raw, err := json.Marshal(req)
	if err != nil {
		return out, err
	}
	body, err := c.do(ctx, http.MethodPost, "/v1/session/start", raw)
	if err != nil {
		return out, err
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return out, fmt.Errorf("sandbox: invalid runner response: %w", err)
	}
	if !sessionIDRe.MatchString(out.SessionID) {
		return out, errors.New("sandbox: invalid session id in runner response")
	}
	return out, nil
}

// CancelSession asks the runner to terminate and clean up one session (used
// when attach/handshake fails after StartSession, avoiding orphan sessions).
func (c *Client) CancelSession(ctx context.Context, sessionID string) error {
	if !sessionIDRe.MatchString(sessionID) {
		return errors.New("sandbox: invalid session id")
	}
	_, err := c.do(ctx, http.MethodPost, "/v1/session/cancel?id="+url.QueryEscape(sessionID), nil)
	return err
}

// EmergencyStop terminates all active sandbox runs/sessions and enforces the
// sticky no-egress lockdown (called when the operator activates the kill switch).
func (c *Client) EmergencyStop(ctx context.Context) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/emergency-stop", nil)
	return err
}

// Resume clears the runner's sticky lockdown after the operator disables the
// egress kill switch (existing runs were already terminated).
func (c *Client) Resume(ctx context.Context) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/resume", nil)
	return err
}

// AttachSession opens the single stdio attach connection for a session. The
// returned ReadWriteCloser streams child stdout/stdin; Close (or EOF on the
// connection) terminates and cleans up the sandboxed session on the runner.
func (c *Client) AttachSession(ctx context.Context, sessionID string) (io.ReadWriteCloser, error) {
	if c == nil || strings.TrimSpace(c.socketPath) == "" {
		return nil, errors.New("sandbox: runner socket is not configured (fail-closed)")
	}
	if !sessionIDRe.MatchString(sessionID) {
		return nil, errors.New("sandbox: invalid session id")
	}
	d := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(ctx, "unix", c.socketPath)
	if err != nil {
		return nil, fmt.Errorf("sandbox: runner unavailable: %w", err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	req := fmt.Sprintf("GET /v1/session/attach?id=%s HTTP/1.1\r\nHost: unix\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n",
		url.QueryEscape(sessionID), upgradeProtocol)
	if _, err := io.WriteString(conn, req); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("sandbox: attach request failed: %w", err)
	}
	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("sandbox: attach response failed: %w", err)
	}
	parts := strings.Fields(strings.TrimSpace(line))
	if len(parts) < 2 || parts[1] != "101" {
		_ = conn.Close()
		return nil, fmt.Errorf("sandbox: attach rejected: %s", strings.TrimSpace(line))
	}
	gotUpgrade := false
	for {
		h, err := br.ReadString('\n')
		if err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("sandbox: attach response failed: %w", err)
		}
		h = strings.TrimRight(h, "\r\n")
		if h == "" {
			break
		}
		if k, v, ok := strings.Cut(h, ":"); ok {
			if strings.EqualFold(strings.TrimSpace(k), "Upgrade") && strings.EqualFold(strings.TrimSpace(v), upgradeProtocol) {
				gotUpgrade = true
			}
		}
	}
	if !gotUpgrade {
		_ = conn.Close()
		return nil, errors.New("sandbox: attach upgrade header missing")
	}
	_ = conn.SetDeadline(time.Time{})
	return &clientSessionConn{conn: conn, r: br}, nil
}

type clientSessionConn struct {
	conn net.Conn
	r    *bufio.Reader
}

func (c *clientSessionConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c *clientSessionConn) Write(p []byte) (int, error) { return c.conn.Write(p) }
func (c *clientSessionConn) Close() error                { return c.conn.Close() }

// ListSessions returns the runner's live stdio sessions (P12 reconciliation).
func (c *Client) ListSessions(ctx context.Context) ([]SessionInfo, error) {
	body, err := c.do(ctx, http.MethodGet, "/v1/sessions", nil)
	if err != nil {
		return nil, err
	}
	var out SessionListResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("sandbox: invalid session list response: %w", err)
	}
	return out.Sessions, nil
}
