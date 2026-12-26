package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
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
