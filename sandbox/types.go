// Package sandbox implements the barrier-isolated command execution sidecar
// used by bounty/campaign tasks (P4.1/P1.3).
//
// The runner lives in a separate container attached only to an internal Docker
// network. It has no route to the internet: every command runs under a unique
// unprivileged UID whose outbound traffic is restricted by iptables to its own
// loopback HTTP proxy/API forwarders. Those forwarders relay through the
// 0600 Unix-socket broker to the pinned egress proxy in the ARTEX container.
// Proxy/tool credentials are delivered in a 0600 per-run grant file, held only
// in the runner's memory, and revoked when the run ends — they never enter the
// command environment, argv, or transcripts.
package sandbox

import (
	"time"
)

const (
	DefaultDir           = "/run/artex-sandbox"
	DefaultSocketPath    = DefaultDir + "/runner.sock"
	DefaultGrantsDir     = DefaultDir + "/grants"
	DefaultEgressSocket  = DefaultDir + "/egress-proxy.sock"
	DefaultArtexAPIURL   = "http://artex:8787"
	DefaultWorkRootTasks = "/app/data/tasks"
	DefaultWorkRootSess  = "/app/data/sessions"
	DefaultCARuntimePath = "/tmp/artex-egress-ca.pem"

	// High sanity bounds (configurable via capability profiles with matching
	// server-side caps). Grant TTL covers sandbox_max_timeout_sec up to 2h +60s;
	// tool API forwarder covers toolchain timeout up to 2h (+ margin).
	maxCommandTimeout        = 2*time.Hour + 5*time.Minute
	maxOutputBytes           = 16 << 20
	maxGrantTTL              = 4 * time.Hour
	maxToolchainCallTimeout  = 2*time.Hour + 5*time.Minute
	maxToolchainOtherTimeout = 55 * time.Second
)

// Grant is the one-shot per-run capability written by ARTEX (mode 0600) into
// the shared broker directory. The runner reads and removes it before spawning
// the command; secrets stay in runner memory only.
type Grant struct {
	RunID      string `json:"run_id"`
	TaskID     int64  `json:"task_id"`
	IntentID   int64  `json:"intent_id"`
	ProxyToken string `json:"proxy_token"`
	ToolToken  string `json:"tool_token,omitempty"`
	CAPEM      string `json:"ca_pem,omitempty"`
	ExpiresAt  int64  `json:"expires_at"`
	// Secrets are ephemeral plaintext values keyed by normalized env suffix
	// (ARTEX_SECRET_<KEY>) resolved by the server from the vault for one run.
	// They are read from this 0600 grant and injected only into the child env;
	// the runner redacts them from the returned output.
	Secrets map[string]string `json:"secrets,omitempty"`
}

// ExecRequest is sent by ARTEX over the 0600 Unix socket. It deliberately has
// no credential fields: proxy/tool tokens come from the per-run grant file.
type ExecRequest struct {
	RunID      string   `json:"run_id"`
	Command    string   `json:"command"`
	WorkingDir string   `json:"working_dir"`
	TimeoutMS  int      `json:"timeout_ms"`
	Env        []string `json:"env,omitempty"`
	Stdin      []byte   `json:"stdin,omitempty"`
	// DirectCIDRs lists destination prefixes allowed for raw (non-proxy)
	// sockets under an explicit raw_sockets RoE/capability override. Empty
	// keeps the run strictly proxy-only. Validated and enforced by iptables
	// owner-match per run UID.
	DirectCIDRs []string `json:"direct_cidrs,omitempty"`
	// LoopbackPorts are task-owned managed network-session ports (P12) that
	// this run may connect to on 127.0.0.1 (owner-match iptables). Server
	// populates only from active sessions of the same task.
	LoopbackPorts []int `json:"loopback_ports,omitempty"`
}

// SessionStartRequest starts a long-lived stdio session (e.g. an MCP server)
// inside the same per-run rootless isolation used by Exec. Like ExecRequest it
// carries no credential fields: proxy/tool tokens come only from the per-run
// grant file and are injected by the runner-side forwarders.
type SessionStartRequest struct {
	RunID         string   `json:"run_id"`
	Command       []string `json:"command"`
	WorkingDir    string   `json:"working_dir"`
	TimeoutMS     int      `json:"timeout_ms"`
	Env           []string `json:"env,omitempty"`
	DirectCIDRs   []string `json:"direct_cidrs,omitempty"`
	LoopbackPorts []int    `json:"loopback_ports,omitempty"`
}

// SessionStartResponse returns the opaque id used to attach once to the
// session over the runner Unix socket.
type SessionStartResponse struct {
	SessionID string `json:"session_id"`
}

// ExecResult is the bounded command outcome returned to ARTEX.
type ExecResult struct {
	Output     string `json:"output"`
	ExitCode   int    `json:"exit_code"`
	TimedOut   bool   `json:"timed_out,omitempty"`
	Canceled   bool   `json:"canceled,omitempty"`
	Truncated  bool   `json:"truncated,omitempty"`
	DurationMS int64  `json:"duration_ms"`
	Error      string `json:"error,omitempty"`
}

// ErrorResponse is returned for runner-level errors (bad request, missing or
// expired grant, isolation setup failure).
type ErrorResponse struct {
	Error string `json:"error"`
}

// SessionInfo is one live runner session exposed for reconciliation.
type SessionInfo struct {
	ID     string `json:"id"`
	RunID  string `json:"run_id"`
	Status string `json:"status"`
}

// SessionListResponse is returned by GET /v1/sessions.
type SessionListResponse struct {
	Sessions []SessionInfo `json:"sessions"`
}
