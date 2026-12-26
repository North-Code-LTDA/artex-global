package server

import (
	"context"
	"errors"
	"fmt"
	"log"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// mcpClient is the shared surface of a connected MCP server (stdio, Streamable HTTP,
// or legacy SSE),
// so tools/list and cleanup are handled uniformly regardless of transport.
type mcpClient interface {
	Tools(context.Context) ([]actool.CoreTool, error)
	Close() error
}

// connectMCP 이 돌려주는 전송 설정 검증 오류 네 가지는 사용자 노출이다 —
// pgRefreshMCP(server_mgmt.go) 가 discoverAndCacheMCP 실패를
// writeErr(502, errMgmtToolDiscoverFail+err.Error()) 로 응답 본문에 그대로 싣는다.
// 다른 호출처(assembly.go 의 에이전트 조립·discoverEmptyMCPsOnStartup 시작 자동 발견·
// sync_scopesentry.go 동기화·pgSaveMCP 추가 직후 발견)는 전부 log.Printf 로만 남기거나
// 버려서 에이전트 두뇌 입력이 아니다. 그래서 한국어화한다. 전송 방식 enum
// (stdio/http/sse)과 URL 은 와이어 식별자라 원문을 유지하고, UI mcpPage(전송 방식·명령·
// 원격 URL)와 표기를 맞춘다.
const (
	errMCPStdioNoCommand      = "stdio 전송 방식에 명령이 없습니다"
	errMCPHTTPNoURL           = "http 전송 방식에 URL 이 없습니다"
	errMCPSSENoURL            = "sse 전송 방식에 URL 이 없습니다"
	errMCPUnknownTransportFmt = "알 수 없는 전송 방식입니다: %q"
)

// errMCPUnconfinedDisabled is returned when a caller tries to open an MCP
// transport without a task-scoped sandbox/proxy context (P11: no unconfined
// MCP process/network connection is allowed in the platform container).
var errMCPUnconfinedDisabled = errors.New("mcp: unconfined MCP connections are disabled; a task-scoped sandbox/pinned-proxy context is required")

// connectMCP validates one MCP server config and then fails closed: MCP
// connections are only opened through Server.connectForRun with a task-scoped
// rootless sandbox (stdio) or pinned per-task egress proxy (http/sse).
func connectMCP(_ context.Context, m *db.MCPServer) (mcpClient, error) {
	if m == nil {
		return nil, errors.New("mcp: nil server")
	}
	switch m.Transport {
	case "stdio":
		if m.Command == "" {
			return nil, errors.New(errMCPStdioNoCommand)
		}
	case "http":
		if m.URL == "" {
			return nil, errors.New(errMCPHTTPNoURL)
		}
	case "sse":
		if m.URL == "" {
			return nil, errors.New(errMCPSSENoURL)
		}
	default:
		return nil, fmt.Errorf(trMsg(errMCPUnknownTransportFmt), m.Transport)
	}
	return nil, errMCPUnconfinedDisabled
}

// discoverAndCacheMCP is intentionally disabled without a task context: P11
// forbids spawning/connecting MCP servers unconfined in the server container.
// Tool discovery happens naturally when connectForRun opens the sandboxed
// session inside a task run (the UI cache is best-effort).
func (s *Server) discoverAndCacheMCP(_ context.Context, m *db.MCPServer) error {
	if m != nil && m.Transport == "stdio" && m.Command == "" {
		return errors.New(errMCPStdioNoCommand)
	}
	if m != nil && m.Transport == "http" && m.URL == "" {
		return errors.New(errMCPHTTPNoURL)
	}
	if m != nil && m.Transport == "sse" && m.URL == "" {
		return errors.New(errMCPSSENoURL)
	}
	return errors.New("mcp: tool discovery requires a task-scoped sandbox session (unconfined discovery disabled)")
}

// discoverEmptyMCPsOnStartup no longer spawns MCP servers at boot (P11): every
// MCP connection must be task-scoped and sandboxed/proxied. Kept as a no-op
// hook for callers/tests with a diagnostic log.
func (s *Server) discoverEmptyMCPsOnStartup() {
	log.Printf("[mcp] startup tool discovery skipped (P11: MCP connections are task-scoped and sandboxed)")
}
