package agent

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// NetworkSessionStartRequest is the host-side contract for starting one
// server-managed network session (P12). The server validates mode/scope/RoE/
// raw_sockets/kill switch and starts the rootless sandbox session.
type NetworkSessionStartRequest struct {
	TaskID     int64  `json:"task_id"`
	Kind       string `json:"kind"`
	Tool       string `json:"tool"`
	TargetHost string `json:"target_host,omitempty"`
	TargetPort int    `json:"target_port,omitempty"`
	LocalPort  int    `json:"local_port,omitempty"`
	TTLSeconds int    `json:"ttl_sec,omitempty"`
}

// NetworkSessionStart/List/Stop are wired by the server. Nil hooks fail closed
// (never falls back to an unconfined local process).
var NetworkSessionStart func(ctx context.Context, req NetworkSessionStartRequest) (map[string]any, error)
var NetworkSessionList func(ctx context.Context, req NetworkSessionStartRequest) ([]map[string]any, error)
var NetworkSessionStop func(ctx context.Context, req NetworkSessionStartRequest, sessionID int64) (map[string]any, error)

func isNetworkSessionMode(mode string) bool {
	m := strings.ToLower(strings.TrimSpace(mode))
	return m == "pentest" || m == "redteam"
}

func networkSessionRunInfo(ctx context.Context, tool string) (RunInfo, error) {
	ri := RunInfoFrom(ctx)
	if ri.TaskID <= 0 {
		return ri, errors.New(tool + ": task context is required (fail-closed)")
	}
	if !isNetworkSessionMode(ri.EngagementMode) {
		return ri, errors.New(tool + ": only available for engagement_mode pentest/redteam (fail-closed)")
	}
	return ri, nil
}

// NewNetworkSessionTools returns the managed pivot/SOCKS/port-forward/listener/
// reverse-shell/C2 lifecycle tools. They are bound to the task run and fail
// closed outside pentest/redteam or without server hooks.
func NewNetworkSessionTools() []actool.CoreTool {
	return []actool.CoreTool{
		networkSessionStartTool(),
		networkSessionListTool(),
		networkSessionStopTool(),
	}
}

func networkSessionStartTool() actool.CoreTool {
	return writeTool("network_session_start",
		rtText("Inicia uma sessão de rede gerenciada (pivô/SOCKS/port forwarding/listener/reverse shell/C2) no sandbox rootless com lifecycle, escopo/RoE/janela, grafo e cleanup automáticos. Requer network_sessions e raw_sockets habilitados no modo (pentest/redteam; nunca bounty), target dentro do escopo e fora de no_touch. Retorna a sessão com local_port; runs Bash seguintes da mesma task podem usar 127.0.0.1:<local_port>.",
			"Starts a server-managed network session (pivot/SOCKS/port-forward/listener/reverse-shell/C2) inside the rootless sandbox with lifecycle, scope/RoE/window, graph and automatic cleanup. Requires network_sessions and raw_sockets enabled for the mode (pentest/redteam; never bounty), in-scope target and not no_touch. Returns the session with local_port; later Bash runs of the same task may use 127.0.0.1:<local_port>."),
		obj(map[string]any{
			"kind":        str(rtText("Tipo: socks, port_forward, listener, reverse_shell ou c2", "Kind: socks, port_forward, listener, reverse_shell or c2")),
			"tool":        str(rtText("Ferramenta: pivot (padrão; SOCKS5/forward/listener/shell) ou socat (port_forward/listener/reverse_shell/c2)", "Tool: pivot (default; SOCKS5/forward/listener/shell) or socat (port_forward/listener/reverse_shell/c2)")),
			"target_host": str(rtText("Host/IP de destino no escopo (obrigatório para port_forward/reverse_shell/c2)", "In-scope target host/IP (required for port_forward/reverse_shell/c2)")),
			"target_port": intp(rtText("Porta de destino 1..65535", "Target port 1..65535")),
			"local_port":  intp(rtText("Porta loopback local 1024..65535 (0=automática)", "Local loopback port 1024..65535 (0=auto)")),
			"ttl_sec":     intp(rtText("TTL em segundos (padrão 600; limitado ao máximo do perfil e ao fim da janela RoE)", "TTL seconds (default 600; bounded by profile max and RoE window end)")),
		}, "kind"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			ri, err := networkSessionRunInfo(ctx, "network_session_start")
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if NetworkSessionStart == nil {
				return actool.Errorf("network_session_start: network session hook unavailable (fail-closed)"), nil
			}
			var req struct {
				Kind       string `json:"kind"`
				Tool       string `json:"tool"`
				TargetHost string `json:"target_host"`
				TargetPort int    `json:"target_port"`
				LocalPort  int    `json:"local_port"`
				TTLSeconds int    `json:"ttl_sec"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("invalid arguments: " + err.Error()), nil
			}
			out, err := NetworkSessionStart(ctx, NetworkSessionStartRequest{
				TaskID: ri.TaskID, Kind: req.Kind, Tool: req.Tool,
				TargetHost: req.TargetHost, TargetPort: req.TargetPort,
				LocalPort: req.LocalPort, TTLSeconds: req.TTLSeconds,
			})
			if err != nil {
				return actool.Errorf("network_session_start: " + err.Error()), nil
			}
			return jsonResult(out)
		})
}

func networkSessionListTool() actool.CoreTool {
	return readTool("network_session_list",
		rtText("Lista as sessões de rede gerenciadas da task (estado, portas, alvo, expiração, links de grafo/cleanup) e reconcilia sessões expiradas/mortas.",
			"Lists this task's managed network sessions (state, ports, target, expiry, graph/cleanup links) and reconciles expired/dead sessions."),
		obj(map[string]any{}),
		func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			ri, err := networkSessionRunInfo(ctx, "network_session_list")
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if NetworkSessionList == nil {
				return actool.Errorf("network_session_list: network session hook unavailable (fail-closed)"), nil
			}
			out, err := NetworkSessionList(ctx, NetworkSessionStartRequest{TaskID: ri.TaskID})
			if err != nil {
				return actool.Errorf("network_session_list: " + err.Error()), nil
			}
			return jsonResult(map[string]any{"task_id": ri.TaskID, "sessions": out, "count": len(out)})
		})
}

func networkSessionStopTool() actool.CoreTool {
	return writeTool("network_session_stop",
		rtText("Encerra uma sessão de rede gerenciada da task (cancela o processo no sandbox, revoga token e verifica o item de cleanup).",
			"Stops one managed network session of this task (cancels the sandbox process, revokes token and verifies the cleanup item)."),
		obj(map[string]any{
			"session_id": intp(rtText("ID da sessão de rede", "Network session ID")),
		}, "session_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			ri, err := networkSessionRunInfo(ctx, "network_session_stop")
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if NetworkSessionStop == nil {
				return actool.Errorf("network_session_stop: network session hook unavailable (fail-closed)"), nil
			}
			var req struct {
				SessionID int64 `json:"session_id"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf("invalid arguments: " + err.Error()), nil
			}
			if req.SessionID <= 0 {
				return actool.Errorf("session_id must be positive"), nil
			}
			out, err := NetworkSessionStop(ctx, NetworkSessionStartRequest{TaskID: ri.TaskID}, req.SessionID)
			if err != nil {
				return actool.Errorf("network_session_stop: " + err.Error()), nil
			}
			return jsonResult(out)
		})
}
