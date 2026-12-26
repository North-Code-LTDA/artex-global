package agent

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/redteam"
)

// RedTeamStore is the persistence surface the red-team runtime tools use. It is
// satisfied by *db.DB; tests may provide their own implementation. Every method
// is task-scoped and revalidated by the redteam package before writes.
type RedTeamStore interface {
	EnsureRedTeamPlan(taskID int64) (*db.RedTeamPlan, error)
	SaveRedTeamPlan(p *db.RedTeamPlan) error
	ListRedTeamTechniques(taskID int64) ([]*db.RedTeamTechnique, error)
	GetRedTeamTechnique(taskID, id int64) (*db.RedTeamTechnique, error)
	AddRedTeamTechnique(t *db.RedTeamTechnique) (*db.RedTeamTechnique, error)
	UpdateRedTeamTechnique(t *db.RedTeamTechnique) error
	ListRedTeamNodes(taskID int64) ([]*db.RedTeamNode, error)
	GetRedTeamNode(taskID, id int64) (*db.RedTeamNode, error)
	AddRedTeamNode(n *db.RedTeamNode) (*db.RedTeamNode, error)
	ListRedTeamCleanup(taskID int64) ([]*db.RedTeamCleanupItem, error)
	GetRedTeamCleanupItem(taskID, id int64) (*db.RedTeamCleanupItem, error)
	AddRedTeamCleanupItem(c *db.RedTeamCleanupItem) (*db.RedTeamCleanupItem, error)
	UpdateRedTeamCleanupItem(c *db.RedTeamCleanupItem) error
	CountTaskFindings(taskID int64) (int, error)
	GetFinding(id int64) (*db.DBFinding, error)
}

// RedTeamContextData is the runtime snapshot injected into red-team agents.
type RedTeamContextData struct {
	Role           string
	Plan           *db.RedTeamPlan
	Techniques     []*db.RedTeamTechnique
	Nodes          []*db.RedTeamNode
	Cleanup        []*db.RedTeamCleanupItem
	Findings       int
	ScopeAvailable bool
	ScopeNote      string
}

// SetRedTeamContext wires a per-run provider returning the red-team runtime
// context block (plan/RoE/OPSEC/budget/usage/techniques/cleanup) appended to the
// agent system prompt for engagement_mode=redteam. Empty = not injected.
func (w *Worker) SetRedTeamContext(fn func(context.Context) string) { w.redteamContextFn = fn }

// SetRedTeamStore wires the task persistence used by the red-team runtime tools.
func (w *Worker) SetRedTeamStore(store RedTeamStore) { w.redteamStore = store }

func (w *Worker) redteamContext(ctx context.Context) string {
	if w.redteamContextFn == nil {
		return ""
	}
	return strings.TrimSpace(w.redteamContextFn(ctx))
}

// SetRedTeamContext wires the per-round red-team runtime context provider.
func (p *Planner) SetRedTeamContext(fn func(context.Context) string) { p.redteamContextFn = fn }

// SetRedTeamStore wires the task persistence used by the red-team runtime tools.
func (p *Planner) SetRedTeamStore(store RedTeamStore) { p.redteamStore = store }

func (p *Planner) redteamContext(ctx context.Context) string {
	if p.redteamContextFn == nil {
		return ""
	}
	return strings.TrimSpace(p.redteamContextFn(ctx))
}

// SetRedTeamContext wires the per-run red-team context provider for chat agents.
func (c *ChatAgent) SetRedTeamContext(fn func(context.Context, string) string) {
	c.redteamContextFn = fn
}

// SetRedTeamStore wires the red-team tool persistence for chat agents.
func (c *ChatAgent) SetRedTeamStore(store RedTeamStore) { c.redteamStore = store }

func (c *ChatAgent) redteamContext(ctx context.Context, agentKey string) string {
	if c.redteamContextFn == nil {
		return ""
	}
	return strings.TrimSpace(c.redteamContextFn(ctx, agentKey))
}

// SetRedTeamContext wires the per-run red-team context provider for mainagent.
func (m *MainAgent) SetRedTeamContext(fn func(context.Context) string) { m.redteamContextFn = fn }

// SetRedTeamStore wires the red-team tool persistence for mainagent.
func (m *MainAgent) SetRedTeamStore(store RedTeamStore) { m.redteamStore = store }

func (m *MainAgent) redteamContext(ctx context.Context) string {
	if m.redteamContextFn == nil {
		return ""
	}
	return strings.TrimSpace(m.redteamContextFn(ctx))
}

// redTeamUsage computes the same usage summary as the HTTP API.
func redTeamUsage(plan *db.RedTeamPlan, techs []*db.RedTeamTechnique, cleanup []*db.RedTeamCleanupItem, nodes int, findings int) map[string]any {
	actions, techCount, cleanupPending, cleanupVerified := 0, len(techs), 0, 0
	for _, t := range techs {
		if t.Status != "rolled_back" {
			actions++
		}
	}
	for _, c := range cleanup {
		if c.Status == "verified" {
			cleanupVerified++
		} else if c.Status != "done" {
			cleanupPending++
		}
	}
	return map[string]any{
		"techniques": techCount, "actions": actions, "findings": findings,
		"cleanup_total": len(cleanup), "cleanup_pending": cleanupPending,
		"cleanup_verified": cleanupVerified, "graph_nodes": nodes,
	}
}

func rtSafeText(s string) string {
	return redteam.RedactSecrets(strings.TrimSpace(s))
}

func rtSafeList(in []string) []string {
	out := make([]string, 0, len(in))
	for _, v := range in {
		out = append(out, rtSafeText(v))
	}
	return out
}

func rtSafeRef(ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return ""
	}
	if !redteam.ValidSecretRef(ref) {
		return "[INVALID_SECRET_REF_REDACTED]"
	}
	return ref
}

func redTeamContextLine(labels [2]string, args ...any) string {
	if PromptLanguage() == "pt-BR" {
		return fmt.Sprintf(labels[0], args...)
	}
	return fmt.Sprintf(labels[1], args...)
}

func redTeamJoin(list []string, empty [2]string) string {
	if len(list) == 0 {
		if PromptLanguage() == "pt-BR" {
			return empty[0]
		}
		return empty[1]
	}
	return strings.Join(list, ", ")
}

// BuildRedTeamRuntimeContext renders the code-owned runtime block for a red-team
// task. It is deterministic, contains only validated/redacted plan metadata (no
// raw secrets, only opaque secret_ref values) and is appended to planner, worker,
// main-agent and chat prompts in redteam mode.
func BuildRedTeamRuntimeContext(d RedTeamContextData) string {
	var b strings.Builder
	pt := PromptLanguage() == "pt-BR"
	if pt {
		b.WriteString("\n\n━━ CONTEXTO RUNTIME RED TEAM (tempo real, plano/RoE no banco) ━━\n")
	} else {
		b.WriteString("\n\n━━ RED TEAM RUNTIME CONTEXT (live plan/RoE from the database) ━━\n")
	}
	if d.Plan == nil {
		if pt {
			b.WriteString("Plano red team indisponível (fail-closed): não execute ações de rede; apenas registre bloqueio/planejamento local até o plano existir.\n")
		} else {
			b.WriteString("Red-team plan unavailable (fail-closed): do not perform network actions; only record the blocker/local planning until a plan exists.\n")
		}
		return b.String()
	}
	p := d.Plan
	usage := redTeamUsage(p, d.Techniques, d.Cleanup, len(d.Nodes), d.Findings)
	role := strings.TrimSpace(d.Role)
	if role == "" {
		role = "agent"
	}
	if pt {
		fmt.Fprintf(&b, "Papel: %s · Tarefa redteam (engagement_mode=redteam).\n", role)
		fmt.Fprintf(&b, "- Fase atual: %s · Status: %s · Deconfliction: %s\n", p.Phase, p.Status, dashIfEmpty(rtSafeText(p.Deconfliction)))
		fmt.Fprintf(&b, "- Objetivos: %s\n", redTeamJoin(rtSafeList(p.Objectives), [2]string{"(nenhum)", "(none)"}))
		fmt.Fprintf(&b, "- RoE janela: %s → %s · timezone: %s\n", dashIfEmpty(p.RoE.WindowStart), dashIfEmpty(p.RoE.WindowEnd), dashIfEmpty(p.RoE.Timezone))
		fmt.Fprintf(&b, "- No-touch (host/domínio/curinga/IP/CIDR; URL bloqueia o host inteiro e subdomínios): %s\n", redTeamJoin(rtSafeList(p.RoE.NoTouch), [2]string{"(nenhum)", "(none)"}))
		if strings.TrimSpace(p.RoE.Notes) != "" {
			fmt.Fprintf(&b, "- Notas RoE: %s\n", rtSafeText(p.RoE.Notes))
		}
		fmt.Fprintf(&b, "- OPSEC: nível=%s · redação de evidência=%v · limpeza obrigatória=%v\n", p.OpSec.Level, p.OpSec.EvidenceRedaction, p.OpSec.CleanupRequired)
		if strings.TrimSpace(p.OpSec.Notes) != "" {
			fmt.Fprintf(&b, "- Notas OPSEC: %s\n", rtSafeText(p.OpSec.Notes))
		}
		fmt.Fprintf(&b, "- Orçamento: ações %d/%d · técnicas %d/%d · findings %d/%d · nós no grafo %d\n",
			usage["actions"], p.Budget.MaxActions, usage["techniques"], p.Budget.MaxTechniques,
			usage["findings"], p.Budget.MaxFindings, usage["graph_nodes"])
		fmt.Fprintf(&b, "- Limpeza: %d total · %d pendente(s) · %d verificada(s)\n", usage["cleanup_total"], usage["cleanup_pending"], usage["cleanup_verified"])
		if d.ScopeAvailable {
			b.WriteString("- Escopo derivado da task/empresa: disponível; guard/proxy/RoE continuam obrigatórios e fail-closed.\n")
		} else {
			nota := strings.TrimSpace(d.ScopeNote)
			if nota == "" {
				nota = "nenhum escopo positivo derivado de task/empresa/assets vinculados"
			}
			fmt.Fprintf(&b, "- Escopo derivado: AUSENTE (%s). Ações de rede permanecem fail-closed; não tente contornar guard/proxy. Planejamento e registro local continuam permitidos.\n", nota)
		}
	} else {
		fmt.Fprintf(&b, "Role: %s · Red-team task (engagement_mode=redteam).\n", role)
		fmt.Fprintf(&b, "- Current phase: %s · Status: %s · Deconfliction: %s\n", p.Phase, p.Status, dashIfEmpty(rtSafeText(p.Deconfliction)))
		fmt.Fprintf(&b, "- Objectives: %s\n", redTeamJoin(rtSafeList(p.Objectives), [2]string{"(none)", "(none)"}))
		fmt.Fprintf(&b, "- RoE window: %s → %s · timezone: %s\n", dashIfEmpty(p.RoE.WindowStart), dashIfEmpty(p.RoE.WindowEnd), dashIfEmpty(p.RoE.Timezone))
		fmt.Fprintf(&b, "- No-touch (host/domain/wildcard/IP/CIDR; URL blocks the entire host and subdomains): %s\n", redTeamJoin(rtSafeList(p.RoE.NoTouch), [2]string{"(none)", "(none)"}))
		if strings.TrimSpace(p.RoE.Notes) != "" {
			fmt.Fprintf(&b, "- RoE notes: %s\n", rtSafeText(p.RoE.Notes))
		}
		fmt.Fprintf(&b, "- OPSEC: level=%s · evidence redaction=%v · cleanup required=%v\n", p.OpSec.Level, p.OpSec.EvidenceRedaction, p.OpSec.CleanupRequired)
		if strings.TrimSpace(p.OpSec.Notes) != "" {
			fmt.Fprintf(&b, "- OPSEC notes: %s\n", rtSafeText(p.OpSec.Notes))
		}
		fmt.Fprintf(&b, "- Budget: actions %d/%d · techniques %d/%d · findings %d/%d · graph nodes %d\n",
			usage["actions"], p.Budget.MaxActions, usage["techniques"], p.Budget.MaxTechniques,
			usage["findings"], p.Budget.MaxFindings, usage["graph_nodes"])
		fmt.Fprintf(&b, "- Cleanup: %d total · %d pending · %d verified\n", usage["cleanup_total"], usage["cleanup_pending"], usage["cleanup_verified"])
		if d.ScopeAvailable {
			b.WriteString("- Derived task/company scope: available; guard/proxy/RoE remain mandatory and fail-closed.\n")
		} else {
			note := strings.TrimSpace(d.ScopeNote)
			if note == "" {
				note = "no positive scope derived from task/company/linked assets"
			}
			fmt.Fprintf(&b, "- Derived scope: ABSENT (%s). Network actions remain fail-closed; do not attempt to bypass guard/proxy. Local planning/registration stays allowed.\n", note)
		}
	}
	if len(d.Techniques) > 0 {
		sort.SliceStable(d.Techniques, func(i, j int) bool { return d.Techniques[i].ID < d.Techniques[j].ID })
		if pt {
			b.WriteString("\nTécnicas ATT&CK registradas:\n")
		} else {
			b.WriteString("\nRecorded ATT&CK techniques:\n")
		}
		for i, t := range d.Techniques {
			if i >= 60 {
				fmt.Fprintf(&b, "- … (+%d)\n", len(d.Techniques)-i)
				break
			}
			target := rtSafeText(t.Target)
			if target == "" {
				target = "—"
			}
			notes := rtSafeText(t.Notes)
			if len(notes) > 160 {
				notes = notes[:160] + "…"
			}
			fmt.Fprintf(&b, "- #%d %s [%s/%s/%s] alvo=%s", t.ID, t.TechniqueID, t.Tactic, t.Phase, t.Status, target)
			if notes != "" {
				fmt.Fprintf(&b, " notas=%s", notes)
			}
			if t.FindingID != nil {
				fmt.Fprintf(&b, " finding=#%d", *t.FindingID)
			}
			b.WriteString("\n")
		}
	}
	if len(d.Nodes) > 0 {
		if pt {
			b.WriteString("\nGrafo de credenciais/pivôs/loot (secret_ref opaco apenas):\n")
		} else {
			b.WriteString("\nCredential/pivot/loot graph (opaque secret_ref only):\n")
		}
		for i, n := range d.Nodes {
			if i >= 60 {
				fmt.Fprintf(&b, "- … (+%d)\n", len(d.Nodes)-i)
				break
			}
			parent := ""
			if n.ParentID != nil {
				parent = fmt.Sprintf(" pai=#%d", *n.ParentID)
			}
			ref := ""
			if safeRef := rtSafeRef(n.SecretRef); safeRef != "" {
				ref = " ref=" + safeRef
			}
			// Attributes are intentionally not echoed into prompts: legacy rows may
			// still contain raw secret values under arbitrary keys; only the
			// validated/opaque label and secret_ref (redacted if invalid) are injected.
			fmt.Fprintf(&b, "- #%d %s %q [%s]%s%s\n", n.ID, n.Kind, rtSafeText(n.Label), n.Confidence, parent, ref)
		}
	}
	pending := make([]string, 0)
	for _, c := range d.Cleanup {
		if c.Status != "verified" {
			pending = append(pending, fmt.Sprintf("#%d %s (%s) target=%s note=%s", c.ID, rtSafeText(c.Action), c.Status, dashIfEmpty(rtSafeText(c.Target)), dashIfEmpty(rtSafeText(c.Note))))
		}
	}
	if len(pending) > 0 {
		if pt {
			b.WriteString("\nLimpeza pendente (verificar/remover e marcar verified antes de concluir):\n")
		} else {
			b.WriteString("\nPending cleanup (remove/restore and mark verified before completing):\n")
		}
		for i, s := range pending {
			if i >= 40 {
				fmt.Fprintf(&b, "- … (+%d)\n", len(pending)-i)
				break
			}
			b.WriteString("- " + s + "\n")
		}
	}
	if pt {
		b.WriteString(`
Instruções operacionais de execução real (não apenas recomendar):
- Execute de verdade as ações autorizadas usando as ferramentas locais disponíveis (Bash, toolchain/wrappers habilitados, skills/MCP/browser/Playwright e web_search permitidos). Todo processo/script/MCP/browser roda no sandbox rootless por run; egresso de alvo somente pelo proxy fixado/guard/RoE e web_search pelo proxy controlado com allowlist. Cada passo deve produzir evidência real (saída de comando, requisição/resposta, artefato).
- Respeite integralmente RoE/escopo/no_touch/janela/fuso/OPSEC/limites/guard/proxy. Nunca contorne guard, proxy ou sandbox; fora da janela ou sem escopo, não faça rede. No-touch nunca deve ser tocado (host/curinga/IP/CIDR; URL bloqueia host+subdomínios).
- Progrida o plano com as ferramentas: redteam_plan_status (ler), redteam_advance_phase (fase/status), redteam_record_technique (ATT&CK/alvo/status), redteam_record_node (credential/pivot/loot/target/identity; secret_ref opaco obrigatório para credential), redteam_record_cleanup (adicionar/atualizar limpeza). Registre cada técnica/achado/limpeza imediatamente; não deixe para o final.
- Vulnerabilidades confirmadas e evidências seguem o fluxo normal (report_finding/record_fact/insert_assets + verificação independente). Técnicas planned/executed sem evidência não viram finding.
- Segredos: NUNCA grave, cole, logue ou transcreva senha/token/chave/cookie em args, notas, grafo, fatos ou transcript. Registre apenas referências opacas secret_ref (vault:// etc.). O cofre local resolve vault:// do operador de forma efêmera e auditada: no Bash você pode passar secrets: {"chave":"vault://..."} (vira ARTEX_SECRET_<CHAVE> só no processo filho e a saída é redigida); wrappers AD/network aceitam --password-ref/--hash-ref (vault://). Referências de outros esquemas (secret://, cred://, ref://) permanecem material externo do operador fora do transcript. Nunca tente imprimir/dump env; valores são redigidos mas não devem ir para o transcript; revogue/rotacione no cofre quando terminar.
- P12 sessões de rede gerenciadas: quando network_sessions e raw_sockets estiverem explicitamente habilitados no perfil pentest/redteam, use network_session_start (kinds socks/port_forward/listener/reverse_shell/c2; tool pivot ou socat; TTL limitado à janela RoE) e network_session_stop/network_session_list. Elas rodam no sandbox rootless com DirectCIDRs do escopo, criam nó pivot+cleanup no grafo redteam e são encerradas por TTL/kill switch; runs Bash seguintes da mesma task podem usar 127.0.0.1:<local_port>. Listeners/reverse shells/C2 externos exigem relay/infra autorizada do operador; nunca contorne escopo/RoE.
- P12 wrappers AD/rede: em pentest/redteam use artex-bounty-tool nmap|nxc|netexec|impacket|certipy|bloodhound|enum4linux (execução server-side com escopo/RoE/janela, saída JSON e refs do cofre); binários crus continuam ocultos/bloqueados no sandbox.
- Ao concluir, valide a limpeza (status verified) e só então marque status completed na fase objective via redteam_advance_phase; o gate de limpeza/budget é aplicado pelo servidor.
`)
	} else {
		b.WriteString(`
Operational instructions for real execution (not just recommendations):
- Actually execute the authorized steps with the available local tools (Bash, enabled toolchain/wrappers, permitted skills/MCP/browser/Playwright and web_search). Every process/script/MCP/browser runs in the per-run rootless sandbox; target egress only through the pinned proxy/guard/RoE and web_search through the allowlisted controlled proxy. Every step must produce real evidence (command output, request/response, artifact).
- Respect RoE/scope/no_touch/window/timezone/OPSEC/limits/guard/proxy in full. Never bypass guard, proxy or sandbox; outside the window or without scope do not use the network. Never touch no-touch targets (host/wildcard/IP/CIDR; URL blocks the host and subdomains).
- Advance the plan with the tools: redteam_plan_status (read), redteam_advance_phase (phase/status), redteam_record_technique (ATT&CK/target/status), redteam_record_node (credential/pivot/loot/target/identity; opaque secret_ref required for credential), redteam_record_cleanup (add/update cleanup). Record every technique/finding/cleanup immediately; do not defer to the end.
- Confirmed vulnerabilities and evidence still follow the normal flow (report_finding/record_fact/insert_assets + independent verification). Planned/executed techniques without evidence are not findings.
- Secrets: NEVER store, paste, log or transcribe passwords/tokens/keys/cookies in args, notes, graph, facts or transcript. Only opaque secret_ref references (vault:// etc.). The local vault resolves operator-stored vault:// refs ephemerally and audited: Bash accepts secrets: {"key":"vault://..."} (injected as ARTEX_SECRET_<KEY> only in the child process and output is redacted); AD/network wrappers accept --password-ref/--hash-ref (vault://). Other schemes (secret://, cred://, ref://) remain external operator material outside the transcript. Never dump env; values are redacted but must not enter the transcript; revoke/rotate in the vault when done.
- P12 managed network sessions: when network_sessions and raw_sockets are explicitly enabled for the pentest/redteam profile, use network_session_start (kinds socks/port_forward/listener/reverse_shell/c2; tool pivot or socat; TTL clamped to RoE window) and network_session_stop/network_session_list. They run in the rootless sandbox with scope DirectCIDRs, create a redteam pivot node + cleanup item and are terminated by TTL/kill switch; later Bash runs of the same task may use 127.0.0.1:<local_port>. External listeners/reverse shells/C2 require operator relay/authorized infrastructure; never bypass scope/RoE.
- P12 AD/network wrappers: in pentest/redteam use artex-bounty-tool nmap|nxc|netexec|impacket|certipy|bloodhound|enum4linux (server-side execution with scope/RoE/window, JSON output and vault refs); raw binaries stay hidden/blocked in the sandbox.
- When finishing, verify cleanup (status verified) and only then mark status completed in the objective phase via redteam_advance_phase; the server enforces the cleanup/budget gate.
`)
	}
	return b.String()
}

func dashIfEmpty(s string) string {
	if strings.TrimSpace(s) == "" {
		return "—"
	}
	return strings.TrimSpace(s)
}
