package server

import (
	"context"
	"log"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// redteamRuntimeContext builds the live red-team plan/RoE/OPSEC/budget/usage/
// techniques/graph/cleanup block injected into planner/worker/mainagent/chat
// prompts for engagement_mode=redteam tasks. Missing scope never opens network
// access: the deterministic guard/proxy remain fail-closed and the prompt states
// the blocker explicitly.
func (s *Server) redteamRuntimeContext(ctx context.Context, taskID int64, role string) string {
	if s == nil || s.m == nil || s.m.pg == nil || taskID <= 0 {
		return ""
	}
	data := agent.RedTeamContextData{Role: role}
	plan, err := s.m.pg.EnsureRedTeamPlan(taskID)
	if err != nil {
		log.Printf("[redteam] task %d ensure plan failed: %v", taskID, err)
		data.ScopeNote = "plan load failed (fail-closed)"
		return agent.BuildRedTeamRuntimeContext(data)
	}
	data.Plan = plan
	if techs, err := s.m.pg.ListRedTeamTechniques(taskID); err == nil {
		data.Techniques = techs
	}
	if nodes, err := s.m.pg.ListRedTeamNodes(taskID); err == nil {
		data.Nodes = nodes
	}
	if cleanup, err := s.m.pg.ListRedTeamCleanup(taskID); err == nil {
		data.Cleanup = cleanup
	}
	if findings, err := s.m.pg.CountTaskFindings(taskID); err == nil {
		data.Findings = findings
	}
	if pol, err := s.m.pg.LoadTaskEgressPolicy(taskID); err != nil {
		data.ScopeNote = "policy load error (fail-closed): " + db.SanitizeVerificationText(err.Error(), 160)
	} else if pol == nil {
		data.ScopeNote = "no positive scope derived from task/company/linked assets (fail-closed)"
	} else {
		data.ScopeAvailable = true
	}
	if role == "" {
		role = "agent"
	}
	block := agent.BuildRedTeamRuntimeContext(data)
	if strings.TrimSpace(block) == "" {
		return ""
	}
	return block
}
