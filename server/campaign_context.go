package server

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

const (
	campaignContextScopeSampleLimit = 30
	campaignContextAssetSampleLimit = 30
)

// loadTaskCampaignContextData reads current PostgreSQL state for a bounty task
// and assembles the pure CampaignContextData passed to the agent context
// builders. Returns (nil, nil) for non-bounty tasks (pentest/redteam), even
// when a campaign_id metadata link is present.
func loadTaskCampaignContextData(pg *db.DB, taskID int64) (*agent.CampaignContextData, error) {
	if pg == nil || taskID <= 0 {
		return nil, nil
	}
	task, err := pg.GetTask(taskID)
	if err != nil || task == nil {
		return nil, err
	}
	if task.EngagementMode != db.EngagementModeBounty {
		return nil, nil
	}

	view, err := pg.GetTaskCampaignStateView(taskID)
	if err != nil {
		return nil, err
	}
	if view == nil || !view.Applicable {
		return nil, nil
	}

	data := &agent.CampaignContextData{
		EngagementMode: task.EngagementMode,
		StopReason:     view.StopReason,
		StoppedAt:      view.StoppedAt,
	}
	if view.ProgramID != nil {
		data.ProgramID = *view.ProgramID
	}
	if view.CampaignID != nil {
		data.CampaignID = *view.CampaignID
	}
	if view.PolicyID != nil {
		data.PolicyID = *view.PolicyID
	}
	if view.PolicySnapshot != nil {
		pol := *view.PolicySnapshot
		// Submission templates are never injected into execution contexts.
		pol.SubmissionTemplate = db.SubmissionTemplate{}
		// Enforce non-secret whitelist on test accounts defensively.
		pol.TestAccounts = agent.WhitelistTestAccounts(pol.TestAccounts)
		data.Policy = pol
		data.PolicyName = pol.Name
	}

	if data.CampaignID > 0 {
		if camp, err := pg.GetCampaign(data.CampaignID); err == nil && camp != nil {
			data.CampaignName = camp.Name
			data.CampaignStatus = camp.Status
		}
	}

	if data.ProgramID > 0 {
		if prog, err := pg.GetProgram(data.ProgramID); err == nil && prog != nil {
			data.ProgramName = prog.Name
			data.CompanyID = prog.CompanyID
			if err := populateCompanyScopeSummary(pg, prog.CompanyID, data); err != nil {
				return nil, err
			}
		}
	}

	if view.Usage != nil {
		cu := view.Usage.Campaign
		var campDL *time.Time
		if cu.ClockStartedAt != nil && cu.Budget.TimeSeconds > 0 {
			d := cu.ClockStartedAt.UTC().Add(time.Duration(cu.Budget.TimeSeconds) * time.Second)
			campDL = &d
		}
		if data.CampaignStatus == "" {
			data.CampaignStatus = cu.Status
		}
		data.CampaignBudget = agent.CampaignBudgetStatus{
			TimeLimitSec:     cu.Budget.TimeSeconds,
			TimeElapsedSec:   cu.ElapsedSeconds,
			TimeRemainingSec: cu.TimeRemainingSeconds,
			ClockStartedAt:   cu.ClockStartedAt,
			DeadlineAt:       campDL,
			TokensLimit:      cu.Budget.MaxTokens,
			TokensConsumed:   cu.TokensConsumed,
			TokensReserved:   cu.TokensReserved,
			TokensRemaining:  cu.TokensRemaining,
			CostLimitUSD:     cu.Budget.MaxCostUSD,
			CostConsumedUSD:  cu.CostConsumed,
			CostReservedUSD:  cu.CostReserved,
			CostRemainingUSD: cu.CostRemaining,
		}

		tu := view.Usage.Task
		var effBudget db.TaskBudget
		if view.EffectiveBudget != nil {
			effBudget = *view.EffectiveBudget
		}
		var taskDL *time.Time
		if view.StartedAt != nil && effBudget.TimeSeconds > 0 {
			d := view.StartedAt.UTC().Add(time.Duration(effBudget.TimeSeconds) * time.Second)
			taskDL = &d
		}
		data.TaskBudget = agent.TaskBudgetStatus{
			TaskID:           taskID,
			TimeLimitSec:     effBudget.TimeSeconds,
			TimeElapsedSec:   tu.TimeElapsedSeconds,
			TimeRemainingSec: tu.TimeRemainingSeconds,
			FirstRunAt:       view.StartedAt,
			DeadlineAt:       taskDL,
			LegacyDeadlineAt: task.DeadlineAt,
			TokensLimit:      effBudget.MaxTokens,
			TokensConsumed:   tu.TokensUsed,
			TokensReserved:   tu.TokensReserved,
			TokensRemaining:  tu.TokensRemaining,
			CostLimitUSD:     effBudget.MaxCostUSD,
			CostConsumedUSD:  tu.CostUsed,
			CostReservedUSD:  tu.CostReserved,
			CostRemainingUSD: tu.CostRemaining,
		}
	}

	if view.EffectiveStagnation != nil {
		data.Stagnation = agent.CampaignStagnationStatus{
			Enabled:        view.EffectiveStagnation.Enabled,
			WindowSeconds:  view.EffectiveStagnation.WindowSeconds,
			LastProgressAt: view.LastProgressAt,
		}
	}

	return data, nil
}

// populateCompanyScopeSummary populates read-only positive scope rules and
// company asset counts/samples (without credentials/auth) in deterministic order.
func populateCompanyScopeSummary(pg *db.DB, companyID int64, data *agent.CampaignContextData) error {
	if pg == nil || companyID <= 0 || data == nil {
		return nil
	}
	if comp, err := pg.Companies().GetCompany(companyID); err != nil {
		return err
	} else if comp != nil {
		data.CompanyName = comp.Name
	}

	// company_scope rules (already ORDER BY id ASC).
	scopeRules, err := pg.Companies().GetScope(companyID)
	if err != nil {
		return err
	}
	data.CompanyScopeTotal = len(scopeRules)
	limitRules := len(scopeRules)
	if limitRules > campaignContextScopeSampleLimit {
		limitRules = campaignContextScopeSampleLimit
	}
	rules := make([]agent.CampaignScopeRuleSummary, 0, limitRules)
	for i := 0; i < limitRules; i++ {
		r := scopeRules[i]
		val := r.Domain
		if val == "" {
			val = r.Net
		}
		if val == "" {
			val = r.Value
		}
		if val == "" {
			val = r.Raw
		}
		rules = append(rules, agent.CampaignScopeRuleSummary{
			Kind:  r.Kind,
			Value: val,
		})
	}
	data.CompanyScopeRules = rules

	// Company assets: total + counts by type + deterministic id-ordered sample.
	// Deliberately never selects assets.auth or any credential columns.
	totalAssets, err := pg.Assets().CountByCompany(companyID, "")
	if err != nil {
		return err
	}
	data.CompanyAssetsTotal = totalAssets
	if totalAssets == 0 {
		return nil
	}

	byType := map[string]int{}
	typeRows, err := pg.Query(`
SELECT type, COUNT(*)
FROM assets
WHERE company_id = $1
GROUP BY type
ORDER BY type ASC`, companyID)
	if err != nil {
		return err
	}
	for typeRows.Next() {
		var typ string
		var cnt int
		if err := typeRows.Scan(&typ, &cnt); err != nil {
			typeRows.Close()
			return err
		}
		byType[typ] = cnt
	}
	if err := typeRows.Err(); err != nil {
		typeRows.Close()
		return err
	}
	typeRows.Close()
	data.CompanyAssetsByType = byType

	sampleRows, err := pg.Query(`
SELECT type,
       COALESCE(domain, ''),
       COALESCE(url, ''),
       COALESCE(ip, ''),
       COALESCE(method, ''),
       COALESCE(app_name, ''),
       COALESCE(bundle_id, '')
FROM assets
WHERE company_id = $1
ORDER BY id ASC
LIMIT $2`, companyID, campaignContextAssetSampleLimit)
	if err != nil {
		return err
	}
	defer sampleRows.Close()

	samples := make([]agent.CampaignAssetSample, 0, campaignContextAssetSampleLimit)
	for sampleRows.Next() {
		var typ, domain, rawURL, ip, method, appName, bundleID string
		if err := sampleRows.Scan(&typ, &domain, &rawURL, &ip, &method, &appName, &bundleID); err != nil {
			return err
		}
		label := formatAssetSampleLabel(typ, domain, rawURL, ip, method, appName, bundleID)
		if label == "" {
			continue
		}
		samples = append(samples, agent.CampaignAssetSample{
			Type:  typ,
			Label: label,
		})
	}
	if err := sampleRows.Err(); err != nil {
		return err
	}
	data.CompanyAssetSamples = samples
	return nil
}

func formatAssetSampleLabel(typ, domain, rawURL, ip, method, appName, bundleID string) string {
	switch typ {
	case "endpoint":
		target := strings.TrimSpace(rawURL)
		if target == "" {
			target = strings.TrimSpace(domain)
		}
		m := strings.TrimSpace(method)
		if m != "" && target != "" {
			return fmt.Sprintf("%s %s", m, target)
		}
		return target
	case "service":
		if s := strings.TrimSpace(rawURL); s != "" {
			return s
		}
		if s := strings.TrimSpace(domain); s != "" {
			return s
		}
		return strings.TrimSpace(ip)
	case "root_domain", "subdomain":
		return strings.TrimSpace(domain)
	case "ip":
		return strings.TrimSpace(ip)
	case "app":
		if s := strings.TrimSpace(appName); s != "" {
			return s
		}
		return strings.TrimSpace(bundleID)
	default:
		for _, cand := range []string{rawURL, domain, ip, appName, bundleID} {
			if s := strings.TrimSpace(cand); s != "" {
				return s
			}
		}
		return ""
	}
}

func buildPlannerCampaignContextForTask(pg *db.DB, taskID int64) string {
	data, err := loadTaskCampaignContextData(pg, taskID)
	if err != nil {
		log.Printf("[campaign-context] task %d planner context load failed: %v", taskID, err)
		return ""
	}
	if data == nil {
		return ""
	}
	out := agent.BuildPlannerCampaignContext(*data)
	if data.ProgramID > 0 {
		if mem, merr := pg.ProgramMemoryDigest(context.Background(), data.ProgramID, 8); merr == nil && strings.TrimSpace(mem) != "" {
			out += "\n\n" + mem
		}
	}
	return out
}

func buildWorkerCampaignContextForTask(pg *db.DB, taskID int64) string {
	data, err := loadTaskCampaignContextData(pg, taskID)
	if err != nil {
		log.Printf("[campaign-context] task %d worker context load failed: %v", taskID, err)
		return ""
	}
	if data == nil {
		return ""
	}
	out := agent.BuildWorkerCampaignContext(*data)
	if data.ProgramID > 0 {
		if mem, merr := pg.ProgramMemoryDigest(context.Background(), data.ProgramID, 8); merr == nil && strings.TrimSpace(mem) != "" {
			out += "\n\n" + mem
		}
	}
	return out
}
