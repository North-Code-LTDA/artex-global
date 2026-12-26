package db

import "testing"

func TestP10CloneEgressPolicyDataDeepCopy(t *testing.T) {
	allowed := []string{"GET", "POST"}
	tps, rpm, maxc := 1.5, 60.0, 2
	orig := &EgressPolicyData{
		CompanyID: 42,
		Scope:     EgressScope{Domains: []string{"example.com"}, Hosts: []string{"a.example.com"}, Networks: []string{"10.0.0.0/8"}, IPs: []string{"203.0.113.1"}},
		Policy: Policy{
			Name: "p", Exclusions: []PolicyExclusion{{Type: "subdomain", Value: "x.example.com"}},
			RateLimits:         []RateLimitRule{{Target: "host", TargetValue: "example.com", RequestsPerSecond: &tps, RequestsPerMinute: &rpm, MaxConcurrent: &maxc}},
			Window:             PolicyWindow{Timezone: "UTC", DaysOfWeek: []string{"Mon"}},
			AllowedMethods:     &allowed,
			TestAccounts:       []TestAccount{{Label: "acct", Identifier: "user@example.com", Role: "tester"}},
			KnownIssues:        []KnownIssue{{Title: "known", Description: "desc", Disposition: "accepted"}},
			SubmissionTemplate: SubmissionTemplate{TitleExample: "t", BodyMarkdown: "body", Fields: []SubmissionTemplateField{{Name: "id", Label: "ID"}}},
		},
	}
	cp := cloneEgressPolicyData(orig)
	cp.Scope.Domains[0] = "mut.example"
	cp.Policy.Exclusions[0].Value = "mut.example"
	cp.Policy.RateLimits[0].TargetValue = "mut.example"
	*cp.Policy.RateLimits[0].RequestsPerSecond = 99
	*cp.Policy.RateLimits[0].RequestsPerMinute = 99
	*cp.Policy.RateLimits[0].MaxConcurrent = 99
	cp.Policy.Window.DaysOfWeek[0] = "Sun"
	(*cp.Policy.AllowedMethods)[0] = "DELETE"
	cp.Policy.TestAccounts[0].Label = "mut"
	cp.Policy.KnownIssues[0].Title = "mut"
	cp.Policy.SubmissionTemplate.Fields[0].Name = "mut"
	if orig.Scope.Domains[0] != "example.com" || orig.Policy.Exclusions[0].Value != "x.example.com" ||
		orig.Policy.RateLimits[0].TargetValue != "example.com" || *orig.Policy.RateLimits[0].RequestsPerSecond != 1.5 ||
		*orig.Policy.RateLimits[0].RequestsPerMinute != 60 || *orig.Policy.RateLimits[0].MaxConcurrent != 2 ||
		orig.Policy.Window.DaysOfWeek[0] != "Mon" || (*orig.Policy.AllowedMethods)[0] != "GET" ||
		orig.Policy.TestAccounts[0].Label != "acct" || orig.Policy.KnownIssues[0].Title != "known" ||
		orig.Policy.SubmissionTemplate.Fields[0].Name != "id" {
		t.Fatalf("clone shared nested slices with original: %+v", orig)
	}
}
