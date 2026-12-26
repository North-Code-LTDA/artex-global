// Package report renders a deliverable Markdown report from the exploration
// graph: confirmed findings (with severity/evidence) (docs §15 P5).
package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Input bundles what the report needs.
type Input struct {
	Title       string
	Goal        string
	GeneratedAt time.Time
	AssetCounts map[string]int
	Findings    []*db.Node
}

type findingView struct {
	VulnClass string
	Name      string
	Severity  string
	Summary   string
	PoC       string
}

func parseFinding(n *db.Node) findingView {
	var p struct {
		VulnClass string `json:"vulnclass"`
		Name      string `json:"name"`
		Severity  string `json:"severity"`
		Summary   string `json:"summary"`
		Evidence  struct {
			PoC string `json:"poc"`
		} `json:"evidence"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return findingView{p.VulnClass, p.Name, p.Severity, p.Summary, p.Evidence.PoC}
}

var sevRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "": 4}

// Markdown renders the report in the active output language.
func Markdown(in Input) string {
	c := cat()
	var b strings.Builder
	b.WriteString(fmt.Sprintf(c.reportTitleFmt+"\n\n", nz(in.Title, c.unnamedTask)))
	b.WriteString(fmt.Sprintf(c.goalLabel+"\n", nz(in.Goal, c.unspecified)))
	b.WriteString(fmt.Sprintf(c.generatedAtLabel+"\n\n", in.GeneratedAt.Format("2006-01-02 15:04:05")))

	// summary
	b.WriteString(c.summaryHeading + "\n\n")
	b.WriteString(fmt.Sprintf(c.confirmedFindings+"\n", len(in.Findings)))
	b.WriteString(c.assetsLabel)
	var types []string
	for t := range in.AssetCounts {
		types = append(types, t)
	}
	sort.Strings(types)
	for i, t := range types {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%s %d", t, in.AssetCounts[t])
	}
	b.WriteString("\n\n")

	// findings
	b.WriteString(c.findingsHeading + "\n\n")
	if len(in.Findings) == 0 {
		b.WriteString(c.noFindings + "\n\n")
	} else {
		fs := make([]findingView, 0, len(in.Findings))
		for _, n := range in.Findings {
			fs = append(fs, parseFinding(n))
		}
		sort.SliceStable(fs, func(i, j int) bool { return sevRank[fs[i].Severity] < sevRank[fs[j].Severity] })
		for i, f := range fs {
			b.WriteString(fmt.Sprintf(c.findingHeadingFmt+"\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), nz(f.Name, nz(f.VulnClass, c.uncategorized))))
			b.WriteString(fmt.Sprintf("%s\n\n", nz(f.Summary, "")))
			if f.PoC != "" {
				b.WriteString(fmt.Sprintf("%s\n\n```\n%s\n```\n\n", c.pocEvidence, f.PoC))
			}
		}
	}

	return b.String()
}

func nz(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}
