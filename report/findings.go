package report

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// 취약점 페이지의 「내보내기」용 렌더링: 여러 건의 findings 테이블 행을 요약 Markdown,
// 개별 Markdown, 또는 CSV 로 렌더링한다. JSON 은 server 계층이 DTO 로 직접 직렬화하므로
// 여기서는 다루지 않는다.

// sortFindingsForExport 는 심각도 내림차순, 그다음 시각 역순으로 정렬한다. 요약 보고서의 그룹화와 동일하다.
func sortFindingsForExport(fs []*db.DBFinding) {
	sort.SliceStable(fs, func(i, j int) bool {
		ri, rj := sevRank[fs[i].Severity], sevRank[fs[j].Severity]
		if ri != rj {
			return ri < rj // sevRank 는 값이 작을수록 심각하다
		}
		return fs[i].CreatedAt.After(fs[j].CreatedAt)
	})
}

// findingTitle 은 취약점의 사람이 읽을 수 있는 제목을 고른다: 이름 → 유형 → 「미분류」.
func findingTitle(f *db.DBFinding) string {
	return nz(f.Name, nz(f.VulnClass, cat().uncategorized))
}

// FindingsMarkdown 은 여러 건의 findings 를 하나의 요약 보고서로 통합한다(요약 + 심각도별
// 그룹화, 각 건은 유형/상태/소속 작업/증거/상세 보고서를 포함). 활성 언어를 따른다.
func FindingsMarkdown(fs []*db.DBFinding, generatedAt time.Time) string {
	c := cat()
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	var b strings.Builder
	b.WriteString(c.findingsSummary + "\n\n")
	b.WriteString(fmt.Sprintf(c.generatedAtLabel+"\n", generatedAt.Format("2006-01-02 15:04:05")))
	b.WriteString(fmt.Sprintf(c.findingsTotalFmt+"\n\n", len(items)))

	// 요약: 심각도별 집계.
	counts := map[string]int{}
	for _, f := range items {
		counts[f.Severity]++
	}
	b.WriteString(c.summaryHeading + "\n\n")
	b.WriteString(fmt.Sprintf("| %s | %s |\n| --- | --- |\n", c.severityCol, c.countCol))
	for _, key := range []string{"critical", "high", "medium", "low"} {
		b.WriteString(fmt.Sprintf("| %s | %d |\n", c.severity[key], counts[key]))
	}
	b.WriteString("\n")

	if len(items) == 0 {
		b.WriteString(c.noMatch + "\n")
		return b.String()
	}

	b.WriteString(c.detailsHeading + "\n\n")
	for i, f := range items {
		b.WriteString(fmt.Sprintf("### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), findingTitle(f)))
		if f.VulnClass != "" {
			b.WriteString(fmt.Sprintf(c.typeLabel+"\n", f.VulnClass))
		}
		b.WriteString(fmt.Sprintf(c.statusLabel+"\n", nz(f.Status, "pending")))
		if desc := strings.TrimSpace(f.TaskDescription); desc != "" {
			b.WriteString(fmt.Sprintf(c.taskLabel+"\n", desc))
		}
		b.WriteString(fmt.Sprintf(c.foundAtLabel+"\n\n", f.CreatedAt.Format("2006-01-02 15:04:05")))
		if s := strings.TrimSpace(f.Summary); s != "" {
			b.WriteString(fmt.Sprintf("%s\n\n", s))
		}
		if e := strings.TrimSpace(f.Evidence); e != "" {
			b.WriteString(fmt.Sprintf("%s\n\n```\n%s\n```\n\n", c.evidenceLabel, e))
		}
		if rep := strings.TrimSpace(f.Report); rep != "" {
			b.WriteString(c.detailedReportLabel + "\n\n")
			b.WriteString(rep)
			b.WriteString("\n\n")
		}
		b.WriteString(findingTrafficMarkdown(f, false))
		b.WriteString("---\n\n")
	}
	return b.String()
}

// SingleFindingMarkdown 은 개별 취약점을 독립된 Markdown 한 건으로 렌더링한다(「취약점 하나당 파일 하나」 묶음에 사용).
func SingleFindingMarkdown(f *db.DBFinding, generatedAt time.Time) string {
	c := cat()
	var b strings.Builder
	fmt.Fprintf(&b, "# [%s] %s"+"\n\n", strings.ToUpper(nz(f.Severity, "info")), findingTitle(f))
	if f.VulnClass != "" {
		b.WriteString(fmt.Sprintf(c.typeLabel+"\n", f.VulnClass))
	}
	b.WriteString(fmt.Sprintf(c.severityLabel+"\n", nz(f.Severity, "info")))
	b.WriteString(fmt.Sprintf(c.statusLabel+"\n", nz(f.Status, "pending")))
	if desc := strings.TrimSpace(f.TaskDescription); desc != "" {
		b.WriteString(fmt.Sprintf(c.taskLabel+"\n", desc))
	}
	b.WriteString(fmt.Sprintf(c.foundAtLabel+"\n", f.CreatedAt.Format("2006-01-02 15:04:05")))
	b.WriteString(fmt.Sprintf(c.generatedAtLabel+"\n\n", generatedAt.Format("2006-01-02 15:04:05")))
	if s := strings.TrimSpace(f.Summary); s != "" {
		b.WriteString(fmt.Sprintf("%s\n\n%s\n\n", c.overviewHeading, s))
	}
	if e := strings.TrimSpace(f.Evidence); e != "" {
		b.WriteString(fmt.Sprintf("%s\n\n```\n%s\n```\n\n", c.tplEvidence, e))
	}
	if rep := strings.TrimSpace(f.Report); rep != "" {
		b.WriteString(c.tplReportSection + "\n\n")
		b.WriteString(rep)
		b.WriteString("\n")
	}
	b.WriteString(findingTrafficMarkdown(f, true))
	return b.String()
}

var unsafeFilenameChars = regexp.MustCompile(`[^\p{Han}\p{L}\p{N}._-]+`)

// FindingFilename 은 「취약점 하나당 파일 하나」를 위해 안전한 .md 파일 이름을 생성한다.
// 예: `critical_SQL주입_#123.md`. 경로 구분자와 제어 문자를 제거하여 zip 내 비정상 경로를 막는다.
func FindingFilename(f *db.DBFinding) string {
	sev := nz(f.Severity, "info")
	title := findingTitle(f)
	name := fmt.Sprintf("%s_%s_#%d", sev, title, f.ID)
	name = unsafeFilenameChars.ReplaceAllString(name, "_")
	name = strings.Trim(name, "._")
	if name == "" {
		name = fmt.Sprintf("finding_%d", f.ID)
	}
	// 방어적 처리: 경로를 한 번 더 벗겨 zip slip 을 차단한다.
	name = path.Base(name)
	if len(name) > 120 {
		name = name[:120]
	}
	return name + ".md"
}

// FindingsCSV 는 여러 건의 findings 를 CSV 로 렌더링한다(UTF-8 BOM 포함, Excel 이 한글을
// 올바르게 인식하도록). 긴 report/evidence 전문은 담지 않고 요약 성격의 필드만 넣는다.
// 전문이 필요하면 Markdown/JSON 으로 내보낸다.
func FindingsCSV(fs []*db.DBFinding) []byte {
	c := cat()
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	var buf bytes.Buffer
	buf.WriteString("\xEF\xBB\xBF") // UTF-8 BOM
	w := csv.NewWriter(&buf)
	_ = w.Write(c.csvHeaders)
	for _, f := range items {
		_ = w.Write([]string{
			fmt.Sprintf("%d", f.ID),
			findingTitle(f),
			f.VulnClass,
			nz(f.Severity, "info"),
			nz(f.Status, "pending"),
			f.TaskDescription,
			f.CreatedAt.Format("2006-01-02 15:04:05"),
			strings.TrimSpace(f.Summary),
			fmt.Sprint(len(f.TrafficBindings)), findingTrafficIDs(f),
		})
	}
	w.Flush()
	return buf.Bytes()
}

func findingTrafficIDs(f *db.DBFinding) string {
	ids := make([]string, 0, len(f.TrafficBindings))
	for _, b := range f.TrafficBindings {
		ids = append(ids, fmt.Sprint(b.ID))
	}
	return strings.Join(ids, ",")
}

func findingTrafficMarkdown(f *db.DBFinding, attachments bool) string {
	c := cat()
	stale := f.Report != "" && f.EvidenceVersion != f.ReportEvidenceVersion
	if len(f.TrafficBindings) == 0 && !stale {
		return ""
	}
	var out strings.Builder
	out.WriteString("\n" + c.trafficHeading + "\n\n")
	out.WriteString(fmt.Sprintf(c.trafficVersionFmt+"\n\n", f.EvidenceVersion, len(f.TrafficBindings)))
	if stale {
		out.WriteString(c.trafficStale + "\n\n")
	}
	for i, b := range f.TrafficBindings {
		out.WriteString(fmt.Sprintf(c.trafficItemFmt+"\n", i+1, b.ID, b.Role, b.Snapshot.Method, strings.ReplaceAll(b.Snapshot.URL, "`", "%60"), b.Snapshot.Status))
		if b.Note != "" {
			out.WriteString(fmt.Sprintf("   %s\n", strings.ReplaceAll(b.Note, "\n", "\n   ")))
		}
		if attachments {
			out.WriteString(fmt.Sprintf("   [%s](evidence/%d/%d/request.http) · [%s](evidence/%d/%d/response.http)\n",
				c.requestMsg, f.ID, b.ID, c.responseMsg, f.ID, b.ID))
		}
	}
	out.WriteString("\n")
	return out.String()
}
