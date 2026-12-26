package server

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
	"github.com/Autumn-27/norma/skill"
)

const (
	configBundleSchemaVersion = 1
	configMaxBodyBytes        = 8 << 20
	configMaxPromptBytes      = 1 << 20
	configMaxSkillFileBytes   = 256 << 10
	configMaxSkillTotalBytes  = 4 << 20
	configMaxPrompts          = 200
	configMaxSkills           = 100
	configMaxSkillFiles       = 500
	configMaxReportTemplates  = 32
	configMaxSkillDirSkills   = 100
	configMaxSkillDirBytes    = 16 << 20
)

type configPromptEntry struct {
	AgentKey       string `json:"agent_key"`
	EngagementMode string `json:"engagement_mode"`
	Template       string `json:"template"`
}

type configSkillEntry struct {
	Name  string            `json:"name"`
	Files map[string]string `json:"files"`
}

// configBundle is the deterministic config-as-code document exported/imported
// from Git. It intentionally contains only prompts, report templates and skills
// (never settings with secrets, API tokens, DB rows, traffic or campaign data).
type configBundle struct {
	SchemaVersion   int                 `json:"schema_version"`
	Prompts         []configPromptEntry `json:"prompts"`
	ReportTemplates map[string]string   `json:"report_templates"`
	Skills          []configSkillEntry  `json:"skills"`
}

func (s *Server) buildConfigBundle(pg *db.DB) (*configBundle, error) {
	b := &configBundle{
		SchemaVersion:   configBundleSchemaVersion,
		Prompts:         []configPromptEntry{},
		ReportTemplates: map[string]string{},
		Skills:          []configSkillEntry{},
	}
	agents, err := pg.ListAgents()
	if err != nil {
		return nil, err
	}
	for _, a := range agents {
		for _, mode := range db.ValidPromptModes {
			tmpl, err := pg.CurrentPromptForMode(a.ID, mode)
			if err != nil {
				return nil, err
			}
			if strings.TrimSpace(tmpl) == "" {
				continue
			}
			b.Prompts = append(b.Prompts, configPromptEntry{AgentKey: a.Key, EngagementMode: mode, Template: tmpl})
		}
	}
	for p, body := range s.loadCustomReportTemplates(pg) {
		b.ReportTemplates[p] = body
	}
	if s.skillDir != "" {
		entries, err := os.ReadDir(s.skillDir)
		if err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		totalBytes := 0
		for _, e := range entries {
			name := e.Name()
			if !e.IsDir() || !validSkillName(name) {
				continue
			}
			if len(b.Skills) >= configMaxSkills {
				log.Printf("[config] skipping skill export beyond count limit: %s", name)
				continue
			}
			files, err := readSkillFilesForConfig(filepath.Join(s.skillDir, name))
			if err != nil {
				return nil, err
			}
			if len(files) == 0 {
				continue
			}
			if _, ok := files["SKILL.md"]; !ok {
				log.Printf("[config] skipping skill without SKILL.md during export: %s", name)
				continue
			}
			size := 0
			for _, content := range files {
				size += len(content)
			}
			if totalBytes+size > configMaxSkillTotalBytes {
				log.Printf("[config] skipping skill export beyond total size limit: %s", name)
				continue
			}
			totalBytes += size
			b.Skills = append(b.Skills, configSkillEntry{Name: name, Files: files})
		}
	}
	return b, nil
}

func (s *Server) exportConfigBundle(ctx context.Context, pg *db.DB) (*configBundle, error) {
	return s.buildConfigBundle(pg)
}

func (s *Server) exportConfigAsCode(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	b, err := s.buildConfigBundle(pg)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	raw = append(raw, '\n')
	if r.URL.Query().Get("download") == "1" {
		writeDownload(w, "artex-config.json", "application/json; charset=utf-8", raw)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(200)
	_, _ = w.Write(raw)
}

func readSkillFilesForConfig(root string) (map[string]string, error) {
	out := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == root {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.Type()&os.ModeSymlink != 0 {
			return nil // never export symlink targets
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		if info.Size() > configMaxSkillFileBytes {
			log.Printf("[config] skipping oversized skill file during export: %s", rel)
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			log.Printf("[config] skipping unreadable skill file during export: %s: %v", rel, err)
			return nil
		}
		if !utf8.Valid(raw) {
			log.Printf("[config] skipping non-UTF-8 skill file during export: %s", rel)
			return nil
		}
		out[rel] = string(raw)
		return nil
	})
	return out, err
}

func validConfigRelPath(p string) bool {
	if p == "" || len(p) > 300 || strings.ContainsAny(p, "\\\x00") || strings.HasPrefix(p, "/") || filepath.IsAbs(p) {
		return false
	}
	if filepath.ToSlash(filepath.Clean(p)) != p {
		return false
	}
	for _, part := range strings.Split(p, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

func skillDirEntryUsage(path string) (bytes int) {
	_ = filepath.WalkDir(path, func(p string, d os.DirEntry, err error) error {
		if err != nil || p == path {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if d.Type().IsRegular() {
			if info, ierr := d.Info(); ierr == nil {
				bytes += int(info.Size())
			}
		}
		return nil
	})
	return bytes
}

// skillDirUsage counts valid skill directories and total regular-file bytes
// under skillDir for the global import quota.
func skillDirUsage(root string) (count, bytes int) {
	if root == "" {
		return 0, 0
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return 0, 0
	}
	for _, e := range entries {
		if !e.IsDir() || !validSkillName(e.Name()) {
			continue
		}
		count++
		bytes += skillDirEntryUsage(filepath.Join(root, e.Name()))
	}
	return count, bytes
}

func (s *Server) importConfigAsCode(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	if r.Body == nil {
		writeErr(w, 400, "request body is required")
		return
	}
	var b configBundle
	if err := newJSONDecoder(io.LimitReader(r.Body, configMaxBodyBytes+1), &b); err != nil {
		writeErr(w, 400, "invalid config bundle: "+err.Error())
		return
	}
	if b.SchemaVersion != configBundleSchemaVersion {
		writeErr(w, 400, "unsupported config schema_version")
		return
	}
	if len(b.Prompts) > configMaxPrompts || len(b.Skills) > configMaxSkills || len(b.ReportTemplates) > configMaxReportTemplates {
		writeErr(w, 400, "config bundle exceeds item limits")
		return
	}
	// Validate prompts up front.
	type promptApply struct {
		agentID int64
		mode    string
		tmpl    string
	}
	promptApplies := []promptApply{}
	promptSkipped := 0
	seenPrompt := map[string]bool{}
	for _, pe := range b.Prompts {
		key := strings.TrimSpace(pe.AgentKey)
		if !reAgentKey.MatchString(key) || len(pe.Template) == 0 || len(pe.Template) > configMaxPromptBytes {
			writeErr(w, 400, "invalid prompt entry")
			return
		}
		mode, err := db.NormalizePromptMode(pe.EngagementMode)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		uniq := key + "\x00" + mode
		if seenPrompt[uniq] {
			writeErr(w, 400, "duplicate prompt entry")
			return
		}
		seenPrompt[uniq] = true
		a, err := pg.GetAgentByKey(key)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if a == nil {
			writeErr(w, 400, "unknown agent_key in config bundle: "+key)
			return
		}
		vars, err := pg.PromptVars(a.ID)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if bad := validateTemplate(pe.Template, withGlobalVars(vars)); bad != "" {
			writeErr(w, 400, "invalid prompt template for "+key+": "+bad)
			return
		}
		cur, err := pg.CurrentPromptForMode(a.ID, mode)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if cur == pe.Template {
			promptSkipped++
			continue
		}
		promptApplies = append(promptApplies, promptApply{agentID: a.ID, mode: mode, tmpl: pe.Template})
	}
	// Validate report templates up front.
	reportTemplates := map[string]string{}
	for platform, body := range b.ReportTemplates {
		p := report.NormalizePlatform(platform)
		if p == "" || len(body) > report.MaxReportTemplateBytes || strings.TrimSpace(body) == "" {
			writeErr(w, 400, "invalid report template entry")
			return
		}
		if err := report.ValidateTemplate(p, body); err != nil {
			writeErr(w, 400, "invalid report template for "+p)
			return
		}
		reportTemplates[p] = body
	}
	// Validate and stage skills before touching the live skill directories.
	if len(b.Skills) > 0 && s.skillDir == "" {
		writeErr(w, 400, "skills directory is unavailable")
		return
	}
	seenSkill := map[string]bool{}
	type stagedSkill struct {
		name string
		root string
		dir  string
	}
	staged := []stagedSkill{}
	cleanupStaged := func() {
		for _, st := range staged {
			_ = os.RemoveAll(st.root)
		}
	}
	if len(b.Skills) > 0 {
		if err := os.MkdirAll(s.skillDir, 0o755); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	existingSkills, existingBytes := skillDirUsage(s.skillDir)
	replacedSkills, replacedBytes := 0, 0
	newSkillBytes := 0
	for _, sk := range b.Skills {
		if !validSkillName(sk.Name) || seenSkill[sk.Name] || len(sk.Files) == 0 || len(sk.Files) > configMaxSkillFiles {
			cleanupStaged()
			writeErr(w, 400, "invalid skill entry")
			return
		}
		seenSkill[sk.Name] = true
		live := filepath.Join(s.skillDir, sk.Name)
		relLive, relErr := filepath.Rel(s.skillDir, live)
		if relErr != nil || relLive == ".." || strings.HasPrefix(relLive, ".."+string(os.PathSeparator)) || filepath.IsAbs(relLive) {
			cleanupStaged()
			writeErr(w, 400, "invalid skill entry")
			return
		}
		if st, err := os.Lstat(live); err == nil && st.IsDir() && st.Mode()&os.ModeSymlink == 0 {
			replacedSkills++
			replacedBytes += skillDirEntryUsage(live)
		}
		if _, ok := sk.Files["SKILL.md"]; !ok {
			cleanupStaged()
			writeErr(w, 400, "skill "+sk.Name+" must contain SKILL.md")
			return
		}
		total := 0
		skillSize := 0
		for rel, content := range sk.Files {
			skillSize += len(content)
			if !validConfigRelPath(rel) || len(content) > configMaxSkillFileBytes || !utf8.ValidString(content) {
				cleanupStaged()
				writeErr(w, 400, "invalid skill file path or content")
				return
			}
			total += len(content)
			if total > configMaxSkillTotalBytes {
				cleanupStaged()
				writeErr(w, 400, "skill exceeds total size limit")
				return
			}
		}
		newSkillBytes += skillSize
		tmpRoot, err := os.MkdirTemp(s.skillDir, ".config-import-*")
		if err != nil {
			cleanupStaged()
			writeErr(w, 500, err.Error())
			return
		}
		dir := filepath.Join(tmpRoot, sk.Name)
		var stageErr error
		for rel, content := range sk.Files {
			target := filepath.Join(dir, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				stageErr = err
				break
			}
			if err := os.WriteFile(target, []byte(content), 0o644); err != nil {
				stageErr = err
				break
			}
		}
		if stageErr != nil {
			_ = os.RemoveAll(tmpRoot)
			cleanupStaged()
			writeErr(w, 500, "failed to stage skill")
			return
		}
		reg, err := skill.LoadDir(tmpRoot)
		if err != nil || reg == nil {
			_ = os.RemoveAll(tmpRoot)
			cleanupStaged()
			writeErr(w, 400, "invalid skill "+sk.Name)
			return
		}
		found := false
		for _, loaded := range reg.List() {
			if loaded.Name == sk.Name {
				found = true
				break
			}
		}
		if !found {
			_ = os.RemoveAll(tmpRoot)
			cleanupStaged()
			writeErr(w, 400, "skill "+sk.Name+" failed validation")
			return
		}
		staged = append(staged, stagedSkill{name: sk.Name, root: tmpRoot, dir: dir})
	}
	if len(b.Skills) > 0 {
		finalSkills := existingSkills - replacedSkills + len(b.Skills)
		finalBytes := existingBytes - replacedBytes + newSkillBytes
		if finalSkills > configMaxSkillDirSkills || finalBytes > configMaxSkillDirBytes {
			cleanupStaged()
			writeErr(w, 400, "skills directory quota exceeded")
			return
		}
	}
	// Apply DB changes.
	appliedPrompts := 0
	for _, pa := range promptApplies {
		if _, err := pg.SavePromptForMode(pa.agentID, pa.mode, pa.tmpl, "config-as-code import", "config"); err != nil {
			cleanupStaged()
			writeErr(w, 500, err.Error())
			return
		}
		appliedPrompts++
	}
	if b.ReportTemplates != nil {
		if err := s.saveCustomReportTemplates(pg, reportTemplates); err != nil {
			cleanupStaged()
			writeErr(w, 500, err.Error())
			return
		}
	}
	// Swap skills atomically per skill, rolling back already swapped ones on error.
	type swapRecord struct{ name, backup string }
	swapped := []swapRecord{}
	rollbackSkills := func() {
		for _, sw := range swapped {
			live := filepath.Join(s.skillDir, sw.name)
			_ = os.RemoveAll(live)
			if sw.backup != "" {
				_ = os.Rename(sw.backup, live)
			}
		}
	}
	for _, st := range staged {
		live := filepath.Join(s.skillDir, st.name)
		backup := ""
		if _, err := os.Lstat(live); err == nil {
			backup = filepath.Join(st.root, ".previous")
			if err := os.Rename(live, backup); err != nil {
				rollbackSkills()
				cleanupStaged()
				writeErr(w, 500, err.Error())
				return
			}
		}
		if err := os.Rename(st.dir, live); err != nil {
			if backup != "" {
				_ = os.Rename(backup, live)
			}
			rollbackSkills()
			cleanupStaged()
			writeErr(w, 500, err.Error())
			return
		}
		swapped = append(swapped, swapRecord{name: st.name, backup: backup})
	}
	cleanupStaged()
	writeJSON(w, 200, map[string]any{
		"ok":                       true,
		"prompts_applied":          appliedPrompts,
		"prompts_skipped":          promptSkipped,
		"report_templates_applied": len(reportTemplates),
		"skills_applied":           len(staged),
	})
}
