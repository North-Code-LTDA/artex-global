package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// TestBundledSkillsValidFrontmatterAndLimits verifies every shipped skill has a
// valid ASCII skill name, valid YAML frontmatter with name/description matching
// validSkillName, UTF-8 content and stays within the P6 per-file limit.
func TestBundledSkillsValidFrontmatterAndLimits(t *testing.T) {
	root := filepath.Join("..", "skills")
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatalf("read skills dir: %v", err)
	}
	if len(entries) < 10 {
		t.Fatalf("expected expanded bilingual skills acervo (>=10), got %d", len(entries))
	}
	seen := map[string]bool{}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		if !validSkillName(name) {
			t.Fatalf("skill dir %q is not a valid skill name", name)
		}
		if seen[name] {
			t.Fatalf("duplicate skill %q", name)
		}
		seen[name] = true
		raw, err := os.ReadFile(filepath.Join(root, name, "SKILL.md"))
		if err != nil {
			t.Fatalf("skill %q missing SKILL.md: %v", name, err)
		}
		if len(raw) == 0 || len(raw) > configMaxSkillFileBytes {
			t.Fatalf("skill %q SKILL.md size %d out of limits", name, len(raw))
		}
		if !utf8.Valid(raw) {
			t.Fatalf("skill %q SKILL.md is not valid UTF-8", name)
		}
		text := string(raw)
		if !strings.HasPrefix(text, "---\n") {
			t.Fatalf("skill %q SKILL.md missing frontmatter start", name)
		}
		end := strings.Index(text[4:], "\n---")
		if end < 0 {
			t.Fatalf("skill %q SKILL.md missing frontmatter end", name)
		}
		front := text[4 : 4+end]
		if !strings.Contains(front, "name: "+name+"\n") {
			t.Fatalf("skill %q frontmatter name mismatch:\n%s", name, front)
		}
		if !strings.Contains(front, "description: ") {
			t.Fatalf("skill %q frontmatter missing description", name)
		}
		// Bilingual guidance expected in each top-level SKILL.md.
		if !strings.Contains(text, "pt-BR") || !strings.Contains(text, "EN") {
			t.Fatalf("skill %q not bilingual (pt-BR/EN markers missing)", name)
		}
	}
	for _, required := range []string{"api-recon", "playwright-cli", "scopesentry", "web-security", "api-security", "bug-bounty-playbook", "redteam-attack-opsec", "ad-network-pentest"} {
		if !seen[required] {
			t.Fatalf("missing required skill %q", required)
		}
	}
	// Every file under skills/ (SKILL.md, references and scripts) must be valid
	// UTF-8, within the per-file limit and free of Han residue (PT-BR/EN only).
	fileCount := 0
	err = filepath.Walk(root, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if info.IsDir() {
			return nil
		}
		fileCount++
		if info.Size() > configMaxSkillFileBytes {
			t.Errorf("skill file %s exceeds per-file limit: %d > %d", path, info.Size(), configMaxSkillFileBytes)
		}
		raw, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		if !utf8.Valid(raw) {
			t.Errorf("skill file %s is not valid UTF-8", path)
			return nil
		}
		for i, r := range string(raw) {
			if unicode.Is(unicode.Han, r) {
				t.Errorf("skill file %s contains Han rune %q at byte offset %d", path, r, i)
				break
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk skills: %v", err)
	}
	if fileCount < 20 {
		t.Fatalf("expected expanded skill files (>=20), got %d", fileCount)
	}
}
