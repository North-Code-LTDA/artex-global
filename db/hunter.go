package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode"
)

const (
	HunterMaxScratchpadRunes = 8000
	HunterMaxTodos           = 12
	HunterMaxTodoRunes       = 500
	HunterMaxStepNoteRunes   = 500
)

// HunterTodo is one persisted deep-dive sub-todo. Unlike the ephemeral SDK
// TodoStore, it survives pauses/restarts and is visible in the trace.
type HunterTodo struct {
	Content string `json:"content"`
	Status  string `json:"status"` // pending | in_progress | completed
}

// HunterState is the persisted scratchpad/sub-todo state for a deep-dive intent.
type HunterState struct {
	IntentID      int64        `json:"intent_id"`
	ExplorationID int64        `json:"exploration_id"`
	Scratchpad    string       `json:"scratchpad"`
	Subtodos      []HunterTodo `json:"subtodos"`
	Steps         int          `json:"steps"`
}

// GetHunterState returns nil (no error) when the intent has no persisted state.
func (d *DB) GetHunterState(intentID int64) (*HunterState, error) {
	if d == nil || intentID <= 0 {
		return nil, nil
	}
	var s HunterState
	var raw []byte
	err := d.QueryRow(`SELECT intent_id, exploration_id, scratchpad, subtodos, steps
FROM hunter_intent_state WHERE intent_id=$1`, intentID).Scan(&s.IntentID, &s.ExplorationID, &s.Scratchpad, &raw, &s.Steps)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(raw, &s.Subtodos)
	if s.Subtodos == nil {
		s.Subtodos = []HunterTodo{}
	}
	return &s, nil
}

// SaveHunterState merges (or creates) the persisted deep-dive state. Nil
// scratchpad/todos preserve the existing value; addStep increments the step
// counter. All text is sanitized/redacted and capped. Returns the resulting
// state so callers can echo it back.
func (d *DB) SaveHunterState(ctx context.Context, explorationID, intentID int64, scratchpad *string, todos *[]HunterTodo, addStep bool, stepNote string) (*HunterState, error) {
	if intentID <= 0 || explorationID <= 0 {
		return nil, fmt.Errorf("hunter state requires exploration_id and intent_id")
	}
	var scratchAny any
	scratchSet := false
	if scratchpad != nil {
		scratchAny = SanitizeVerificationMultiline(stripHunterFormatChars(*scratchpad), HunterMaxScratchpadRunes)
		scratchSet = true
	}
	todosJSON := []byte("[]")
	todosSet := false
	if todos != nil {
		clean := sanitizeHunterTodos(*todos)
		b, err := json.Marshal(clean)
		if err != nil {
			return nil, err
		}
		todosJSON = jsonbClean(b)
		todosSet = true
	}
	steps := 0
	if addStep || strings.TrimSpace(stepNote) != "" {
		steps = 1
	}
	if scratchSet {
		if s, ok := scratchAny.(string); ok && s == "" && scratchpad != nil {
			scratchAny = ""
		}
	}
	var scratchParam any
	if scratchSet {
		scratchParam = scratchAny
	}
	var todosParam any
	if todosSet {
		todosParam = string(todosJSON)
	}
	var s HunterState
	var raw []byte
	err := d.QueryRowContext(ctx, `
INSERT INTO hunter_intent_state(intent_id, exploration_id, scratchpad, subtodos, steps)
VALUES ($1, $2, COALESCE($3, ''), COALESCE($4::jsonb, '[]'::jsonb), $5)
ON CONFLICT (intent_id) DO UPDATE SET
  scratchpad = CASE WHEN $6::boolean THEN EXCLUDED.scratchpad ELSE hunter_intent_state.scratchpad END,
  subtodos   = CASE WHEN $7::boolean THEN EXCLUDED.subtodos   ELSE hunter_intent_state.subtodos END,
  steps      = hunter_intent_state.steps + $5,
  updated_at = now()
RETURNING intent_id, exploration_id, scratchpad, subtodos, steps`,
		intentID, explorationID, scratchParam, todosParam, steps, scratchSet, todosSet).
		Scan(&s.IntentID, &s.ExplorationID, &s.Scratchpad, &raw, &s.Steps)
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(raw, &s.Subtodos)
	if s.Subtodos == nil {
		s.Subtodos = []HunterTodo{}
	}
	return &s, nil
}

// SanitizeHunterStepNote returns a bounded, redacted note for trace activities.
func SanitizeHunterStepNote(note string) string {
	return SanitizeVerificationText(stripHunterFormatChars(note), HunterMaxStepNoteRunes)
}

// stripHunterFormatChars removes bidi/zero-width/format and control characters
// (except newline/tab) before secret/PII redaction.
func stripHunterFormatChars(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n' || r == '\t':
			b.WriteRune(r)
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r):
			continue
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func sanitizeHunterTodos(in []HunterTodo) []HunterTodo {
	out := make([]HunterTodo, 0, min(len(in), HunterMaxTodos))
	for _, it := range in {
		if len(out) >= HunterMaxTodos {
			break
		}
		content := SanitizeVerificationText(stripHunterFormatChars(it.Content), HunterMaxTodoRunes)
		if content == "" {
			continue
		}
		status := strings.ToLower(strings.TrimSpace(it.Status))
		switch status {
		case "pending", "in_progress", "completed":
		default:
			status = "pending"
		}
		out = append(out, HunterTodo{Content: content, Status: status})
	}
	return out
}

// GetHunterState is the exploration-scoped convenience wrapper.
func (s *ExplorationStore) GetHunterState(intentID int64) (*HunterState, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	return s.db.GetHunterState(intentID)
}

// SaveHunterState is the exploration-scoped convenience wrapper.
func (s *ExplorationStore) SaveHunterState(ctx context.Context, intentID int64, scratchpad *string, todos *[]HunterTodo, addStep bool, stepNote string) (*HunterState, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("hunter state store unavailable")
	}
	return s.db.SaveHunterState(ctx, s.expID, intentID, scratchpad, todos, addStep, stepNote)
}
