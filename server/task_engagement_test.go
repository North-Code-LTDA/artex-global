package server

import (
	"encoding/json"
	"testing"
	"time"

	pgdb "github.com/Autumn-27/artex/db"
)

func TestTaskDTOEngagementModeAndCampaignID(t *testing.T) {
	t.Parallel()

	// Default / legacy task: engagement_mode always present ("pentest"), campaign_id omitted.
	dto := taskDTO(&Task{ID: "7"}, "created")
	if dto.EngagementMode != pgdb.EngagementModePentest {
		t.Fatalf("default dto.EngagementMode=%q, want %q", dto.EngagementMode, pgdb.EngagementModePentest)
	}
	if dto.CampaignID != nil {
		t.Fatalf("default dto.CampaignID=%v, want nil", *dto.CampaignID)
	}
	raw, err := json.Marshal(dto)
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatal(err)
	}
	if got, ok := payload["engagement_mode"].(string); !ok || got != pgdb.EngagementModePentest {
		t.Fatalf("engagement_mode missing or wrong in JSON: %s", raw)
	}
	if _, exists := payload["campaign_id"]; exists {
		t.Fatalf("campaign_id must be omitted when nil: %s", raw)
	}

	// Campaign-linked bounty task: both engagement_mode and campaign_id serialized.
	cid := int64(42)
	task := &Task{
		ID:             "8",
		EngagementMode: pgdb.EngagementModeBounty,
		CampaignID:     &cid,
	}
	bountyDTO := taskDTO(task, "running")
	if bountyDTO.EngagementMode != pgdb.EngagementModeBounty || bountyDTO.CampaignID == nil || *bountyDTO.CampaignID != 42 {
		t.Fatalf("bounty dto=%+v", bountyDTO)
	}
	// Mutating DTO pointer must not alias task storage.
	*bountyDTO.CampaignID = 99
	if *task.CampaignID != 42 {
		t.Fatalf("taskDTO aliased task.CampaignID: got %d, want 42", *task.CampaignID)
	}

	bountyDTO = taskDTO(task, "running")
	raw, err = json.Marshal(bountyDTO)
	if err != nil {
		t.Fatal(err)
	}
	payload = map[string]any{}
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatal(err)
	}
	if got, ok := payload["engagement_mode"].(string); !ok || got != pgdb.EngagementModeBounty {
		t.Fatalf("bounty engagement_mode wrong in JSON: %s", raw)
	}
	if got, ok := payload["campaign_id"].(float64); !ok || int64(got) != 42 {
		t.Fatalf("bounty campaign_id wrong in JSON: %s", raw)
	}
}

func TestTaskFromPGPropagatesEngagementFields(t *testing.T) {
	t.Parallel()

	legacy := taskFromPG(&pgdb.Task{
		ID:            1,
		ExplorationID: 10,
		CreatedAt:     time.Unix(1700000000, 0),
	}, nil, nil, nil)
	if legacy.EngagementMode != pgdb.EngagementModePentest || legacy.CampaignID != nil {
		t.Fatalf("legacy taskFromPG=%q/%v, want pentest/nil", legacy.EngagementMode, legacy.CampaignID)
	}

	cid := int64(55)
	pt := &pgdb.Task{
		ID:             2,
		ExplorationID:  20,
		EngagementMode: pgdb.EngagementModeBounty,
		CampaignID:     &cid,
		CreatedAt:      time.Unix(1700000000, 0),
	}
	bounty := taskFromPG(pt, nil, nil, nil)
	cid = 77 // mutate source pointer
	if bounty.EngagementMode != pgdb.EngagementModeBounty || bounty.CampaignID == nil || *bounty.CampaignID != 55 {
		t.Fatalf("bounty taskFromPG=%q/%v, want bounty/55", bounty.EngagementMode, bounty.CampaignID)
	}
}
