import { describe, expect, it } from "vitest";

import { isSubmissionDeletable, shouldShowCampaignFindingPanels } from "./p2-ui";

describe("p2-ui", () => {
  it("only shows campaign finding panels when enabled and linked to a program", () => {
    expect(shouldShowCampaignFindingPanels(true, 7)).toBe(true);
    expect(shouldShowCampaignFindingPanels(false, 7)).toBe(false);
    expect(shouldShowCampaignFindingPanels(true, undefined)).toBe(false);
    expect(shouldShowCampaignFindingPanels(true, 0)).toBe(false);
  });

  it("restricts submission deletion to draft/ready/withdrawn", () => {
    expect(isSubmissionDeletable("draft")).toBe(true);
    expect(isSubmissionDeletable("ready")).toBe(true);
    expect(isSubmissionDeletable("withdrawn")).toBe(true);
    expect(isSubmissionDeletable("submitted")).toBe(false);
    expect(isSubmissionDeletable("accepted")).toBe(false);
    expect(isSubmissionDeletable("paid")).toBe(false);
  });
});
