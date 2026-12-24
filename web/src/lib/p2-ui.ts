export function shouldShowCampaignFindingPanels(campaignEnabled: boolean, programId?: number | null): boolean {
  return campaignEnabled && typeof programId === "number" && programId > 0;
}

export function isSubmissionDeletable(status: string): boolean {
  return status === "draft" || status === "ready" || status === "withdrawn";
}
