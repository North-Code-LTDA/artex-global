import { describe, expect, it } from "vitest";

import {
  canRequestVerification,
  isReportDraft,
  isVerificationActive,
  isVerificationDraftVisible,
  recommendedVerificationAction,
  shouldShowVerificationPanel,
  VERIFICATION_CHECK_KEYS,
  verificationUsageSummary,
} from "./p3-ui";

describe("p3 verification UI helpers", () => {
  it("detects active verification jobs", () => {
    expect(isVerificationActive({ status: "queued" })).toBe(true);
    expect(isVerificationActive({ status: "running" })).toBe(true);
    expect(isVerificationActive({ status: "completed" })).toBe(false);
    expect(isVerificationActive(null)).toBe(false);
  });

  it("blocks requests while disabled, read-only or active", () => {
    expect(canRequestVerification(true, false, null)).toBe(true);
    expect(canRequestVerification(false, false, null)).toBe(false);
    expect(canRequestVerification(true, true, null)).toBe(false);
    expect(canRequestVerification(true, false, { status: "queued" })).toBe(false);
    expect(canRequestVerification(true, false, { status: "completed" })).toBe(true);
  });

  it("recommends retry after failures or weak verdicts", () => {
    expect(recommendedVerificationAction("unverified", undefined)).toBe("manual");
    expect(recommendedVerificationAction("verified", { status: "completed", verdict: "verified" })).toBe("manual");
    expect(recommendedVerificationAction("needs_evidence", { status: "completed", verdict: "needs_evidence" })).toBe(
      "retry",
    );
    expect(recommendedVerificationAction("error", { status: "failed", verdict: "" })).toBe("retry");
  });

  it("marks only non-final reports as drafts", () => {
    expect(isReportDraft("hello", false)).toBe(true);
    expect(isReportDraft("hello", true)).toBe(false);
    expect(isReportDraft("", false)).toBe(false);
  });

  it("hides verification UI by default and for non-campaign findings", () => {
    expect(shouldShowVerificationPanel(false, false, 12)).toBe(false);
    expect(shouldShowVerificationPanel(true, false, 12)).toBe(false);
    expect(shouldShowVerificationPanel(true, true, null)).toBe(false);
    expect(shouldShowVerificationPanel(true, true, 12)).toBe(true);
    expect(isVerificationDraftVisible(false, "report", false)).toBe(false);
    expect(isVerificationDraftVisible(true, "report", false)).toBe(true);
    expect(isVerificationDraftVisible(true, "report", true)).toBe(false);
  });

  it("keeps the verified checklist and usage shape explicit", () => {
    expect(VERIFICATION_CHECK_KEYS).toHaveLength(7);
    expect(VERIFICATION_CHECK_KEYS).toContain("pii_checked");
    expect(
      verificationUsageSummary({
        input_tokens: 10,
        output_tokens: 5,
        llm_calls: 2,
        tool_calls: 3,
        network_tool_calls: 1,
        duration_ms: 900,
      }),
    ).toEqual({ tokens: 15, llmCalls: 2, toolCalls: 3, networkCalls: 1, durationMs: 900 });
  });
});
