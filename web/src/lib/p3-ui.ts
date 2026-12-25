import type { FindingVerification } from "./types";

export const VERIFICATION_CHECK_KEYS = [
  "scope_ok",
  "reproducible",
  "evidence_ok",
  "impact_ok",
  "severity_ok",
  "duplicate_checked",
  "pii_checked",
] as const;

export const VERIFICATION_SEVERITIES = ["critical", "high", "medium", "low", "info", "none"] as const;
export const MANUAL_VERIFICATION_VERDICTS = ["verified", "needs_evidence", "rejected", "duplicate"] as const;

export function isVerificationActive(v?: Pick<FindingVerification, "status"> | null): boolean {
  return v?.status === "queued" || v?.status === "running";
}

export function canRequestVerification(
  enabled: boolean,
  readOnly: boolean | undefined,
  latest?: Pick<FindingVerification, "status"> | null,
): boolean {
  return enabled && !readOnly && !isVerificationActive(latest);
}

export type VerificationActionKind = "manual" | "retry";

export function recommendedVerificationAction(
  findingStatus?: string | null,
  latest?: Pick<FindingVerification, "status" | "verdict"> | null,
): VerificationActionKind {
  if (!latest) return "manual";
  if (
    latest.status === "failed" ||
    latest.status === "stopped" ||
    latest.verdict === "rejected" ||
    latest.verdict === "needs_evidence"
  ) {
    return "retry";
  }
  if (findingStatus === "error" || findingStatus === "rejected" || findingStatus === "needs_evidence") {
    return "retry";
  }
  return "manual";
}

// Report is a draft until a verified verdict exists AND the report is flagged final.
export function isReportDraft(report?: string, reportFinal?: boolean): boolean {
  return !!report && !reportFinal;
}

export function verificationUsageSummary(usage: FindingVerification["usage"]): {
  tokens: number;
  llmCalls: number;
  toolCalls: number;
  networkCalls: number;
  durationMs: number;
} {
  return {
    tokens: (usage.input_tokens ?? 0) + (usage.output_tokens ?? 0),
    llmCalls: usage.llm_calls ?? 0,
    toolCalls: usage.tool_calls ?? 0,
    networkCalls: usage.network_tool_calls ?? 0,
    durationMs: usage.duration_ms ?? 0,
  };
}

export function shouldShowVerificationPanel(
  campaignEnabled: boolean,
  verificationEnabled: boolean,
  programId?: number | null,
): boolean {
  return campaignEnabled && verificationEnabled && typeof programId === "number" && programId > 0;
}

export function isVerificationDraftVisible(showVerification: boolean, report?: string, reportFinal?: boolean): boolean {
  return showVerification && !!report && !reportFinal;
}
