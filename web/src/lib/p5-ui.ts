export const REPORT_PLATFORMS = ["generic", "bugpay", "hackerone", "bugcrowd", "intigriti", "yeswehack"] as const;

export function reportPlatformLabel(platform: string, locale: string): string {
  switch (platform) {
    case "generic":
      return locale === "pt-BR"
        ? "Genérico"
        : locale === "ko"
          ? "범용"
          : locale === "zh"
            ? "通用"
            : locale === "es"
              ? "Genérico"
              : locale === "ja"
                ? "汎用"
                : "Generic";
    case "bugpay":
      return "BugPay";
    case "hackerone":
      return "HackerOne";
    case "bugcrowd":
      return "Bugcrowd";
    case "intigriti":
      return "Intigriti";
    case "yeswehack":
      return "YesWeHack";
    default:
      return platform;
  }
}

export const SUBMISSION_STATUSES = [
  "draft",
  "ready",
  "submitted",
  "accepted",
  "rejected",
  "duplicate",
  "paid",
  "withdrawn",
] as const;

export const SUBMISSION_NEXT_STATUSES: Record<string, string[]> = {
  draft: ["ready", "withdrawn"],
  ready: ["submitted", "draft", "withdrawn"],
  submitted: ["accepted", "rejected", "duplicate", "withdrawn"],
  accepted: ["paid", "withdrawn"],
  rejected: ["submitted", "withdrawn"],
  duplicate: ["withdrawn"],
  paid: [],
  withdrawn: ["draft"],
};

export function formatBytes(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return "0 B";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MiB`;
}
