"use client";

import * as React from "react";

import Link from "next/link";

import {
  AlertTriangleIcon,
  CheckIcon,
  ExternalLinkIcon,
  RefreshCwIcon,
  RotateCcwIcon,
  ShieldCheckIcon,
  XIcon,
} from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { Markdown } from "@/components/markdown";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { Textarea } from "@/components/ui/textarea";
import { getDateLocale } from "@/i18n/datetime";
import { api } from "@/lib/api";
import {
  canRequestVerification,
  isVerificationActive,
  MANUAL_VERIFICATION_VERDICTS,
  recommendedVerificationAction,
  VERIFICATION_CHECK_KEYS,
  VERIFICATION_SEVERITIES,
  verificationUsageSummary,
} from "@/lib/p3-ui";
import type { FindingVerification, FindingVerificationState, VerificationChecks } from "@/lib/types";

function fmtTime(ts?: string) {
  if (!ts) return "—";
  try {
    return new Date(ts).toLocaleString(getDateLocale());
  } catch {
    return ts;
  }
}

function statusVariant(status: string): "default" | "secondary" | "destructive" | "outline" {
  if (status === "verified") return "default";
  if (status === "error" || status === "rejected") return "destructive";
  if (status === "needs_evidence") return "outline";
  return "secondary";
}

function jobStatusVariant(status: string): "default" | "secondary" | "destructive" | "outline" {
  if (status === "completed") return "default";
  if (status === "failed" || status === "stopped") return "destructive";
  if (status === "running") return "secondary";
  return "outline";
}

function UsageLine({ usage }: { usage: FindingVerification["usage"] }) {
  const t = useTranslations("findings.verification");
  const s = verificationUsageSummary(usage);
  if (s.llmCalls === 0 && s.tokens === 0 && s.toolCalls === 0 && s.durationMs === 0) return null;
  return (
    <p className="text-muted-foreground text-xs">
      {t("usageText", {
        llmCalls: s.llmCalls,
        tokens: s.tokens,
        toolCalls: s.toolCalls,
        networkCalls: s.networkCalls,
        duration:
          s.durationMs >= 1000
            ? t("durationSec", { s: (s.durationMs / 1000).toFixed(1) })
            : t("durationMs", { ms: s.durationMs }),
      })}
    </p>
  );
}

function VerificationItem({
  item,
  findingId,
  compact,
}: {
  item: FindingVerification;
  findingId: string;
  compact?: boolean;
}) {
  const t = useTranslations("findings.verification");
  const checks = item.checks as VerificationChecks;
  const pii = item.pii_secrets ?? [];
  const completed = item.status === "completed";
  return (
    <div className="flex min-w-0 flex-col gap-2 rounded-lg border p-3">
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant={completed && item.verdict ? statusVariant(item.verdict) : jobStatusVariant(item.status)}>
          {completed && item.verdict ? t(`verdicts.${item.verdict}`) : t(`jobStatuses.${item.status}`)}
        </Badge>
        <Badge variant="outline">{t(`kind.${item.kind}`)}</Badge>
        {completed && item.verdict ? (
          <Badge variant={jobStatusVariant(item.status)}>{t(`jobStatuses.${item.status}`)}</Badge>
        ) : null}
        <span className="text-muted-foreground text-xs">
          #{item.id} · {fmtTime(item.created_at)}
        </span>
        {item.conversation_id != null ? (
          <Button asChild variant="ghost" size="sm" className="ml-auto">
            <Link href={`/chat?c=${item.conversation_id}`}>
              {t("viewSession")} <ExternalLinkIcon className="size-3" />
            </Link>
          </Button>
        ) : null}
      </div>
      {completed && item.severity_verdict ? (
        <p className="text-muted-foreground text-xs">
          {t("severityVerdict")}: <Badge variant="outline">{t(`severities.${item.severity_verdict}`)}</Badge>
        </p>
      ) : null}
      {completed && item.duplicate_of_id != null ? (
        <p className="text-xs">
          {t("duplicateOf")}:{" "}
          <Link className="text-primary hover:underline" href={`/function/findings/detail?id=${item.duplicate_of_id}`}>
            #{item.duplicate_of_id}
          </Link>
        </p>
      ) : null}
      {completed && item.summary ? (
        <div>
          <p className="text-muted-foreground text-xs font-medium">{t("summary")}</p>
          <p className="whitespace-pre-wrap break-words text-sm">{item.summary}</p>
        </div>
      ) : null}
      {completed && !compact && item.rationale ? (
        <div>
          <p className="text-muted-foreground text-xs font-medium">{t("rationale")}</p>
          <p className="whitespace-pre-wrap break-words text-sm">{item.rationale}</p>
        </div>
      ) : null}
      {completed && !compact ? (
        <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-3 lg:grid-cols-4">
          {VERIFICATION_CHECK_KEYS.map((key) => {
            const ok = !!checks?.[key];
            return (
              <div key={key} className="flex items-center gap-1.5 text-xs">
                {ok ? (
                  <CheckIcon className="size-3.5 shrink-0 text-emerald-600" />
                ) : (
                  <XIcon className="size-3.5 shrink-0 text-destructive" />
                )}
                <span className={ok ? "" : "text-muted-foreground"}>{t(`checkLabels.${key}`)}</span>
              </div>
            );
          })}
        </div>
      ) : null}
      {completed && !compact && checks?.notes ? <p className="text-muted-foreground text-xs">{checks.notes}</p> : null}
      {completed && !compact && item.evidence ? (
        <details className="min-w-0" open={!compact}>
          <summary className="cursor-pointer text-sm">{t("evidence")}</summary>
          <div className="mt-2 max-h-[32vh] overflow-auto rounded-md bg-muted/50 p-3">
            <Markdown text={item.evidence} />
          </div>
        </details>
      ) : null}
      {completed && pii.length > 0 ? (
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-muted-foreground text-xs">{t("piiSecrets")}:</span>
          {pii.map((x, i) => (
            <Badge key={`${x}-${i}`} variant="outline">
              {x}
            </Badge>
          ))}
        </div>
      ) : null}
      {item.error ? <p className="whitespace-pre-wrap break-words text-destructive text-sm">{item.error}</p> : null}
      <UsageLine usage={item.usage} />
      {!compact && item.conversation_id != null ? (
        <Link className="text-primary self-start text-xs hover:underline" href={`/chat?c=${item.conversation_id}`}>
          #{item.id} · {findingId} → {t("viewSession")}
        </Link>
      ) : null}
    </div>
  );
}

export function FindingVerificationPanel({
  findingId,
  findingStatus,
  readOnly = false,
  onCompleted,
}: {
  findingId: string;
  findingStatus?: string;
  readOnly?: boolean;
  onCompleted?: () => void;
}) {
  const t = useTranslations("findings.verification");
  const [data, setData] = React.useState<FindingVerificationState | null>(null);
  const [error, setError] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [decisionBusy, setDecisionBusy] = React.useState(false);
  const [verdict, setVerdict] = React.useState<string>("verified");
  const [severity, setSeverity] = React.useState<string>("high");
  const [summary, setSummary] = React.useState("");
  const [rationale, setRationale] = React.useState("");
  const [duplicateId, setDuplicateId] = React.useState("");
  const requestSeq = React.useRef(0);
  const previousActive = React.useRef(false);

  const load = React.useCallback(async () => {
    const seq = ++requestSeq.current;
    try {
      const next = await api.findingVerifications(findingId);
      if (seq !== requestSeq.current) return;
      const active = isVerificationActive(next.latest);
      setData(next);
      setError("");
      if (previousActive.current && !active) {
        onCompleted?.();
      }
      previousActive.current = active;
    } catch (e) {
      if (seq === requestSeq.current) setError((e as Error).message);
    }
  }, [findingId, onCompleted]);

  React.useEffect(() => {
    void load();
    return () => {
      requestSeq.current++;
    };
  }, [load]);

  React.useEffect(() => {
    if (error || !isVerificationActive(data?.latest)) return;
    const timer = setTimeout(() => void load(), 3000);
    return () => clearTimeout(timer);
  }, [data, error, load]);

  const active = isVerificationActive(data?.latest);
  const canRequest = !!data && canRequestVerification(data.enabled, readOnly, data.latest);

  const request = async (kind: "manual" | "retry") => {
    setBusy(true);
    try {
      const res = await api.requestFindingVerification(findingId, kind);
      toast.success(res.created ? t("requested") : t("alreadyActive"));
      previousActive.current = true;
      await load();
    } catch (e) {
      toast.error(t("requestFailed", { error: (e as Error).message }));
    } finally {
      setBusy(false);
    }
  };

  const submitDecision = async () => {
    if (!data) return;
    if (!verdict || !summary.trim() || !rationale.trim()) {
      toast.error(t("decisionRequired"));
      return;
    }
    if (verdict === "verified" && !severity) {
      toast.error(t("decisionSeverityRequired"));
      return;
    }
    if (verdict === "duplicate" && !duplicateId.trim()) {
      toast.error(t("decisionDuplicateRequired"));
      return;
    }
    const dup = Number(duplicateId.trim());
    if (verdict === "duplicate" && (!Number.isInteger(dup) || dup <= 0)) {
      toast.error(t("decisionDuplicateRequired"));
      return;
    }
    setDecisionBusy(true);
    try {
      await api.manualFindingVerificationDecision(findingId, {
        verdict,
        summary: summary.trim(),
        rationale: rationale.trim(),
        severity_verdict: severity,
        ...(verdict === "duplicate" ? { duplicate_of_id: dup } : {}),
      });
      toast.success(t("decisionSaved"));
      setSummary("");
      setRationale("");
      setDuplicateId("");
      await load();
      onCompleted?.();
    } catch (e) {
      toast.error(t("decisionFailed", { error: (e as Error).message }));
    } finally {
      setDecisionBusy(false);
    }
  };

  const statusKey = data?.verification_status || "unverified";
  const latest = data?.latest;
  const action = recommendedVerificationAction(findingStatus, latest);

  return (
    <Card>
      <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-3">
        <div className="flex flex-col gap-1.5">
          <CardTitle className="flex items-center gap-2">
            <ShieldCheckIcon className="size-4" />
            {t("title")}
          </CardTitle>
          <CardDescription>{t("desc")}</CardDescription>
        </div>
        <Button
          type="button"
          variant="ghost"
          size="icon"
          className="size-8"
          onClick={() => void load()}
          title={t("refresh")}
        >
          <RefreshCwIcon className="size-4" />
        </Button>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {error ? (
          <Alert variant="destructive">
            <AlertDescription>
              {t("loadFailed", { error })}
              <Button variant="outline" size="sm" onClick={() => void load()}>
                {t("retryLoad")}
              </Button>
            </AlertDescription>
          </Alert>
        ) : null}
        {!error && !data ? <Skeleton className="h-20 w-full" /> : null}
        {!error && data ? (
          <>
            {!data.enabled ? (
              <Alert>
                <AlertDescription>{t("disabled")}</AlertDescription>
              </Alert>
            ) : null}
            <div className="flex flex-wrap items-center gap-2">
              <Badge variant={statusVariant(statusKey)}>{t(`statuses.${statusKey}`)}</Badge>
              {data.verified_at ? (
                <span className="text-muted-foreground text-xs">{fmtTime(data.verified_at)}</span>
              ) : null}
              {data.report_final ? <Badge variant="outline">{t("finalBadge")}</Badge> : null}
              {data.report_is_draft ? (
                <Badge variant="outline">
                  <AlertTriangleIcon className="size-3" /> {t("draftBadge")}
                </Badge>
              ) : null}
              {active && latest?.conversation_id != null ? (
                <Button asChild variant="outline" size="sm" className="ml-auto">
                  <Link href={`/chat?c=${latest.conversation_id}`}>
                    {t("running")} <ExternalLinkIcon className="size-3" />
                  </Link>
                </Button>
              ) : null}
              {canRequest ? (
                <Button
                  type="button"
                  size="sm"
                  variant={action === "retry" ? "default" : "outline"}
                  className={active ? "" : "ml-auto"}
                  disabled={busy}
                  onClick={() => void request(action)}
                >
                  {action === "retry" ? (
                    <RotateCcwIcon data-icon="inline-start" />
                  ) : (
                    <ShieldCheckIcon data-icon="inline-start" />
                  )}
                  {action === "retry" ? t("retry") : t("request")}
                </Button>
              ) : null}
              {canRequest && latest ? (
                <Button
                  type="button"
                  size="sm"
                  variant="ghost"
                  disabled={busy}
                  onClick={() => void request(action === "retry" ? "manual" : "retry")}
                >
                  {action === "retry" ? t("request") : t("retry")}
                </Button>
              ) : null}
            </div>

            {latest ? (
              <VerificationItem item={latest} findingId={findingId} />
            ) : (
              <div className="text-muted-foreground rounded-lg border border-dashed p-4 text-sm">
                <p className="font-medium">{t("emptyTitle")}</p>
                <p className="text-xs">{t("emptyDesc")}</p>
              </div>
            )}

            {data.history && data.history.length > 1 ? (
              <details className="min-w-0">
                <summary className="cursor-pointer text-sm">
                  {t("historyTitle", { count: data.history.length })}
                </summary>
                <div className="mt-2 flex flex-col gap-2">
                  {data.history.slice(1).map((item) => (
                    <VerificationItem key={item.id} item={item} findingId={findingId} compact />
                  ))}
                </div>
              </details>
            ) : null}

            {data.enabled && !readOnly ? (
              <details className="rounded-lg border">
                <summary className="cursor-pointer p-3 text-sm font-medium">{t("manualDecision")}</summary>
                <div className="flex flex-col gap-3 border-t p-3">
                  <p className="text-muted-foreground text-xs">{t("manualDecisionDesc")}</p>
                  <div className="grid gap-3 sm:grid-cols-2">
                    <div className="flex flex-col gap-1 text-xs">
                      <span className="text-muted-foreground">{t("decisionVerdict")}</span>
                      <Select value={verdict} onValueChange={setVerdict}>
                        <SelectTrigger>
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          {MANUAL_VERIFICATION_VERDICTS.map((v) => (
                            <SelectItem key={v} value={v}>
                              {t(`verdicts.${v}`)}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    </div>
                    <div className="flex flex-col gap-1 text-xs">
                      <span className="text-muted-foreground">{t("decisionSeverity")}</span>
                      <Select value={severity} onValueChange={setSeverity}>
                        <SelectTrigger>
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          {VERIFICATION_SEVERITIES.map((s) => (
                            <SelectItem key={s} value={s}>
                              {t(`severities.${s}`)}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    </div>
                  </div>
                  {verdict === "duplicate" ? (
                    <div className="flex flex-col gap-1 text-xs">
                      <span className="text-muted-foreground">{t("decisionDuplicateOf")}</span>
                      <Input
                        inputMode="numeric"
                        value={duplicateId}
                        onChange={(e) => setDuplicateId(e.target.value)}
                        placeholder="123"
                      />
                    </div>
                  ) : null}
                  <div className="flex flex-col gap-1 text-xs">
                    <span className="text-muted-foreground">{t("decisionSummary")}</span>
                    <Input value={summary} onChange={(e) => setSummary(e.target.value)} maxLength={2000} />
                  </div>
                  <div className="flex flex-col gap-1 text-xs">
                    <span className="text-muted-foreground">{t("decisionRationale")}</span>
                    <Textarea
                      value={rationale}
                      onChange={(e) => setRationale(e.target.value)}
                      rows={3}
                      maxLength={8000}
                    />
                  </div>
                  <Button
                    type="button"
                    size="sm"
                    disabled={decisionBusy || active}
                    onClick={() => void submitDecision()}
                  >
                    {t("decisionSubmit")}
                  </Button>
                </div>
              </details>
            ) : null}
          </>
        ) : null}
      </CardContent>
    </Card>
  );
}
