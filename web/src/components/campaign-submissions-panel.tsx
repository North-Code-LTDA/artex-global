"use client";

import * as React from "react";

import { ClipboardListIcon, HistoryIcon, RefreshCwIcon } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import { SUBMISSION_NEXT_STATUSES } from "@/lib/p5-ui";
import type { CampaignSubmission, SubmissionAudit } from "@/lib/types";

function fmtDate(value?: string) {
  if (!value) return "—";
  try {
    return new Date(value).toLocaleString();
  } catch {
    return value;
  }
}

function safeExternalUrl(raw?: string) {
  if (!raw) return null;
  try {
    const u = new URL(raw);
    return u.protocol === "http:" || u.protocol === "https:" ? u.toString() : null;
  } catch {
    return null;
  }
}

export function CampaignSubmissionsPanel({ campaignId }: { campaignId: number }) {
  const tPage = useTranslations("campaignsPage");
  const t = useTranslations("campaignsPage.submissions");
  const tSub = useTranslations("findings.submissions");
  const tStatus = useTranslations("findings.submissions.statuses");
  const [items, setItems] = React.useState<CampaignSubmission[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [nextStatus, setNextStatus] = React.useState<Record<number, string>>({});
  const [editing, setEditing] = React.useState<number | null>(null);
  const [edit, setEdit] = React.useState({
    externalId: "",
    externalUrl: "",
    severity: "",
    amount: "",
    currency: "",
    feedback: "",
  });
  const [auditFor, setAuditFor] = React.useState<number | null>(null);
  const [audit, setAudit] = React.useState<SubmissionAudit[]>([]);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      setItems(await api.campaignSubmissions(campaignId));
    } catch (e) {
      toast.error(t("loadFailed", { error: (e as Error).message }));
    } finally {
      setLoading(false);
    }
  }, [campaignId, t]);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function transition(sub: CampaignSubmission, status: string) {
    if (!status || status === sub.status) return;
    setBusy(true);
    try {
      await api.updateSubmission(sub.id, { status });
      toast.success(t("updated"));
      setNextStatus((cur) => ({ ...cur, [sub.id]: "" }));
      await load();
    } catch (e) {
      toast.error(t("updateFailed", { error: (e as Error).message }));
    } finally {
      setBusy(false);
    }
  }

  function startEdit(sub: CampaignSubmission) {
    setEditing(sub.id);
    setEdit({
      externalId: sub.external_id ?? "",
      externalUrl: sub.external_url ?? "",
      severity: sub.severity ?? "",
      amount: sub.amount != null ? String(sub.amount) : "",
      currency: sub.currency ?? "",
      feedback: sub.feedback ?? "",
    });
  }

  async function saveEdit(sub: CampaignSubmission) {
    setBusy(true);
    try {
      const body: Record<string, unknown> = {
        external_id: edit.externalId.trim(),
        external_url: edit.externalUrl.trim(),
        severity: edit.severity,
        currency: edit.currency.trim(),
        feedback: edit.feedback.trim(),
      };
      if (edit.amount.trim() !== "") {
        const n = Number(edit.amount);
        if (!Number.isFinite(n) || n < 0) {
          toast.error(tSub("badAmount"));
          setBusy(false);
          return;
        }
        body.amount = n;
      } else {
        body.clear_amount = true;
      }
      await api.updateSubmission(sub.id, body);
      toast.success(t("updated"));
      setEditing(null);
      await load();
    } catch (e) {
      toast.error(t("updateFailed", { error: (e as Error).message }));
    } finally {
      setBusy(false);
    }
  }

  async function showAudit(id: number) {
    if (auditFor === id) {
      setAuditFor(null);
      return;
    }
    try {
      const list = await api.submissionAudit(id);
      setAudit(list);
      setAuditFor(id);
    } catch (e) {
      toast.error(t("updateFailed", { error: (e as Error).message }));
    }
  }

  function actionLabel(action: string) {
    if (action === "create") return tSub("auditCreate");
    if (action === "update") return tSub("auditUpdate");
    if (action === "transition") return tSub("auditTransition");
    if (action === "delete") return tSub("auditDelete");
    return action;
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-sm">
          <ClipboardListIcon className="size-4" /> {t("title")}
        </CardTitle>
        <CardDescription>{tSub("subtitle")}</CardDescription>
      </CardHeader>
      <CardContent className="grid gap-2">
        {items.length === 0 ? (
          <p className="text-muted-foreground text-sm">{loading ? "…" : t("empty")}</p>
        ) : (
          items.map((sub) => {
            const allowed = SUBMISSION_NEXT_STATUSES[sub.status] ?? [];
            const href = safeExternalUrl(sub.external_url);
            const isEditing = editing === sub.id;
            return (
              <div key={sub.id} className="grid gap-2 rounded-md border p-3 text-sm">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium">
                      #{sub.id} · {sub.platform}
                    </span>
                    <Badge variant="secondary">{tStatus(sub.status)}</Badge>
                    {sub.severity ? <Badge variant="outline">{sub.severity}</Badge> : null}
                    <span className="text-muted-foreground text-xs">
                      #{sub.finding_id} {sub.finding_title || sub.finding_vulnclass || "—"}
                    </span>
                    <Badge variant="outline" className="text-[10px]">
                      {sub.verification_status}
                    </Badge>
                  </div>
                  <div className="flex flex-wrap gap-1">
                    <Button size="sm" variant="ghost" onClick={() => (isEditing ? setEditing(null) : startEdit(sub))}>
                      {tSub("edit")}
                    </Button>
                    <Button size="sm" variant="ghost" onClick={() => void showAudit(sub.id)}>
                      <HistoryIcon className="size-3.5" /> {t("auditTitle")}
                    </Button>
                  </div>
                </div>
                {isEditing ? (
                  <div className="grid gap-2 rounded border border-dashed p-2 md:grid-cols-2">
                    <Input
                      placeholder={tSub("externalId")}
                      value={edit.externalId}
                      onChange={(e) => setEdit((c) => ({ ...c, externalId: e.target.value }))}
                    />
                    <Input
                      placeholder={tSub("externalUrl")}
                      value={edit.externalUrl}
                      onChange={(e) => setEdit((c) => ({ ...c, externalUrl: e.target.value }))}
                    />
                    <div className="grid grid-cols-3 gap-2">
                      <Select
                        value={edit.severity || "none"}
                        onValueChange={(v) => setEdit((c) => ({ ...c, severity: v === "none" ? "" : v }))}
                      >
                        <SelectTrigger>
                          <SelectValue placeholder={tSub("severity")} />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="none">—</SelectItem>
                          {["critical", "high", "medium", "low"].map((sv) => (
                            <SelectItem key={sv} value={sv}>
                              {sv}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                      <Input
                        type="number"
                        min="0"
                        step="0.01"
                        placeholder={tSub("amount")}
                        value={edit.amount}
                        onChange={(e) => setEdit((c) => ({ ...c, amount: e.target.value }))}
                      />
                      <Input
                        placeholder={tSub("currency")}
                        value={edit.currency}
                        onChange={(e) => setEdit((c) => ({ ...c, currency: e.target.value }))}
                      />
                    </div>
                    <Textarea
                      rows={2}
                      placeholder={tSub("feedback")}
                      value={edit.feedback}
                      onChange={(e) => setEdit((c) => ({ ...c, feedback: e.target.value }))}
                    />
                    <div className="flex gap-2">
                      <Button size="sm" disabled={busy} onClick={() => void saveEdit(sub)}>
                        {tSub("save")}
                      </Button>
                      <Button size="sm" variant="outline" onClick={() => setEditing(null)}>
                        {tSub("cancel")}
                      </Button>
                    </div>
                  </div>
                ) : (
                  <>
                    {sub.external_id ? (
                      <div className="text-muted-foreground text-xs">ID: {sub.external_id}</div>
                    ) : null}
                    {href ? (
                      <a
                        href={href}
                        target="_blank"
                        rel="noreferrer noopener"
                        className="text-primary break-all text-xs hover:underline"
                      >
                        {sub.external_url}
                      </a>
                    ) : null}
                    {sub.amount != null ? (
                      <div className="text-muted-foreground text-xs">
                        {sub.amount} {sub.currency}
                      </div>
                    ) : null}
                    {sub.feedback ? <p className="break-words whitespace-pre-wrap text-xs">{sub.feedback}</p> : null}
                  </>
                )}
                {allowed.length > 0 ? (
                  <div className="flex flex-wrap items-center gap-2">
                    <Select
                      value={nextStatus[sub.id] ?? ""}
                      onValueChange={(v) => setNextStatus((cur) => ({ ...cur, [sub.id]: v }))}
                    >
                      <SelectTrigger size="sm" className="w-44">
                        <SelectValue placeholder={tSub("transition")} />
                      </SelectTrigger>
                      <SelectContent>
                        {allowed.map((st) => (
                          <SelectItem key={st} value={st}>
                            {tStatus(st)}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={busy || !nextStatus[sub.id] || nextStatus[sub.id] === sub.status}
                      onClick={() => void transition(sub, nextStatus[sub.id])}
                    >
                      {t("apply")}
                    </Button>
                  </div>
                ) : null}
                <p className="text-muted-foreground text-xs">
                  {sub.submitted_at
                    ? tSub("submittedAt", { time: fmtDate(sub.submitted_at) })
                    : fmtDate(sub.updated_at)}
                </p>
                {auditFor === sub.id ? (
                  <div className="rounded border bg-muted/20 p-2 text-xs">
                    <div className="mb-1 font-medium">{t("auditTitle")}</div>
                    {audit.length === 0 ? (
                      <p className="text-muted-foreground">{t("auditEmpty")}</p>
                    ) : (
                      <ul className="flex flex-col gap-1">
                        {audit.map((a) => (
                          <li key={a.id} className="flex flex-wrap gap-1">
                            <Badge variant="outline" className="text-[10px]">
                              {actionLabel(a.action)}
                            </Badge>
                            <span>
                              {a.from_status ? `${tStatus(a.from_status)} → ` : ""}
                              {a.to_status ? tStatus(a.to_status) : ""}
                            </span>
                            <span className="text-muted-foreground">
                              {a.platform} · {a.actor} · {fmtDate(a.created_at)}
                            </span>
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                ) : null}
              </div>
            );
          })
        )}
        <div className="flex justify-end">
          <Button size="sm" variant="ghost" onClick={() => void load()} disabled={busy}>
            <RefreshCwIcon className="size-3.5" />
            {loading ? "…" : tPage("refresh")}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
