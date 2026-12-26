"use client";

import * as React from "react";

import { HistoryIcon, PencilIcon, PlusIcon, Trash2Icon } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import { isSubmissionDeletable } from "@/lib/p2-ui";
import { SUBMISSION_NEXT_STATUSES, SUBMISSION_STATUSES } from "@/lib/p5-ui";
import type { Submission, SubmissionAudit } from "@/lib/types";

export { SUBMISSION_STATUSES };

const SEVERITIES = ["critical", "high", "medium", "low"] as const;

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

export function FindingSubmissionsPanel({ findingId, readOnly }: { findingId: string; readOnly?: boolean }) {
  const t = useTranslations("findings.submissions");
  const tStatus = useTranslations("findings.submissions.statuses");
  const [items, setItems] = React.useState<Submission[]>([]);
  const [audit, setAudit] = React.useState<SubmissionAudit[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [platform, setPlatform] = React.useState("");
  const [externalId, setExternalId] = React.useState("");
  const [externalUrl, setExternalUrl] = React.useState("");
  const [severity, setSeverity] = React.useState("");
  const [amount, setAmount] = React.useState("");
  const [currency, setCurrency] = React.useState("");
  const [feedback, setFeedback] = React.useState("");
  const [nextStatus, setNextStatus] = React.useState<Record<number, string>>({});
  const [editing, setEditing] = React.useState<Submission | null>(null);
  const [edit, setEdit] = React.useState({
    externalId: "",
    externalUrl: "",
    severity: "",
    amount: "",
    currency: "",
    feedback: "",
  });

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const [list, auditList] = await Promise.all([
        api.findingSubmissions(findingId),
        api.findingSubmissionAudit(findingId).catch(() => []),
      ]);
      setItems(list);
      setAudit(auditList);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, [findingId]);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function create() {
    if (!platform.trim()) {
      toast.error(t("required"));
      return;
    }
    setBusy(true);
    try {
      const body: Record<string, unknown> = {
        platform: platform.trim(),
        external_id: externalId.trim(),
        external_url: externalUrl.trim(),
        severity,
        currency: currency.trim(),
        feedback: feedback.trim(),
        status: "draft",
      };
      if (amount.trim() !== "") {
        const n = Number(amount);
        if (!Number.isFinite(n) || n < 0) {
          toast.error(t("badAmount"));
          setBusy(false);
          return;
        }
        body.amount = n;
      }
      await api.createSubmission(findingId, body);
      toast.success(t("created"));
      setPlatform("");
      setExternalId("");
      setExternalUrl("");
      setSeverity("");
      setAmount("");
      setCurrency("");
      setFeedback("");
      await load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function transition(sub: Submission, status: string) {
    if (!status || status === sub.status) return;
    setBusy(true);
    try {
      await api.updateSubmission(sub.id, { status });
      toast.success(t("updated"));
      await load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  function startEdit(sub: Submission) {
    setEditing(sub);
    setEdit({
      externalId: sub.external_id ?? "",
      externalUrl: sub.external_url ?? "",
      severity: sub.severity ?? "",
      amount: sub.amount != null ? String(sub.amount) : "",
      currency: sub.currency ?? "",
      feedback: sub.feedback ?? "",
    });
  }

  async function saveEdit() {
    if (!editing) return;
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
          toast.error(t("badAmount"));
          setBusy(false);
          return;
        }
        body.amount = n;
      } else {
        body.clear_amount = true;
      }
      await api.updateSubmission(editing.id, body);
      toast.success(t("updated"));
      setEditing(null);
      await load();
    } catch (e) {
      toast.error(t("saveFailed", { error: (e as Error).message }));
    } finally {
      setBusy(false);
    }
  }

  async function remove(sub: Submission) {
    if (!window.confirm(t("confirmDelete"))) return;
    setBusy(true);
    try {
      await api.deleteSubmission(sub.id);
      toast.success(t("deleted"));
      await load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  function auditAction(action: string) {
    if (action === "create") return t("auditCreate");
    if (action === "update") return t("auditUpdate");
    if (action === "transition") return t("auditTransition");
    if (action === "delete") return t("auditDelete");
    return action;
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-sm">{t("title")}</CardTitle>
        <CardDescription>{t("subtitle")}</CardDescription>
      </CardHeader>
      <CardContent className="grid gap-3">
        {!readOnly && (
          <div className="grid gap-2 rounded-md border border-dashed p-3">
            <div className="grid gap-2 md:grid-cols-2">
              <Input placeholder={t("platform")} value={platform} onChange={(e) => setPlatform(e.target.value)} />
              <Input placeholder={t("externalId")} value={externalId} onChange={(e) => setExternalId(e.target.value)} />
            </div>
            <Input
              placeholder={t("externalUrl")}
              value={externalUrl}
              onChange={(e) => setExternalUrl(e.target.value)}
            />
            <div className="grid gap-2 md:grid-cols-3">
              <Select value={severity || "none"} onValueChange={(v) => setSeverity(v === "none" ? "" : v)}>
                <SelectTrigger>
                  <SelectValue placeholder={t("severity")} />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="none">—</SelectItem>
                  {SEVERITIES.map((s) => (
                    <SelectItem key={s} value={s}>
                      {s}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Input
                type="number"
                min="0"
                step="0.01"
                placeholder={t("amount")}
                value={amount}
                onChange={(e) => setAmount(e.target.value)}
              />
              <Input placeholder={t("currency")} value={currency} onChange={(e) => setCurrency(e.target.value)} />
            </div>
            <Textarea
              rows={2}
              placeholder={t("feedback")}
              value={feedback}
              onChange={(e) => setFeedback(e.target.value)}
            />
            <Button type="button" size="sm" onClick={() => void create()} disabled={busy}>
              <PlusIcon className="size-3.5" /> {t("create")}
            </Button>
          </div>
        )}

        {items.length === 0 ? (
          <p className="text-muted-foreground text-sm">{loading ? "…" : t("empty")}</p>
        ) : (
          <div className="grid gap-2">
            {items.map((sub) => {
              const href = safeExternalUrl(sub.external_url);
              const allowed = SUBMISSION_NEXT_STATUSES[sub.status] ?? [];
              const deletable = isSubmissionDeletable(sub.status);
              return (
                <div key={sub.id} className="grid gap-1.5 rounded-md border p-3 text-sm">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium">
                        #{sub.id} {sub.platform || "—"}
                      </span>
                      <Badge variant="secondary">{tStatus(sub.status)}</Badge>
                      {sub.severity && <Badge variant="outline">{sub.severity}</Badge>}
                      {sub.amount != null && (
                        <span className="text-muted-foreground text-xs">
                          {sub.amount} {sub.currency}
                        </span>
                      )}
                    </div>
                    {!readOnly && (
                      <div className="flex items-center gap-1">
                        <Button type="button" size="sm" variant="ghost" onClick={() => startEdit(sub)} disabled={busy}>
                          <PencilIcon className="size-3.5" /> {t("edit")}
                        </Button>
                        {deletable && (
                          <Button
                            type="button"
                            size="icon-sm"
                            variant="ghost"
                            onClick={() => void remove(sub)}
                            disabled={busy}
                          >
                            <Trash2Icon className="size-3.5" />
                          </Button>
                        )}
                      </div>
                    )}
                  </div>
                  {sub.external_id && <p className="text-muted-foreground text-xs">ID: {sub.external_id}</p>}
                  {href && (
                    <a
                      href={href}
                      target="_blank"
                      rel="noreferrer noopener"
                      className="text-primary break-all text-xs hover:underline"
                    >
                      {sub.external_url}
                    </a>
                  )}
                  {sub.feedback && <p className="break-words whitespace-pre-wrap text-xs">{sub.feedback}</p>}
                  {!readOnly && allowed.length > 0 && (
                    <div className="flex flex-wrap items-center gap-2">
                      <Select
                        value={nextStatus[sub.id] ?? ""}
                        onValueChange={(v) => setNextStatus((cur) => ({ ...cur, [sub.id]: v }))}
                      >
                        <SelectTrigger size="sm" className="w-44">
                          <SelectValue placeholder={t("transition")} />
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
                        type="button"
                        size="sm"
                        variant="outline"
                        disabled={busy || !nextStatus[sub.id] || nextStatus[sub.id] === sub.status}
                        onClick={() => void transition(sub, nextStatus[sub.id])}
                      >
                        {t("apply")}
                      </Button>
                    </div>
                  )}
                  <p className="text-muted-foreground text-xs">
                    {sub.submitted_at ? t("submittedAt", { time: fmtDate(sub.submitted_at) }) : fmtDate(sub.updated_at)}
                  </p>
                </div>
              );
            })}
          </div>
        )}

        <div className="rounded-md border bg-muted/20 p-3">
          <div className="mb-1 flex items-center gap-2 text-xs font-medium">
            <HistoryIcon className="size-3.5" /> {t("auditTitle")}
          </div>
          {audit.length === 0 ? (
            <p className="text-muted-foreground text-xs">{t("auditEmpty")}</p>
          ) : (
            <ul className="flex flex-col gap-1 text-xs">
              {audit.slice(0, 20).map((a) => (
                <li key={a.id} className="flex flex-wrap items-center gap-1">
                  <Badge variant="outline" className="text-[10px]">
                    {auditAction(a.action)}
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
      </CardContent>

      <Dialog open={editing !== null} onOpenChange={(open) => !open && setEditing(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("editTitle")}</DialogTitle>
          </DialogHeader>
          <div className="grid gap-2">
            <Input
              placeholder={t("externalId")}
              value={edit.externalId}
              onChange={(e) => setEdit((c) => ({ ...c, externalId: e.target.value }))}
            />
            <Input
              placeholder={t("externalUrl")}
              value={edit.externalUrl}
              onChange={(e) => setEdit((c) => ({ ...c, externalUrl: e.target.value }))}
            />
            <div className="grid grid-cols-3 gap-2">
              <Select
                value={edit.severity || "none"}
                onValueChange={(v) => setEdit((c) => ({ ...c, severity: v === "none" ? "" : v }))}
              >
                <SelectTrigger>
                  <SelectValue placeholder={t("severity")} />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="none">—</SelectItem>
                  {SEVERITIES.map((s) => (
                    <SelectItem key={s} value={s}>
                      {s}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Input
                type="number"
                min="0"
                step="0.01"
                placeholder={t("amount")}
                value={edit.amount}
                onChange={(e) => setEdit((c) => ({ ...c, amount: e.target.value }))}
              />
              <Input
                placeholder={t("currency")}
                value={edit.currency}
                onChange={(e) => setEdit((c) => ({ ...c, currency: e.target.value }))}
              />
            </div>
            <Textarea
              rows={3}
              placeholder={t("feedback")}
              value={edit.feedback}
              onChange={(e) => setEdit((c) => ({ ...c, feedback: e.target.value }))}
            />
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setEditing(null)} disabled={busy}>
              {t("cancel")}
            </Button>
            <Button onClick={() => void saveEdit()} disabled={busy}>
              {t("save")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Card>
  );
}
