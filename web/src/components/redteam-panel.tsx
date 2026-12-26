"use client";

import * as React from "react";

import { CrosshairIcon, DownloadIcon, ShieldIcon, Trash2Icon } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { RedTeamCatalog, RedTeamPlan, RedTeamView } from "@/lib/types";

function splitLines(raw: string): string[] {
  return raw
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export function RedTeamPanel({ taskId }: { taskId: string }) {
  const t = useTranslations("redteam");
  const [catalog, setCatalog] = React.useState<RedTeamCatalog | null>(null);
  const [view, setView] = React.useState<RedTeamView | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [busy, setBusy] = React.useState(false);

  const [phase, setPhase] = React.useState("recon");
  const [status, setStatus] = React.useState("active");
  const [deconfliction, setDeconfliction] = React.useState("");
  const [objectives, setObjectives] = React.useState("");
  const [noTouch, setNoTouch] = React.useState("");
  const [windowStart, setWindowStart] = React.useState("");
  const [windowEnd, setWindowEnd] = React.useState("");
  const [timezone, setTimezone] = React.useState("");
  const [roeNotes, setRoeNotes] = React.useState("");
  const [opsecLevel, setOpsecLevel] = React.useState("medium");
  const [evidenceRedaction, setEvidenceRedaction] = React.useState(true);
  const [cleanupRequired, setCleanupRequired] = React.useState(true);
  const [opsecNotes, setOpsecNotes] = React.useState("");
  const [maxActions, setMaxActions] = React.useState("50");
  const [maxTechniques, setMaxTechniques] = React.useState("20");
  const [maxFindings, setMaxFindings] = React.useState("10");

  const [techId, setTechId] = React.useState("T1595");
  const [techTarget, setTechTarget] = React.useState("");
  const [techNotes, setTechNotes] = React.useState("");
  const [techStatus, setTechStatus] = React.useState("planned");

  const [nodeKind, setNodeKind] = React.useState("credential");
  const [nodeLabel, setNodeLabel] = React.useState("");
  const [nodeParent, setNodeParent] = React.useState("none");
  const [nodeConfidence, setNodeConfidence] = React.useState("medium");
  const [nodeSecretRef, setNodeSecretRef] = React.useState("");

  const [cleanupAction, setCleanupAction] = React.useState("");
  const [cleanupTarget, setCleanupTarget] = React.useState("");
  const [cleanupNote, setCleanupNote] = React.useState("");

  const applyPlan = React.useCallback((p: RedTeamPlan) => {
    setPhase(p.phase);
    setStatus(p.status);
    setDeconfliction(p.deconfliction ?? "");
    setObjectives((p.objectives ?? []).join("\n"));
    setNoTouch((p.roe?.no_touch ?? []).join("\n"));
    setWindowStart(p.roe?.window_start ?? "");
    setWindowEnd(p.roe?.window_end ?? "");
    setTimezone(p.roe?.timezone ?? "");
    setRoeNotes(p.roe?.notes ?? "");
    setOpsecLevel(p.opsec?.level || "medium");
    setEvidenceRedaction(p.opsec?.evidence_redaction !== false);
    setCleanupRequired(p.opsec?.cleanup_required !== false);
    setOpsecNotes(p.opsec?.notes ?? "");
    setMaxActions(String(p.budget?.max_actions ?? 0));
    setMaxTechniques(String(p.budget?.max_techniques ?? 0));
    setMaxFindings(String(p.budget?.max_findings ?? 0));
  }, []);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const [cat, v] = await Promise.all([api.redTeamCatalog(), api.redTeamGet(taskId)]);
      setCatalog(cat);
      setView(v);
      applyPlan(v.plan);
    } catch (e) {
      toast.error(t("loadFailed", { error: (e as Error).message }));
    } finally {
      setLoading(false);
    }
  }, [applyPlan, t, taskId]);

  React.useEffect(() => {
    void load();
  }, [load]);

  const savePlan = async () => {
    setSaving(true);
    try {
      const v = await api.redTeamSavePlan(taskId, {
        phase,
        status,
        deconfliction: deconfliction.trim(),
        objectives: splitLines(objectives),
        roe: {
          no_touch: splitLines(noTouch),
          window_start: windowStart.trim(),
          window_end: windowEnd.trim(),
          timezone: timezone.trim(),
          notes: roeNotes.trim(),
        },
        opsec: {
          level: opsecLevel,
          evidence_redaction: evidenceRedaction,
          cleanup_required: cleanupRequired,
          notes: opsecNotes.trim(),
        },
        budget: {
          max_actions: Number(maxActions) || 0,
          max_techniques: Number(maxTechniques) || 0,
          max_findings: Number(maxFindings) || 0,
        },
      });
      setView(v);
      applyPlan(v.plan);
      toast.success(t("planSaved"));
    } catch (e) {
      toast.error(t("saveFailed", { error: (e as Error).message }));
    } finally {
      setSaving(false);
    }
  };

  const run = async (fn: () => Promise<unknown>, okMsg: string) => {
    setBusy(true);
    try {
      await fn();
      toast.success(okMsg);
      await load();
    } catch (e) {
      toast.error(t("actionFailed", { error: (e as Error).message }));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card className="mb-4">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <CrosshairIcon className="size-4" /> {t("title")}
        </CardTitle>
        <CardDescription>{t("desc")}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-6">
        <section className="flex flex-col gap-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="flex items-center gap-1.5 text-sm font-medium">
              <ShieldIcon className="size-4" /> {t("plan.title")}
            </h3>
            {view ? (
              <span className="text-muted-foreground text-xs">
                {t("usage", {
                  actions: view.usage.actions,
                  techniques: view.usage.techniques,
                  findings: view.usage.findings,
                  cleanup: `${view.usage.cleanup_verified}/${view.usage.cleanup_total}`,
                })}
              </span>
            ) : null}
          </div>
          <div className="grid gap-3 md:grid-cols-3">
            <div className="flex flex-col gap-1">
              <Label htmlFor="rt-phase" className="text-xs">
                {t("plan.phase")}
              </Label>
              <Select value={phase} onValueChange={setPhase}>
                <SelectTrigger id="rt-phase">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {(catalog?.phases ?? ["recon", "initial_access", "pivot", "objective"]).map((p) => (
                    <SelectItem key={p} value={p}>
                      {t(`phases.${p}`)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="flex flex-col gap-1">
              <Label htmlFor="rt-status" className="text-xs">
                {t("plan.status")}
              </Label>
              <Select value={status} onValueChange={setStatus}>
                <SelectTrigger id="rt-status">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {(catalog?.statuses ?? ["active", "paused", "completed", "stopped"]).map((s) => (
                    <SelectItem key={s} value={s}>
                      {t(`planStatus.${s}`)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="flex flex-col gap-1">
              <Label htmlFor="rt-deconf" className="text-xs">
                {t("plan.deconfliction")}
              </Label>
              <Input
                id="rt-deconf"
                value={deconfliction}
                onChange={(e) => setDeconfliction(e.target.value)}
                placeholder="team/engagement-01"
              />
            </div>
          </div>
          <div className="grid gap-3 md:grid-cols-2">
            <div className="flex flex-col gap-1">
              <Label htmlFor="rt-objectives" className="text-xs">
                {t("plan.objectives")}
              </Label>
              <Textarea
                id="rt-objectives"
                rows={3}
                value={objectives}
                onChange={(e) => setObjectives(e.target.value)}
                placeholder={t("plan.objectivesPlaceholder")}
              />
            </div>
            <div className="flex flex-col gap-1">
              <Label htmlFor="rt-notouch" className="text-xs">
                {t("plan.noTouch")}
              </Label>
              <Textarea
                id="rt-notouch"
                rows={3}
                value={noTouch}
                onChange={(e) => setNoTouch(e.target.value)}
                placeholder={"10.0.0.0/8\n*.prod.example"}
              />
            </div>
          </div>
          <div className="grid gap-3 md:grid-cols-3">
            <div className="flex flex-col gap-1">
              <Label htmlFor="rt-win-start" className="text-xs">
                {t("plan.windowStart")}
              </Label>
              <Input
                id="rt-win-start"
                value={windowStart}
                onChange={(e) => setWindowStart(e.target.value)}
                placeholder="2026-12-26T09:00:00-03:00"
              />
            </div>
            <div className="flex flex-col gap-1">
              <Label htmlFor="rt-win-end" className="text-xs">
                {t("plan.windowEnd")}
              </Label>
              <Input
                id="rt-win-end"
                value={windowEnd}
                onChange={(e) => setWindowEnd(e.target.value)}
                placeholder="2026-12-26T18:00:00-03:00"
              />
            </div>
            <div className="flex flex-col gap-1">
              <Label htmlFor="rt-tz" className="text-xs">
                {t("plan.timezone")}
              </Label>
              <Input
                id="rt-tz"
                value={timezone}
                onChange={(e) => setTimezone(e.target.value)}
                placeholder="America/Sao_Paulo"
              />
            </div>
          </div>
          <div className="grid gap-3 md:grid-cols-4">
            <div className="flex flex-col gap-1">
              <Label htmlFor="rt-opsec" className="text-xs">
                {t("plan.opsecLevel")}
              </Label>
              <Select value={opsecLevel} onValueChange={setOpsecLevel}>
                <SelectTrigger id="rt-opsec">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="low">{t("opsec.low")}</SelectItem>
                  <SelectItem value="medium">{t("opsec.medium")}</SelectItem>
                  <SelectItem value="high">{t("opsec.high")}</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="flex flex-col gap-1">
              <Label htmlFor="rt-max-actions" className="text-xs">
                {t("plan.maxActions")}
              </Label>
              <Input
                id="rt-max-actions"
                type="number"
                min={0}
                value={maxActions}
                onChange={(e) => setMaxActions(e.target.value)}
              />
            </div>
            <div className="flex flex-col gap-1">
              <Label htmlFor="rt-max-tech" className="text-xs">
                {t("plan.maxTechniques")}
              </Label>
              <Input
                id="rt-max-tech"
                type="number"
                min={0}
                value={maxTechniques}
                onChange={(e) => setMaxTechniques(e.target.value)}
              />
            </div>
            <div className="flex flex-col gap-1">
              <Label htmlFor="rt-max-findings" className="text-xs">
                {t("plan.maxFindings")}
              </Label>
              <Input
                id="rt-max-findings"
                type="number"
                min={0}
                value={maxFindings}
                onChange={(e) => setMaxFindings(e.target.value)}
              />
            </div>
          </div>
          <div className="flex flex-wrap gap-4 text-xs">
            <label className="flex items-center gap-1.5">
              <input
                type="checkbox"
                className="size-3.5 accent-primary"
                checked={evidenceRedaction}
                onChange={(e) => setEvidenceRedaction(e.target.checked)}
              />
              {t("plan.evidenceRedaction")}
            </label>
            <label className="flex items-center gap-1.5">
              <input
                type="checkbox"
                className="size-3.5 accent-primary"
                checked={cleanupRequired}
                onChange={(e) => setCleanupRequired(e.target.checked)}
              />
              {t("plan.cleanupRequired")}
            </label>
          </div>
          <div className="grid gap-3 md:grid-cols-2">
            <div className="flex flex-col gap-1">
              <Label htmlFor="rt-roe-notes" className="text-xs">
                {t("plan.roeNotes")}
              </Label>
              <Input id="rt-roe-notes" value={roeNotes} onChange={(e) => setRoeNotes(e.target.value)} />
            </div>
            <div className="flex flex-col gap-1">
              <Label htmlFor="rt-opsec-notes" className="text-xs">
                {t("plan.opsecNotes")}
              </Label>
              <Input id="rt-opsec-notes" value={opsecNotes} onChange={(e) => setOpsecNotes(e.target.value)} />
            </div>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button type="button" size="sm" disabled={saving || loading} onClick={() => void savePlan()}>
              {saving ? t("saving") : t("plan.save")}
            </Button>
            <Button type="button" size="sm" variant="outline" disabled={loading} onClick={() => void load()}>
              {t("refresh")}
            </Button>
            <Button type="button" size="sm" variant="outline" onClick={() => void api.downloadRedTeamReport(taskId)}>
              <DownloadIcon className="size-3.5" /> {t("report.download")}
            </Button>
          </div>
        </section>

        <section className="flex flex-col gap-3 border-t pt-4">
          <h3 className="text-sm font-medium">{t("techniques.title")}</h3>
          <div className="flex flex-wrap items-end gap-2">
            <div className="flex flex-col gap-1">
              <Label htmlFor="rt-tech-id" className="text-xs">
                {t("techniques.attackId")}
              </Label>
              <Input
                id="rt-tech-id"
                list="rt-attack-list"
                className="w-32 font-mono"
                value={techId}
                onChange={(e) => setTechId(e.target.value)}
              />
              <datalist id="rt-attack-list">
                {(catalog?.catalog ?? []).map((c) => (
                  <option key={c.technique_id} value={c.technique_id}>
                    {c.name} ({c.tactic})
                  </option>
                ))}
              </datalist>
            </div>
            <div className="flex min-w-40 flex-1 flex-col gap-1">
              <Label htmlFor="rt-tech-target" className="text-xs">
                {t("techniques.target")}
              </Label>
              <Input
                id="rt-tech-target"
                value={techTarget}
                onChange={(e) => setTechTarget(e.target.value)}
                placeholder="https://target.example/login"
              />
            </div>
            <div className="flex min-w-32 flex-1 flex-col gap-1">
              <Label htmlFor="rt-tech-notes" className="text-xs">
                {t("techniques.notes")}
              </Label>
              <Input id="rt-tech-notes" value={techNotes} onChange={(e) => setTechNotes(e.target.value)} />
            </div>
            <div className="flex flex-col gap-1">
              <Label htmlFor="rt-tech-status" className="text-xs">
                {t("techniques.status")}
              </Label>
              <Select value={techStatus} onValueChange={setTechStatus}>
                <SelectTrigger id="rt-tech-status" className="w-32">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {(catalog?.technique_statuses ?? ["planned", "executed", "detected", "failed", "rolled_back"]).map(
                    (s) => (
                      <SelectItem key={s} value={s}>
                        {t(`techStatus.${s}`)}
                      </SelectItem>
                    ),
                  )}
                </SelectContent>
              </Select>
            </div>
            <Button
              type="button"
              size="sm"
              disabled={busy}
              onClick={() =>
                void run(
                  () =>
                    api.redTeamAddTechnique(taskId, {
                      technique_id: techId,
                      target: techTarget.trim(),
                      notes: techNotes.trim(),
                      status: techStatus,
                    }),
                  t("techniques.added"),
                )
              }
            >
              {t("techniques.add")}
            </Button>
          </div>
          <div className="flex flex-col gap-2">
            {(view?.techniques ?? []).length === 0 ? (
              <p className="text-muted-foreground text-xs">{t("techniques.empty")}</p>
            ) : (
              (view?.techniques ?? []).map((tech) => (
                <div
                  key={tech.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2 text-xs"
                >
                  <div className="flex min-w-0 flex-col gap-0.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <code className="font-medium">{tech.technique_id}</code>
                      <Badge variant="secondary">{tech.tactic}</Badge>
                      <Badge variant="outline">{t(`phases.${tech.phase}`)}</Badge>
                      <span className="text-muted-foreground break-all">{tech.target || "—"}</span>
                    </div>
                    {tech.notes ? <span className="text-muted-foreground break-all">{tech.notes}</span> : null}
                  </div>
                  <div className="flex items-center gap-2">
                    <Select
                      value={tech.status}
                      onValueChange={(v) =>
                        void run(() => api.redTeamPatchTechnique(taskId, tech.id, { status: v }), t("saved"))
                      }
                    >
                      <SelectTrigger className="h-8 w-28 text-xs">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {(
                          catalog?.technique_statuses ?? ["planned", "executed", "detected", "failed", "rolled_back"]
                        ).map((s) => (
                          <SelectItem key={s} value={s}>
                            {t(`techStatus.${s}`)}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                    <Button
                      type="button"
                      size="icon-sm"
                      variant="ghost"
                      disabled={busy}
                      onClick={() => void run(() => api.redTeamDeleteTechnique(taskId, tech.id), t("deleted"))}
                    >
                      <Trash2Icon className="size-3.5" />
                    </Button>
                  </div>
                </div>
              ))
            )}
          </div>
        </section>

        <section className="flex flex-col gap-3 border-t pt-4">
          <h3 className="text-sm font-medium">{t("graph.title")}</h3>
          <div className="flex flex-wrap items-end gap-2">
            <div className="flex flex-col gap-1">
              <Label htmlFor="rt-node-kind" className="text-xs">
                {t("graph.kind")}
              </Label>
              <Select value={nodeKind} onValueChange={setNodeKind}>
                <SelectTrigger id="rt-node-kind" className="w-32">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {(catalog?.graph_kinds ?? ["credential", "pivot", "loot", "target", "identity"]).map((k) => (
                    <SelectItem key={k} value={k}>
                      {t(`graphKinds.${k}`)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="flex min-w-40 flex-1 flex-col gap-1">
              <Label htmlFor="rt-node-label" className="text-xs">
                {t("graph.label")}
              </Label>
              <Input id="rt-node-label" value={nodeLabel} onChange={(e) => setNodeLabel(e.target.value)} />
            </div>
            <div className="flex flex-col gap-1">
              <Label htmlFor="rt-node-parent" className="text-xs">
                {t("graph.parent")}
              </Label>
              <Select value={nodeParent} onValueChange={setNodeParent}>
                <SelectTrigger id="rt-node-parent" className="w-36">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="none">{t("graph.noParent")}</SelectItem>
                  {(view?.graph_nodes ?? []).map((n) => (
                    <SelectItem key={n.id} value={String(n.id)}>{`#${n.id} ${n.kind}:${n.label}`}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="flex flex-col gap-1">
              <Label htmlFor="rt-node-conf" className="text-xs">
                {t("graph.confidence")}
              </Label>
              <Select value={nodeConfidence} onValueChange={setNodeConfidence}>
                <SelectTrigger id="rt-node-conf" className="w-28">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="low">{t("graph.low")}</SelectItem>
                  <SelectItem value="medium">{t("graph.medium")}</SelectItem>
                  <SelectItem value="high">{t("graph.high")}</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="flex min-w-36 flex-1 flex-col gap-1">
              <Label htmlFor="rt-node-ref" className="text-xs">
                {t("graph.secretRef")}
              </Label>
              <Input
                id="rt-node-ref"
                value={nodeSecretRef}
                onChange={(e) => setNodeSecretRef(e.target.value)}
                placeholder="vault://engagement/cred-01"
              />
            </div>
            <Button
              type="button"
              size="sm"
              disabled={busy}
              onClick={() => {
                const payload: Record<string, unknown> = {
                  kind: nodeKind,
                  label: nodeLabel.trim(),
                  confidence: nodeConfidence,
                  secret_ref: nodeSecretRef.trim(),
                  attributes: {},
                };
                if (nodeParent !== "none") payload.parent_id = Number(nodeParent);
                void run(() => api.redTeamAddNode(taskId, payload), t("graph.added"));
              }}
            >
              {t("graph.add")}
            </Button>
          </div>
          <div className="flex flex-col gap-2">
            {(view?.graph_nodes ?? []).length === 0 ? (
              <p className="text-muted-foreground text-xs">{t("graph.empty")}</p>
            ) : (
              (view?.graph_nodes ?? []).map((n) => (
                <div
                  key={n.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2 text-xs"
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <code>#{n.id}</code>
                    <Badge variant="secondary">{t(`graphKinds.${n.kind}`)}</Badge>
                    <span className="font-medium">{n.label}</span>
                    <span className="text-muted-foreground">
                      {n.parent_id ? `← #${n.parent_id}` : t("graph.root")} · {t("graph.confidence")}: {n.confidence}
                      {n.secret_ref ? ` · ${n.secret_ref}` : ""}
                    </span>
                  </div>
                  <Button
                    type="button"
                    size="icon-sm"
                    variant="ghost"
                    disabled={busy}
                    onClick={() => void run(() => api.redTeamDeleteNode(taskId, n.id), t("deleted"))}
                  >
                    <Trash2Icon className="size-3.5" />
                  </Button>
                </div>
              ))
            )}
          </div>
        </section>

        <section className="flex flex-col gap-3 border-t pt-4">
          <h3 className="text-sm font-medium">{t("cleanup.title")}</h3>
          <div className="flex flex-wrap items-end gap-2">
            <div className="flex min-w-40 flex-1 flex-col gap-1">
              <Label htmlFor="rt-clean-action" className="text-xs">
                {t("cleanup.action")}
              </Label>
              <Input
                id="rt-clean-action"
                value={cleanupAction}
                onChange={(e) => setCleanupAction(e.target.value)}
                placeholder="remove upload / revoke test account"
              />
            </div>
            <div className="flex min-w-32 flex-1 flex-col gap-1">
              <Label htmlFor="rt-clean-target" className="text-xs">
                {t("cleanup.target")}
              </Label>
              <Input id="rt-clean-target" value={cleanupTarget} onChange={(e) => setCleanupTarget(e.target.value)} />
            </div>
            <div className="flex min-w-32 flex-1 flex-col gap-1">
              <Label htmlFor="rt-clean-note" className="text-xs">
                {t("cleanup.note")}
              </Label>
              <Input id="rt-clean-note" value={cleanupNote} onChange={(e) => setCleanupNote(e.target.value)} />
            </div>
            <Button
              type="button"
              size="sm"
              disabled={busy}
              onClick={() =>
                void run(
                  () =>
                    api.redTeamAddCleanup(taskId, {
                      action: cleanupAction.trim(),
                      target: cleanupTarget.trim(),
                      note: cleanupNote.trim(),
                    }),
                  t("cleanup.added"),
                )
              }
            >
              {t("cleanup.add")}
            </Button>
          </div>
          <div className="flex flex-col gap-2">
            {(view?.cleanup ?? []).length === 0 ? (
              <p className="text-muted-foreground text-xs">{t("cleanup.empty")}</p>
            ) : (
              (view?.cleanup ?? []).map((c) => (
                <div
                  key={c.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2 text-xs"
                >
                  <div className="flex min-w-0 flex-col gap-0.5">
                    <span className="font-medium">
                      <code>#{c.id}</code> {c.action}
                    </span>
                    <span className="text-muted-foreground break-all">
                      {c.target || "—"}
                      {c.note ? ` · ${c.note}` : ""}
                    </span>
                  </div>
                  <div className="flex items-center gap-2">
                    <Select
                      value={c.status}
                      onValueChange={(v) =>
                        void run(() => api.redTeamPatchCleanup(taskId, c.id, { status: v }), t("saved"))
                      }
                    >
                      <SelectTrigger className="h-8 w-28 text-xs">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {(catalog?.cleanup_statuses ?? ["pending", "done", "verified"]).map((s) => (
                          <SelectItem key={s} value={s}>
                            {t(`cleanupStatus.${s}`)}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                    <Button
                      type="button"
                      size="icon-sm"
                      variant="ghost"
                      disabled={busy}
                      onClick={() => void run(() => api.redTeamDeleteCleanup(taskId, c.id), t("deleted"))}
                    >
                      <Trash2Icon className="size-3.5" />
                    </Button>
                  </div>
                </div>
              ))
            )}
          </div>
        </section>
      </CardContent>
    </Card>
  );
}
