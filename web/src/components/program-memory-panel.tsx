"use client";

import * as React from "react";

import { PencilIcon, PlusIcon, RefreshCwIcon, Trash2Icon, XIcon } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { ProgramMemoryEntry } from "@/lib/types";

const KINDS = [
  "endpoint_tested",
  "param_tested",
  "dead_end",
  "hypothesis",
  "finding",
  "asset_tested",
  "credential_ref",
  "note",
] as const;

function fmtDate(value?: string) {
  if (!value) return "—";
  try {
    return new Date(value).toLocaleString();
  } catch {
    return value;
  }
}

export function ProgramMemoryPanel({ programId }: { programId: number }) {
  const t = useTranslations("campaignsPage.memory");
  const [entries, setEntries] = React.useState<ProgramMemoryEntry[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [editingId, setEditingId] = React.useState<number | null>(null);
  const [kind, setKind] = React.useState<string>("note");
  const [key, setKey] = React.useState("");
  const [summary, setSummary] = React.useState("");
  const [detail, setDetail] = React.useState("");
  const [status, setStatus] = React.useState("");
  const [confidence, setConfidence] = React.useState("observed");

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.programMemory(programId);
      setEntries(res.entries ?? []);
    } catch (e) {
      toast.error(t("loadFailed", { error: (e as Error).message }));
    } finally {
      setLoading(false);
    }
  }, [programId, t]);

  React.useEffect(() => {
    void load();
  }, [load]);

  function resetForm() {
    setEditingId(null);
    setKind("note");
    setKey("");
    setSummary("");
    setDetail("");
    setStatus("");
    setConfidence("observed");
  }

  function startEdit(entry: ProgramMemoryEntry) {
    setEditingId(entry.id);
    setKind(entry.kind);
    setKey(entry.key ?? "");
    setSummary(entry.summary ?? "");
    setDetail(entry.detail ?? "");
    setStatus(entry.status ?? "");
    setConfidence(entry.confidence ?? "");
  }

  async function save() {
    if (!kind || !summary.trim()) {
      toast.error(t("required"));
      return;
    }
    setSaving(true);
    try {
      const body = {
        kind,
        key: key.trim(),
        summary: summary.trim(),
        detail: detail.trim(),
        status: status.trim(),
        confidence: confidence.trim(),
      };
      if (editingId) {
        await api.updateProgramMemory(editingId, body);
      } else {
        await api.createProgramMemory(programId, body);
      }
      toast.success(t("saved"));
      resetForm();
      await load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  async function remove(id: number) {
    if (!window.confirm(t("confirmDelete"))) return;
    try {
      await api.deleteProgramMemory(id);
      toast.success(t("deleted"));
      if (editingId === id) resetForm();
      await load();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  return (
    <Card>
      <CardHeader>
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div>
            <CardTitle className="text-base">
              {t("title")} · {t("programLabel", { id: programId })}
            </CardTitle>
            <CardDescription>{t("subtitle")}</CardDescription>
          </div>
          <Button type="button" size="sm" variant="outline" onClick={() => void load()} disabled={loading}>
            <RefreshCwIcon className="size-3.5" /> {t("refresh")}
          </Button>
        </div>
      </CardHeader>
      <CardContent className="grid gap-4">
        <div className="rounded-md border border-dashed p-3">
          <p className="text-muted-foreground mb-2 text-xs">{t("untrusted")}</p>
          <div className="grid gap-2 md:grid-cols-2">
            <Select value={kind} onValueChange={setKind} disabled={editingId !== null}>
              <SelectTrigger className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {KINDS.map((k) => (
                  <SelectItem key={k} value={k}>
                    {t(`kinds.${k}`)}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Input placeholder={t("key")} value={key} onChange={(e) => setKey(e.target.value)} />
          </div>
          <Textarea
            className="mt-2"
            rows={2}
            placeholder={t("summary")}
            value={summary}
            onChange={(e) => setSummary(e.target.value)}
          />
          <Textarea
            className="mt-2"
            rows={2}
            placeholder={t("detail")}
            value={detail}
            onChange={(e) => setDetail(e.target.value)}
          />
          <div className="mt-2 grid gap-2 md:grid-cols-2">
            <Input placeholder={t("status")} value={status} onChange={(e) => setStatus(e.target.value)} />
            <Input placeholder={t("confidence")} value={confidence} onChange={(e) => setConfidence(e.target.value)} />
          </div>
          {kind === "credential_ref" && <p className="mt-2 text-xs text-amber-600">{t("credentialNote")}</p>}
          <div className="mt-3 flex flex-wrap gap-2">
            <Button type="button" size="sm" onClick={() => void save()} disabled={saving}>
              <PlusIcon className="size-3.5" /> {editingId ? t("update") : t("create")}
            </Button>
            {editingId && (
              <Button type="button" size="sm" variant="ghost" onClick={resetForm} disabled={saving}>
                <XIcon className="size-3.5" /> {t("cancel")}
              </Button>
            )}
          </div>
        </div>

        {entries.length === 0 ? (
          <p className="text-muted-foreground text-sm">{loading ? "…" : t("empty")}</p>
        ) : (
          <div className="grid gap-2">
            {entries.map((entry) => (
              <div key={entry.id} className="grid gap-1 rounded-md border p-3 text-sm">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge variant="secondary">{t(`kinds.${entry.kind}`)}</Badge>
                    {entry.status && <Badge variant="outline">{entry.status}</Badge>}
                    {entry.confidence && <span className="text-muted-foreground text-xs">{entry.confidence}</span>}
                    {entry.seen_count ? (
                      <span className="text-muted-foreground text-xs">×{entry.seen_count}</span>
                    ) : null}
                    <code className="text-muted-foreground font-mono text-[10px]">
                      {entry.fingerprint.slice(0, 12)}
                    </code>
                  </div>
                  <div className="flex gap-1">
                    <Button type="button" size="icon-sm" variant="ghost" onClick={() => startEdit(entry)}>
                      <PencilIcon className="size-3.5" />
                    </Button>
                    <Button type="button" size="icon-sm" variant="ghost" onClick={() => void remove(entry.id)}>
                      <Trash2Icon className="size-3.5" />
                    </Button>
                  </div>
                </div>
                <p className="break-words whitespace-pre-wrap">{entry.summary}</p>
                {entry.key && <p className="text-muted-foreground break-words text-xs">ref: {entry.key}</p>}
                {entry.detail && (
                  <pre className="bg-muted max-h-40 overflow-auto rounded px-2 py-1 font-mono text-xs whitespace-pre-wrap">
                    {entry.detail}
                  </pre>
                )}
                <p className="text-muted-foreground text-xs">
                  {entry.campaign_id || entry.task_id
                    ? t("provenance", {
                        campaign: entry.campaign_id ? `#${entry.campaign_id}` : "—",
                        task: entry.task_id ? `#${entry.task_id}` : "—",
                        first: fmtDate(entry.first_seen_at),
                        last: fmtDate(entry.last_seen_at),
                      })
                    : t("provenanceNone")}
                  {" · "}
                  {fmtDate(entry.last_seen_at)}
                </p>
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
