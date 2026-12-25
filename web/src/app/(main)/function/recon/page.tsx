"use client";

import * as React from "react";

import { AlertTriangleIcon, FileUpIcon, RefreshCwIcon, SearchIcon } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type {
  ReconImport,
  ReconImportInput,
  ReconPreview,
  ReconQueueResponse,
  ReconSampleItem,
  ReconTarget,
  Task,
} from "@/lib/types";

const SOURCE_TYPES = ["text", "urls", "subdomains", "params", "js", "openapi", "graphql"] as const;
const MAX_CONTENT_BYTES = 2 * 1024 * 1024;
const SAMPLE_LIMIT = 20;

function SampleList({ items, empty }: { items: ReconSampleItem[]; empty: string }) {
  if (!items.length) return <p className="text-muted-foreground text-xs">{empty}</p>;
  return (
    <ul className="flex flex-col gap-1">
      {items.slice(0, SAMPLE_LIMIT).map((item, idx) => (
        <li key={`${item.value}-${idx}`} className="rounded border px-2 py-1 font-mono text-xs break-all">
          {item.kind ? (
            <Badge variant="outline" className="mr-1.5 align-middle">
              {item.kind}
            </Badge>
          ) : null}
          {item.method ? <span className="text-muted-foreground mr-1">{item.method}</span> : null}
          <span>{item.value}</span>
          {item.reason ? <span className="text-muted-foreground block">— {item.reason}</span> : null}
        </li>
      ))}
    </ul>
  );
}

export default function ReconPage() {
  const t = useTranslations("reconPage");
  const [loaded, setLoaded] = React.useState(false);
  const [enabled, setEnabled] = React.useState(false);
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [taskId, setTaskId] = React.useState("");
  const [sourceType, setSourceType] = React.useState<string>("text");
  const [baseUrl, setBaseUrl] = React.useState("");
  const [endpoint, setEndpoint] = React.useState("");
  const [filename, setFilename] = React.useState("");
  const [content, setContent] = React.useState("");
  const [preview, setPreview] = React.useState<ReconPreview | null>(null);
  const [queueFilter, setQueueFilter] = React.useState("queued");
  const [queue, setQueue] = React.useState<ReconQueueResponse | null>(null);
  const [imports, setImports] = React.useState<ReconImport[]>([]);
  const [busy, setBusy] = React.useState<"preview" | "import" | "queue" | "status" | null>(null);

  React.useEffect(() => {
    Promise.all([api.settings(), api.tasks()])
      .then(([settings, taskList]) => {
        const on = !!settings.campaign_enabled && !!settings.recon_ingest_enabled;
        setEnabled(on);
        setTasks(taskList.tasks ?? []);
        const preferred =
          taskList.tasks.find((x) => x.id === taskList.active) ??
          taskList.tasks.find((x) => x.status === "running") ??
          taskList.tasks[0];
        if (preferred) setTaskId(preferred.id);
      })
      .catch((e) => toast.error((e as Error).message))
      .finally(() => setLoaded(true));
  }, []);

  const loadQueueAndImports = React.useCallback(
    async (id: string, status: string) => {
      if (!id || !enabled) {
        setQueue(null);
        setImports([]);
        return;
      }
      try {
        const [q, imp] = await Promise.all([api.reconQueue(id, status), api.reconImports(id)]);
        setQueue(q);
        setImports(imp.imports ?? []);
      } catch (e) {
        toast.error(t("toast.queueFailed", { error: (e as Error).message }));
      }
    },
    [enabled, t],
  );

  React.useEffect(() => {
    void loadQueueAndImports(taskId, queueFilter);
  }, [taskId, queueFilter, loadQueueAndImports]);

  const buildInput = (): ReconImportInput | null => {
    if (!taskId) {
      toast.error(t("toast.taskRequired"));
      return null;
    }
    if (!content.trim()) {
      toast.error(t("toast.contentRequired"));
      return null;
    }
    if (new TextEncoder().encode(content).length > MAX_CONTENT_BYTES) {
      toast.error(t("limitsNote"));
      return null;
    }
    return {
      source_type: sourceType,
      content,
      filename: filename.trim() || undefined,
      base_url: baseUrl.trim() || undefined,
      endpoint: endpoint.trim() || undefined,
    };
  };

  const runPreview = async () => {
    const input = buildInput();
    if (!input) return;
    setBusy("preview");
    try {
      const res = await api.reconPreview(taskId, input);
      setPreview(res);
      toast.success(t("toast.previewDone"));
    } catch (e) {
      toast.error(t("toast.previewFailed", { error: (e as Error).message }));
    } finally {
      setBusy(null);
    }
  };

  const runImport = async () => {
    const input = buildInput();
    if (!input) return;
    setBusy("import");
    try {
      const res = await api.reconImport(taskId, input);
      toast.success(
        t("toast.importDone", {
          newCount: res.import.new_count,
          duplicate: res.import.duplicate_count,
          outOfScope: res.import.out_of_scope_count,
        }),
      );
      await loadQueueAndImports(taskId, queueFilter);
    } catch (e) {
      toast.error(t("toast.importFailed", { error: (e as Error).message }));
    } finally {
      setBusy(null);
    }
  };

  const onFile = async (file: File | null) => {
    if (!file) return;
    if (file.size > MAX_CONTENT_BYTES) {
      toast.error(t("limitsNote"));
      return;
    }
    try {
      // Decode strictly so invalid UTF-8 is rejected client-side too (the server
      // enforces the same rule); never let TextDecoder silently replace bytes.
      const buf = await file.arrayBuffer();
      const text = new TextDecoder("utf-8", { fatal: true }).decode(buf);
      setContent(text);
      setFilename(file.name);
    } catch (e) {
      if (e instanceof TypeError) {
        toast.error(t("toast.invalidUtf8"));
      } else {
        toast.error((e as Error).message);
      }
    }
  };

  const setQueueStatus = async (item: ReconTarget, status: "queued" | "tested" | "dismissed") => {
    setBusy("status");
    try {
      await api.updateReconQueueItem(taskId, item.id, status);
      toast.success(t("toast.statusSaved"));
      await loadQueueAndImports(taskId, queueFilter);
    } catch (e) {
      toast.error(t("toast.queueFailed", { error: (e as Error).message }));
    } finally {
      setBusy(null);
    }
  };

  if (!loaded) {
    return <div className="text-muted-foreground p-6 text-sm">{t("loading")}</div>;
  }

  if (!enabled) {
    return (
      <div className="flex flex-1 flex-col gap-4 p-4 lg:p-6">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">{t("title")}</h1>
          <p className="text-muted-foreground text-sm">{t("subtitle")}</p>
        </div>
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <AlertTriangleIcon className="size-4" />
              {t("disabledTitle")}
            </CardTitle>
            <CardDescription>{t("disabledDesc")}</CardDescription>
          </CardHeader>
        </Card>
      </div>
    );
  }

  const selectedTask = tasks.find((x) => x.id === taskId);
  const counts = preview?.counts;

  return (
    <div className="flex flex-1 flex-col gap-4 p-4 lg:p-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">{t("title")}</h1>
          <p className="text-muted-foreground text-sm">{t("subtitle")}</p>
        </div>
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={() => void loadQueueAndImports(taskId, queueFilter)}
          disabled={!taskId}
        >
          <RefreshCwIcon className="size-3.5" />
          {t("refresh")}
        </Button>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t("taskLabel")}</CardTitle>
          <CardDescription>{t("taskDesc")}</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <div className="max-w-xl">
            <Select value={taskId} onValueChange={setTaskId}>
              <SelectTrigger>
                <SelectValue placeholder={t("taskPlaceholder")} />
              </SelectTrigger>
              <SelectContent>
                {tasks.map((task) => (
                  <SelectItem key={task.id} value={task.id}>
                    #{task.id} · {task.name || task.description}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          {selectedTask ? (
            <p className="text-muted-foreground text-xs">
              {t("selectedTask", {
                id: selectedTask.id,
                mode: selectedTask.engagement_mode ?? "pentest",
                status: selectedTask.status,
              })}
            </p>
          ) : null}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <FileUpIcon className="size-4" />
            {t("importTitle")}
          </CardTitle>
          <CardDescription>{t("importDesc")}</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <div className="grid gap-3 md:grid-cols-3">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="recon-source">{t("sourceType")}</Label>
              <Select value={sourceType} onValueChange={setSourceType}>
                <SelectTrigger id="recon-source">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {SOURCE_TYPES.map((st) => (
                    <SelectItem key={st} value={st}>
                      {t(`sourceTypes.${st}`)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="recon-base">{t("baseUrl")}</Label>
              <Input
                id="recon-base"
                value={baseUrl}
                onChange={(e) => setBaseUrl(e.target.value)}
                placeholder={t("baseUrlPlaceholder")}
                autoComplete="off"
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="recon-endpoint">{t("endpoint")}</Label>
              <Input
                id="recon-endpoint"
                value={endpoint}
                onChange={(e) => setEndpoint(e.target.value)}
                placeholder={t("endpointPlaceholder")}
                autoComplete="off"
              />
            </div>
          </div>
          <div className="grid gap-2 md:grid-cols-[minmax(0,1fr)_minmax(0,2fr)]">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="recon-file">{t("fileLabel")}</Label>
              <Input
                id="recon-file"
                type="file"
                accept=".txt,.csv,.json,.yaml,.yml,.js,.graphql,.gql"
                onChange={(e) => void onFile(e.target.files?.[0] ?? null)}
              />
              <p className="text-muted-foreground text-xs">{t("limitsNote")}</p>
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="recon-filename">{t("filenameLabel")}</Label>
              <Input
                id="recon-filename"
                value={filename}
                onChange={(e) => setFilename(e.target.value)}
                placeholder={t("filenamePlaceholder")}
                autoComplete="off"
              />
            </div>
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="recon-content">{t("contentLabel")}</Label>
            <Textarea
              id="recon-content"
              value={content}
              onChange={(e) => setContent(e.target.value)}
              placeholder={t("contentPlaceholder")}
              rows={8}
              className="font-mono text-xs"
            />
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button type="button" variant="outline" onClick={() => void runPreview()} disabled={busy !== null}>
              <SearchIcon className="size-3.5" />
              {busy === "preview" ? t("previewing") : t("preview")}
            </Button>
            <Button type="button" onClick={() => void runImport()} disabled={busy !== null}>
              <FileUpIcon className="size-3.5" />
              {busy === "import" ? t("importing") : t("importBtn")}
            </Button>
            <Button
              type="button"
              variant="ghost"
              onClick={() => {
                setPreview(null);
                setContent("");
                setFilename("");
              }}
              disabled={busy !== null}
            >
              {t("clear")}
            </Button>
          </div>

          {preview ? (
            <div className="flex flex-col gap-3 rounded-lg border p-3">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-sm font-medium">{t("previewTitle")}</span>
                <Badge variant="outline">
                  {t("counts.total")}: {counts?.total ?? 0}
                </Badge>
                <Badge>
                  {t("counts.new")}: {counts?.new ?? 0}
                </Badge>
                <Badge variant="secondary">
                  {t("counts.duplicate")}: {counts?.duplicate ?? 0}
                </Badge>
                <Badge variant="destructive">
                  {t("counts.out_of_scope")}: {counts?.out_of_scope ?? 0}
                </Badge>
                <Badge variant="outline">
                  {t("counts.invalid")}: {counts?.invalid ?? 0}
                </Badge>
                <Badge variant="outline">
                  {t("counts.rejected")}: {counts?.rejected ?? 0}
                </Badge>
              </div>
              {!preview.scope_available ? (
                <p className="text-destructive text-xs">
                  {t("scopeUnavailable")} {preview.scope_error ?? ""}
                </p>
              ) : null}
              <div className="grid gap-3 md:grid-cols-2">
                <div className="flex flex-col gap-1.5">
                  <span className="text-xs font-medium">{t("samples.new")}</span>
                  <SampleList items={preview.samples.new ?? []} empty={t("emptySamples")} />
                </div>
                <div className="flex flex-col gap-1.5">
                  <span className="text-xs font-medium">{t("samples.duplicate")}</span>
                  <SampleList items={preview.samples.duplicate ?? []} empty={t("emptySamples")} />
                </div>
                <div className="flex flex-col gap-1.5">
                  <span className="text-xs font-medium">{t("samples.out_of_scope")}</span>
                  <SampleList items={preview.samples.out_of_scope ?? []} empty={t("emptySamples")} />
                </div>
                <div className="flex flex-col gap-1.5">
                  <span className="text-xs font-medium">{t("samples.invalid")}</span>
                  <SampleList items={preview.samples.invalid ?? []} empty={t("emptySamples")} />
                </div>
              </div>
            </div>
          ) : null}
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-2">
          <div className="flex flex-col gap-1">
            <CardTitle className="text-base">{t("queueTitle")}</CardTitle>
            <CardDescription>{t("queueDesc")}</CardDescription>
          </div>
          <div className="flex items-center gap-2">
            {queue ? (
              <>
                <Badge variant="outline">
                  {t("status.queued")}: {queue.counts.queued}
                </Badge>
                <Badge variant="outline">
                  {t("status.tested")}: {queue.counts.tested}
                </Badge>
                <Badge variant="outline">
                  {t("status.dismissed")}: {queue.counts.dismissed}
                </Badge>
              </>
            ) : null}
            <Select value={queueFilter} onValueChange={setQueueFilter}>
              <SelectTrigger size="sm" className="w-32">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="queued">{t("status.queued")}</SelectItem>
                <SelectItem value="tested">{t("status.tested")}</SelectItem>
                <SelectItem value="dismissed">{t("status.dismissed")}</SelectItem>
                <SelectItem value="all">{t("statusAll")}</SelectItem>
              </SelectContent>
            </Select>
          </div>
        </CardHeader>
        <CardContent>
          {queue && queue.items.length > 0 ? (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("columns.kind")}</TableHead>
                  <TableHead>{t("columns.value")}</TableHead>
                  <TableHead className="w-20">{t("columns.priority")}</TableHead>
                  <TableHead className="w-24">{t("columns.status")}</TableHead>
                  <TableHead className="w-16">{t("columns.seen")}</TableHead>
                  <TableHead className="w-52">{t("columns.actions")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {queue.items.map((item) => (
                  <TableRow key={item.id}>
                    <TableCell>
                      <Badge variant="outline">{item.kind}</Badge>
                    </TableCell>
                    <TableCell className="max-w-[28rem] font-mono text-xs break-all">{item.value}</TableCell>
                    <TableCell className="tabular-nums">{item.priority}</TableCell>
                    <TableCell>
                      <Badge variant={item.status === "queued" ? "default" : "secondary"}>
                        {t(`status.${item.status}`)}
                      </Badge>
                    </TableCell>
                    <TableCell className="tabular-nums">{item.seen_count}</TableCell>
                    <TableCell>
                      <div className="flex flex-wrap gap-1">
                        {item.status !== "tested" ? (
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            disabled={busy !== null}
                            onClick={() => void setQueueStatus(item, "tested")}
                          >
                            {t("markTested")}
                          </Button>
                        ) : null}
                        {item.status !== "dismissed" ? (
                          <Button
                            type="button"
                            size="sm"
                            variant="ghost"
                            disabled={busy !== null}
                            onClick={() => void setQueueStatus(item, "dismissed")}
                          >
                            {t("markDismissed")}
                          </Button>
                        ) : null}
                        {item.status !== "queued" ? (
                          <Button
                            type="button"
                            size="sm"
                            variant="ghost"
                            disabled={busy !== null}
                            onClick={() => void setQueueStatus(item, "queued")}
                          >
                            {t("requeue")}
                          </Button>
                        ) : null}
                      </div>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          ) : (
            <p className="text-muted-foreground py-6 text-center text-sm">{t("queueEmpty")}</p>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t("importsTitle")}</CardTitle>
        </CardHeader>
        <CardContent>
          {imports.length > 0 ? (
            <div className="flex flex-col gap-2">
              {imports.map((imp) => (
                <div key={imp.id} className="flex flex-wrap items-center gap-2 rounded border px-3 py-1.5 text-xs">
                  <span className="font-medium">#{imp.id}</span>
                  <span className="text-muted-foreground">{new Date(imp.created_at).toLocaleString()}</span>
                  <Badge variant="outline">{imp.source_type}</Badge>
                  {imp.filename ? <span className="font-mono">{imp.filename}</span> : null}
                  <span className="text-emerald-600">
                    {t("counts.new")}: {imp.new_count}
                  </span>
                  <span className="text-muted-foreground">
                    {t("counts.duplicate")}: {imp.duplicate_count}
                  </span>
                  <span className="text-destructive">
                    {t("counts.out_of_scope")}: {imp.out_of_scope_count}
                  </span>
                  <span className="text-muted-foreground">
                    {t("counts.invalid")}: {imp.invalid_count}
                  </span>
                </div>
              ))}
            </div>
          ) : (
            <p className="text-muted-foreground py-4 text-center text-sm">{t("importsEmpty")}</p>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
