"use client";

import * as React from "react";

import { CheckIcon, CopyIcon, DownloadIcon, FileTextIcon, RefreshCwIcon } from "lucide-react";
import { useLocale, useTranslations } from "next-intl";
import { toast } from "sonner";

import { Markdown } from "@/components/markdown";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { api } from "@/lib/api";
import { REPORT_PLATFORMS, reportPlatformLabel } from "@/lib/p5-ui";
import type { AggregateReportResponse } from "@/lib/types";
import { copyText } from "@/lib/utils";

export function ReportTab({ taskId }: { taskId: string }) {
  // A different task must never render or copy the previous task's report.
  return <ReportTabInner key={taskId} taskId={taskId} />;
}

function ReportTabInner({ taskId }: { taskId: string }) {
  const [campaignEnabled, setCampaignEnabled] = React.useState(false);
  const [checked, setChecked] = React.useState(false);
  React.useEffect(() => {
    api
      .settings()
      .then((s) => setCampaignEnabled(!!s.campaign_enabled))
      .catch(() => setCampaignEnabled(false))
      .finally(() => setChecked(true));
  }, []);
  if (!checked) return null;
  return (
    <div className="flex flex-col gap-4">
      {campaignEnabled ? <TaskTemplateReport taskId={taskId} /> : null}
      <TaskReport taskId={taskId} />
    </div>
  );
}

type ReportState = { status: "loading" | "error" } | { status: "ready"; text: string };

function TaskReport({ taskId }: { taskId: string }) {
  const t = useTranslations("taskDetail.report");
  const [state, setState] = React.useState<ReportState>({ status: "loading" });
  const [attempt, setAttempt] = React.useState(0);
  const [copied, setCopied] = React.useState(false);
  const report = state.status === "ready" ? state.text : "";

  // biome-ignore lint/correctness/useExhaustiveDependencies: attempt intentionally restarts the request after an explicit retry.
  React.useEffect(() => {
    let active = true;
    setState({ status: "loading" });
    api
      .report(taskId)
      .then((text) => {
        if (active) setState({ status: "ready", text });
      })
      .catch(() => {
        if (active) setState({ status: "error" });
      });
    return () => {
      active = false;
    };
  }, [taskId, attempt]);

  function retry() {
    setState({ status: "loading" });
    setAttempt((current) => current + 1);
  }

  async function copy() {
    if (!report) return;
    const ok = await copyText(report);
    if (ok) {
      setCopied(true);
      toast.success(t("copySuccess"));
      setTimeout(() => setCopied(false), 1500);
    } else {
      toast.error(t("copyError"));
    }
  }

  let content: React.ReactNode;
  if (state.status === "loading") {
    content = (
      <div
        role="status"
        className="flex flex-col items-center justify-center gap-2 rounded-md border border-dashed py-16 text-muted-foreground text-sm"
      >
        <FileTextIcon className="size-8 opacity-40" />
        {t("loading")}
      </div>
    );
  } else if (state.status === "error") {
    content = (
      <div
        role="alert"
        className="flex flex-col items-center justify-center gap-2 rounded-md border border-dashed py-16 text-sm"
      >
        <p>{t("loadError")}</p>
        <Button size="sm" variant="outline" onClick={retry}>
          {t("retry")}
        </Button>
      </div>
    );
  } else if (report) {
    content = (
      <div className="max-h-[60vh] overflow-auto rounded-md border bg-muted/20 p-4">
        <Markdown text={report} />
      </div>
    );
  } else {
    content = (
      <div className="flex flex-col items-center justify-center gap-2 rounded-md border border-dashed py-16 text-muted-foreground text-sm">
        <FileTextIcon className="size-8 opacity-40" />
        {t("empty")}
      </div>
    );
  }

  return (
    <Card>
      <CardHeader className="flex-row items-center justify-between">
        <CardTitle className="flex items-center gap-2 text-sm">
          <FileTextIcon className="size-4" /> {t("title")}
        </CardTitle>
        <div className="flex gap-2">
          {report && (
            <Button size="sm" variant="outline" onClick={copy}>
              {copied ? <CheckIcon /> : <CopyIcon />} {t("copy")}
            </Button>
          )}
        </div>
      </CardHeader>
      <CardContent>{content}</CardContent>
    </Card>
  );
}

function TaskTemplateReport({ taskId }: { taskId: string }) {
  const t = useTranslations("taskDetail.report");
  const locale = useLocale();
  const [platform, setPlatform] = React.useState("generic");
  const [loading, setLoading] = React.useState(false);
  const [downloading, setDownloading] = React.useState(false);
  const [report, setReport] = React.useState<AggregateReportResponse | null>(null);
  const [error, setError] = React.useState("");

  const load = React.useCallback(
    async (p: string) => {
      setLoading(true);
      setError("");
      setReport(null);
      try {
        setReport(await api.taskReport(taskId, p));
      } catch {
        setReport(null);
        setError(t("loadError"));
      } finally {
        setLoading(false);
      }
    },
    [taskId, t],
  );

  // biome-ignore lint/correctness/useExhaustiveDependencies: load once and on explicit platform changes via the select/button.
  React.useEffect(() => {
    void load(platform);
  }, [taskId]);

  async function download() {
    setDownloading(true);
    try {
      await api.downloadTaskReport(taskId, platform);
    } catch (e) {
      toast.error(t("downloadFailed", { error: (e as Error).message }));
    } finally {
      setDownloading(false);
    }
  }

  return (
    <Card>
      <CardHeader className="flex flex-wrap flex-row items-center justify-between gap-2">
        <CardTitle className="flex items-center gap-2 text-sm">
          <FileTextIcon className="size-4" /> {t("templateTitle")}
        </CardTitle>
        <div className="flex flex-wrap items-center gap-2">
          <Select
            value={platform}
            onValueChange={(v) => {
              setPlatform(v);
              void load(v);
            }}
          >
            <SelectTrigger size="sm" className="w-40" aria-label={t("platform")}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {REPORT_PLATFORMS.map((p) => (
                <SelectItem key={p} value={p}>
                  {reportPlatformLabel(p, locale)}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Button size="sm" variant="outline" onClick={() => void load(platform)} disabled={loading}>
            <RefreshCwIcon className={`size-3.5 ${loading ? "animate-spin" : ""}`} />
            {loading ? t("loading") : t("generate")}
          </Button>
          <Button size="sm" variant="outline" onClick={() => void download()} disabled={downloading || !report}>
            <DownloadIcon className="size-3.5" /> {t("downloadMd")}
          </Button>
        </div>
      </CardHeader>
      <CardContent>
        {error ? (
          <p className="text-destructive text-sm">{error}</p>
        ) : report ? (
          <div className="flex flex-col gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <Badge variant={report.final ? "default" : "outline"}>
                {report.final ? t("finalBadge") : t("draftBadge")}
              </Badge>
              <Badge variant="secondary">{report.platform_label}</Badge>
              <span className="text-muted-foreground text-xs">
                {t("findingsCount", { count: report.findings })} · {t("draftCount", { count: report.draft_count })} ·{" "}
                {report.language}
              </span>
            </div>
            <div className="max-h-[60vh] overflow-auto rounded-md border bg-muted/20 p-4">
              <Markdown text={report.markdown} />
            </div>
          </div>
        ) : (
          <p className="text-muted-foreground py-10 text-center text-sm">{loading ? t("loading") : t("empty")}</p>
        )}
      </CardContent>
    </Card>
  );
}
