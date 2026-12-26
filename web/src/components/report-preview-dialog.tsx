"use client";

import * as React from "react";

import { DownloadIcon, FileTextIcon, RefreshCwIcon } from "lucide-react";
import { useLocale, useTranslations } from "next-intl";
import { toast } from "sonner";

import { Markdown } from "@/components/markdown";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { REPORT_PLATFORMS, reportPlatformLabel } from "@/lib/p5-ui";
import type { AggregateReportResponse } from "@/lib/types";

export function ReportPreviewDialog({
  open,
  onOpenChange,
  title,
  description,
  load,
  download,
  labels,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description: string;
  load: (platform: string) => Promise<AggregateReportResponse>;
  download: (platform: string) => Promise<void>;
  labels: {
    platform: string;
    load: string;
    loading: string;
    loadFailed: string;
    downloadMd: string;
    downloadFailed: string;
    finalBadge: string;
    draftBadge: string;
    findingsCount: string;
    draftCount: string;
  };
}) {
  const locale = useLocale();
  const tCommon = useTranslations("findings.common");
  const [platform, setPlatform] = React.useState("generic");
  const [loading, setLoading] = React.useState(false);
  const [report, setReport] = React.useState<AggregateReportResponse | null>(null);
  const [error, setError] = React.useState("");
  const [downloading, setDownloading] = React.useState(false);
  const loadRef = React.useRef(load);
  loadRef.current = load;
  const labelsLoadFailedRef = React.useRef(labels.loadFailed);
  labelsLoadFailedRef.current = labels.loadFailed;

  const fetchReport = React.useCallback(async (p: string) => {
    setLoading(true);
    setError("");
    try {
      setReport(await loadRef.current(p));
    } catch (e) {
      setReport(null);
      setError(labelsLoadFailedRef.current.replace("{error}", (e as Error).message));
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    if (!open) return;
    void fetchReport(platform);
  }, [open, platform, fetchReport]);

  async function downloadReport() {
    setDownloading(true);
    try {
      await download(platform);
    } catch (e) {
      toast.error(labels.downloadFailed.replace("{error}", (e as Error).message));
    } finally {
      setDownloading(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90vh] max-w-3xl overflow-hidden">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <FileTextIcon className="size-4" /> {title}
          </DialogTitle>
          <DialogDescription>{description}</DialogDescription>
        </DialogHeader>
        <div className="flex flex-wrap items-end gap-2">
          <div className="grid gap-1">
            <span className="text-muted-foreground text-xs">{labels.platform}</span>
            <Select value={platform} onValueChange={setPlatform}>
              <SelectTrigger className="w-44">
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
          </div>
          <Button size="sm" variant="outline" onClick={() => void fetchReport(platform)} disabled={loading}>
            <RefreshCwIcon className={`size-3.5 ${loading ? "animate-spin" : ""}`} />
            {loading ? labels.loading : labels.load}
          </Button>
          <Button size="sm" variant="outline" onClick={() => void downloadReport()} disabled={downloading || !report}>
            <DownloadIcon className="size-3.5" /> {labels.downloadMd}
          </Button>
        </div>
        {error ? (
          <p className="text-destructive text-sm">{error}</p>
        ) : report ? (
          <div className="flex min-h-0 flex-col gap-2 overflow-hidden">
            <div className="flex flex-wrap items-center gap-2">
              <Badge variant={report.final ? "default" : "outline"}>
                {report.final ? labels.finalBadge : labels.draftBadge}
              </Badge>
              <Badge variant="secondary">{report.platform_label}</Badge>
              <span className="text-muted-foreground text-xs">
                {labels.findingsCount.replace("{count}", String(report.findings))} ·{" "}
                {labels.draftCount.replace("{count}", String(report.draft_count))} · {report.language}
              </span>
            </div>
            <div className="max-h-[60vh] overflow-auto rounded-md border bg-muted/20 p-3">
              <Markdown text={report.markdown} />
            </div>
          </div>
        ) : (
          <p className="text-muted-foreground py-8 text-center text-sm">{loading ? labels.loading : "…"}</p>
        )}
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            {tCommon("cancel")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
