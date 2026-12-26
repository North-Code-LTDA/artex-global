"use client";

import * as React from "react";

import {
  AlertTriangleIcon,
  DownloadIcon,
  EyeIcon,
  FileArchiveIcon,
  PaperclipIcon,
  RefreshCwIcon,
  ShieldCheckIcon,
  Trash2Icon,
  UploadIcon,
} from "lucide-react";
import { useLocale, useTranslations } from "next-intl";
import { toast } from "sonner";

import { Markdown } from "@/components/markdown";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import { formatBytes, REPORT_PLATFORMS, reportPlatformLabel } from "@/lib/p5-ui";
import type { EvidenceAttachment, EvidenceBundleSummary, EvidencePreview } from "@/lib/types";

function fmtTime(ts?: string) {
  if (!ts) return "—";
  try {
    return new Date(ts).toLocaleString();
  } catch {
    return ts;
  }
}

export function FindingReportEvidencePanel({
  findingId,
  onChanged,
}: {
  findingId: string | number;
  onChanged?: () => void;
}) {
  const t = useTranslations("findings.reportEvidence");
  const locale = useLocale();
  const [platform, setPlatform] = React.useState("generic");
  const [videoUrl, setVideoUrl] = React.useState("");
  const [preview, setPreview] = React.useState<EvidencePreview | null>(null);
  const [loadingPreview, setLoadingPreview] = React.useState(false);
  const [generating, setGenerating] = React.useState(false);
  const [confirmReview, setConfirmReview] = React.useState(false);
  const [attachments, setAttachments] = React.useState<EvidenceAttachment[]>([]);
  const [bundles, setBundles] = React.useState<EvidenceBundleSummary[]>([]);
  const [loadingLists, setLoadingLists] = React.useState(false);
  const [selectedFile, setSelectedFile] = React.useState<File | null>(null);
  const [attachmentNote, setAttachmentNote] = React.useState("");
  const [uploading, setUploading] = React.useState(false);
  const fileInputRef = React.useRef<HTMLInputElement | null>(null);

  const loadLists = React.useCallback(async () => {
    setLoadingLists(true);
    try {
      const [atts, bnds] = await Promise.all([
        api.findingAttachments(findingId),
        api.findingEvidenceBundles(findingId),
      ]);
      setAttachments(atts);
      setBundles(bnds);
    } catch {
      /* lists are non-critical */
    } finally {
      setLoadingLists(false);
    }
  }, [findingId]);

  React.useEffect(() => {
    void loadLists();
  }, [loadLists]);

  function changePlatform(next: string) {
    setPlatform(next);
    setPreview(null);
    setConfirmReview(false);
  }

  async function loadPreview() {
    setLoadingPreview(true);
    try {
      const p = await api.findingEvidencePreview(findingId, {
        platform,
        video_url: platform === "bugpay" ? videoUrl.trim() : undefined,
      });
      setPreview(p);
      setConfirmReview(false);
    } catch (e) {
      toast.error(t("previewFailed", { error: (e as Error).message }));
    } finally {
      setLoadingPreview(false);
    }
  }

  async function generateBundle() {
    if (!preview || !confirmReview) return;
    setGenerating(true);
    try {
      const bundle = await api.createEvidenceBundle(findingId, {
        platform,
        video_url: platform === "bugpay" ? videoUrl.trim() : undefined,
        confirm_redaction: true,
      });
      await api.downloadEvidenceBundle(findingId, bundle.version);
      toast.success(t("bundleGenerated", { version: bundle.version }));
      await loadLists();
    } catch (e) {
      toast.error(t("bundleFailed", { error: (e as Error).message }));
    } finally {
      setGenerating(false);
    }
  }

  async function downloadBundle(version: number) {
    try {
      await api.downloadEvidenceBundle(findingId, version);
    } catch (e) {
      toast.error(t("downloadFailed", { error: (e as Error).message }));
    }
  }

  async function downloadReport() {
    try {
      await api.downloadFindingReport(findingId, platform);
    } catch (e) {
      toast.error(t("downloadFailed", { error: (e as Error).message }));
    }
  }

  async function autoBind() {
    try {
      const r = await api.autoBindFindingTraffic(findingId);
      toast.success(t("autoBindDone", { count: r.added }));
      onChanged?.();
      if (preview) await loadPreview();
    } catch (e) {
      toast.error(t("autoBindFailed", { error: (e as Error).message }));
    }
  }

  async function uploadAttachment() {
    if (!selectedFile) return;
    setUploading(true);
    try {
      await api.uploadFindingAttachment(findingId, selectedFile, attachmentNote);
      toast.success(t("uploaded"));
      setSelectedFile(null);
      setAttachmentNote("");
      if (fileInputRef.current) fileInputRef.current.value = "";
      await loadLists();
      onChanged?.();
    } catch (e) {
      toast.error(t("uploadFailed", { error: (e as Error).message }));
    } finally {
      setUploading(false);
    }
  }

  async function deleteAttachment(id: number) {
    if (!window.confirm(t("confirmDeleteAttachment"))) return;
    try {
      await api.deleteFindingAttachment(findingId, id);
      await loadLists();
      onChanged?.();
    } catch (e) {
      toast.error(t("deleteFailed", { error: (e as Error).message }));
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-sm">
          <FileArchiveIcon className="size-4" /> {t("title")}
        </CardTitle>
        <CardDescription>{t("subtitle")}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="grid gap-2 md:grid-cols-2">
          <div className="grid gap-1">
            <span className="text-muted-foreground text-xs">{t("platform")}</span>
            <Select value={platform} onValueChange={changePlatform}>
              <SelectTrigger>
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
          {platform === "bugpay" ? (
            <div className="grid gap-1">
              <span className="text-muted-foreground text-xs">{t("videoUrl")}</span>
              <Input
                value={videoUrl}
                onChange={(e) => {
                  setVideoUrl(e.target.value);
                  setPreview(null);
                  setConfirmReview(false);
                }}
                placeholder={t("videoUrlPlaceholder")}
              />
            </div>
          ) : null}
        </div>
        <div className="flex flex-wrap gap-2">
          <Button size="sm" variant="outline" onClick={() => void loadPreview()} disabled={loadingPreview}>
            <EyeIcon className="size-3.5" />
            {loadingPreview ? t("loadingPreview") : t("loadPreview")}
          </Button>
          <Button size="sm" variant="outline" onClick={() => void downloadReport()}>
            <DownloadIcon className="size-3.5" /> {t("downloadReport")}
          </Button>
          <Button size="sm" variant="outline" onClick={() => void autoBind()}>
            <RefreshCwIcon className="size-3.5" /> {t("autoBind")}
          </Button>
        </div>

        {preview ? (
          <div className="flex flex-col gap-3">
            <Alert>
              <AlertTriangleIcon className="size-4" />
              <AlertDescription>{t("untrustedNotice")}</AlertDescription>
            </Alert>
            <div className="flex flex-wrap items-center gap-2">
              <Badge variant={preview.final ? "default" : "outline"}>
                {preview.final ? t("finalBadge") : t("draftBadge")}
              </Badge>
              <Badge variant="secondary">{preview.template_custom ? t("templateCustom") : t("templateDefault")}</Badge>
              <Badge variant="outline">{reportPlatformLabel(preview.platform, locale)}</Badge>
              <Badge variant="outline">{preview.language}</Badge>
              <span className="text-muted-foreground text-xs">SHA-256 {preview.report_sha256.slice(0, 12)}</span>
            </div>
            <div className="rounded-md border p-3">
              <div className="mb-2 flex flex-wrap items-center gap-2 text-sm font-medium">
                <ShieldCheckIcon className="size-4" /> {t("redactionTitle")}
                <Badge variant="outline">{t("redactionsCount", { count: preview.redaction.count })}</Badge>
              </div>
              <p className="text-muted-foreground text-xs leading-relaxed">{t("redactionNote")}</p>
              {preview.redaction.labels?.length ? (
                <div className="mt-2 flex flex-wrap gap-1">
                  {preview.redaction.labels.map((label) => (
                    <Badge key={label} variant="secondary" className="font-mono text-[10px]">
                      {label}
                    </Badge>
                  ))}
                </div>
              ) : null}
              <label className="mt-3 flex items-start gap-2 text-sm">
                <input
                  type="checkbox"
                  checked={confirmReview}
                  onChange={(e) => setConfirmReview(e.target.checked)}
                  className="mt-1"
                />
                <span>{t("confirmReview")}</span>
              </label>
              <div className="mt-3">
                <Button size="sm" onClick={() => void generateBundle()} disabled={!confirmReview || generating}>
                  <DownloadIcon className="size-3.5" />
                  {generating ? t("generating") : t("generateBundle")}
                </Button>
              </div>
            </div>

            <div className="grid gap-2">
              <div className="text-sm font-medium">{t("reportPreview")}</div>
              <div className="max-h-[42vh] overflow-auto rounded-md border bg-muted/20 p-3">
                <Markdown text={preview.report_markdown} />
              </div>
            </div>

            {preview.test_accounts.length ? (
              <div className="text-xs">
                <div className="mb-1 font-medium">{t("testAccountsTitle")}</div>
                <ul className="list-inside list-disc text-muted-foreground">
                  {preview.test_accounts.map((a, i) => (
                    <li key={`${a.label}-${i}`}>
                      {a.label} ({a.identifier}){a.role ? ` · ${a.role}` : ""}
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}

            <div className="grid gap-2">
              <div className="text-sm font-medium">{t("bindingsTitle")}</div>
              {preview.bindings.length === 0 ? (
                <p className="text-muted-foreground text-xs">{t("bindingsEmpty")}</p>
              ) : (
                <div className="flex flex-col gap-2">
                  {preview.bindings.map((b, idx) => (
                    <div key={b.id} className="rounded-md border p-2 text-xs">
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge variant="outline">
                          {idx + 1}. {b.role}
                        </Badge>
                        <Badge variant="secondary">
                          {b.method} {b.status}
                        </Badge>
                        <span className="break-all font-mono">{b.url}</span>
                        <span className="text-muted-foreground">{b.captured_at}</span>
                      </div>
                      {b.note ? <p className="mt-1 whitespace-pre-wrap">{b.note}</p> : null}
                      <div className="mt-2 flex flex-wrap gap-2">
                        <details className="w-full">
                          <summary className="cursor-pointer font-medium">{t("requestPreview")}</summary>
                          <pre className="mt-1 max-h-40 overflow-auto rounded bg-muted p-2 whitespace-pre-wrap">
                            {b.request.head}
                            {b.request.binary
                              ? `\n${t("binaryOmitted")}`
                              : b.request.body
                                ? `\n\n${b.request.body}`
                                : ""}
                            {b.request.truncated ? `\n[${t("truncatedNotice")}]` : ""}
                          </pre>
                        </details>
                        <details className="w-full">
                          <summary className="cursor-pointer font-medium">{t("responsePreview")}</summary>
                          <pre className="mt-1 max-h-40 overflow-auto rounded bg-muted p-2 whitespace-pre-wrap">
                            {b.response.head}
                            {b.response.binary
                              ? `\n${t("binaryOmitted")}`
                              : b.response.body
                                ? `\n\n${b.response.body}`
                                : ""}
                            {b.response.truncated ? `\n[${t("truncatedNotice")}]` : ""}
                          </pre>
                        </details>
                      </div>
                      {b.curl ? (
                        <div className="mt-2">
                          <div className="mb-1 font-medium">{t("curlLabel")}</div>
                          <pre className="max-h-40 overflow-auto rounded bg-muted p-2 whitespace-pre-wrap">
                            {b.curl}
                          </pre>
                        </div>
                      ) : null}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        ) : null}

        <div className="rounded-md border p-3">
          <div className="mb-2 flex items-center gap-2 text-sm font-medium">
            <PaperclipIcon className="size-4" /> {t("attachmentsTitle")}
          </div>
          <p className="text-muted-foreground mb-2 text-xs">{t("attachmentsDesc")}</p>
          {attachments.length === 0 ? (
            <p className="text-muted-foreground mb-2 text-xs">{t("attachmentsEmpty")}</p>
          ) : (
            <div className="mb-3 flex flex-col gap-1.5">
              {attachments.map((a) => (
                <div
                  key={a.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded border px-2 py-1.5 text-xs"
                >
                  <div className="min-w-0">
                    <span className="font-medium">{a.filename}</span>{" "}
                    <span className="text-muted-foreground">
                      {formatBytes(a.size_bytes)} · SHA-256 {a.sha256.slice(0, 12)}
                      {a.note ? ` · ${a.note}` : ""}
                    </span>
                  </div>
                  <Button
                    size="icon-sm"
                    variant="ghost"
                    aria-label={t("deleteAttachment")}
                    onClick={() => void deleteAttachment(a.id)}
                  >
                    <Trash2Icon className="size-3.5" />
                  </Button>
                </div>
              ))}
            </div>
          )}
          <div className="flex flex-col gap-2">
            <input
              ref={fileInputRef}
              type="file"
              accept=".png,.jpg,.jpeg,.gif,.webp,.pdf,.txt,.log,.json,.csv"
              onChange={(e) => setSelectedFile(e.target.files?.[0] ?? null)}
              className="text-xs"
            />
            <Textarea
              rows={1}
              value={attachmentNote}
              onChange={(e) => setAttachmentNote(e.target.value)}
              placeholder={t("notePlaceholder")}
            />
            <Button
              size="sm"
              variant="outline"
              disabled={!selectedFile || uploading}
              onClick={() => void uploadAttachment()}
            >
              <UploadIcon className="size-3.5" /> {uploading ? t("uploading") : t("upload")}
            </Button>
          </div>
        </div>

        <div className="grid gap-2">
          <div className="text-sm font-medium">{t("bundlesTitle")}</div>
          {bundles.length === 0 ? (
            <p className="text-muted-foreground text-xs">{loadingLists ? "…" : t("bundlesEmpty")}</p>
          ) : (
            <div className="flex flex-col gap-1.5">
              {bundles.map((b) => (
                <div
                  key={b.version}
                  className="flex flex-wrap items-center justify-between gap-2 rounded border px-2 py-1.5 text-xs"
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium">{t("version", { version: b.version })}</span>
                    <Badge variant={b.final ? "default" : "outline"}>
                      {b.final ? t("finalBadge") : t("draftBadge")}
                    </Badge>
                    <span className="text-muted-foreground">
                      {reportPlatformLabel(b.platform, locale)} · {formatBytes(b.size_bytes)} · {fmtTime(b.created_at)}
                    </span>
                  </div>
                  <Button size="sm" variant="outline" onClick={() => void downloadBundle(b.version)}>
                    <DownloadIcon className="size-3.5" /> {t("download")}
                  </Button>
                </div>
              ))}
            </div>
          )}
        </div>
      </CardContent>
    </Card>
  );
}
