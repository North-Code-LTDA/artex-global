"use client";

import * as React from "react";

import {
  CopyIcon,
  DownloadIcon,
  FileJsonIcon,
  FlaskConicalIcon,
  KeyRoundIcon,
  PlayIcon,
  Trash2Icon,
  UploadIcon,
} from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { api } from "@/lib/api";
import type { APIToken, EvalRun, EvalSuite } from "@/lib/types";

function formatDate(raw?: string | null) {
  if (!raw) return "—";
  const d = new Date(raw);
  return Number.isNaN(d.getTime()) ? raw : d.toLocaleString();
}

export function P6BridgePanel() {
  const t = useTranslations("p6Bridge");
  const [tokens, setTokens] = React.useState<APIToken[]>([]);
  const [availableScopes, setAvailableScopes] = React.useState<string[]>([]);
  const [loadingTokens, setLoadingTokens] = React.useState(false);
  const [tokenName, setTokenName] = React.useState("");
  const [selectedScopes, setSelectedScopes] = React.useState<string[]>(["read"]);
  const [ttl, setTtl] = React.useState("86400");
  const [creating, setCreating] = React.useState(false);
  const [newToken, setNewToken] = React.useState("");
  const [newTokenName, setNewTokenName] = React.useState("");
  const [configBusy, setConfigBusy] = React.useState(false);
  const [suites, setSuites] = React.useState<EvalSuite[]>([]);
  const [suiteSlug, setSuiteSlug] = React.useState("juice-shop");
  const [campaignId, setCampaignId] = React.useState("");
  const [targetUrl, setTargetUrl] = React.useState("http://127.0.0.1:3000");
  const [authorizeLocal, setAuthorizeLocal] = React.useState(false);
  const [evalBusy, setEvalBusy] = React.useState(false);
  const [lastRun, setLastRun] = React.useState<EvalRun | null>(null);
  const importRef = React.useRef<HTMLInputElement>(null);

  const loadTokens = React.useCallback(async () => {
    setLoadingTokens(true);
    try {
      const r = await api.apiTokens();
      setTokens(r.tokens);
      setAvailableScopes(r.available_scopes);
      setSelectedScopes((cur) => {
        const kept = cur.filter((s) => r.available_scopes.includes(s));
        return kept.length > 0 ? kept : r.available_scopes.slice(0, 1);
      });
    } catch (e) {
      toast.error(t("tokens.loadFailed", { error: (e as Error).message }));
    } finally {
      setLoadingTokens(false);
    }
  }, [t]);

  React.useEffect(() => {
    void loadTokens();
    api
      .evalSuites()
      .then((list) => {
        setSuites(list);
        if (list.length > 0) {
          setSuiteSlug((cur) => (list.some((s) => s.slug === cur) ? cur : list[0].slug));
        }
      })
      .catch(() => {
        // Suites are optional decoration for the panel; errors surface on run.
      });
  }, [loadTokens]);

  const toggleScope = (scope: string, checked: boolean) => {
    setSelectedScopes((cur) => (checked ? Array.from(new Set([...cur, scope])) : cur.filter((s) => s !== scope)));
  };

  const createToken = async () => {
    const name = tokenName.trim();
    if (!name) {
      toast.error(t("tokens.nameRequired"));
      return;
    }
    if (selectedScopes.length === 0) {
      toast.error(t("tokens.scopesRequired"));
      return;
    }
    setCreating(true);
    try {
      const r = await api.createAPIToken({ name, scopes: selectedScopes, ttl_seconds: Number(ttl) });
      setNewToken(r.token);
      setNewTokenName(name);
      setTokenName("");
      toast.success(t("tokens.created"));
      await loadTokens();
    } catch (e) {
      toast.error(t("tokens.createFailed", { error: (e as Error).message }));
    } finally {
      setCreating(false);
    }
  };

  const revokeToken = async (id: number) => {
    try {
      await api.revokeAPIToken(id);
      toast.success(t("tokens.revokedToast"));
      await loadTokens();
    } catch (e) {
      toast.error(t("tokens.revokeFailed", { error: (e as Error).message }));
    }
  };

  const copyNewToken = async () => {
    try {
      await navigator.clipboard.writeText(newToken);
      toast.success(t("tokens.copied"));
    } catch {
      toast.error(t("tokens.copyFailed"));
    }
  };

  const exportConfig = async () => {
    setConfigBusy(true);
    try {
      const bundle = await api.exportConfigBundle();
      const blob = new Blob([`${JSON.stringify(bundle, null, 2)}\n`], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "artex-config.json";
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      toast.success(t("config.exported"));
    } catch (e) {
      toast.error(t("config.exportFailed", { error: (e as Error).message }));
    } finally {
      setConfigBusy(false);
    }
  };

  const importConfig = async (file: File | undefined) => {
    if (!file) return;
    setConfigBusy(true);
    try {
      const raw = await file.text();
      let parsed: unknown;
      try {
        parsed = JSON.parse(raw);
      } catch {
        throw new Error(t("config.invalidJson"));
      }
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error(t("config.invalidJson"));
      }
      const r = await api.importConfigBundle(parsed);
      toast.success(
        t("config.imported", {
          prompts: r.prompts_applied,
          skipped: r.prompts_skipped,
          templates: r.report_templates_applied,
          skills: r.skills_applied,
        }),
      );
    } catch (e) {
      toast.error(t("config.importFailed", { error: (e as Error).message }));
    } finally {
      setConfigBusy(false);
      if (importRef.current) importRef.current.value = "";
    }
  };

  const runEvaluation = async () => {
    const cid = Number(campaignId);
    if (!Number.isInteger(cid) || cid <= 0) {
      toast.error(t("eval.invalidCampaign"));
      return;
    }
    if (!authorizeLocal) {
      toast.error(t("eval.authorizeRequired"));
      return;
    }
    setEvalBusy(true);
    try {
      const run = await api.createEvalRun({
        suite: suiteSlug,
        campaign_id: cid,
        target_url: targetUrl.trim(),
        authorize_local: authorizeLocal,
      });
      setLastRun(run);
      toast.success(t("eval.done"));
    } catch (e) {
      toast.error(t("eval.runFailed", { error: (e as Error).message }));
    } finally {
      setEvalBusy(false);
    }
  };

  const statusBadge = (tok: APIToken) => {
    if (tok.revoked) return <Badge variant="destructive">{t("tokens.revoked")}</Badge>;
    if (tok.expired) return <Badge variant="outline">{t("tokens.expired")}</Badge>;
    return <Badge variant="secondary">{t("tokens.active")}</Badge>;
  };

  let tokenList: React.ReactNode;
  if (loadingTokens) {
    tokenList = <p className="text-muted-foreground text-xs">{t("loading")}</p>;
  } else if (tokens.length === 0) {
    tokenList = <p className="text-muted-foreground text-xs">{t("tokens.empty")}</p>;
  } else {
    tokenList = tokens.map((tok) => (
      <div
        key={tok.id}
        className="flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2 text-xs"
      >
        <div className="flex min-w-0 flex-col gap-0.5">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-medium">{tok.name}</span>
            <code className="text-muted-foreground">{tok.prefix}…</code>
            {statusBadge(tok)}
          </div>
          <span className="text-muted-foreground break-all">
            {tok.scopes.join(", ")} · {t("tokens.expires")}: {formatDate(tok.expires_at)}
            {tok.last_used_at ? ` · ${t("tokens.lastUsed")}: ${formatDate(tok.last_used_at)}` : ""}
          </span>
        </div>
        {!tok.revoked ? (
          <Button type="button" size="sm" variant="outline" onClick={() => void revokeToken(tok.id)}>
            <Trash2Icon className="size-3.5" /> {t("tokens.revoke")}
          </Button>
        ) : null}
      </div>
    ));
  }

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <KeyRoundIcon className="size-4" />
          {t("title")}
        </CardTitle>
        <CardDescription>{t("desc")}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-6">
        <section className="flex flex-col gap-3">
          <div>
            <h3 className="text-sm font-medium">{t("tokens.title")}</h3>
            <p className="text-muted-foreground text-xs">{t("tokens.desc")}</p>
          </div>
          <div className="flex flex-col gap-2 rounded-md border p-3">
            <div className="flex flex-wrap items-end gap-2">
              <div className="flex min-w-44 flex-1 flex-col gap-1">
                <Label htmlFor="p6-token-name" className="text-xs">
                  {t("tokens.name")}
                </Label>
                <Input
                  id="p6-token-name"
                  autoComplete="off"
                  placeholder={t("tokens.namePlaceholder")}
                  value={tokenName}
                  onChange={(e) => setTokenName(e.target.value)}
                />
              </div>
              <div className="flex flex-col gap-1">
                <Label htmlFor="p6-token-ttl" className="text-xs">
                  {t("tokens.ttl")}
                </Label>
                <Select value={ttl} onValueChange={setTtl}>
                  <SelectTrigger id="p6-token-ttl" className="w-40">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="3600">{t("tokens.ttl1h")}</SelectItem>
                    <SelectItem value="86400">{t("tokens.ttl24h")}</SelectItem>
                    <SelectItem value="604800">{t("tokens.ttl7d")}</SelectItem>
                    <SelectItem value="2592000">{t("tokens.ttl30d")}</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <Button type="button" onClick={() => void createToken()} disabled={creating}>
                {creating ? t("tokens.creating") : t("tokens.create")}
              </Button>
            </div>
            <div className="flex flex-col gap-1">
              <span className="text-muted-foreground text-xs">{t("tokens.scopes")}</span>
              <div className="flex flex-wrap gap-3">
                {availableScopes.map((scope) => (
                  <label key={scope} className="flex items-center gap-1.5 text-xs">
                    <input
                      type="checkbox"
                      className="size-3.5 accent-primary"
                      checked={selectedScopes.includes(scope)}
                      onChange={(e) => toggleScope(scope, e.target.checked)}
                    />
                    <span className="font-mono">{scope}</span>
                  </label>
                ))}
              </div>
            </div>
            {newToken ? (
              <div className="flex flex-col gap-2 rounded-md border border-amber-500/40 bg-amber-500/5 p-2">
                <p className="text-xs font-medium">{t("tokens.tokenOnce", { name: newTokenName })}</p>
                <div className="flex items-center gap-2">
                  <Input
                    readOnly
                    value={newToken}
                    className="font-mono text-xs"
                    aria-label={t("tokens.tokenOnceLabel")}
                  />
                  <Button type="button" size="sm" variant="outline" onClick={() => void copyNewToken()}>
                    <CopyIcon className="size-3.5" /> {t("tokens.copy")}
                  </Button>
                </div>
                <p className="text-muted-foreground text-xs">{t("tokens.tokenWarning")}</p>
              </div>
            ) : null}
          </div>
          <div className="flex flex-col gap-2">{tokenList}</div>
        </section>

        <section className="flex flex-col gap-3 border-t pt-4">
          <div>
            <h3 className="flex items-center gap-1.5 text-sm font-medium">
              <FileJsonIcon className="size-4" /> {t("config.title")}
            </h3>
            <p className="text-muted-foreground text-xs">{t("config.desc")}</p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button type="button" size="sm" variant="outline" disabled={configBusy} onClick={() => void exportConfig()}>
              <DownloadIcon className="size-3.5" /> {t("config.export")}
            </Button>
            <input
              ref={importRef}
              id="p6-config-import"
              type="file"
              accept="application/json,.json"
              className="hidden"
              onChange={(e) => void importConfig(e.target.files?.[0])}
            />
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={configBusy}
              onClick={() => importRef.current?.click()}
            >
              <UploadIcon className="size-3.5" /> {t("config.import")}
            </Button>
          </div>
        </section>

        <section className="flex flex-col gap-3 border-t pt-4">
          <div>
            <h3 className="flex items-center gap-1.5 text-sm font-medium">
              <FlaskConicalIcon className="size-4" /> {t("eval.title")}
            </h3>
            <p className="text-muted-foreground text-xs">{t("eval.desc")}</p>
          </div>
          <div className="grid gap-2 md:grid-cols-3">
            <div className="flex flex-col gap-1">
              <Label htmlFor="p6-eval-campaign" className="text-xs">
                {t("eval.campaignId")}
              </Label>
              <Input
                id="p6-eval-campaign"
                type="number"
                min={1}
                value={campaignId}
                onChange={(e) => setCampaignId(e.target.value)}
              />
            </div>
            <div className="flex flex-col gap-1">
              <Label htmlFor="p6-eval-suite" className="text-xs">
                {t("eval.suite")}
              </Label>
              <Select value={suiteSlug} onValueChange={setSuiteSlug}>
                <SelectTrigger id="p6-eval-suite">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {(suites.length > 0 ? suites : [{ slug: "juice-shop" }, { slug: "dvwa" }]).map((s) => (
                    <SelectItem key={s.slug} value={s.slug}>
                      {s.slug}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="flex flex-col gap-1">
              <Label htmlFor="p6-eval-target" className="text-xs">
                {t("eval.target")}
              </Label>
              <Input
                id="p6-eval-target"
                placeholder={t("eval.targetPlaceholder")}
                value={targetUrl}
                onChange={(e) => setTargetUrl(e.target.value)}
              />
            </div>
          </div>
          <label className="flex items-center gap-2 text-xs">
            <input
              type="checkbox"
              className="size-3.5 accent-primary"
              checked={authorizeLocal}
              onChange={(e) => setAuthorizeLocal(e.target.checked)}
            />
            {t("eval.authorize")}
          </label>
          <div>
            <Button type="button" size="sm" disabled={evalBusy} onClick={() => void runEvaluation()}>
              <PlayIcon className="size-3.5" /> {evalBusy ? t("eval.running") : t("eval.run")}
            </Button>
          </div>
          {lastRun ? (
            <div className="rounded-md border p-3 text-xs">
              <div className="mb-2 font-medium">{t("eval.resultTitle", { id: lastRun.id, suite: lastRun.suite })}</div>
              <div className="grid grid-cols-2 gap-x-4 gap-y-1 md:grid-cols-3">
                <span>
                  {t("eval.precision")}: {lastRun.metrics.precision}
                </span>
                <span>
                  {t("eval.recall")}: {lastRun.metrics.recall}
                </span>
                <span>
                  {t("eval.f1")}: {lastRun.metrics.f1}
                </span>
                <span>
                  {t("eval.cases")}: {lastRun.metrics.matched_cases}/{lastRun.metrics.expected_cases}
                </span>
                <span>
                  {t("eval.findings")}: {lastRun.metrics.findings_matched}/{lastRun.metrics.findings_total}
                </span>
                <span>
                  {t("eval.submissions")}: {lastRun.metrics.submissions_total}
                </span>
                <span>
                  {t("eval.feedback")}: {lastRun.metrics.feedback_provided}
                </span>
                <span>
                  {t("eval.accepted")}: {lastRun.metrics.accepted_or_paid}
                </span>
                <span>
                  {t("eval.payout")}: {lastRun.metrics.total_payout}
                </span>
              </div>
            </div>
          ) : null}
        </section>
      </CardContent>
    </Card>
  );
}
