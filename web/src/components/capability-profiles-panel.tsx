"use client";

import * as React from "react";

import { RotateCcwIcon, ShieldAlertIcon, SlidersHorizontalIcon } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import type { CapabilitiesResponse, CapabilityProfilePatch } from "@/lib/types";

const MODES = ["pentest", "bounty", "redteam"] as const;
type Mode = (typeof MODES)[number];

const FEATURE_KEYS = [
  "deep_dive",
  "recon_ingest",
  "toolchain",
  "active_tools",
  "finding_verification",
  "non_proxy_tools",
  "web_search",
  "mcp_tools",
  "raw_sockets",
  "network_sessions",
  "interactive_shell",
  "background_tasks",
] as const;

const LIMIT_KEYS = [
  "deep_dive_default_turns",
  "deep_dive_max_turns",
  "deep_dive_default_duration_sec",
  "deep_dive_max_duration_sec",
  "toolchain_default_timeout_sec",
  "toolchain_max_timeout_sec",
  "toolchain_sqlmap_max_timeout_sec",
  "toolchain_max_output_bytes",
  "toolchain_stderr_max_bytes",
  "toolchain_dns_rate_limit",
  "toolchain_max_depth",
  "toolchain_token_ttl_sec",
  "campaign_planner_context_bytes",
  "campaign_worker_context_bytes",
  "auto_bind_max_per_finding",
  "auto_bind_prefilter_limit",
  "redteam_max_actions",
  "redteam_max_techniques",
  "redteam_max_findings",
  "confined_file_max_bytes",
  "sandbox_max_timeout_sec",
  "attachment_max_bytes",
  "attachment_total_max_bytes",
  "report_template_max_bytes",
  "report_render_max_bytes",
  "api_token_min_ttl_sec",
  "api_token_default_ttl_sec",
  "api_token_max_ttl_sec",
  "network_session_max_active",
  "network_session_max_ttl_sec",
] as const;

const GLOBAL_LIMIT_KEYS = [
  "campaign_planner_context_bytes",
  "campaign_worker_context_bytes",
  "auto_bind_max_per_finding",
  "auto_bind_prefilter_limit",
  "attachment_max_bytes",
  "attachment_total_max_bytes",
  "report_template_max_bytes",
  "report_render_max_bytes",
  "api_token_min_ttl_sec",
  "api_token_default_ttl_sec",
  "api_token_max_ttl_sec",
  "network_session_max_active",
  "network_session_max_ttl_sec",
] as const;

// P11: MCP/browser/web_search are routed through the sandbox/pinned proxy and
// are no longer hard-blocked. Every mode runs agent tools in the per-run
// rootless sandbox, which has no PTY shell/background task manager yet; raw
// sockets require an explicit operator opt-in (raw_sockets, pentest/redteam).
// P12 managed network sessions are available in pentest/redteam when both
// network_sessions and raw_sockets are enabled and are always disabled in bounty.
const SANDBOX_UNSUPPORTED = new Set(["interactive_shell", "background_tasks"]);

function originLabel(origin: string | undefined, t: ReturnType<typeof useTranslations>) {
  switch (origin) {
    case "override":
      return t("origin.override");
    case "default":
      return t("origin.default");
    case "unsupported_in_sandbox":
    case "unsupported_in_bounty_sandbox":
    case "hard_blocked_proxy_routing_unavailable":
    case "bounty_proxy_only":
      return t("origin.hardBlocked");
    case "explicit_roes_opt_in":
      return t("origin.optIn");
    case "kill_switch":
      return t("origin.killSwitch");
    case "prerequisite_campaign_off":
      return t("origin.prerequisite");
    case "setting_override":
    case "global_min_override":
    case "global_min_default":
      return t("origin.setting");
    default:
      return origin ?? t("origin.default");
  }
}

export function CapabilityProfilesPanel() {
  const t = useTranslations("capabilities");
  const [data, setData] = React.useState<CapabilitiesResponse | null>(null);
  const [mode, setMode] = React.useState<Mode>("pentest");
  const [loading, setLoading] = React.useState(false);
  const [saving, setSaving] = React.useState(false);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      setData(await api.capabilities());
    } catch (e) {
      toast.error(t("loadFailed", { error: (e as Error).message }));
    } finally {
      setLoading(false);
    }
  }, [t]);

  React.useEffect(() => {
    void load();
  }, [load]);

  const profile = data?.profiles?.[mode];
  const prereq = data?.prerequisites ?? {};
  const killSwitchOn = !!prereq.egress_kill_switch;
  const estimates = data?.budget_estimates;
  const modeEstimate = estimates?.modes?.[mode];
  const calibration = estimates?.calibration_preset;
  const fmt = (n: number | undefined) => (n === undefined ? "—" : new Intl.NumberFormat().format(n));

  const savePatch = async (patch: CapabilityProfilePatch) => {
    setSaving(true);
    try {
      const next = await api.putCapabilities({ profiles: { [mode]: patch } });
      setData(next);
      toast.success(t("saved"));
    } catch (e) {
      toast.error(t("saveFailed", { error: (e as Error).message }));
    } finally {
      setSaving(false);
    }
  };

  const toggleFeature = (key: string, checked: boolean) => {
    if (SANDBOX_UNSUPPORTED.has(key) && checked) return;
    void savePatch({ features: { [key]: checked } });
  };

  const resetOverrides = async () => {
    setSaving(true);
    try {
      const next = await api.putCapabilities({ reset: true });
      setData(next);
      toast.success(t("resetDone"));
    } catch (e) {
      toast.error(t("resetFailed", { error: (e as Error).message }));
    } finally {
      setSaving(false);
    }
  };

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <SlidersHorizontalIcon className="size-4" />
          {t("title")}
        </CardTitle>
        <CardDescription>{t("desc")}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="flex flex-wrap items-center gap-2">
          {MODES.map((m) => (
            <Button
              key={m}
              type="button"
              size="sm"
              variant={mode === m ? "default" : "outline"}
              onClick={() => setMode(m)}
              disabled={saving}
            >
              {t(`mode.${m}`)}
            </Button>
          ))}
          <Button
            type="button"
            size="sm"
            variant="outline"
            className="ml-auto"
            onClick={() => void resetOverrides()}
            disabled={loading || saving}
          >
            <RotateCcwIcon className="size-3.5" /> {t("reset")}
          </Button>
        </div>

        {killSwitchOn ? (
          <div className="flex items-start gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 p-2 text-xs text-amber-600 dark:text-amber-400">
            <ShieldAlertIcon className="mt-0.5 size-4 shrink-0" />
            <span>{t("killSwitchWarning")}</span>
          </div>
        ) : null}
        {!prereq.campaign_enabled ? (
          <div className="flex items-start gap-2 rounded-md border border-border/60 bg-muted/30 p-2 text-xs text-muted-foreground">
            <ShieldAlertIcon className="mt-0.5 size-4 shrink-0" />
            <span>{t("campaignOffWarning")}</span>
          </div>
        ) : null}
        {killSwitchOn || !prereq.egress_guard ? (
          <div className="text-muted-foreground text-xs">
            {killSwitchOn ? t("prereq.killSwitch") : t("prereq.guardOff")}
          </div>
        ) : null}

        {mode === "bounty" ? <p className="text-muted-foreground text-xs">{t("mode.bountyNote")}</p> : null}
        {mode === "pentest" ? <p className="text-muted-foreground text-xs">{t("mode.pentestNote")}</p> : null}
        {mode === "redteam" ? <p className="text-muted-foreground text-xs">{t("mode.redteamNote")}</p> : null}

        {loading && !data ? (
          <p className="text-muted-foreground text-xs">{t("loading")}</p>
        ) : profile ? (
          <>
            <div className="flex flex-col gap-2">
              <Label className="text-xs font-medium">{t("featuresTitle")}</Label>
              {FEATURE_KEYS.map((key) => {
                const hardBlocked =
                  SANDBOX_UNSUPPORTED.has(key) ||
                  (mode === "bounty" && (key === "raw_sockets" || key === "network_sessions"));
                const checked = !!profile.features?.[key];
                return (
                  <div key={key} className="flex items-center justify-between gap-2">
                    <div className="flex min-w-0 flex-col">
                      <span className="truncate text-sm">{t(`features.${key}`)}</span>
                      <span className="text-muted-foreground truncate text-xs">{t(`featureHints.${key}`)}</span>
                    </div>
                    <div className="flex shrink-0 items-center gap-2">
                      {hardBlocked ? (
                        <Badge variant="secondary" className="text-[10px]">
                          {t("hardBlocked")}
                        </Badge>
                      ) : (
                        <Badge variant="outline" className="text-[10px]">
                          {originLabel(profile.feature_origins?.[key], t)}
                        </Badge>
                      )}
                      <Switch
                        aria-label={t(`features.${key}`)}
                        checked={checked}
                        disabled={saving || hardBlocked}
                        onCheckedChange={(v) => toggleFeature(key, v)}
                      />
                    </div>
                  </div>
                );
              })}
            </div>

            <div className="flex flex-col gap-2 border-t pt-3">
              <Label className="text-xs font-medium">{t("limitsTitle")}</Label>
              <div className="grid gap-1.5 sm:grid-cols-2">
                {LIMIT_KEYS.map((key) => {
                  const isGlobal = (GLOBAL_LIMIT_KEYS as readonly string[]).includes(key);
                  const value = isGlobal
                    ? (data?.global_limits?.[key] ?? profile.limits?.[key])
                    : profile.limits?.[key];
                  return (
                    <div key={key} className="flex items-center justify-between gap-2 text-xs">
                      <span className="text-muted-foreground truncate" title={t(`limits.${key}`)}>
                        {t(`limits.${key}`)}
                      </span>
                      <div className="flex items-center gap-1.5">
                        <span className="font-mono">{value ?? "—"}</span>
                        {isGlobal ? (
                          <Badge variant="outline" className="text-[10px]">
                            {t("globalBadge")}
                          </Badge>
                        ) : null}
                      </div>
                    </div>
                  );
                })}
              </div>
              <p className="text-muted-foreground text-xs">{t("limitsHint")}</p>
            </div>

            {modeEstimate ? (
              <div className="flex flex-col gap-2 border-t pt-3">
                <Label className="text-xs font-medium">{t("budgetEstimates.title")}</Label>
                <p className="text-muted-foreground text-xs">{t("budgetEstimates.hint")}</p>
                <div className="grid gap-1.5 text-xs sm:grid-cols-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-muted-foreground">{t("budgetEstimates.tokensPerTask")}</span>
                    <span className="font-mono">{fmt(modeEstimate.estimated_tokens_per_task)}</span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-muted-foreground">{t("budgetEstimates.callsPerTask")}</span>
                    <span className="font-mono">{fmt(modeEstimate.estimated_calls_per_task)}</span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-muted-foreground">{t("budgetEstimates.campaignTokens")}</span>
                    <span className="font-mono">{fmt(modeEstimate.preset.campaign_max_tokens)}</span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-muted-foreground">{t("budgetEstimates.taskTokens")}</span>
                    <span className="font-mono">{fmt(modeEstimate.preset.task_max_tokens)}</span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-muted-foreground">{t("budgetEstimates.taskTime")}</span>
                    <span className="font-mono">{fmt(modeEstimate.preset.task_time_seconds)}</span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-muted-foreground">{t("budgetEstimates.defaultPolicy")}</span>
                    <span className="font-mono">
                      {!estimates?.default_preset?.name || estimates.default_preset.name === "unlimited"
                        ? t("budgetEstimates.unlimited")
                        : estimates.default_preset.name}
                    </span>
                  </div>
                </div>
                <div className="text-muted-foreground text-xs">
                  {t("budgetEstimates.byRole")}:{" "}
                  {Object.entries(modeEstimate.by_role_tokens)
                    .filter(([, v]) => v > 0)
                    .map(([k, v]) => `${k} ${fmt(v)}`)
                    .join(" · ")}
                </div>
                {calibration ? (
                  <div className="rounded-md border border-border/60 bg-muted/20 p-2 text-xs">
                    <div className="font-medium">{t("budgetEstimates.calibrationTitle")}</div>
                    <div className="text-muted-foreground mt-1">
                      {t("budgetEstimates.calibrationSummary", {
                        total: fmt(calibration.campaign_max_tokens),
                        task: fmt(calibration.task_max_tokens),
                        time: fmt(calibration.task_time_seconds),
                        deepTokens: fmt(calibration.deep_dive_max_tokens ?? 0),
                        deepTime: fmt(calibration.deep_dive_time_seconds ?? 0),
                      })}
                    </div>
                  </div>
                ) : null}
                <div className="text-muted-foreground text-xs">
                  {t("budgetEstimates.telemetry", {
                    calls: fmt(estimates?.telemetry?.calls),
                    tasks: fmt(estimates?.telemetry?.tasks),
                    avg: fmt(estimates?.telemetry?.avg_tokens_per_call),
                  })}
                </div>
                <div className="text-muted-foreground break-words text-[11px]">
                  {t("budgetEstimates.formula")}: {estimates?.formula}
                </div>
                <div className="text-muted-foreground break-words text-[11px]">
                  {t("budgetEstimates.policy")}: {estimates?.policy}
                </div>
              </div>
            ) : null}

            {Object.keys(data?.overrides ?? {}).length > 0 ? (
              <p className="text-muted-foreground text-xs">{t("overridesActive")}</p>
            ) : null}
          </>
        ) : (
          <p className="text-muted-foreground text-xs">{t("loadFailed", { error: "" })}</p>
        )}
      </CardContent>
    </Card>
  );
}
