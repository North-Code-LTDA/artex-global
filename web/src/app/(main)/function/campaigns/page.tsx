"use client";

import * as React from "react";

import {
  BrainCircuitIcon,
  ClipboardListIcon,
  DownloadIcon,
  FileTextIcon,
  MegaphoneIcon,
  PlusIcon,
  RefreshCwIcon,
  Trash2Icon,
} from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { CampaignSubmissionsPanel } from "@/components/campaign-submissions-panel";
import { ProgramMemoryPanel } from "@/components/program-memory-panel";
import { ReportPreviewDialog } from "@/components/report-preview-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { BudgetEstimatesResponse, Campaign, Company, Policy, Program, TaskBudgetCaps } from "@/lib/types";

function numOrUndef(v: string): number | undefined {
  const n = Number(v);
  return Number.isFinite(n) && n > 0 ? n : undefined;
}

export default function CampaignsPage() {
  const t = useTranslations("campaignsPage");
  const [enabled, setEnabled] = React.useState<boolean | null>(null);
  const [companies, setCompanies] = React.useState<Company[]>([]);
  const [programs, setPrograms] = React.useState<Program[]>([]);
  const [campaigns, setCampaigns] = React.useState<Campaign[]>([]);
  const [usage, setUsage] = React.useState<Record<number, Record<string, unknown>>>({});
  const [selectedProgram, setSelectedProgram] = React.useState<number>(0);
  const [subsCampaign, setSubsCampaign] = React.useState<number | null>(null);
  const [reportCampaign, setReportCampaign] = React.useState<Campaign | null>(null);
  const [busy, setBusy] = React.useState(false);

  // program form
  const [progCompany, setProgCompany] = React.useState("");
  const [progName, setProgName] = React.useState("");
  const [progDesc, setProgDesc] = React.useState("");

  // policy form
  const [polName, setPolName] = React.useState("");
  const [polExclusions, setPolExclusions] = React.useState("");
  const [polMethods, setPolMethods] = React.useState("");
  const [polTimezone, setPolTimezone] = React.useState("UTC");
  const [polKnown, setPolKnown] = React.useState("");
  const [polAccounts, setPolAccounts] = React.useState("");

  // campaign form
  const [campProgram, setCampProgram] = React.useState("");
  const [campPolicy, setCampPolicy] = React.useState("");
  const [campName, setCampName] = React.useState("");
  const [campDesc, setCampDesc] = React.useState("");
  const [budgetTime, setBudgetTime] = React.useState("");
  const [budgetTokens, setBudgetTokens] = React.useState("");
  const [budgetCost, setBudgetCost] = React.useState("");
  const [priceInput, setPriceInput] = React.useState("");
  const [priceOutput, setPriceOutput] = React.useState("");
  const [taskTime, setTaskTime] = React.useState("");
  const [taskTokens, setTaskTokens] = React.useState("");
  const [taskCost, setTaskCost] = React.useState("");
  const [stagEnabled, setStagEnabled] = React.useState(false);
  const [stagWindow, setStagWindow] = React.useState("");

  const [programPolicies, setProgramPolicies] = React.useState<Policy[]>([]);
  const [memoryProgram, setMemoryProgram] = React.useState<number | null>(null);
  const [estimates, setEstimates] = React.useState<BudgetEstimatesResponse | null>(null);

  const reload = React.useCallback(async () => {
    try {
      const s = await api.settings();
      setEnabled(!!s.campaign_enabled);
      if (!s.campaign_enabled) return;
      const [cs, ps, camps, est] = await Promise.all([
        api.companies(),
        api.programs(),
        api.campaigns(),
        api.budgetEstimates().catch(() => null),
      ]);
      if (est) setEstimates(est);
      setCompanies(cs);
      setPrograms(ps.programs ?? []);
      setCampaigns(camps.campaigns ?? []);
      const u: Record<number, Record<string, unknown>> = {};
      await Promise.all(
        (camps.campaigns ?? []).map(async (c) => {
          try {
            u[c.id] = await api.campaignUsage(c.id);
          } catch {
            /* ignore usage errors */
          }
        }),
      );
      setUsage(u);
      const firstProgram = selectedProgram || ps.programs?.[0]?.id || 0;
      if (firstProgram) {
        setSelectedProgram(firstProgram);
        const pp = await api.programPolicies(firstProgram);
        setProgramPolicies(pp.policies ?? []);
      } else {
        setProgramPolicies([]);
      }
      if (!campProgram && ps.programs?.[0]) setCampProgram(String(ps.programs[0].id));
    } catch (e) {
      toast.error((e as Error).message);
    }
  }, [selectedProgram, campProgram]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: initial load only
  React.useEffect(() => {
    void reload();
  }, []);

  async function loadProgramPolicies(programId: number) {
    setSelectedProgram(programId);
    try {
      const pp = await api.programPolicies(programId);
      setProgramPolicies(pp.policies ?? []);
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function createProgram() {
    if (!progCompany || !progName.trim()) {
      toast.error(t("required"));
      return;
    }
    setBusy(true);
    try {
      await api.createProgram({
        company_id: Number(progCompany),
        name: progName.trim(),
        description: progDesc.trim(),
      });
      setProgName("");
      setProgDesc("");
      toast.success(t("saved"));
      await reload();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function createPolicy() {
    if (!selectedProgram || !polName.trim()) {
      toast.error(t("required"));
      return;
    }
    const exclusions = polExclusions
      .split("\n")
      .map((line) => line.trim())
      .filter(Boolean)
      .map((line) => {
        const idx = line.indexOf(":");
        return idx > 0
          ? { type: line.slice(0, idx).trim(), value: line.slice(idx + 1).trim() }
          : { type: "other", value: line };
      });
    const methods = polMethods
      .split(",")
      .map((m) => m.trim().toUpperCase())
      .filter(Boolean);
    const knownIssues = polKnown
      .split("\n")
      .map((line) => line.trim())
      .filter(Boolean)
      .map((line) => {
        const [title, disposition] = line.split("|").map((s) => s.trim());
        return { title, disposition: disposition || "informational" };
      });
    const accounts = polAccounts
      .split("\n")
      .map((line) => line.trim())
      .filter(Boolean)
      .map((line) => {
        const [label, identifier, role, notes] = line.split("|").map((s) => s.trim());
        return { label, identifier, role: role || undefined, notes: notes || undefined };
      });
    setBusy(true);
    try {
      await api.createPolicy(selectedProgram, {
        name: polName.trim(),
        exclusions,
        allowed_methods: methods.length ? methods : null,
        window: { timezone: polTimezone.trim() || "UTC" },
        known_issues: knownIssues,
        test_accounts: accounts,
      });
      setPolName("");
      setPolExclusions("");
      setPolMethods("");
      setPolKnown("");
      setPolAccounts("");
      toast.success(t("saved"));
      await loadProgramPolicies(selectedProgram);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function createCampaign() {
    if (!campProgram || !campPolicy || !campName.trim()) {
      toast.error(t("required"));
      return;
    }
    const time = numOrUndef(budgetTime) ?? 0;
    const tokens = numOrUndef(budgetTokens) ?? 0;
    const cost = numOrUndef(budgetCost) ?? 0;
    const pricing = {
      input_usd_per_million: Number(priceInput) || 0,
      output_usd_per_million: Number(priceOutput) || 0,
      cache_read_usd_per_million: 0,
      cache_write_usd_per_million: 0,
    };
    const defaultTaskBudget: TaskBudgetCaps = {};
    if (numOrUndef(taskTime)) defaultTaskBudget.time_seconds = numOrUndef(taskTime);
    if (numOrUndef(taskTokens)) defaultTaskBudget.max_tokens = numOrUndef(taskTokens);
    if (numOrUndef(taskCost)) defaultTaskBudget.max_cost_usd = numOrUndef(taskCost);
    setBusy(true);
    try {
      await api.createCampaign({
        program_id: Number(campProgram),
        policy_id: Number(campPolicy),
        name: campName.trim(),
        description: campDesc.trim(),
        budget: { time_seconds: time, max_tokens: tokens, max_cost_usd: cost, pricing },
        default_task_budget: defaultTaskBudget,
        default_stagnation: { enabled: stagEnabled, window_seconds: stagEnabled ? (numOrUndef(stagWindow) ?? 0) : 0 },
      });
      setCampName("");
      setCampDesc("");
      toast.success(t("saved"));
      await reload();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  function applyCalibrationPreset() {
    const p = estimates?.calibration_preset;
    if (!p) {
      toast.error(t("calibrationPresetUnavailable"));
      return;
    }
    setBudgetTime("");
    setBudgetTokens(p.campaign_max_tokens > 0 ? String(p.campaign_max_tokens) : "");
    setBudgetCost("");
    setPriceInput("");
    setPriceOutput("");
    setTaskTime(p.task_time_seconds > 0 ? String(p.task_time_seconds) : "");
    setTaskTokens(p.task_max_tokens > 0 ? String(p.task_max_tokens) : "");
    setTaskCost("");
    // The P13 calibration preset is explicit budget guidance; stagnation is
    // operator opt-in and must not silently stop the evaluation run.
    setStagEnabled(false);
    setStagWindow("");
    toast.success(t("calibrationPresetApplied"));
  }

  function formatBudgetSummary(budget?: Campaign["budget"]) {
    const unlimited = t("unlimited");
    const time = budget && budget.time_seconds > 0 ? `${budget.time_seconds}s` : unlimited;
    const tokens = budget && budget.max_tokens > 0 ? String(budget.max_tokens) : unlimited;
    const cost = budget && budget.max_cost_usd > 0 ? `$${budget.max_cost_usd}` : unlimited;
    return t("budgetSummary", { time, tokens, cost });
  }

  async function toggleProgram(p: Program) {
    try {
      await api.updateProgram(p.id, { status: p.status === "active" ? "archived" : "active" });
      await reload();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function toggleCampaign(c: Campaign) {
    try {
      await api.updateCampaign(c.id, { status: c.status === "active" ? "archived" : "active" });
      await reload();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function exportCampaign(id: number, format: "json" | "md") {
    try {
      await api.downloadCampaignExport(id, format);
    } catch (e) {
      toast.error(t("exportFailed", { error: (e as Error).message }));
    }
  }

  const reportLabels = {
    platform: t("report.platform"),
    load: t("report.load"),
    loading: t("report.loading"),
    loadFailed: `${t("report.loadFailed", { error: "{error}" })}`,
    downloadMd: t("report.downloadMd"),
    downloadFailed: t("report.downloadFailed", { error: "{error}" }),
    finalBadge: t("report.finalBadge"),
    draftBadge: t("report.draftBadge"),
    findingsCount: t("report.findingsCount", { count: "{count}" }),
    draftCount: t("report.draftCount", { count: "{count}" }),
  };

  async function remove(fn: () => Promise<unknown>) {
    if (!window.confirm(t("confirmDelete"))) return;
    try {
      await fn();
      toast.success(t("deleted"));
      await reload();
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  if (enabled === null) return <div className="p-6 text-sm">…</div>;
  if (!enabled) {
    return (
      <div className="flex flex-1 flex-col gap-4 p-6">
        <h1 className="text-xl font-semibold">{t("title")}</h1>
        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t("disabledTitle")}</CardTitle>
            <CardDescription>{t("disabledDesc")}</CardDescription>
          </CardHeader>
        </Card>
      </div>
    );
  }

  const policiesForCampProgram = programs.find((p) => p.id === Number(campProgram))
    ? programPolicies.filter((p) => p.program_id === Number(campProgram))
    : [];

  return (
    <div className="flex flex-1 flex-col gap-4 p-6">
      <div className="flex items-center justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold">
            <MegaphoneIcon className="size-5" /> {t("title")}
          </h1>
          <p className="text-muted-foreground text-sm">{t("subtitle")}</p>
        </div>
        <Button variant="outline" size="sm" onClick={() => void reload()}>
          <RefreshCwIcon className="size-4" /> {t("refresh")}
        </Button>
      </div>

      <div className="grid gap-4 xl:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t("programs")}</CardTitle>
            <CardDescription>{t("programsDesc")}</CardDescription>
          </CardHeader>
          <CardContent className="grid gap-3">
            <div className="grid gap-2 md:grid-cols-2">
              <select
                className="border-input bg-background h-9 rounded-md border px-2 text-sm"
                value={progCompany}
                onChange={(e) => setProgCompany(e.target.value)}
              >
                <option value="">{t("companyPlaceholder")}</option>
                {companies.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.name} (#{c.id})
                  </option>
                ))}
              </select>
              <Input placeholder={t("name")} value={progName} onChange={(e) => setProgName(e.target.value)} />
            </div>
            <Textarea
              placeholder={t("description")}
              value={progDesc}
              onChange={(e) => setProgDesc(e.target.value)}
              rows={2}
            />
            <Button size="sm" onClick={() => void createProgram()} disabled={busy}>
              <PlusIcon className="size-4" /> {t("createProgram")}
            </Button>
            <div className="grid gap-2">
              {programs.map((p) => (
                <div key={p.id} className="flex items-center justify-between gap-2 rounded-md border p-2 text-sm">
                  <div className="min-w-0">
                    <div className="truncate font-medium">
                      #{p.id} {p.name}{" "}
                      <Badge variant={p.status === "active" ? "secondary" : "outline"}>{p.status}</Badge>
                    </div>
                    <div className="text-muted-foreground text-xs">
                      {t("company")} #{p.company_id}
                    </div>
                  </div>
                  <div className="flex shrink-0 flex-wrap justify-end gap-1">
                    <Button size="sm" variant="outline" onClick={() => void loadProgramPolicies(p.id)}>
                      {t("policies")}
                    </Button>
                    <Button
                      size="sm"
                      variant={memoryProgram === p.id ? "secondary" : "outline"}
                      onClick={() => setMemoryProgram(memoryProgram === p.id ? null : p.id)}
                    >
                      <BrainCircuitIcon className="size-3.5" /> {t("memoryButton")}
                    </Button>
                    <Button size="sm" variant="ghost" onClick={() => void toggleProgram(p)}>
                      {p.status === "active" ? t("archive") : t("activate")}
                    </Button>
                    <Button size="icon-sm" variant="ghost" onClick={() => void remove(() => api.deleteProgram(p.id))}>
                      <Trash2Icon className="size-3.5" />
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t("policies")}</CardTitle>
            <CardDescription>{t("policiesDesc")}</CardDescription>
          </CardHeader>
          <CardContent className="grid gap-3">
            <select
              className="border-input bg-background h-9 rounded-md border px-2 text-sm"
              value={selectedProgram || ""}
              onChange={(e) => void loadProgramPolicies(Number(e.target.value))}
            >
              <option value="">{t("programPlaceholder")}</option>
              {programs.map((p) => (
                <option key={p.id} value={p.id}>
                  #{p.id} {p.name}
                </option>
              ))}
            </select>
            <div className="grid gap-2 md:grid-cols-2">
              <Input placeholder={t("policyName")} value={polName} onChange={(e) => setPolName(e.target.value)} />
              <Input placeholder={t("timezone")} value={polTimezone} onChange={(e) => setPolTimezone(e.target.value)} />
            </div>
            <Textarea
              placeholder={t("exclusionsPlaceholder")}
              value={polExclusions}
              onChange={(e) => setPolExclusions(e.target.value)}
              rows={2}
            />
            <Input
              placeholder={t("methodsPlaceholder")}
              value={polMethods}
              onChange={(e) => setPolMethods(e.target.value)}
            />
            <Textarea
              placeholder={t("knownPlaceholder")}
              value={polKnown}
              onChange={(e) => setPolKnown(e.target.value)}
              rows={2}
            />
            <Textarea
              placeholder={t("accountsPlaceholder")}
              value={polAccounts}
              onChange={(e) => setPolAccounts(e.target.value)}
              rows={2}
            />
            <Button size="sm" onClick={() => void createPolicy()} disabled={busy || !selectedProgram}>
              <PlusIcon className="size-4" /> {t("createPolicy")}
            </Button>
            <div className="grid gap-2">
              {programPolicies.map((pol) => (
                <div key={pol.id} className="flex items-center justify-between gap-2 rounded-md border p-2 text-sm">
                  <div className="min-w-0">
                    <div className="truncate font-medium">
                      #{pol.id} {pol.name || t("unnamed")}
                    </div>
                    <div className="text-muted-foreground truncate text-xs">
                      {t("exclusionsCount", { count: pol.exclusions?.length ?? 0 })}
                    </div>
                  </div>
                  <Button size="icon-sm" variant="ghost" onClick={() => void remove(() => api.deletePolicy(pol.id))}>
                    <Trash2Icon className="size-3.5" />
                  </Button>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>

        <Card className="xl:col-span-2">
          <CardHeader>
            <CardTitle className="text-base">{t("campaigns")}</CardTitle>
            <CardDescription>{t("campaignsDesc")}</CardDescription>
          </CardHeader>
          <CardContent className="grid gap-3">
            <div className="grid gap-2 md:grid-cols-3">
              <select
                className="border-input bg-background h-9 rounded-md border px-2 text-sm"
                value={campProgram}
                onChange={(e) => {
                  const id = Number(e.target.value);
                  setCampProgram(e.target.value);
                  setCampPolicy("");
                  void loadProgramPolicies(id);
                }}
              >
                <option value="">{t("programPlaceholder")}</option>
                {programs.map((p) => (
                  <option key={p.id} value={p.id}>
                    #{p.id} {p.name}
                  </option>
                ))}
              </select>
              <select
                className="border-input bg-background h-9 rounded-md border px-2 text-sm"
                value={campPolicy}
                onChange={(e) => setCampPolicy(e.target.value)}
              >
                <option value="">{t("policyPlaceholder")}</option>
                {policiesForCampProgram.map((p) => (
                  <option key={p.id} value={p.id}>
                    #{p.id} {p.name || t("unnamed")}
                  </option>
                ))}
              </select>
              <Input placeholder={t("name")} value={campName} onChange={(e) => setCampName(e.target.value)} />
            </div>
            <Input placeholder={t("description")} value={campDesc} onChange={(e) => setCampDesc(e.target.value)} />
            <p className="text-muted-foreground text-xs">{t("budgetOptionalHint")}</p>
            <div className="grid gap-2 md:grid-cols-3">
              <Input placeholder={t("budgetTime")} value={budgetTime} onChange={(e) => setBudgetTime(e.target.value)} />
              <Input
                placeholder={t("budgetTokens")}
                value={budgetTokens}
                onChange={(e) => setBudgetTokens(e.target.value)}
              />
              <Input placeholder={t("budgetCost")} value={budgetCost} onChange={(e) => setBudgetCost(e.target.value)} />
            </div>
            <div className="grid gap-2 md:grid-cols-4">
              <Input placeholder={t("priceInput")} value={priceInput} onChange={(e) => setPriceInput(e.target.value)} />
              <Input
                placeholder={t("priceOutput")}
                value={priceOutput}
                onChange={(e) => setPriceOutput(e.target.value)}
              />
              <Input placeholder={t("taskTime")} value={taskTime} onChange={(e) => setTaskTime(e.target.value)} />
              <Input placeholder={t("taskTokens")} value={taskTokens} onChange={(e) => setTaskTokens(e.target.value)} />
            </div>
            <div className="grid gap-2 md:grid-cols-3">
              <Input placeholder={t("taskCost")} value={taskCost} onChange={(e) => setTaskCost(e.target.value)} />
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" checked={stagEnabled} onChange={(e) => setStagEnabled(e.target.checked)} />
                {t("stagnationEnabled")}
              </label>
              <Input
                placeholder={t("stagnationWindow")}
                value={stagWindow}
                onChange={(e) => setStagWindow(e.target.value)}
                disabled={!stagEnabled}
              />
            </div>
            <div className="flex flex-wrap gap-2">
              <Button size="sm" onClick={() => void createCampaign()} disabled={busy}>
                <PlusIcon className="size-4" /> {t("createCampaign")}
              </Button>
              <Button
                size="sm"
                variant="outline"
                onClick={applyCalibrationPreset}
                disabled={busy || !estimates?.calibration_preset}
              >
                {t("applyCalibrationPreset")}
              </Button>
            </div>
            <div className="grid gap-2">
              {campaigns.map((c) => {
                const u = usage[c.id];
                return (
                  <div key={c.id} className="grid gap-1 rounded-md border p-3 text-sm">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="font-medium">
                        #{c.id} {c.name}{" "}
                        <Badge variant={c.status === "active" ? "secondary" : "outline"}>{c.status}</Badge>
                      </div>
                      <div className="flex flex-wrap gap-1">
                        <Button size="sm" variant="outline" onClick={() => void exportCampaign(c.id, "json")}>
                          <DownloadIcon className="size-3.5" /> JSON
                        </Button>
                        <Button size="sm" variant="outline" onClick={() => void exportCampaign(c.id, "md")}>
                          <DownloadIcon className="size-3.5" /> MD
                        </Button>
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={() => setSubsCampaign((cur) => (cur === c.id ? null : c.id))}
                        >
                          <ClipboardListIcon className="size-3.5" /> {t("submissions.button")}
                        </Button>
                        <Button size="sm" variant="outline" onClick={() => setReportCampaign(c)}>
                          <FileTextIcon className="size-3.5" /> {t("report.button")}
                        </Button>
                        <Button size="sm" variant="ghost" onClick={() => void toggleCampaign(c)}>
                          {c.status === "active" ? t("archive") : t("activate")}
                        </Button>
                        <Button
                          size="icon-sm"
                          variant="ghost"
                          onClick={() => void remove(() => api.deleteCampaign(c.id))}
                        >
                          <Trash2Icon className="size-3.5" />
                        </Button>
                      </div>
                    </div>
                    <div className="text-muted-foreground text-xs">
                      {formatBudgetSummary(c.budget)}
                      {u
                        ? ` · ${t("usageSummary", {
                            tokensUsed: Number((u as { tokens_consumed?: number }).tokens_consumed ?? 0),
                            tokensReserved: Number((u as { tokens_reserved?: number }).tokens_reserved ?? 0),
                          })}`
                        : ""}
                    </div>
                  </div>
                );
              })}
            </div>
          </CardContent>
        </Card>
      </div>
      {memoryProgram && <ProgramMemoryPanel programId={memoryProgram} />}
      {subsCampaign !== null ? <CampaignSubmissionsPanel key={subsCampaign} campaignId={subsCampaign} /> : null}
      {reportCampaign ? (
        <ReportPreviewDialog
          key={reportCampaign.id}
          open={reportCampaign !== null}
          onOpenChange={(open) => {
            if (!open) setReportCampaign(null);
          }}
          title={`${t("report.title")} · #${reportCampaign.id} ${reportCampaign.name}`}
          description={t("subtitle")}
          load={(platform) => api.campaignReport(reportCampaign.id, platform)}
          download={(platform) => api.downloadCampaignReport(reportCampaign.id, platform)}
          labels={reportLabels}
        />
      ) : null}
    </div>
  );
}
