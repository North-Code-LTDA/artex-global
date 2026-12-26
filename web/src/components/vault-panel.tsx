"use client";

import * as React from "react";

import { KeyRoundIcon, RefreshCwIcon, ShieldCheckIcon, Trash2Icon } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { api } from "@/lib/api";
import type { VaultAuditEntry, VaultSecretMeta, VaultStatus } from "@/lib/types";

const SCOPES = ["task", "campaign", "program", "company", "global"] as const;

function formatDate(raw?: string | null) {
  if (!raw) return "—";
  const d = new Date(raw);
  return Number.isNaN(d.getTime()) ? raw : d.toLocaleString();
}

export function VaultPanel() {
  const t = useTranslations("vault");
  const [status, setStatus] = React.useState<VaultStatus | null>(null);
  const [secrets, setSecrets] = React.useState<VaultSecretMeta[]>([]);
  const [audit, setAudit] = React.useState<VaultAuditEntry[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [includeRevoked, setIncludeRevoked] = React.useState(false);

  const [scopeKind, setScopeKind] = React.useState<string>("task");
  const [scopeId, setScopeId] = React.useState("");
  const [name, setName] = React.useState("");
  const [kind, setKind] = React.useState("password");
  const [description, setDescription] = React.useState("");
  const [value, setValue] = React.useState("");
  const [expiresAt, setExpiresAt] = React.useState("");
  const [rotateId, setRotateId] = React.useState<number | null>(null);
  const [rotateValue, setRotateValue] = React.useState("");

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const [st, list, au] = await Promise.all([
        api.vaultStatus(),
        api.vaultSecrets({ include_revoked: includeRevoked }),
        api.vaultAudit({ limit: 100 }),
      ]);
      setStatus(st);
      setSecrets(list.secrets);
      setAudit(au.audit);
    } catch (e) {
      toast.error(t("loadFailed", { error: (e as Error).message }));
    } finally {
      setLoading(false);
    }
  }, [includeRevoked, t]);

  React.useEffect(() => {
    void load();
  }, [load]);

  const createSecret = async () => {
    const cleanName = name.trim();
    const cleanScopeId = scopeKind === "global" ? 0 : Number(scopeId);
    if (!cleanName) {
      toast.error(t("nameRequired"));
      return;
    }
    if (scopeKind !== "global" && (!Number.isInteger(cleanScopeId) || cleanScopeId <= 0)) {
      toast.error(t("scopeIdRequired"));
      return;
    }
    if (!value) {
      toast.error(t("valueRequired"));
      return;
    }
    setBusy(true);
    try {
      await api.createVaultSecret({
        scope_kind: scopeKind,
        scope_id: cleanScopeId,
        name: cleanName,
        kind: kind.trim() || "generic",
        description: description.trim(),
        value,
        ...(expiresAt.trim() ? { expires_at: expiresAt.trim() } : {}),
      });
      setValue("");
      setName("");
      setDescription("");
      setExpiresAt("");
      toast.success(t("created"));
      await load();
    } catch (e) {
      toast.error(t("createFailed", { error: (e as Error).message }));
    } finally {
      setBusy(false);
    }
  };

  const revokeSecret = async (id: number) => {
    setBusy(true);
    try {
      await api.revokeVaultSecret(id);
      toast.success(t("revokedToast"));
      await load();
    } catch (e) {
      toast.error(t("revokeFailed", { error: (e as Error).message }));
    } finally {
      setBusy(false);
    }
  };

  const deleteSecret = async (id: number) => {
    if (!window.confirm(t("confirmDelete"))) return;
    setBusy(true);
    try {
      await api.deleteVaultSecret(id);
      toast.success(t("deletedToast"));
      await load();
    } catch (e) {
      toast.error(t("deleteFailed", { error: (e as Error).message }));
    } finally {
      setBusy(false);
    }
  };

  const rotateSecret = async (id: number) => {
    if (!rotateValue) {
      toast.error(t("valueRequired"));
      return;
    }
    setBusy(true);
    try {
      await api.patchVaultSecret(id, { value: rotateValue });
      setRotateId(null);
      setRotateValue("");
      toast.success(t("rotatedToast"));
      await load();
    } catch (e) {
      toast.error(t("rotateFailed", { error: (e as Error).message }));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <KeyRoundIcon className="size-4" />
          {t("title")}
        </CardTitle>
        <CardDescription>{t("desc")}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="flex flex-wrap items-center gap-2 text-xs">
          {status ? (
            <Badge variant={status.configured ? "secondary" : "destructive"} className="gap-1">
              <ShieldCheckIcon className="size-3" />
              {status.configured ? t("statusOn") : t("statusOff")}
            </Badge>
          ) : null}
          <span className="text-muted-foreground">{t("secretNeverShown")}</span>
          <Button
            type="button"
            size="sm"
            variant="outline"
            className="ml-auto"
            onClick={() => void load()}
            disabled={loading || busy}
          >
            <RefreshCwIcon className="size-3.5" /> {t("refresh")}
          </Button>
        </div>

        <div className="grid gap-2 rounded-md border p-3 sm:grid-cols-2">
          <div className="flex flex-col gap-1">
            <Label className="text-xs">{t("scope")}</Label>
            <Select value={scopeKind} onValueChange={setScopeKind}>
              <SelectTrigger className="h-8">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {SCOPES.map((sc) => (
                  <SelectItem key={sc} value={sc}>
                    {t(`scopes.${sc}`)}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="flex flex-col gap-1">
            <Label className="text-xs">{t("scopeId")}</Label>
            <Input
              className="h-8"
              value={scopeKind === "global" ? "0" : scopeId}
              disabled={scopeKind === "global"}
              onChange={(e) => setScopeId(e.target.value.replace(/[^0-9]/g, ""))}
              placeholder="123"
            />
          </div>
          <div className="flex flex-col gap-1">
            <Label className="text-xs">{t("name")}</Label>
            <Input className="h-8" value={name} onChange={(e) => setName(e.target.value)} placeholder="ad-svc-password" />
          </div>
          <div className="flex flex-col gap-1">
            <Label className="text-xs">{t("kind")}</Label>
            <Input className="h-8" value={kind} onChange={(e) => setKind(e.target.value)} placeholder="password" />
          </div>
          <div className="flex flex-col gap-1 sm:col-span-2">
            <Label className="text-xs">{t("description")}</Label>
            <Input className="h-8" value={description} onChange={(e) => setDescription(e.target.value)} />
          </div>
          <div className="flex flex-col gap-1">
            <Label className="text-xs">{t("value")}</Label>
            <Input
              className="h-8"
              type="password"
              autoComplete="new-password"
              value={value}
              onChange={(e) => setValue(e.target.value)}
              placeholder={t("valuePlaceholder")}
            />
          </div>
          <div className="flex flex-col gap-1">
            <Label className="text-xs">{t("expiresAt")}</Label>
            <Input
              className="h-8"
              value={expiresAt}
              onChange={(e) => setExpiresAt(e.target.value)}
              placeholder="2030-01-01T00:00:00Z"
            />
          </div>
          <div className="sm:col-span-2">
            <Button type="button" size="sm" onClick={() => void createSecret()} disabled={busy || !status?.configured}>
              {t("create")}
            </Button>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <Label className="text-xs font-medium">{t("secretsTitle")}</Label>
          <label className="text-muted-foreground ml-auto flex items-center gap-1 text-xs">
            <input
              type="checkbox"
              checked={includeRevoked}
              onChange={(e) => setIncludeRevoked(e.target.checked)}
            />
            {t("includeRevoked")}
          </label>
        </div>
        {secrets.length === 0 ? (
          <p className="text-muted-foreground text-xs">{loading ? t("loading") : t("noSecrets")}</p>
        ) : (
          <div className="flex flex-col gap-2">
            {secrets.map((s) => {
              const revoked = !!s.revoked_at;
              return (
                <div key={s.id} className="rounded-md border p-2 text-xs">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium">{s.name}</span>
                    <Badge variant="outline" className="text-[10px]">
                      {s.scope_kind}
                      {s.scope_kind === "global" ? "" : `:${s.scope_id}`}
                    </Badge>
                    <Badge variant="outline" className="text-[10px]">
                      {s.kind}
                    </Badge>
                    <Badge variant="outline" className="text-[10px]">
                      v{s.version}
                    </Badge>
                    {revoked ? (
                      <Badge variant="destructive" className="text-[10px]">
                        {t("revoked")}
                      </Badge>
                    ) : (
                      <Badge variant="secondary" className="text-[10px]">
                        {t("active")}
                      </Badge>
                    )}
                    <span className="text-muted-foreground">
                      {t("expiresLabel")}: {formatDate(s.expires_at)}
                    </span>
                    <div className="ml-auto flex items-center gap-1">
                      {!revoked ? (
                        <>
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            onClick={() => {
                              setRotateId(rotateId === s.id ? null : s.id);
                              setRotateValue("");
                            }}
                            disabled={busy}
                          >
                            {t("rotate")}
                          </Button>
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            onClick={() => void revokeSecret(s.id)}
                            disabled={busy}
                          >
                            {t("revoke")}
                          </Button>
                        </>
                      ) : null}
                      <Button
                        type="button"
                        size="sm"
                        variant="ghost"
                        onClick={() => void deleteSecret(s.id)}
                        disabled={busy}
                        aria-label={t("delete")}
                      >
                        <Trash2Icon className="size-3.5" /> {t("delete")}
                      </Button>
                    </div>
                  </div>
                  {s.description ? <div className="text-muted-foreground mt-1">{s.description}</div> : null}
                  {rotateId === s.id ? (
                    <div className="mt-2 flex items-center gap-2">
                      <Input
                        className="h-8"
                        type="password"
                        autoComplete="new-password"
                        value={rotateValue}
                        onChange={(e) => setRotateValue(e.target.value)}
                        placeholder={t("rotatePlaceholder")}
                      />
                      <Button
                        type="button"
                        size="sm"
                        onClick={() => void rotateSecret(s.id)}
                        disabled={busy}
                      >
                        {t("rotateSave")}
                      </Button>
                    </div>
                  ) : null}
                </div>
              );
            })}
          </div>
        )}

        <div className="flex flex-col gap-2 border-t pt-3">
          <Label className="text-xs font-medium">{t("auditTitle")}</Label>
          <p className="text-muted-foreground text-xs">{t("auditDesc")}</p>
          {audit.length === 0 ? (
            <p className="text-muted-foreground text-xs">{t("auditEmpty")}</p>
          ) : (
            <div className="flex max-h-64 flex-col gap-1 overflow-auto text-xs">
              {audit.map((a) => (
                <div key={a.id} className="flex flex-wrap items-center gap-2 border-b py-1 last:border-b-0">
                  <span className="text-muted-foreground whitespace-nowrap">{formatDate(a.created_at)}</span>
                  <Badge variant={a.result === "ok" ? "secondary" : "destructive"} className="text-[10px]">
                    {a.action}/{a.result}
                  </Badge>
                  <span className="text-muted-foreground">{a.actor}</span>
                  <span className="min-w-0 flex-1 truncate" title={a.detail}>
                    {a.detail}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      </CardContent>
    </Card>
  );
}
