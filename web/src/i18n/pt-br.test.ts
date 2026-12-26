import { describe, expect, it } from "vitest";

import en from "../../messages/en.json";
import ptBR from "../../messages/pt-BR.json";
import { reportPlatformLabel } from "../lib/p5-ui";
import { isLocale, LOCALE_LABELS, LOCALES } from "./config";

function get(tree: Record<string, unknown>, path: string): unknown {
  let cur: unknown = tree;
  for (const part of path.split(".")) {
    if (!cur || typeof cur !== "object") return undefined;
    cur = (cur as Record<string, unknown>)[part];
  }
  return cur;
}

function flatKeys(tree: unknown, prefix = ""): string[] {
  if (tree === null || typeof tree !== "object" || Array.isArray(tree)) return prefix ? [prefix] : [];
  const out: string[] = [];
  for (const [k, v] of Object.entries(tree as Record<string, unknown>)) {
    out.push(...flatKeys(v, prefix ? `${prefix}.${k}` : k));
  }
  return out;
}

const hasKoreanOrHan = (s: string) => /[\uac00-\ud7a3\u3400-\u9fff]/.test(s);

describe("pt-BR locale", () => {
  it("is exposed by the locale selector", () => {
    expect([...LOCALES]).toContain("pt-BR");
    expect(LOCALE_LABELS["pt-BR"]).toBe("Português (BR)");
    expect(isLocale("pt-BR")).toBe(true);
  });

  it("has full key parity with English", () => {
    expect(flatKeys(ptBR).sort()).toEqual(flatKeys(en).sort());
  });

  it("translates main UI namespaces without Korean/Chinese leakage", () => {
    const mainPaths = [
      "nav.item.findings",
      "nav.item.tasks",
      "nav.item.campaigns",
      "nav.item.settings",
      "settingsPage.title",
      "settingsPage.language.title",
      "settingsPage.reportTemplates.title",
      "settingsPage.findingVerification.title",
      "settingsPage.guardExport.title",
      "campaignsPage.title",
      "campaignsPage.report.title",
      "campaignsPage.submissions.title",
      "reconPage.title",
      "reconPage.importTitle",
      "tasksPage.create.newTask",
      "tasksPage.table.findings",
      "taskDetail.report.templateTitle",
      "taskDetail.tabs.findings",
      "findings.title",
      "findings.reportEvidence.title",
      "findings.reportEvidence.generateBundle",
      "findings.verification.title",
      "findings.submissions.title",
      "findings.exportDialog.title",
      "findings.reportEvidence.downloadReport",
      "p6Bridge.title",
      "p6Bridge.tokens.title",
      "p6Bridge.config.title",
      "p6Bridge.eval.title",
    ];
    for (const path of mainPaths) {
      const enVal = get(en, path);
      const ptVal = get(ptBR, path);
      expect(typeof ptVal, path).toBe("string");
      expect(ptVal, path).not.toBe(enVal);
      expect(hasKoreanOrHan(ptVal as string), path).toBe(false);
    }
  });

  it("keeps placeholders, ICU/tag tokens and line breaks in secondary screens and p6Bridge", () => {
    const namespaces = ["taskDetail", "agentEditor", "llmPage", "notifyPage", "approval", "p6Bridge"];
    const tokenRe = /(?<!\{)\{[a-zA-Z_][a-zA-Z0-9_]*\}(?!\})|\{\{[^{}]+\}\}|<\/?[a-zA-Z][^>]*>/g;
    const tokens = (s: string) => (s.match(tokenRe) ?? []).sort();
    const walk = (a: unknown, b: unknown, path: string, out: string[]) => {
      if (typeof a === "string" && typeof b === "string") {
        const ta = tokens(a);
        const tb = tokens(b);
        if (ta.length !== tb.length || ta.some((v, i) => v !== tb[i])) out.push(path);
        return;
      }
      if (a && b && typeof a === "object" && typeof b === "object") {
        for (const key of Object.keys(a as Record<string, unknown>)) {
          walk(
            (a as Record<string, unknown>)[key],
            (b as Record<string, unknown>)[key],
            `${path}.${key}`,
            out,
          );
        }
      }
    };
    const mismatches: string[] = [];
    for (const ns of namespaces) {
      walk(get(en, ns), get(ptBR, ns), ns, mismatches);
    }
    expect(mismatches).toEqual([]);
  });

  it("never leaks Korean/Chinese into pt-BR message strings", () => {
    const bad: string[] = [];
    const visit = (node: unknown, path: string) => {
      if (typeof node === "string") {
        // Intentional proper names in Chinese are absent from pt-BR UI strings.
        if (hasKoreanOrHan(node)) bad.push(`${path}: ${node}`);
        return;
      }
      if (node && typeof node === "object") {
        for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
          visit(v, path ? `${path}.${k}` : k);
        }
      }
    };
    visit(ptBR, "");
    expect(bad).toEqual([]);
  });

  it("localizes platform labels for pt-BR", () => {
    expect(reportPlatformLabel("generic", "pt-BR")).toBe("Genérico");
    expect(reportPlatformLabel("bugpay", "pt-BR")).toBe("BugPay");
    expect(reportPlatformLabel("generic", "en")).toBe("Generic");
  });
});
