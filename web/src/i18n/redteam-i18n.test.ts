import { describe, expect, it } from "vitest";

import en from "../../messages/en.json";
import es from "../../messages/es.json";
import ja from "../../messages/ja.json";
import ko from "../../messages/ko.json";
import ptBR from "../../messages/pt-BR.json";
import zh from "../../messages/zh.json";

const hasKoreanOrHan = (s: string) => /[\uac00-\ud7a3\u3400-\u9fff]/.test(s);

function flatKeys(tree: unknown, prefix = ""): string[] {
  if (tree === null || typeof tree !== "object" || Array.isArray(tree)) return prefix ? [prefix] : [];
  return Object.entries(tree as Record<string, unknown>).flatMap(([k, v]) =>
    flatKeys(v, prefix ? `${prefix}.${k}` : k),
  );
}

function flatten(tree: unknown, prefix = ""): Record<string, string> {
  const out: Record<string, string> = {};
  if (tree === null || typeof tree !== "object" || Array.isArray(tree)) {
    if (prefix) out[prefix] = String(tree);
    return out;
  }
  for (const [k, v] of Object.entries(tree as Record<string, unknown>)) {
    const p = prefix ? `${prefix}.${k}` : k;
    if (v && typeof v === "object" && !Array.isArray(v)) Object.assign(out, flatten(v, p));
    else out[p] = String(v);
  }
  return out;
}

describe("P10 redteam panel i18n (6 locales)", () => {
  const locales = { es, ja, ko, ptBR, zh };
  const enRed = flatten((en as Record<string, any>).redteam);

  it("has identical redteam keys across all 6 locales", () => {
    const base = flatKeys((en as Record<string, any>).redteam).sort();
    for (const [name, loc] of Object.entries(locales)) {
      expect(flatKeys((loc as Record<string, any>).redteam).sort(), name).toEqual(base);
    }
  });

  it("translates user-facing strings and preserves ICU placeholders", () => {
    const tokenRe = /\{[a-zA-Z_][a-zA-Z0-9_]*\}/g;
    for (const [name, loc] of Object.entries(locales)) {
      const tr = flatten((loc as Record<string, any>).redteam);
      for (const key of [
        "title",
        "desc",
        "planSaved",
        "saving",
        "plan.phase",
        "phases.recon",
        "cleanupStatus.verified",
      ]) {
        expect(tr[key], `${name}.${key}`).toBeTruthy();
        expect(tr[key], `${name}.${key}`).not.toBe(enRed[key]);
      }
      for (const key of Object.keys(enRed)) {
        expect((tr[key].match(tokenRe) ?? []).sort(), `${name}.${key}`).toEqual(
          (enRed[key].match(tokenRe) ?? []).sort(),
        );
      }
    }
  });

  it("does not leak Korean/Chinese into pt-BR/es and keeps pt-BR clean", () => {
    for (const [name, loc] of Object.entries({ ptBR, es })) {
      const red = (loc as Record<string, any>).redteam as Record<string, unknown>;
      const visit = (node: unknown, path: string) => {
        if (typeof node === "string") {
          expect(hasKoreanOrHan(node), `${name}.${path}: ${node}`).toBe(false);
          return;
        }
        if (node && typeof node === "object") {
          for (const [k, v] of Object.entries(node as Record<string, unknown>)) visit(v, `${path}.${k}`);
        }
      };
      visit(red, "redteam");
    }
  });
});
