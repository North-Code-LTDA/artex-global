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

describe("P9 capability profiles i18n", () => {
  it("has identical capability keys across all 6 locales", () => {
    const base = flatKeys((en as Record<string, any>).capabilities).sort();
    for (const [name, loc] of Object.entries({ ptBR, es, ja, ko, zh })) {
      expect(flatKeys((loc as Record<string, any>).capabilities).sort(), name).toEqual(base);
    }
  });

  it("pt-BR capability strings are translated without Korean/Han", () => {
    const cap = (ptBR as Record<string, any>).capabilities as Record<string, unknown>;
    const visit = (node: unknown, path: string) => {
      if (typeof node === "string") {
        expect(hasKoreanOrHan(node), `${path}: ${node}`).toBe(false);
        return;
      }
      if (node && typeof node === "object") {
        for (const [k, v] of Object.entries(node as Record<string, unknown>)) visit(v, `${path}.${k}`);
      }
    };
    visit(cap, "capabilities");
    const enCap = (en as Record<string, any>).capabilities;
    for (const key of ["title", "desc", "reset", "hardBlocked"]) {
      expect(cap[key]).not.toBe(enCap[key]);
    }
  });

  it("keeps ICU placeholders in translated capability strings", () => {
    const tokenRe = /\{[a-zA-Z_][a-zA-Z0-9_]*\}/g;
    const walk = (a: unknown, b: unknown, path: string) => {
      if (typeof a === "string" && typeof b === "string") {
        expect((b.match(tokenRe) ?? []).sort(), path).toEqual((a.match(tokenRe) ?? []).sort());
      } else if (a && b && typeof a === "object" && typeof b === "object") {
        for (const k of Object.keys(a as Record<string, unknown>)) {
          walk((a as Record<string, unknown>)[k], (b as Record<string, unknown>)[k], `${path}.${k}`);
        }
      }
    };
    walk((en as Record<string, any>).capabilities, (ptBR as Record<string, any>).capabilities, "capabilities");
  });
});
