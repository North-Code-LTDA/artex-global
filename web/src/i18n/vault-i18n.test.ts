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

describe("P12 vault panel i18n (6 locales)", () => {
  it("has identical vault keys across all 6 locales", () => {
    const base = flatKeys((en as Record<string, any>).vault).sort();
    for (const [name, loc] of Object.entries({ es, ja, ko, ptBR, zh })) {
      expect(flatKeys((loc as Record<string, any>).vault).sort(), name).toEqual(base);
    }
  });

  it("translates strings and preserves ICU placeholders", () => {
    const tokenRe = /\{[a-zA-Z_][a-zA-Z0-9_]*\}/g;
    const enVault = flatten((en as Record<string, any>).vault);
    for (const [name, loc] of Object.entries({ ptBR, es, ja, ko, zh })) {
      const tr = flatten((loc as Record<string, any>).vault);
      for (const key of ["title", "desc", "secretNeverShown", "loadFailed", "createFailed", "auditDesc"]) {
        expect(tr[key], `${name}.${key}`).toBeTruthy();
        expect(tr[key], `${name}.${key}`).not.toBe(enVault[key]);
      }
      for (const key of Object.keys(enVault)) {
        expect((tr[key].match(tokenRe) ?? []).sort(), `${name}.${key}`).toEqual(
          (enVault[key].match(tokenRe) ?? []).sort(),
        );
      }
    }
  });

  it("does not leak Korean/Chinese into pt-BR/es", () => {
    for (const [name, loc] of Object.entries({ ptBR, es })) {
      const vault = (loc as Record<string, any>).vault as Record<string, unknown>;
      const visit = (node: unknown, path: string) => {
        if (typeof node === "string") {
          expect(hasKoreanOrHan(node), `${name}.${path}: ${node}`).toBe(false);
          return;
        }
        if (node && typeof node === "object") {
          for (const [k, v] of Object.entries(node as Record<string, unknown>)) visit(v, `${path}.${k}`);
        }
      };
      visit(vault, "vault");
    }
  });
});
