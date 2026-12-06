import { describe, expect, it } from "vitest";
import de from "../locales/de.json";
import en from "../locales/en.json";
import es from "../locales/es.json";
import fr from "../locales/fr.json";
import ja from "../locales/ja.json";
import pt from "../locales/pt.json";

// Feature 0110 (user 2026-12-04): a score that measures nothing reads "n/a".
// The parity test only compares key sets; this names the key in every locale.

type Json = Record<string, unknown>;

const KEY = "results.scoreNotApplicable";

function lookup(json: Json, key: string): unknown {
  return key.split(".").reduce<unknown>((acc, part) => (acc as Json | undefined)?.[part], json);
}

describe("results.scoreNotApplicable (0110)", () => {
  it.each(Object.entries({ en, es, de, fr, ja, pt }))("%s has a short non-empty label", (_, json) => {
    const value = lookup(json as Json, KEY);
    expect(typeof value).toBe("string");
    expect((value as string).trim().length).toBeGreaterThan(0);
    expect((value as string).length).toBeLessThanOrEqual(6);
  });

  it("en reads n/a", () => {
    expect(lookup(en as Json, KEY)).toBe("n/a");
  });
});
