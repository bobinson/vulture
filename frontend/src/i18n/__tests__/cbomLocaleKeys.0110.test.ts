import { describe, expect, it } from "vitest";
import de from "../locales/de.json";
import en from "../locales/en.json";
import es from "../locales/es.json";
import fr from "../locales/fr.json";
import ja from "../locales/ja.json";
import pt from "../locales/pt.json";
import { REQUIRED_0110_KEYS } from "@/test/pqcVocabulary0110";

// Feature 0110 (D24, design §5.16): every key the CBOM UI adds
// (audit.cbomDesc, agents.cbom, results.pqc.*, results.downloadCycloneDx,
// results.downloadCsv) exists, non-empty, in all six locales. The class and
// function keys follow the CBOM policy file (see src/test/pqcVocabulary0110.ts).

type Json = Record<string, unknown>;

const LOCALES: Record<string, Json> = { en, es, de, fr, ja, pt };

function lookup(json: Json, key: string): unknown {
  return key.split(".").reduce<unknown>((acc, part) => (acc as Json | undefined)?.[part], json);
}

describe("i18n 0110 CBOM keys", () => {
  it.each(Object.keys(LOCALES))("%s defines every 0110 key with a non-empty string", (name) => {
    const missing = REQUIRED_0110_KEYS.filter((key) => {
      const value = lookup(LOCALES[name], key);
      return typeof value !== "string" || value.trim().length === 0;
    });
    expect(missing, `${name}.json is missing or empty: ${missing.join(", ")}`).toEqual([]);
  });
});
