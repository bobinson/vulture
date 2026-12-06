import { describe, expect, it } from "vitest";
import de from "../locales/de.json";
import en from "../locales/en.json";
import es from "../locales/es.json";
import fr from "../locales/fr.json";
import ja from "../locales/ja.json";
import pt from "../locales/pt.json";

// Feature 0110 (D37): the lineage timeline shows a `severity_changed` event as
// "Severity changed: Medium → High" in all six locales. The label is
// `lineage.event_severity_changed` (the existing `lineage.event_<type>`
// scheme); the two severities reuse the `severity.<value>` labels the app
// already translates. The parity test (../i18n_parity.test.ts) only compares
// key sets, so a key missing from every locale passes it; this names the key.

type Json = Record<string, unknown>;

const LOCALES: Record<string, Json> = { en, es, de, fr, ja, pt };
const OTHERS = ["es", "de", "fr", "ja", "pt"] as const;
const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
const LABEL = "lineage.event_severity_changed";

function lookup(json: Json, key: string): unknown {
  return key.split(".").reduce<unknown>((acc, part) => (acc as Json | undefined)?.[part], json);
}

const filled = (value: unknown): boolean => typeof value === "string" && value.trim().length > 0;

describe("i18n 0110 severity_changed keys", () => {
  it.each(Object.keys(LOCALES))("%s can render the severity_changed line", (name) => {
    const keys = [LABEL, ...SEVERITIES.map((s) => `severity.${s}`)];
    const missing = keys.filter((key) => !filled(lookup(LOCALES[name], key)));
    expect(missing, `${name}.json is missing or empty: ${missing.join(", ")}`).toEqual([]);
  });

  it("en carries the designed copy", () => {
    expect(lookup(en, LABEL)).toBe("Severity changed");
  });

  it.each(OTHERS)("%s translates the label rather than copying the English", (name) => {
    const value = lookup(LOCALES[name], LABEL);
    expect(filled(value), `${name}.json is missing ${LABEL}`).toBe(true);
    expect(value).not.toBe(lookup(en, LABEL));
  });
});
