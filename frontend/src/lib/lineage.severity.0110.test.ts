import { describe, expect, it } from "vitest";
import { eventNoteText, lastEventOutcome } from "./lineage.ts";

// Feature 0110 (D37): when a scan changes a lineage row's severity the backend
// records one `severity_changed` event whose notes are the machine token
// "<old>-><new>" (e.g. "medium->high"). That token is written by the scan, not
// typed by a person, so it is a machine note: it never reaches the note slot as
// raw text. The timeline draws the change itself, as "<old label> → <new
// label>" in its own line (LineageTimeline.severity.0110.test.tsx).
//
// Same `t` stub as lineage.test.ts: it echoes the key, so the assertions are
// about which key is chosen and whether anything is chosen at all.
const t = ((key: string, opts?: Record<string, unknown>) =>
  opts && "detail" in opts ? `${key}:${String(opts.detail)}` : key) as never;

describe("eventNoteText for severity_changed (0110 D37)", () => {
  it.each([
    "medium->high",
    "high->low",
    "info->critical",
    // Malformed tokens: the same rule, never printed.
    "medium",
    "medium->",
    "->high",
    "medium->high->low",
    "bogus->high",
    "severity raised by rescan",
  ])("never puts the machine token %j in the note slot", (notes) => {
    expect(eventNoteText("severity_changed", notes, t)).toBeNull();
  });

  // Guard (green before and after): the same text typed by a person on a
  // status change is prose and stays byte for byte.
  it("leaves the same text verbatim on a status_change note", () => {
    expect(eventNoteText("status_change", "medium->high", t)).toBe("medium->high");
  });
});

describe("lastEventOutcome for severity_changed (0110 D37)", () => {
  // Guard (green before and after): mirrors model.EvidenceOutcomes, which D37
  // leaves unchanged. A severity change is not an observation of the evidence,
  // so it never labels an aggregate row.
  it("is not an observation", () => {
    expect(lastEventOutcome("severity_changed")).toBeNull();
  });
});
