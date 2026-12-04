import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { LineageTimeline } from "./LineageTimeline.tsx";
import type { LineageEvent, LineageEventType } from "@/lib/types.ts";

// Feature 0110 (D37): a scan that changes a lineage row's severity records one
// `severity_changed` event; its notes are the machine token "<old>-><new>"
// (e.g. "medium->high"). The timeline shows it as "Severity changed: Medium →
// High": the event label, then a line with the two severities in the labels
// the app already translates (`severity.<value>`).
//
// react-i18next is mocked in src/test/setup.ts (t returns the key), so text
// assertions target keys. Contract:
//   timeline-event-severity_changed   the event row (existing testid scheme)
//   timeline-event-severity           the "<old> → <new>" line inside it
//   timeline-event-note               the note slot; a machine token never
//                                     reaches it
// A note that is not exactly "<old>-><new>" with two known severities shows
// the label only: no line, no raw text, and no `severity.<unknown>` key.

function event(eventType: string, notes?: string): LineageEvent {
  return {
    id: `evt-${eventType}`,
    lineage_id: "lin-1",
    event_type: eventType as LineageEventType,
    notes,
    created_at: new Date().toISOString(),
  };
}

function renderOne(notes?: string) {
  render(<LineageTimeline events={[event("severity_changed", notes)]} linkToScans={false} />);
  return screen.getByTestId("timeline-event-severity_changed");
}

/** The `bg-*` tone class of a row's dot. */
function dotTone(row: HTMLElement): string | undefined {
  const dot = row.querySelector<HTMLElement>('[class*="rounded-full"]');
  return dot?.className.split(/\s+/).find((c) => c.startsWith("bg-"));
}

describe("LineageTimeline severity_changed (0110 D37)", () => {
  it.each([
    ["medium->high", "medium", "high"],
    // A drop reads in the note's order, not in severity order.
    ["high->low", "high", "low"],
    ["info->critical", "info", "critical"],
  ])("shows %s as the label and an old → new severity line", (notes, from, to) => {
    const row = renderOne(notes);

    expect(within(row).getByText("lineage.event_severity_changed")).toBeInTheDocument();
    const line = within(row).getByTestId("timeline-event-severity");
    expect(line.textContent).toMatch(new RegExp(`severity\\.${from}\\s*→\\s*severity\\.${to}`));
    // The machine token itself is never printed.
    expect(within(row).queryByTestId("timeline-event-note")).toBeNull();
    expect(row.textContent).not.toContain(notes);
  });

  it.each([
    ["no arrow", "medium"],
    ["empty old side", "->high"],
    ["empty new side", "medium->"],
    ["extra arrow", "medium->high->low"],
    ["unknown old severity", "bogus->high"],
    ["unknown new severity", "medium->bogus"],
    // A known-severity lookup must be an own key, not anything on Object's
    // prototype.
    ["prototype key as old severity", "constructor->high"],
    ["prototype key as new severity", "high->__proto__"],
    ["free text", "severity raised by rescan"],
  ])("shows the label only for a malformed note (%s)", (_case, notes) => {
    const row = renderOne(notes);

    expect(within(row).getByText("lineage.event_severity_changed")).toBeInTheDocument();
    expect(within(row).queryByTestId("timeline-event-severity")).toBeNull();
    expect(within(row).queryByTestId("timeline-event-note")).toBeNull();
    expect(row.textContent).not.toContain(notes);
    expect(row.textContent).not.toContain("→");
    expect(row.textContent).not.toMatch(/severity\./);
  });

  // Guard (green before and after): nothing to parse, nothing drawn.
  it.each([
    ["no notes", undefined],
    ["empty notes", ""],
  ])("shows the label only with %s", (_case, notes) => {
    const row = renderOne(notes);

    expect(within(row).getByText("lineage.event_severity_changed")).toBeInTheDocument();
    expect(within(row).queryByTestId("timeline-event-severity")).toBeNull();
    expect(row.textContent).not.toContain("→");
  });

  // Guard (green before and after): only a severity_changed event is parsed. A
  // person may type the same text in a note; it stays prose, word for word.
  it("leaves a typed note_added text verbatim and draws no severity line", () => {
    render(<LineageTimeline events={[event("note_added", "medium->high")]} linkToScans={false} />);
    const row = screen.getByTestId("timeline-event-note_added");

    expect(within(row).getByTestId("timeline-event-note")).toHaveTextContent("medium->high");
    expect(within(row).queryByTestId("timeline-event-severity")).toBeNull();
  });

  it("gives the event its own dot colour, not the unknown-event fallback", () => {
    render(
      <LineageTimeline
        events={[event("severity_changed", "medium->high"), event("some_future_event")]}
        linkToScans={false}
      />,
    );
    const tone = dotTone(screen.getByTestId("timeline-event-severity_changed"));
    const fallback = dotTone(screen.getByTestId("timeline-event-some_future_event"));

    expect(tone).toBeDefined();
    expect(fallback).toBeDefined();
    // A severity change says something about the finding's risk; it is not
    // bookkeeping, so it must not share the tone an unknown event falls back to.
    expect(tone).not.toBe(fallback);
  });
});
