import { describe, expectTypeOf, it } from "vitest";
import type { LineageEvent, LineageEventType } from "./types.ts";

// Feature 0110 (D37): a scan that changes a lineage row's severity records one
// `severity_changed` event (notes: the machine token "<old>-><new>"). The
// timeline reads `event_type` through this union, so the union must name it.
// Type-level only: run with
//   npx vitest run --typecheck.only --typecheck.tsconfig=tsconfig.app.json \
//     src/lib/types.lineage.0110.test-d.ts
// The tsconfig flag is needed: the root tsconfig.json lists no files, so
// without it vitest's typecheck passes without checking anything. tsc -b
// checks this file too (tsconfig.app.json excludes *.test.ts, not *.test-d.ts).

describe("0110 lineage event type (D37)", () => {
  it("LineageEventType names severity_changed", () => {
    expectTypeOf<"severity_changed">().toExtend<LineageEventType>();
  });

  it("a LineageEvent can carry a severity_changed event", () => {
    expectTypeOf<Extract<LineageEvent["event_type"], "severity_changed">>().toEqualTypeOf<"severity_changed">();
  });
});
