import { describe, expect, it } from "vitest";

import { backoffMs, emptyTimeline, hasGap, isFinished, mergeSteps } from "./timeline";
import type { Step } from "./types";

const step = (seq: number, type = "tool_call"): Step => ({ seq, type, at: "2026-12-19T10:00:00Z", data: {} });

describe("mergeSteps: never lose or repeat a step", () => {
  it("drops duplicates from the socket and the REST history", () => {
    let t = mergeSteps(emptyTimeline, [step(1), step(2), step(3)]);   // history
    t = mergeSteps(t, [step(3)]);                                       // same step arrives live
    t = mergeSteps(t, [step(2), step(3), step(4)]);
    expect(t.steps.map((s) => s.seq)).toEqual([1, 2, 3, 4]);
    expect(t.lastSeq).toBe(4);
  });

  it("keeps order when steps arrive out of order", () => {
    const t = mergeSteps(emptyTimeline, [step(3), step(1), step(2)]);
    expect(t.steps.map((s) => s.seq)).toEqual([1, 2, 3]);
  });

  it("spots a gap and only counts the contiguous part", () => {
    let t = mergeSteps(emptyTimeline, [step(1), step(2)]);
    t = mergeSteps(t, [step(5)]);           // 3 and 4 were missed while offline
    expect(hasGap(t)).toBe(true);
    expect(t.lastSeq).toBe(2);              // catch-up asks for after_seq=2
    t = mergeSteps(t, [step(3), step(4)]);
    expect(hasGap(t)).toBe(false);
    expect(t.lastSeq).toBe(5);
  });

  it("returns the same object when nothing is new (no needless re-render)", () => {
    const t = mergeSteps(emptyTimeline, [step(1)]);
    expect(mergeSteps(t, [step(1)])).toBe(t);
  });

  it("knows when a run has finished", () => {
    expect(isFinished([step(1), step(2, "run_finished")])).toBe(true);
    expect(isFinished([step(1, "paused")])).toBe(false);
  });
});

describe("backoffMs", () => {
  it("grows, is capped, and is jittered", () => {
    expect(backoffMs(1, () => 0)).toBe(500);
    expect(backoffMs(1, () => 1)).toBe(1000);
    expect(backoffMs(3, () => 1)).toBe(4000);
    expect(backoffMs(20, () => 1)).toBe(15000);
    expect(backoffMs(20, () => 0)).toBe(7500);
  });
});
