// Merging steps that arrive from two places (REST history and the live socket).
// Pure functions, so the "never lose or repeat a step" rule is easy to test.
import type { Step } from "./types";

export interface Timeline { steps: Step[]; lastSeq: number }

export const emptyTimeline: Timeline = { steps: [], lastSeq: 0 };

/** Add steps, dropping ones we already have, keeping sequence order. */
export function mergeSteps(t: Timeline, incoming: Step[]): Timeline {
  const known = new Set(t.steps.map((s) => s.seq));
  const fresh = incoming.filter((s) => !known.has(s.seq));
  if (fresh.length === 0) return t;
  const steps = [...t.steps, ...fresh].sort((a, b) => a.seq - b.seq);
  return { steps, lastSeq: contiguousEnd(steps) };
}

/** The highest seq with no gap before it. Steps after a gap are kept but not counted. */
export function contiguousEnd(steps: Step[]): number {
  let n = 0;
  for (const s of steps) {
    if (s.seq === n + 1) n = s.seq;
    else if (s.seq > n + 1) break;
  }
  return n;
}

/** True when the timeline has a hole that must be filled over REST. */
export function hasGap(t: Timeline): boolean {
  return t.steps.length > 0 && t.steps[t.steps.length - 1].seq > t.lastSeq;
}

/** Reconnect delay: exponential backoff, capped, with jitter so clients don't reconnect in lockstep. */
export function backoffMs(attempt: number, random: () => number = Math.random): number {
  const base = Math.min(15000, 500 * 2 ** attempt);
  return Math.round(base / 2 + random() * (base / 2));
}

export function isFinished(steps: Step[]): boolean {
  return steps.some((s) => s.type === "run_finished");
}
