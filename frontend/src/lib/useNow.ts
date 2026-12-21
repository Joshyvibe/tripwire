"use client";
// The current time, ticking once a second, for countdowns and "5 min ago" labels.
// useSyncExternalStore keeps the clock out of render (React's purity rules).
import { useSyncExternalStore } from "react";

function subscribe(onTick: () => void) {
  const t = setInterval(onTick, 1000);
  return () => clearInterval(t);
}
const snapshot = () => Math.floor(Date.now() / 1000) * 1000;

/** Milliseconds since the epoch, to the second. 0 while rendering on the server. */
export function useNow(): number {
  return useSyncExternalStore(subscribe, snapshot, () => 0);
}
