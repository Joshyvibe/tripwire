"use client";
// Live run timeline: WebSocket for new steps, REST for history and gaps.
//
// Order matters: open the socket first, then load history over REST, then
// merge by sequence number. Anything sent while history was loading is
// deduplicated; anything missed while disconnected is fetched again.
import { useCallback, useEffect, useRef, useState } from "react";

import { api, tenantPath } from "./api";
import { backoffMs, emptyTimeline, hasGap, isFinished, mergeSteps, type Timeline } from "./timeline";
import type { Step } from "./types";

export type Connection = "connecting" | "live" | "reconnecting" | "offline" | "finished" | "denied";

/**
 * Where the live stream lives. Behind the nginx proxy (containers) the socket is on
 * the page's own origin. `next dev` can't forward WebSockets, so in development it
 * goes straight to Django on :8000. NEXT_PUBLIC_WS_URL overrides both.
 */
export function wsBase(
  loc: Pick<Location, "protocol" | "host"> = window.location,
  env: { url?: string; dev: boolean } = {
    url: process.env.NEXT_PUBLIC_WS_URL, dev: process.env.NODE_ENV === "development" },
): string {
  if (env.url) return env.url;
  if (env.dev) return "ws://localhost:8000";
  return `${loc.protocol === "https:" ? "wss:" : "ws:"}//${loc.host}`;
}
const MAX_ATTEMPTS = 8;

interface StepsPage { steps: Step[]; has_more: boolean; last_seq: number }

export function useRunStream(tenant: string, runId: string, onEvent: () => void) {
  const [timeline, setTimeline] = useState<Timeline>(emptyTimeline);
  const [connection, setConnection] = useState<Connection>("connecting");
  const [attempt, setAttempt] = useState(0);
  const [historyError, setHistoryError] = useState<string | null>(null);
  const timelineRef = useRef(timeline);
  timelineRef.current = timeline;
  const onEventRef = useRef(onEvent);
  onEventRef.current = onEvent;

  const catchUp = useCallback(async () => {
    try {
      let after = timelineRef.current.lastSeq;
      for (;;) {
        const page = await api<StepsPage>(tenantPath(tenant, `/runs/${runId}/steps?after_seq=${after}`));
        setTimeline((t) => mergeSteps(t, page.steps));
        if (!page.has_more) break;
        after = page.last_seq;
      }
      setHistoryError(null);
    } catch (e) {
      setHistoryError(e instanceof Error ? e.message : "Couldn't load the timeline");
    }
  }, [tenant, runId]);

  useEffect(() => {
    let socket: WebSocket | null = null;
    let timer: ReturnType<typeof setTimeout> | null = null;
    let stopped = false;
    let tries = 0;

    const connect = () => {
      if (stopped) return;
      socket = new WebSocket(`${wsBase()}/ws/tenants/${encodeURIComponent(tenant)}/runs/${runId}/`);
      socket.onmessage = (ev) => {
        let msg: { kind: string; step?: Step };
        try { msg = JSON.parse(ev.data); } catch { return; }
        if (msg.kind === "ready") {
          tries = 0;
          setAttempt(0);
          setConnection("live");
          void catchUp();                         // history, or whatever was missed while away
        } else if (msg.kind === "step" && msg.step) {
          const next = mergeSteps(timelineRef.current, [msg.step]);
          setTimeline(next);
          if (hasGap(next)) void catchUp();       // a step went missing: fetch it
          if (msg.step.type === "run_finished" || msg.step.type === "paused" || msg.step.type === "resumed"
              || msg.step.type === "approval_requested") onEventRef.current();
        } else if (msg.kind === "event") {
          onEventRef.current();
        }
      };
      socket.onclose = (ev) => {
        if (stopped) return;
        if (ev.code === 4401 || ev.code === 4404) { setConnection("denied"); return; }
        if (isFinished(timelineRef.current.steps)) { setConnection("finished"); return; }
        if (tries >= MAX_ATTEMPTS) { setConnection("offline"); return; }
        tries += 1;
        setAttempt(tries);
        setConnection("reconnecting");
        timer = setTimeout(connect, backoffMs(tries));
      };
    };

    connect();
    return () => {
      stopped = true;
      if (timer) clearTimeout(timer);
      socket?.close();
    };
  }, [tenant, runId, catchUp]);

  // Once the run has finished there is nothing more to stream (derived, not stored).
  const shown: Connection = connection === "live" && isFinished(timeline.steps) ? "finished" : connection;

  return { steps: timeline.steps, connection: shown, attempt, historyError, retry: catchUp };
}
