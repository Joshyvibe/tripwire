import {
  CircleCheck, CircleDashed, CircleX, Clock, Loader2, Pause, Radio, ShieldAlert, WifiOff,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import type { RunStatus, Verdict } from "@/lib/types";
import type { Connection } from "@/lib/useRunStream";

type Tone = "default" | "outline" | "danger" | "warning" | "success" | "info" | "ai";

const STATUS: Record<RunStatus, { label: string; tone: Tone; icon: React.ElementType }> = {
  queued: { label: "Queued", tone: "info", icon: Clock },
  running: { label: "Investigating", tone: "info", icon: Loader2 },
  awaiting_approval: { label: "Awaiting approval", tone: "warning", icon: Pause },
  completed: { label: "Completed", tone: "success", icon: CircleCheck },
  budget_exceeded: { label: "Budget exceeded", tone: "danger", icon: CircleX },
  no_verdict: { label: "No verdict", tone: "danger", icon: CircleX },
  refused: { label: "Refused", tone: "danger", icon: CircleX },
  failed: { label: "Failed", tone: "danger", icon: CircleX },
  not_found: { label: "Not found", tone: "danger", icon: CircleX },
};

export function StatusBadge({ status }: { status: RunStatus }) {
  const s = STATUS[status] ?? { label: status, tone: "outline" as Tone, icon: CircleDashed };
  const Icon = s.icon;
  return <Badge variant={s.tone}><Icon aria-hidden className={status === "running" ? "animate-spin" : ""} />{s.label}</Badge>;
}

const SEVERITY: Record<string, Tone> = { critical: "danger", high: "danger", medium: "warning", low: "success" };

export function SeverityBadge({ severity }: { severity: string }) {
  return <Badge variant={SEVERITY[severity] ?? "outline"} className="capitalize">{severity}</Badge>;
}

const VERDICT: Record<Verdict["verdict"], { label: string; tone: Tone }> = {
  true_positive: { label: "True positive", tone: "danger" },
  false_positive: { label: "False positive", tone: "success" },
  inconclusive: { label: "Inconclusive", tone: "warning" },
};

export function VerdictBadge({ verdict }: { verdict: string }) {
  const v = VERDICT[verdict as Verdict["verdict"]] ?? { label: verdict, tone: "outline" as Tone };
  return <Badge variant={v.tone}>{v.label}</Badge>;
}

export function ReviewBadge() {
  return <Badge variant="danger"><ShieldAlert aria-hidden />Needs review</Badge>;
}

const CONNECTION: Record<Connection, { tone: Tone; icon: React.ElementType | null }> = {
  connecting: { tone: "info", icon: Loader2 }, live: { tone: "success", icon: null },
  reconnecting: { tone: "warning", icon: Loader2 }, offline: { tone: "danger", icon: WifiOff },
  finished: { tone: "outline", icon: Radio }, denied: { tone: "danger", icon: WifiOff },
};

export function ConnectionBadge({ connection, attempt }: { connection: Connection; attempt: number }) {
  const text: Record<Connection, string> = {
    connecting: "Connecting…", live: "Live", reconnecting: `Reconnecting (${attempt})…`,
    offline: "Offline", finished: "Finished", denied: "No access",
  };
  const c = CONNECTION[connection];
  const Icon = c.icon;
  return (
    <Badge variant={c.tone} role="status" aria-live="polite">
      {connection === "live"
        ? <span aria-hidden className="relative flex size-2"><span className="absolute inline-flex size-full animate-ping rounded-full bg-success opacity-60" /><span className="relative inline-flex size-2 rounded-full bg-success" /></span>
        : Icon && <Icon aria-hidden className={connection === "connecting" || connection === "reconnecting" ? "animate-spin" : ""} />}
      {text[connection]}
    </Badge>
  );
}
