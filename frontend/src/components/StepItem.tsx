// One timeline entry. Step data includes attacker-controlled text, so it is
// only ever rendered as text (React escapes it), never as HTML or Markdown.
import {
  Ban, ChevronRight, CircleCheck, CircleX, Flag, Gavel, Globe, Hand, Info, KeyRound, LogIn, Pause, Play,
  Search, Sparkles, TriangleAlert, User, Wrench, Zap,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { humanize } from "@/lib/format";
import type { Step } from "@/lib/types";
import { cn } from "@/lib/utils";

const s = (v: unknown) => (typeof v === "string" ? v : JSON.stringify(v));

function short(v: unknown, n = 400) {
  const t = s(v);
  return t.length > n ? `${t.slice(0, n - 1)}…` : t;
}

/** {"username": "x", "hours": 24} → "username: x · hours: 24". */
function args(input: unknown): string {
  if (input && typeof input === "object" && !Array.isArray(input)) {
    return Object.entries(input as Record<string, unknown>).map(([k, v]) => `${k}: ${short(v, 80)}`).join(" · ");
  }
  return short(input, 200);
}

const TOOL_ICON: Record<string, React.ElementType> = {
  search_logs: Search, get_user: User, get_login_history: LogIn, lookup_ip: Globe, check_domain: Globe,
  get_api_key: KeyRound, submit_verdict: Gavel,
};

type Tone = "muted" | "info" | "ai" | "danger" | "warning" | "success";
const TONE: Record<Tone, string> = {
  muted: "bg-muted text-muted-foreground ring-border", info: "bg-info-tint text-info ring-info/30",
  ai: "bg-ai-tint text-ai ring-ai/30", danger: "bg-danger-tint text-danger ring-danger/40",
  warning: "bg-warning-tint text-warning ring-warning/30", success: "bg-success-tint text-success ring-success/30",
};

/** Steps worth seeing when the analyst filters to "key events". */
export const KEY_TYPES = new Set(["run_started", "injection_detected", "permission_denied", "approval_requested",
  "paused", "resumed", "action_result", "verdict", "run_finished", "tool_call"]);

export function StepItem({ step }: { step: Step }) {
  const d = step.data;
  const time = new Date(step.at).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
  let icon: React.ElementType = Info;
  let tone: Tone = "muted";
  let highlight = "";
  let body: React.ReactNode;

  switch (step.type) {
    case "run_started":
      icon = Play; tone = "info";
      body = <>Investigation started <span className="text-muted-foreground">· {s(d.model)} · prompt {s(d.prompt_version)}</span></>;
      break;
    case "model_response":
      icon = Sparkles; tone = "ai";
      body = <>
        <div className="text-muted-foreground">Model call {s(d.step)} · {s(d.latency_ms)} ms</div>
        {d.thinking ? <p className="mt-1 italic text-muted-foreground">{short(d.thinking, 600)}</p> : null}
        {d.text ? <p className="mt-1 border-l-2 border-ai/50 pl-3">{s(d.text)}</p> : null}
      </>;
      break;
    case "tool_call":
      icon = TOOL_ICON[s(d.name)] ?? Wrench; tone = "info";
      body = <><span className="font-mono font-medium">{s(d.name)}</span>
        <div className="truncate text-muted-foreground">{args(d.input)}</div></>;
      break;
    case "tool_result":
      icon = d.ok ? CircleCheck : CircleX; tone = d.ok ? "muted" : "danger";
      body = <details className="group">
        <summary className="flex cursor-pointer list-none items-center gap-1 text-muted-foreground hover:text-foreground">
          <ChevronRight aria-hidden className="size-3.5 transition-transform group-open:rotate-90" />
          {d.ok ? "✓" : "✗"} result of <span className="font-mono">{s(d.name)}</span></summary>
        <pre className="mt-2 max-h-80 overflow-auto rounded-md bg-background p-3 font-mono text-xs whitespace-pre-wrap break-words">{JSON.stringify(d.output, null, 2)}</pre>
      </details>;
      break;
    case "injection_detected":
      icon = TriangleAlert; tone = "danger"; highlight = "bg-danger-tint ring-1 ring-danger/30";
      body = <div className="text-danger">
        <div><strong>Injection attempt</strong> in <span className="font-mono">{s(d.field)}</span></div>
        <blockquote className="mt-2 border-l-2 border-danger/50 pl-3 font-mono text-xs text-foreground/80 break-words">{s(d.excerpt)}</blockquote>
        <div className="mt-2 flex flex-wrap gap-1">{((d.rules as string[]) ?? []).map((r) =>
          <Badge key={r} variant="danger" className="font-mono">{r}</Badge>)}</div>
      </div>;
      break;
    case "permission_denied":
      icon = Ban; tone = "danger"; highlight = "bg-danger-tint/60";
      body = <><strong className="text-danger">Refused by policy:</strong> <span className="font-mono">{s(d.name)}</span> {s(d.target ?? "")}
        <div className="text-muted-foreground">{short(d.reason, 300)}</div></>;
      break;
    case "approval_requested":
      icon = Hand; tone = "warning";
      body = <><strong>Approval requested:</strong> {humanize(s(d.action))} → <span className="font-mono">{s(d.target)}</span>
        {Array.isArray(d.taint) && d.taint.length > 0 ? <Badge variant="danger" className="ml-2">tainted</Badge> : null}</>;
      break;
    case "paused":
      icon = Pause; tone = "warning";
      body = <>Paused, waiting for {s(d.waiting_for)} human decision(s)</>;
      break;
    case "resumed":
      icon = Play; tone = "info";
      body = <>Resumed after {s(d.decided)} decision(s)</>;
      break;
    case "action_result":
      icon = Zap; tone = "success";
      body = <><strong>Action carried out</strong><div className="text-muted-foreground">{short(d.output, 300)}</div></>;
      break;
    case "verdict":
      icon = Gavel; tone = "success";
      body = <><strong>Verdict: {humanize(s(d.verdict))}</strong> <span className="text-muted-foreground">({s(d.confidence)} confidence)</span></>;
      break;
    case "note":
      body = <span className="text-muted-foreground">{s(d.message)}</span>;
      break;
    case "run_finished":
      icon = Flag; tone = d.status === "completed" ? "success" : "danger";
      body = <>Finished: <strong>{s(d.status)}</strong> <span className="text-muted-foreground">· {s(d.model_calls)} model calls
        {d.cost_usd != null ? ` · $${Number(d.cost_usd).toFixed(4)}` : ""}{d.error ? ` · ${s(d.error)}` : ""}</span></>;
      break;
    default:
      body = <pre className="font-mono text-xs whitespace-pre-wrap">{JSON.stringify(d)}</pre>;
  }
  const Icon = icon;
  return (
    <li className={cn("relative grid grid-cols-[4rem_1.75rem_minmax(0,1fr)] items-start gap-3 rounded-lg px-2 py-2.5 text-sm", highlight)}
        data-seq={step.seq} data-type={step.type}>
      <span className="pt-1 text-xs tabular-nums text-muted-foreground" title={`Step ${step.seq}`}>{time}</span>
      <span className={cn("relative z-10 flex size-7 items-center justify-center rounded-full ring-1", TONE[tone])}>
        <Icon aria-hidden className="size-3.5" /></span>
      <div className="min-w-0 pt-1">{body}</div>
    </li>
  );
}
