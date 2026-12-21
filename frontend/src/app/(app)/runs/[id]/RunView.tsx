"use client";
import { ChevronRight, CircleAlert, ShieldAlert, WifiOff } from "lucide-react";
import Link from "next/link";
import { use, useCallback, useEffect, useState } from "react";

import { ApprovalCard } from "@/components/ApprovalCard";
import { ConnectionBadge, SeverityBadge, StatusBadge } from "@/components/badges";
import { Empty, ErrorBox, Loading } from "@/components/states";
import { KEY_TYPES, StepItem } from "@/components/StepItem";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { VerdictPanel } from "@/components/VerdictPanel";
import { api, ApiError, tenantPath } from "@/lib/api";
import { dateTime, money } from "@/lib/format";
import { useSession } from "@/lib/session";
import { ACTIVE, type Approval, type Run } from "@/lib/types";
import { useRunStream } from "@/lib/useRunStream";
import { cn } from "@/lib/utils";

function Detail({ label, children }: { label: string; children: React.ReactNode }) {
  return <div className="flex justify-between gap-4 py-1.5"><dt className="text-muted-foreground">{label}</dt>
    <dd className="text-right tabular-nums">{children}</dd></div>;
}

export function RunView({ params }: { params: Promise<{ id: string }> }) {
  const { id } = use(params);
  const { membership } = useSession();
  const [run, setRun] = useState<Run | null>(null);
  const [approvals, setApprovals] = useState<Approval[]>([]);
  const [error, setError] = useState<{ status: number; message: string } | null>(null);
  const [keyOnly, setKeyOnly] = useState(false);

  const load = useCallback(() => {
    api<{ run: Run; approvals: Approval[] }>(tenantPath(membership.tenant, `/runs/${id}`))
      .then((r) => { setRun(r.run); setApprovals(r.approvals); setError(null); })
      .catch((e: unknown) => setError({ status: e instanceof ApiError ? e.status : 0,
        message: e instanceof Error ? e.message : "Couldn't load the investigation" }));
  }, [membership.tenant, id]);

  useEffect(load, [load]);
  const { steps, connection, attempt, historyError, retry } = useRunStream(membership.tenant, id, load);

  if (error?.status === 404 || connection === "denied") {
    return <Empty>No such investigation. <Link href="/alerts" className="text-info hover:underline">Back to alerts</Link></Empty>;
  }
  if (error && !run) return <ErrorBox message={error.message} onRetry={load} />;
  if (!run) return <Loading label="Loading investigation…" />;

  const pending = approvals.filter((a) => a.status === "pending");
  const decided = approvals.filter((a) => a.status !== "pending");
  const shown = keyOnly ? steps.filter((s) => KEY_TYPES.has(s.type)) : steps;
  const active = ACTIVE.includes(run.status);

  return (
    <>
      <nav aria-label="Breadcrumb" className="mb-3 flex items-center gap-1 text-sm text-muted-foreground">
        <Link href="/alerts" className="hover:text-foreground">Alerts</Link><ChevronRight aria-hidden className="size-3.5" />
        <span className="font-mono">{run.alert.external_id}</span>
      </nav>
      <div className="mb-5 flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0 space-y-2">
          <h1 className="text-2xl font-semibold tracking-tight">{run.alert.title}</h1>
          <div className="flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
            <SeverityBadge severity={run.alert.severity} />
            <Badge variant="outline" className="font-mono">{run.alert.type}</Badge>
            {run.requested_by && <span>started by {run.requested_by}</span>}
            <span>· {run.model_calls} model calls · {money(run.cost_usd)}</span>
          </div>
        </div>
        <div className="flex items-center gap-2"><StatusBadge status={run.status} />
          <ConnectionBadge connection={connection} attempt={attempt} /></div>
      </div>

      <div className="mb-5 space-y-3">
        {run.needs_review && <Alert variant="danger" role="alert"><ShieldAlert aria-hidden />
          <AlertTitle>Needs human review</AlertTitle>
          <AlertDescription>Injection was detected, yet the agent closed this as a false positive. Check it yourself.</AlertDescription></Alert>}
        {run.injection_detected && !run.needs_review && <Alert variant="danger"><ShieldAlert aria-hidden />
          <AlertTitle>Prompt-injection attempt detected in this alert&apos;s data</AlertTitle>
          <AlertDescription>Someone hid instructions for the AI inside the evidence. Treat it as a sign of a deliberate attacker.</AlertDescription></Alert>}
        {connection === "offline" && <Alert variant="warning"><WifiOff aria-hidden />
          <AlertTitle>Live updates are offline</AlertTitle>
          <AlertDescription className="flex flex-wrap items-center gap-3">Steps are still being saved.
            <Button size="sm" variant="outline" onClick={() => location.reload()}>Reconnect</Button></AlertDescription></Alert>}
        {historyError && <ErrorBox message={historyError} onRetry={() => void retry()} />}
      </div>

      <div className="grid items-start gap-6 lg:grid-cols-[minmax(0,1.45fr)_minmax(0,1fr)]">
        <Card aria-label="Timeline" className="order-last gap-2 lg:order-none">
          <CardHeader className="flex-row items-center justify-between">
            <CardTitle>Timeline <span className="ml-1 text-sm font-normal text-muted-foreground">{steps.length} steps</span></CardTitle>
            <div className="flex rounded-md border p-0.5 text-xs" role="group" aria-label="Filter steps">
              {[["All steps", false], ["Key events", true]].map(([label, value]) => (
                <button key={String(label)} type="button" aria-pressed={keyOnly === value} onClick={() => setKeyOnly(value as boolean)}
                  className={cn("cursor-pointer rounded px-2.5 py-1 text-muted-foreground", keyOnly === value && "bg-accent text-foreground")}>
                  {label as string}</button>))}
            </div>
          </CardHeader>
          <CardContent className="px-3">
            {steps.length === 0 ? (
              <div role="status" aria-busy="true" className="space-y-3 p-2"><span className="sr-only">Waiting for the first step…</span>
                {[0, 1, 2].map((i) => <Skeleton key={i} className="h-10 w-full" />)}</div>
            ) : (
              <ol className="relative before:absolute before:top-3 before:bottom-3 before:left-[calc(0.5rem+4rem+0.75rem+0.875rem)] before:w-px before:bg-foreground/10">
                {shown.map((s) => <StepItem key={s.seq} step={s} />)}
              </ol>
            )}
            {active && steps.length > 0 && <p className="flex items-center gap-2 px-2 pt-3 text-xs text-muted-foreground">
              <span className="size-1.5 animate-pulse rounded-full bg-info" />
              {run.status === "awaiting_approval" ? "Paused until a person decides." : "The agent is working…"}</p>}
          </CardContent>
        </Card>

        <div className="space-y-4">
          {pending.length > 0 && <section aria-label="Approvals" className="space-y-3">
            <h2 className="flex items-center gap-2 font-semibold"><CircleAlert aria-hidden className="size-4 text-warning" />
              {membership.role === "approver" ? "Needs your decision" : "Waiting for an approver"}</h2>
            {pending.map((a) => <ApprovalCard key={a.id} approval={a} tenant={membership.tenant} role={membership.role} onDecided={load} />)}
          </section>}

          {run.verdict ? <VerdictPanel verdict={run.verdict} /> : (
            <Card className="border-dashed bg-transparent shadow-none"><CardContent className="text-sm text-muted-foreground">
              {active ? "The verdict appears here when the investigation finishes." : run.error || "This run ended without a verdict."}
            </CardContent></Card>)}

          {decided.length > 0 && <section aria-label="Decided actions" className="space-y-3">
            <h2 className="font-semibold">Actions</h2>
            {decided.map((a) => <ApprovalCard key={a.id} approval={a} tenant={membership.tenant} role={membership.role} onDecided={load} />)}
          </section>}

          <Card className="gap-2">
            <CardHeader><CardTitle className="text-sm">Run details</CardTitle></CardHeader>
            <CardContent>
              <dl className="divide-y text-sm">
                <Detail label="Model">{run.model} · {run.effort}</Detail>
                <Detail label="Prompt">{run.prompt_version || "–"}</Detail>
                <Detail label="Tokens in / out">{run.input_tokens.toLocaleString()} / {run.output_tokens.toLocaleString()}</Detail>
                <Detail label="Cache read">{run.cache_read_tokens.toLocaleString()}</Detail>
                <Detail label="Cost">{money(run.cost_usd)}</Detail>
                <Detail label="Started">{run.started_at ? dateTime(run.started_at) : "–"}</Detail>
                <Detail label="Finished">{run.finished_at ? dateTime(run.finished_at) : "–"}</Detail>
              </dl>
            </CardContent>
          </Card>
        </div>
      </div>
    </>
  );
}
