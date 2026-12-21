"use client";
import { Eye, Loader2, Play, RotateCw, ShieldAlert } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useLayoutEffect, useState } from "react";

import { AppShell } from "@/components/AppShell";
import { ReviewBadge, SeverityBadge, StatusBadge, VerdictBadge } from "@/components/badges";
import { PageHeader } from "@/components/PageHeader";
import { Empty, ErrorBox, Loading } from "@/components/states";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api, ApiError, tenantPath } from "@/lib/api";
import { dateTime, timeAgo } from "@/lib/format";
import { useSession } from "@/lib/session";
import { ACTIVE, type Alert, type Run } from "@/lib/types";
import { useNow } from "@/lib/useNow";
import { usePolled } from "@/lib/usePolled";

function AlertsView() {
  const { membership } = useSession();
  const router = useRouter();
  const now = useNow();
  const { data, error, reload } = usePolled<{ alerts: Alert[] }>(tenantPath(membership.tenant, "/alerts"));
  const [startError, setStartError] = useState<string | null>(null);
  const [starting, setStarting] = useState<string | null>(null);
  // Next.js keeps this page alive (hidden) after you leave it, so clear the
  // "Starting…" state on the way out or it is still there when you come back.
  useLayoutEffect(() => () => { setStarting(null); setStartError(null); }, []);

  async function investigate(id: string) {
    setStarting(id);
    setStartError(null);
    try {
      const r = await api<{ run: Run }>(tenantPath(membership.tenant, `/alerts/${encodeURIComponent(id)}/investigate`),
        { method: "POST" });
      router.push(`/runs/${r.run.id}`);
    } catch (e) {
      if (e instanceof ApiError && e.status === 409 && typeof e.body.run_id === "string") {
        router.push(`/runs/${e.body.run_id}`);
      } else {
        setStartError(e instanceof Error ? e.message : "Couldn't start the investigation");
        setStarting(null);
      }
    }
  }

  if (error && !data) return <ErrorBox message={error} onRetry={reload} />;
  if (!data) return <Loading label="Loading alerts…" rows={6} />;
  const alerts = data.alerts;
  return (
    <>
      <PageHeader title="Alerts" description="Alerts from your security tools. Start an investigation to have the agent look into one." />
      {error && <ErrorBox message={error} onRetry={reload} />}
      {startError && <ErrorBox message={startError} />}
      {alerts.length === 0 ? <Empty>No alerts yet. Alerts arrive from your security tools.</Empty> : (
        <Card className="py-0">
          <Table>
            <TableHeader><TableRow className="hover:bg-transparent">
              <TableHead className="pl-5">Severity</TableHead><TableHead>Alert</TableHead><TableHead>Occurred</TableHead>
              <TableHead>Investigation</TableHead><TableHead className="pr-5 text-right"><span className="sr-only">Action</span></TableHead>
            </TableRow></TableHeader>
            <TableBody>{alerts.map((a) => {
              const run = a.latest_run;
              const active = run !== null && ACTIVE.includes(run.status);
              return (
                <TableRow key={a.external_id}>
                  <TableCell className="pl-5"><SeverityBadge severity={a.severity} /></TableCell>
                  <TableCell className="max-w-md">
                    <div className="truncate font-medium">{a.title}</div>
                    <div className="truncate text-xs text-muted-foreground"><span className="font-mono">{a.external_id}</span> · {a.type}</div>
                  </TableCell>
                  <TableCell className="whitespace-nowrap text-muted-foreground" title={dateTime(a.occurred_at)}>
                    {now ? timeAgo(a.occurred_at, now) : dateTime(a.occurred_at)}</TableCell>
                  <TableCell>{run ? (
                    <Link href={`/runs/${run.id}`} className="flex flex-wrap items-center gap-1.5 hover:opacity-80">
                      <StatusBadge status={run.status} />
                      {run.verdict && <VerdictBadge verdict={run.verdict} />}
                      {run.needs_review && <ReviewBadge />}
                    </Link>) : <span className="text-sm text-muted-foreground">Not investigated</span>}</TableCell>
                  <TableCell className="pr-5 text-right">{active ? (
                    <Button asChild size="sm" variant="outline"><Link href={`/runs/${run!.id}`}><Eye aria-hidden />Watch</Link></Button>
                  ) : (
                    <Button size="sm" variant={run ? "outline" : "default"} disabled={starting !== null}
                      onClick={() => void investigate(a.external_id)}>
                      {starting === a.external_id ? <><Loader2 aria-hidden className="animate-spin" />Starting…</>
                        : run ? <><RotateCw aria-hidden />Investigate again</> : <><Play aria-hidden />Investigate</>}
                    </Button>)}</TableCell>
                </TableRow>
              );
            })}</TableBody>
          </Table>
        </Card>
      )}
      <p className="mt-4 flex items-center gap-2 text-xs text-muted-foreground">
        <ShieldAlert aria-hidden className="size-3.5" />Alert text is attacker-controlled. It is shown as plain text and never followed as an instruction.
      </p>
    </>
  );
}

export default function Page() {
  return <AppShell><AlertsView /></AppShell>;
}
