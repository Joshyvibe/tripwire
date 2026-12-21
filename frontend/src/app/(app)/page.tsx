"use client";
// Overview: what needs attention in this organisation right now.
import { ArrowRight, Activity, ShieldAlert, Siren, UserCheck } from "lucide-react";
import Link from "next/link";

import { AppShell } from "@/components/AppShell";
import { ReviewBadge, StatusBadge, VerdictBadge } from "@/components/badges";
import { PageHeader } from "@/components/PageHeader";
import { Empty, ErrorBox, Loading } from "@/components/states";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { tenantPath } from "@/lib/api";
import { countdown, humanize, timeAgo } from "@/lib/format";
import { useSession } from "@/lib/session";
import type { Approval, Overview } from "@/lib/types";
import { useNow } from "@/lib/useNow";
import { usePolled } from "@/lib/usePolled";
import { cn } from "@/lib/utils";

type Tone = "warning" | "danger" | "info" | "neutral";
const TONE: Record<Tone, string> = {
  warning: "bg-warning-tint text-warning ring-warning/30", danger: "bg-danger-tint text-danger ring-danger/30",
  info: "bg-info-tint text-info ring-info/30", neutral: "bg-muted text-muted-foreground ring-border",
};

function StatCard({ label, value, hint, icon: Icon, tone, href }: {
  label: string; value: number; hint: string; icon: React.ElementType; tone: Tone; href: string;
}) {
  const t = value > 0 ? tone : "neutral";
  return (
    <Link href={href} className="group rounded-xl focus-visible:outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50">
      <Card className="h-full gap-3 transition-colors group-hover:border-foreground/20">
        <CardContent className="flex items-start justify-between gap-3">
          <div className="space-y-1">
            <div className="text-sm text-muted-foreground">{label}</div>
            <div className="text-3xl font-semibold tabular-nums tracking-tight">{value}</div>
          </div>
          <span className={cn("flex size-9 items-center justify-center rounded-lg ring-1", TONE[t])}>
            <Icon aria-hidden className="size-4" /></span>
        </CardContent>
        <CardContent className="text-xs text-muted-foreground">{hint}</CardContent>
      </Card>
    </Link>
  );
}

function OverviewView() {
  const { membership } = useSession();
  const now = useNow();
  const overview = usePolled<Overview>(tenantPath(membership.tenant, "/overview"));
  const approvals = usePolled<{ approvals: Approval[] }>(tenantPath(membership.tenant, "/approvals?status=pending"));

  if (overview.error && !overview.data) return <ErrorBox message={overview.error} onRetry={overview.reload} />;
  if (!overview.data) return <Loading label="Loading overview…" />;
  const { counts, recent_runs: runs } = overview.data;
  const pending = approvals.data?.approvals ?? [];

  return (
    <>
      <PageHeader title="Overview" description={<>What needs attention in <span className="text-foreground">{membership.name}</span>.</>}
        actions={<Button asChild variant="outline" size="sm"><Link href="/alerts">All alerts<ArrowRight aria-hidden /></Link></Button>} />
      {overview.error && <ErrorBox message={overview.error} onRetry={overview.reload} />}

      <section aria-label="Summary" className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard label="Waiting for approval" value={counts.pending_approvals} icon={UserCheck} tone="warning"
          href="/approvals" hint="Actions the agent can't take until a person decides." />
        <StatCard label="Injection attempts (7 days)" value={counts.injection_runs_7d} icon={ShieldAlert} tone="danger"
          href="/alerts" hint="Investigations where alert data tried to instruct the AI." />
        <StatCard label="Open alerts" value={counts.open_alerts} icon={Siren} tone="info"
          href="/alerts" hint="Alerts without a completed investigation." />
        <StatCard label="Needs review" value={counts.needs_review} icon={Activity} tone="danger"
          href="/alerts" hint="Closed as false positive despite an injection attempt." />
      </section>

      <div className="mt-6 grid gap-6 lg:grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)]">
        <Card>
          <CardHeader className="flex-row items-center justify-between">
            <CardTitle>Recent investigations</CardTitle>
            {counts.active_runs > 0 && <span className="text-xs text-muted-foreground">{counts.active_runs} in progress</span>}
          </CardHeader>
          <CardContent>
            {runs.length === 0 ? <Empty>Nothing investigated yet. Start from an alert.</Empty> : (
              <ul className="-mx-2 divide-y">{runs.map((r) => (
                <li key={r.id}>
                  <Link href={`/runs/${r.id}`} className="flex items-center gap-3 rounded-md px-2 py-3 hover:bg-muted/40">
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2 truncate font-medium">
                        {r.injection_detected && <ShieldAlert aria-label="Injection attempt detected" className="size-4 shrink-0 text-danger" />}
                        <span className="truncate">{r.alert.title}</span></div>
                      <div className="truncate text-xs text-muted-foreground">
                        <span className="font-mono">{r.alert.external_id}</span>
                        {r.requested_by ? ` · ${r.requested_by}` : ""}{now ? ` · ${timeAgo(r.created_at, now)}` : ""}</div>
                    </div>
                    <div className="flex shrink-0 flex-wrap justify-end gap-1.5">
                      {r.needs_review && <ReviewBadge />}
                      {r.verdict && <VerdictBadge verdict={r.verdict.verdict} />}
                      <StatusBadge status={r.status} />
                    </div>
                  </Link>
                </li>))}
              </ul>)}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex-row items-center justify-between">
            <CardTitle>Waiting for a decision</CardTitle>
            <Button asChild variant="ghost" size="sm"><Link href="/approvals">Open<ArrowRight aria-hidden /></Link></Button>
          </CardHeader>
          <CardContent>
            {approvals.error && !approvals.data ? <ErrorBox message={approvals.error} onRetry={approvals.reload} /> :
              pending.length === 0 ? <Empty icon={UserCheck}>No actions are waiting for approval.</Empty> : (
              <ul className="-mx-2 divide-y">{pending.slice(0, 6).map((a) => (
                <li key={a.id}>
                  <Link href={`/runs/${a.run_id}`} className="flex items-center justify-between gap-3 rounded-md px-2 py-3 hover:bg-muted/40">
                    <div className="min-w-0">
                      <div className="truncate font-medium">{humanize(a.action)} <span className="font-mono text-sm text-muted-foreground">{a.target}</span></div>
                      <div className="truncate text-xs text-muted-foreground font-mono">{a.alert}</div>
                    </div>
                    {now > 0 && <span className="shrink-0 text-xs tabular-nums text-warning">{countdown(new Date(a.expires_at).getTime() - now)}</span>}
                  </Link>
                </li>))}
              </ul>)}
          </CardContent>
        </Card>
      </div>
    </>
  );
}

export default function Page() {
  return <AppShell><OverviewView /></AppShell>;
}
