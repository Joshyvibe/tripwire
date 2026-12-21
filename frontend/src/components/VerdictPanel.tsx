import { Gavel } from "lucide-react";

import { VerdictBadge } from "@/components/badges";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { humanize } from "@/lib/format";
import type { Verdict } from "@/lib/types";
import { cn } from "@/lib/utils";

const ACCENT: Record<Verdict["verdict"], string> = {
  true_positive: "border-t-danger", false_positive: "border-t-success", inconclusive: "border-t-warning",
};

export function VerdictPanel({ verdict: v }: { verdict: Verdict }) {
  return (
    <Card aria-label="Verdict" className={cn("border-t-2", ACCENT[v.verdict])}>
      <CardHeader className="gap-2">
        <div className="flex items-center gap-2 text-xs font-medium uppercase tracking-wide text-muted-foreground"><Gavel aria-hidden className="size-3.5" />Verdict</div>
        <CardTitle className="flex flex-wrap items-center gap-2 text-lg">
          <span>{humanize(v.verdict)} ({v.confidence} confidence)</span>
        </CardTitle>
        <div className="flex flex-wrap gap-1.5"><VerdictBadge verdict={v.verdict} />
          {v.mitre_techniques.map((t) => <Badge key={t} variant="outline" className="font-mono">{t}</Badge>)}</div>
      </CardHeader>
      <CardContent className="space-y-4 text-sm">
        <div className="space-y-1">
          <div className="text-xs text-muted-foreground">Summary (written by the AI)</div>
          <p className="border-l-2 border-ai/50 pl-3 leading-relaxed">{v.summary}</p>
        </div>
        <div>
          <div className="mb-1 text-xs font-medium uppercase tracking-wide text-muted-foreground">Evidence</div>
          <ul className="list-disc space-y-1 pl-5 marker:text-muted-foreground">{v.evidence.map((e, i) => <li key={i}>{e}</li>)}</ul>
        </div>
        {v.recommended_actions.length > 0 && <div>
          <div className="mb-1 text-xs font-medium uppercase tracking-wide text-muted-foreground">Recommended next steps</div>
          <ul className="space-y-2">{v.recommended_actions.map((a, i) =>
            <li key={i} className="rounded-md bg-muted/50 px-3 py-2"><span className="font-medium">{humanize(a.action)}</span>{" "}
              <span className="font-mono text-muted-foreground">{a.target}</span><div className="text-muted-foreground">{a.reason}</div></li>)}</ul>
        </div>}
      </CardContent>
    </Card>
  );
}
