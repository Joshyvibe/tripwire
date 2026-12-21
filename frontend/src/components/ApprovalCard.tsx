"use client";
// The approval card. Everything the AI wrote is labelled as such and shown as
// plain text; the blast radius and taint warnings were computed by code.
import { Ban, Check, KeyRound, Loader2, LogOut, MonitorOff, TriangleAlert, Wrench, X } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { Textarea } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api, ApiError, tenantPath } from "@/lib/api";
import { countdown, dateTime, humanize } from "@/lib/format";
import type { Approval, Role } from "@/lib/types";
import { useNow } from "@/lib/useNow";
import { cn } from "@/lib/utils";

const ACTION_ICON: Record<string, React.ElementType> = {
  revoke_sessions: LogOut, disable_api_key: KeyRound, block_ip: Ban, isolate_host: MonitorOff,
};

interface Props { approval: Approval; tenant: string; role: Role; onDecided: () => void; showContext?: boolean }

function StatusPill({ a, now }: { a: Approval; now: number }) {
  if (a.status === "pending") {
    const left = now ? countdown(new Date(a.expires_at).getTime() - now) : null;
    return <Badge variant="warning">Pending{left ? ` · ${left === "expired" ? "expired" : `expires in ${left}`}` : ""}</Badge>;
  }
  const tone = { approved: "success", denied: "danger", expired: "outline" } as const;
  return <Badge variant={tone[a.status]} className="capitalize">{a.status}</Badge>;
}

export function ApprovalCard({ approval: a, tenant, role, onDecided, showContext = false }: Props) {
  const now = useNow();
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState<"approve" | "deny" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const tainted = a.taint.length > 0;
  const pending = a.status === "pending";
  const Icon = ACTION_ICON[a.action] ?? Wrench;

  async function decide(kind: "approve" | "deny") {
    setBusy(kind);
    setError(null);
    try {
      await api(tenantPath(tenant, `/approvals/${a.id}/${kind}`), { method: "POST", body: { note } });
      toast.success(kind === "approve" ? "Approved. The agent will carry it out." : "Denied. The agent will continue without it.",
        { description: `${humanize(a.action)} → ${a.target}` });
      onDecided();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Couldn't send the decision. Try again.");
      if (e instanceof ApiError && e.status === 409) onDecided();   // someone else decided, or it expired
    } finally {
      setBusy(null);
    }
  }

  return (
    <Card aria-label={`Approval: ${a.action} ${a.target}`} className={cn("gap-4",
      pending && (tainted ? "border-danger/45" : "border-warning/40"))}>
      <CardHeader className="gap-2">
        <div className="flex items-start justify-between gap-3">
          <div className="flex min-w-0 items-center gap-3">
            <span className={cn("flex size-9 shrink-0 items-center justify-center rounded-lg ring-1",
              pending ? "bg-warning-tint text-warning ring-warning/30" : "bg-muted text-muted-foreground ring-border")}>
              <Icon aria-hidden className="size-4" /></span>
            <div className="min-w-0">
              <div className="font-semibold">{humanize(a.action)}</div>
              <div className="truncate font-mono text-sm text-muted-foreground">{a.target}</div>
            </div>
          </div>
          <div className="flex shrink-0 flex-col items-end gap-1.5">
            <StatusPill a={a} now={now} />
            {tainted && <Badge variant="danger"><TriangleAlert aria-hidden />Tainted</Badge>}
          </div>
        </div>
        {showContext && <div className="text-xs text-muted-foreground">Alert <span className="font-mono">{a.alert}</span> ·{" "}
          <Link href={`/runs/${a.run_id}`} className="text-info hover:underline">Open investigation</Link></div>}
      </CardHeader>

      <CardContent className="space-y-4 text-sm">
        <div className="space-y-1">
          <div className="text-xs font-medium uppercase tracking-wide text-muted-foreground">Blast radius <span className="normal-case tracking-normal">(computed by code)</span></div>
          <p>{a.blast_radius}</p>
        </div>
        <div className="space-y-1">
          <div className="text-xs font-medium uppercase tracking-wide text-muted-foreground">Agent&apos;s reason <span className="normal-case tracking-normal">(written by the AI: check it against the evidence)</span></div>
          <p className="border-l-2 border-ai/50 pl-3 text-foreground/85">{a.agent_reason}</p>
        </div>

        {tainted && (
          <div role="note" className="rounded-lg border border-danger/35 bg-danger-tint p-3 text-danger">
            <div className="flex items-center gap-2 font-medium"><TriangleAlert aria-hidden className="size-4" />Tainted target</div>
            <p className="mt-1 text-danger/85">This value appears in attacker-controlled data. Approving needs a note explaining why you trust it.</p>
            <ul className="mt-2 space-y-1 text-danger/85">{a.taint.map((t, i) =>
              <li key={i}><span className="font-mono">{t.field}</span>: “{t.excerpt}”</li>)}</ul>
          </div>
        )}

        {a.decided_at && (
          <div className="rounded-lg bg-muted/50 p-3">
            <span className="capitalize">{a.status}</span> by {a.decided_by ?? "system (no decision in time)"}
            <span className="text-muted-foreground"> · {dateTime(a.decided_at)}</span>
            {a.decision_note && <p className="mt-1 text-muted-foreground">“{a.decision_note}”</p>}
          </div>
        )}

        {pending && role === "approver" && (
          <div className="space-y-3">
            <div className="space-y-2">
              <Label htmlFor={`note-${a.id}`}>Note {tainted
                ? <span className="font-normal text-danger">(required: explain why you trust this target)</span>
                : <span className="font-normal text-muted-foreground">(optional, saved to the audit log)</span>}</Label>
              <Textarea id={`note-${a.id}`} value={note} onChange={(e) => setNote(e.target.value)} maxLength={2000} rows={2}
                placeholder="Confirmed with the user by phone" />
            </div>
            <div className="flex gap-2">
              <Button disabled={busy !== null || (tainted && !note.trim())} onClick={() => void decide("approve")}>
                {busy === "approve" ? <><Loader2 aria-hidden className="animate-spin" />Approving…</> : <><Check aria-hidden />Approve</>}</Button>
              <Button variant="outline" disabled={busy !== null} onClick={() => void decide("deny")}>
                {busy === "deny" ? <><Loader2 aria-hidden className="animate-spin" />Denying…</> : <><X aria-hidden />Deny</>}</Button>
            </div>
          </div>
        )}
        {pending && role !== "approver" && <p className="text-muted-foreground">Waiting for an approver.</p>}
        {error && <p className="text-danger" role="alert">{error}</p>}
      </CardContent>
    </Card>
  );
}
