"use client";
import { UserCheck } from "lucide-react";

import { AppShell } from "@/components/AppShell";
import { ApprovalCard } from "@/components/ApprovalCard";
import { PageHeader } from "@/components/PageHeader";
import { Empty, ErrorBox, Loading } from "@/components/states";
import { tenantPath } from "@/lib/api";
import { useSession } from "@/lib/session";
import type { Approval } from "@/lib/types";
import { usePolled } from "@/lib/usePolled";

function ApprovalsView() {
  const { membership } = useSession();
  const { data, error, reload } = usePolled<{ approvals: Approval[] }>(
    tenantPath(membership.tenant, "/approvals?status=pending"));

  if (error && !data) return <ErrorBox message={error} onRetry={reload} />;
  if (!data) return <Loading label="Loading approvals…" rows={3} />;
  return (
    <>
      <PageHeader title="Approvals" description={membership.role === "approver"
        ? "Actions the agent wants to take. Nothing happens until you approve it."
        : "Actions the agent wants to take. An approver in your organisation decides each one."} />
      {error && <ErrorBox message={error} onRetry={reload} />}
      {data.approvals.length === 0 ? <Empty icon={UserCheck}>No actions are waiting for approval.</Empty> : (
        <div className="grid gap-4 lg:grid-cols-2">
          {data.approvals.map((a) => <ApprovalCard key={a.id} approval={a} tenant={membership.tenant}
            role={membership.role} onDecided={reload} showContext />)}
        </div>
      )}
    </>
  );
}

export default function Page() {
  return <AppShell><ApprovalsView /></AppShell>;
}
