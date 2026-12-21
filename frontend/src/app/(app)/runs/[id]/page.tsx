import { Suspense } from "react";

import { AppShell } from "@/components/AppShell";
import { Loading } from "@/components/states";

import { RunView } from "./RunView";

export default function RunPage({ params }: { params: Promise<{ id: string }> }) {
  return (
    <AppShell>
      <Suspense fallback={<Loading label="Loading investigation…" />}>
        <RunView params={params} />
      </Suspense>
    </AppShell>
  );
}
