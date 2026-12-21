// Loading, error and empty states, used on every page.
import { CircleAlert, Inbox, RotateCw } from "lucide-react";

import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";

/** Placeholder rows shaped like the content, announced to screen readers. */
export function Loading({ label = "Loading…", rows = 4 }: { label?: string; rows?: number }) {
  return (
    <div role="status" aria-busy="true" className="space-y-3">
      <span className="sr-only">{label}</span>
      <Skeleton className="h-7 w-64" />
      {Array.from({ length: rows }, (_, i) => <Skeleton key={i} className="h-14 w-full" />)}
    </div>
  );
}

export function ErrorBox({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <Alert variant="danger" role="alert" className="my-3 flex items-center justify-between gap-4">
      <div className="flex items-center gap-3"><CircleAlert aria-hidden className="size-4 shrink-0" />
        <AlertDescription className="text-danger">{message}</AlertDescription></div>
      {onRetry && <Button size="sm" variant="outline" onClick={onRetry}><RotateCw aria-hidden />Retry</Button>}
    </Alert>
  );
}

export function Empty({ children, icon: Icon = Inbox }: { children: React.ReactNode; icon?: React.ElementType }) {
  return (
    <div className="flex flex-col items-center gap-3 rounded-xl border border-dashed px-6 py-12 text-center text-sm text-muted-foreground">
      <Icon aria-hidden className="size-8 opacity-60" />
      <div>{children}</div>
    </div>
  );
}
