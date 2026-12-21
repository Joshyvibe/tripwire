import { ShieldCheck } from "lucide-react";

import { cn } from "@/lib/utils";

export function Logo({ className, compact = false }: { className?: string; compact?: boolean }) {
  return (
    <span className={cn("flex items-center gap-2 font-semibold tracking-tight", className)}>
      <span className="flex size-7 items-center justify-center rounded-lg bg-info-tint text-info ring-1 ring-info/30">
        <ShieldCheck aria-hidden className="size-4" />
      </span>
      <span className={cn(compact && "hidden sm:inline")}>Tripwire</span>
    </span>
  );
}
