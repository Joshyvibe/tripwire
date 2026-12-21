"use client";
import { LayoutDashboard, LogOut, Siren, UserCheck } from "lucide-react";
import Link from "next/link";
import { usePathname } from "next/navigation";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { tenantPath } from "@/lib/api";
import { useSession } from "@/lib/session";
import type { Overview } from "@/lib/types";
import { usePolled } from "@/lib/usePolled";
import { cn } from "@/lib/utils";

import { Logo } from "./Logo";

export function Nav() {
  const { me, membership, logout } = useSession();
  const pathname = usePathname();
  const { data } = usePolled<Overview>(tenantPath(membership.tenant, "/overview"), 15000);
  const pending = data?.counts.pending_approvals ?? 0;

  const links = [
    { href: "/", label: "Overview", icon: LayoutDashboard, active: pathname === "/" },
    { href: "/alerts", label: "Alerts", icon: Siren, active: pathname.startsWith("/alerts") || pathname.startsWith("/runs") },
    { href: "/approvals", label: "Approvals", icon: UserCheck, active: pathname.startsWith("/approvals"), count: pending },
  ];

  return (
    <header className="sticky top-0 z-40 border-b bg-background/85 backdrop-blur supports-[backdrop-filter]:bg-background/70">
      <div className="mx-auto flex h-14 max-w-7xl items-center gap-3 px-4 sm:gap-6 sm:px-6">
        <Link href="/" aria-label="Tripwire overview"><Logo compact /></Link>
        <nav className="flex items-center gap-1" aria-label="Main">
          {links.map(({ href, label, icon: Icon, active, count }) => (
            <Link key={href} href={href} aria-current={active ? "page" : undefined}
              aria-label={count ? `${label}, ${count} pending` : label}
              className={cn("flex h-8 items-center gap-2 rounded-md px-3 text-sm text-muted-foreground transition-colors hover:bg-accent hover:text-foreground",
                active && "bg-accent text-foreground")}>
              <Icon aria-hidden className="size-4" /><span className="hidden sm:inline">{label}</span>
              {count ? <Badge variant="warning" className="px-1.5 py-0" aria-hidden>{count}</Badge> : null}
            </Link>
          ))}
        </nav>
        <div className="ml-auto flex items-center gap-3 text-sm">
          <div className="hidden text-right leading-tight md:block">
            <div className="font-medium">{membership.name}</div>
            <div className="text-xs text-muted-foreground">{me.username}</div>
          </div>
          <Badge variant={membership.role === "approver" ? "info" : "outline"} className="hidden capitalize sm:inline-flex">{membership.role}</Badge>
          <Button variant="ghost" size="sm" aria-label="Sign out" onClick={() => void logout()}><LogOut aria-hidden />
            <span className="hidden sm:inline">Sign out</span></Button>
        </div>
      </div>
    </header>
  );
}
