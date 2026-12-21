"use client";
// The signed-in frame for a page: checks the session, then shows nav + content.
// Each page wraps itself in this (rather than a shared layout hiding {children}),
// which is what Next.js's instant-navigation validation expects.
import { RequireSession } from "@/lib/session";

import { Nav } from "./Nav";

export function AppShell({ children }: { children: React.ReactNode }) {
  return (
    <RequireSession>
      <Nav />
      <main className="mx-auto max-w-7xl px-4 py-8 sm:px-6">{children}</main>
    </RequireSession>
  );
}
