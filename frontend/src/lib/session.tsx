"use client";
// Who is signed in, and which tenant they're working in.
import { useRouter } from "next/navigation";
import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";

import { Empty, ErrorBox, Loading } from "@/components/states";

import { api, ApiError } from "./api";
import type { Me, Membership } from "./types";

interface Session { me: Me; membership: Membership; logout: () => Promise<void> }
const Ctx = createContext<Session | null>(null);

export function useSession(): Session {
  const s = useContext(Ctx);
  if (!s) throw new Error("useSession outside <RequireSession>");
  return s;
}

export function RequireSession({ children }: { children: ReactNode }) {
  const router = useRouter();
  const [me, setMe] = useState<Me | null>(null);
  const [error, setError] = useState<string | null>(null);

  // State is only set in the promise callbacks, never synchronously in the effect.
  const load = useCallback(() => {
    api<Me>("/auth/me").then((m) => { setMe(m); setError(null); }).catch((e: unknown) => {
      if (e instanceof ApiError && (e.status === 401 || e.status === 403)) router.replace("/login");
      else setError(e instanceof Error ? e.message : "Something went wrong");
    });
  }, [router]);

  useEffect(load, [load]);

  const logout = useCallback(async () => {
    await api("/auth/logout", { method: "POST" }).catch(() => undefined);
    router.replace("/login");
  }, [router]);

  const frame = "mx-auto max-w-7xl px-4 py-8 sm:px-6";
  if (error) return <div className={frame}><ErrorBox message={error} onRetry={load} /></div>;
  if (!me) return <div className={frame}><Loading label="Checking your session…" /></div>;
  if (me.memberships.length === 0) {
    return <div className={frame}><Empty>Your account isn&apos;t a member of any organisation.</Empty></div>;
  }
  return <Ctx.Provider value={{ me, membership: me.memberships[0], logout }}>{children}</Ctx.Provider>;
}
