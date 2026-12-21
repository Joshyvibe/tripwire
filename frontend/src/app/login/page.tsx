"use client";
import { CircleAlert, Loader2 } from "lucide-react";
import { useRouter } from "next/navigation";
import { useLayoutEffect, useState } from "react";

import { Logo } from "@/components/Logo";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api, ApiError } from "@/lib/api";

export default function LoginPage() {
  const router = useRouter();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // Next.js keeps this page alive (hidden) after sign-in. Don't keep the password
  // in memory there, and don't come back to a stuck "Signing in…" after signing out.
  useLayoutEffect(() => () => { setPassword(""); setBusy(false); setError(null); }, []);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api("/auth/login", { method: "POST", body: { username, password } });
      router.replace("/");
    } catch (err) {
      setError(err instanceof ApiError && err.status === 429
        ? "Too many attempts. Wait a minute and try again."
        : err instanceof Error ? err.message : "Sign-in failed");
      setBusy(false);
    }
  }

  return (
    <main className="flex min-h-screen flex-col items-center justify-center gap-6 px-4">
      <Logo className="text-lg" />
      <Card className="w-full max-w-sm">
        <CardHeader>
          <CardTitle className="text-xl">Sign in</CardTitle>
          <CardDescription>AI alert investigation, with humans in charge of every action.</CardDescription>
        </CardHeader>
        <CardContent>
          <form onSubmit={submit} aria-label="Sign in" className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="username">Username</Label>
              <Input id="username" value={username} onChange={(e) => setUsername(e.target.value)}
                autoComplete="username" required autoFocus />
            </div>
            <div className="space-y-2">
              <Label htmlFor="password">Password</Label>
              <Input id="password" type="password" value={password} onChange={(e) => setPassword(e.target.value)}
                autoComplete="current-password" required />
            </div>
            {error && <Alert variant="danger" role="alert"><CircleAlert aria-hidden />
              <AlertDescription className="text-danger">{error}</AlertDescription></Alert>}
            <Button type="submit" className="w-full" disabled={busy}>
              {busy ? <><Loader2 aria-hidden className="animate-spin" />Signing in…</> : "Sign in"}
            </Button>
          </form>
        </CardContent>
      </Card>
      <p className="text-xs text-muted-foreground">Demo data only. Every action is simulated.</p>
    </main>
  );
}
