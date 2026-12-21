import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { Activity } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { Alert } from "@/lib/types";

import Page from "./page";

const push = vi.fn();
vi.mock("next/navigation", () => ({ useRouter: () => ({ replace: vi.fn(), push }), usePathname: () => "/alerts" }));

const alert: Alert = {
  external_id: "alpha-mfa-fatigue", type: "mfa_fatigue", severity: "high", title: "Repeated MFA push denials",
  description: "", entities: {}, occurred_at: "2026-12-19T10:00:00Z", received_at: "2026-12-19T10:00:01Z",
  latest_run: { id: "run-1", status: "completed", needs_review: false, verdict: "true_positive" },
};

beforeEach(() => {
  push.mockClear();
  vi.stubGlobal("fetch", vi.fn(async (url: string) => {
    const body = url.endsWith("/auth/me")
      ? { username: "alpha-analyst", memberships: [{ tenant: "tenant-alpha", name: "Alpha Logistics", role: "analyst" }] }
      : url.endsWith("/investigate") ? { run: { id: "run-2" } }
      : url.includes("/overview") ? { counts: { pending_approvals: 0, injection_runs_7d: 0, open_alerts: 0, needs_review: 0, active_runs: 0 }, recent_runs: [] }
      : { alerts: [alert] };
    return new Response(JSON.stringify(body), { status: url.endsWith("/investigate") ? 202 : 200 });
  }));
});
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

describe("Alerts page", () => {
  // Next.js 16 with cacheComponents hides a page you leave (React <Activity>) instead of
  // unmounting it, so its state comes back when you return. A stuck "Starting…" was the bug.
  it("doesn't show 'Starting…' when you come back after starting an investigation", async () => {
    const view = (mode: "visible" | "hidden") => <Activity mode={mode}><Page /></Activity>;
    const { rerender } = render(view("visible"));
    fireEvent.click(await screen.findByRole("button", { name: /Investigate again/ }));
    expect(await screen.findByText("Starting…")).toBeTruthy();
    await vi.waitFor(() => expect(push).toHaveBeenCalledWith("/runs/run-2"));

    rerender(view("hidden"));   // navigated to the run page
    rerender(view("visible"));  // came back to Alerts

    const button = await screen.findByRole("button", { name: /Investigate again/ });
    expect(screen.queryByText("Starting…")).toBeNull();
    expect((button as HTMLButtonElement).disabled).toBe(false);
  });
});
