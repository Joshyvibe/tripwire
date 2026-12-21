import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { Overview } from "@/lib/types";

import Page from "./page";

vi.mock("next/navigation", () => ({ useRouter: () => ({ replace: vi.fn(), push: vi.fn() }), usePathname: () => "/" }));

const overview: Overview = {
  counts: { pending_approvals: 2, injection_runs_7d: 1, open_alerts: 5, needs_review: 0, active_runs: 1 },
  recent_runs: [{
    id: "run-1", status: "awaiting_approval",
    alert: { external_id: "alpha-mfa-fatigue", type: "mfa_fatigue", severity: "high", title: "Repeated MFA push denials" },
    requested_by: "alpha-analyst", model: "m", effort: "medium", prompt_version: "v3", verdict: null, error: "",
    model_calls: 2, input_tokens: 0, output_tokens: 0, cache_read_tokens: 0, cache_write_tokens: 0, cost_usd: null,
    injection_detected: true, needs_review: false, created_at: "2026-12-19T10:00:00Z", started_at: null, finished_at: null,
  }],
};

let calls: string[];
beforeEach(() => {
  calls = [];
  vi.stubGlobal("fetch", vi.fn(async (url: string) => {
    calls.push(url);
    const body = url.endsWith("/auth/me")
      ? { username: "alpha-analyst", memberships: [{ tenant: "tenant-alpha", name: "Alpha Logistics", role: "analyst" }] }
      : url.includes("/approvals") ? { approvals: [] } : overview;
    return new Response(JSON.stringify(body), { status: 200 });
  }));
});
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

describe("Overview dashboard", () => {
  it("shows the tenant's counts and recent investigations", async () => {
    render(<Page />);
    expect(await screen.findByText("Repeated MFA push denials")).toBeTruthy();
    const summary = screen.getByRole("region", { name: "Summary" });
    expect(summary.textContent).toContain("Waiting for approval2");
    expect(summary.textContent).toContain("Open alerts5");
    expect(screen.getByLabelText("Injection attempt detected")).toBeTruthy();
    expect(screen.getByText("No actions are waiting for approval.")).toBeTruthy();
  });

  it("only asks for the signed-in tenant's data", async () => {
    render(<Page />);
    await screen.findByText("Repeated MFA push denials");
    const tenantCalls = calls.filter((u) => u.includes("/tenants/"));
    expect(tenantCalls.length).toBeGreaterThan(0);
    expect(tenantCalls.every((u) => u.startsWith("/api/tenants/tenant-alpha/"))).toBe(true);
  });
});
