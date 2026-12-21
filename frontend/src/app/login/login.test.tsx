import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { Activity } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import Page from "./page";

const replace = vi.fn();
vi.mock("next/navigation", () => ({ useRouter: () => ({ replace, push: vi.fn() }), usePathname: () => "/login" }));

beforeEach(() => {
  replace.mockClear();
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ username: "alpha-analyst" }), { status: 200 })));
});
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

describe("Login page", () => {
  // Next.js 16 keeps the login page alive (hidden) after sign-in, so it must not keep the password.
  it("forgets the password and isn't stuck on 'Signing in…' when you come back", async () => {
    const view = (mode: "visible" | "hidden") => <Activity mode={mode}><Page /></Activity>;
    const { rerender } = render(view("visible"));
    fireEvent.change(screen.getByLabelText("Username"), { target: { value: "alpha-analyst" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "not-a-real-password" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    await vi.waitFor(() => expect(replace).toHaveBeenCalledWith("/"));

    rerender(view("hidden"));   // signed in, moved on
    rerender(view("visible"));  // signed out, back at login

    expect((screen.getByLabelText("Password") as HTMLInputElement).value).toBe("");
    expect(screen.getByRole("button", { name: "Sign in" })).toBeTruthy();
  });
});
