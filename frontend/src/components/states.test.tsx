import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { ConnectionBadge } from "./badges";
import { Empty, ErrorBox, Loading } from "./states";

afterEach(cleanup);

describe("page states", () => {
  it("loading is announced to screen readers", () => {
    render(<Loading label="Loading alerts…" />);
    expect(screen.getByRole("status").getAttribute("aria-busy")).toBe("true");
  });

  it("errors offer a retry", async () => {
    const retry = vi.fn();
    render(<ErrorBox message="Can't reach the server." onRetry={retry} />);
    await userEvent.setup().click(screen.getByRole("button", { name: "Retry" }));
    expect(retry).toHaveBeenCalledOnce();
  });

  it("empty state shows its message", () => {
    render(<Empty>No pending approvals.</Empty>);
    expect(screen.getByText("No pending approvals.")).toBeTruthy();
  });

  it("the connection badge shows reconnect attempts", () => {
    render(<ConnectionBadge connection="reconnecting" attempt={3} />);
    expect(screen.getByRole("status").textContent).toBe("Reconnecting (3)…");
  });
});
