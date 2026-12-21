import { describe, expect, it } from "vitest";

import { countdown, humanize, money, timeAgo } from "./format";

const now = Date.parse("2026-12-19T12:00:00Z");

describe("display helpers", () => {
  it("timeAgo rounds to the nearest sensible unit", () => {
    expect(timeAgo("2026-12-19T11:59:40Z", now)).toBe("just now");
    expect(timeAgo("2026-12-19T11:55:00Z", now)).toBe("5 min ago");
    expect(timeAgo("2026-12-19T09:00:00Z", now)).toBe("3 h ago");
    expect(timeAgo("2026-12-11T12:00:00Z", now)).toBe("8 d ago");
  });

  it("countdown shows minutes and seconds, then expired", () => {
    expect(countdown(14 * 60_000 + 2_000)).toBe("14:02");
    expect(countdown(9_000)).toBe("0:09");
    expect(countdown(0)).toBe("expired");
    expect(countdown(-5)).toBe("expired");
  });

  it("humanize and money", () => {
    expect(humanize("revoke_sessions")).toBe("Revoke sessions");
    expect(humanize("block_ip")).toBe("Block IP");
    expect(humanize("disable_api_key")).toBe("Disable API key");
    expect(money("0.1328")).toBe("$0.1328");
    expect(money(null)).toBe("–");
  });
});
