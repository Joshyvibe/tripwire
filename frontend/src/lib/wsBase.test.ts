import { describe, expect, it } from "vitest";

import { wsBase } from "./useRunStream";

describe("wsBase: where the live stream connects", () => {
  it("uses the page's own origin behind the proxy", () => {
    expect(wsBase({ protocol: "http:", host: "localhost:8080" }, { dev: false })).toBe("ws://localhost:8080");
  });
  it("uses wss on an https page (no mixed content)", () => {
    expect(wsBase({ protocol: "https:", host: "soc.example.com" }, { dev: false })).toBe("wss://soc.example.com");
  });
  it("goes straight to Django in development", () => {
    expect(wsBase({ protocol: "http:", host: "localhost:3000" }, { dev: true })).toBe("ws://localhost:8000");
  });
  it("an explicit setting wins", () => {
    expect(wsBase({ protocol: "http:", host: "x" }, { url: "ws://api.test", dev: true })).toBe("ws://api.test");
  });
});
