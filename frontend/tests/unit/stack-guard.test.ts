import { describe, expect, it } from "vitest";
import { demoStackRefusal } from "@test/e2e/support/stack-guard";

// The writing end-to-end suites must never write test data into the demo stack's database.
describe("demoStackRefusal", () => {
  it.each([
    "http://127.0.0.1:5173",
    "http://localhost:5173/",
    "http://127.0.0.1:8000",
    "http://[::1]:5173",
    "http://0.0.0.0:8000/api/v1",
  ])("refuses the demo address %s", (url) => {
    expect(demoStackRefusal(url, false)).toMatch(/demo stack/);
  });

  it.each([
    "http://127.0.0.1:55173",
    "http://127.0.0.1:25173",
    "http://localhost:5174",
    "http://192.168.1.20:5173",
  ])("allows the test stack %s", (url) => {
    expect(demoStackRefusal(url, false)).toBeNull();
  });

  it("allows the demo only when asked to, and needs a URL", () => {
    expect(demoStackRefusal("http://127.0.0.1:5173", true)).toBeNull();
    expect(demoStackRefusal(undefined, false)).toBeNull();
    expect(demoStackRefusal("not a url", false)).toMatch(/not a URL/);
  });
});
