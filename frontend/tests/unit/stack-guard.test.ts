import { describe, expect, it } from "vitest";
import {
  type ApiGetter,
  demoStackRefusal,
  isLoopback,
  researchDataRefusal,
} from "@test/e2e/support/stack-guard";

// The writing end-to-end suites must never write test data into the demo stack's database, nor
// into any stack that holds research data.
describe("demoStackRefusal", () => {
  it.each([
    "http://127.0.0.1:5180",
    "http://localhost:8080/",
    "http://[::1]:5180",
    "http://127.0.0.1:5173",
    "http://localhost:5173/",
    "http://LOCALHOST:5173",
    "http://localhost.:5173",
    "http://app.localhost:5173",
    "http://127.0.0.1:8000",
    "http://127.0.1.1:5173",
    "http://127.1:5173",
    "http://2130706433:5173",
    "http://[::1]:5173",
    "http://[0:0:0:0:0:0:0:1]:8000",
    "http://[::ffff:127.0.0.1]:5173",
    "http://[::]:5173",
    "http://0.0.0.0:8000/api/v1",
  ])("refuses the demo address %s", (url) => {
    expect(demoStackRefusal(url, false)).toMatch(/demo stack/);
  });

  it.each([
    "http://127.0.0.1:55173",
    "http://127.0.0.1:25173",
    "http://localhost:5174",
    "http://192.168.1.20:5173",
    "http://[::ffff:192.168.1.20]:5173",
    "http://localhost.example.com:5173",
  ])("allows the test stack %s", (url) => {
    expect(demoStackRefusal(url, false)).toBeNull();
  });

  it("allows the demo only when asked to, and needs a URL", () => {
    expect(demoStackRefusal("http://127.0.0.1:5173", true)).toBeNull();
    expect(demoStackRefusal(undefined, false)).toBeNull();
    expect(demoStackRefusal("not a url", false)).toMatch(/not a URL/);
  });

  it("normalises the host before deciding", () => {
    expect(isLoopback("[::1]")).toBe(true);
    expect(isLoopback("localhost..")).toBe(true);
    expect(isLoopback("10.0.0.1")).toBe(false);
  });
});

interface Project {
  name: string;
  protection: string | null;
}

/** A fake API: the projects of each state, served in pages as `GET /projects` does. */
function api(
  byState: Record<string, Project[]>,
  { status = 200, fail = false } = {},
): ApiGetter & { asked: string[] } {
  const asked: string[] = [];
  return {
    asked,
    get: (url, { params }) => {
      asked.push(`${url}?${params.state}&${params.offset}`);
      if (fail) return Promise.reject(new Error("ECONNREFUSED"));
      const all = byState[String(params.state)] ?? [];
      const offset = Number(params.offset);
      const page = all.slice(offset, offset + Number(params.limit));
      return Promise.resolve({
        ok: () => status < 400,
        status: () => status,
        json: () => Promise.resolve({ items: page, total: all.length }),
      });
    },
  };
}

const BASE = "http://127.0.0.1:55173/api/v1";
const plain = (count: number): Project[] =>
  Array.from({ length: count }, (_, index) => ({
    name: `E2E ${index}`,
    protection: index % 2 ? "user" : null,
  }));

describe("researchDataRefusal", () => {
  it("allows a stack without research data, after looking at every page", async () => {
    const fake = api({ active: plain(250), archived: plain(3) });
    expect(await researchDataRefusal(fake, BASE, false)).toBeNull();
    expect(fake.asked).toEqual([
      `${BASE}/projects?active&0`,
      `${BASE}/projects?active&100`,
      `${BASE}/projects?active&200`,
      `${BASE}/projects?archived&0`,
    ]);
  });

  it("refuses research data, also archived and on a later page", async () => {
    const archived = [
      ...plain(120),
      { name: "Đánh giá H7", protection: "research" },
    ];
    const refusal = await researchDataRefusal(
      api({ active: plain(5), archived }),
      BASE,
      false,
    );
    expect(refusal).toMatch(/holds research data \(project «Đánh giá H7»/);
    expect(refusal).toMatch(/FULL_STACK_ALLOW_RESEARCH_DATA=1/);
  });

  it("refuses when it cannot check, and allows only when asked to", async () => {
    expect(
      await researchDataRefusal(api({}, { status: 502 }), BASE, false),
    ).toMatch(/Could not check .* answered 502/);
    expect(
      await researchDataRefusal(api({}, { fail: true }), BASE, false),
    ).toMatch(/Could not check .*ECONNREFUSED/);
    const demo = api({ active: [{ name: "Đề án", protection: "research" }] });
    expect(await researchDataRefusal(demo, BASE, true)).toBeNull();
    expect(demo.asked).toEqual([]);
  });
});
