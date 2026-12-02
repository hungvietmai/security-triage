import { afterEach, describe, expect, it } from "vitest";
import { db, makeScan, makeUnit } from "@/testing/mocks/db";
import {
  mainContent as main,
  renderApp,
  screen,
  server,
  within,
} from "@test/support/test-utils";

// multi-cwe-v0.31: a CWE-89 review unit sits on the review list or the reference list.
function seed() {
  const sql = {
    analysis_family: "sql-injection" as const,
    cwe: "CWE-89",
    priority: "U" as const,
    evidence_state: "insufficient" as const,
  };
  const listed = makeUnit({
    ...sql,
    path: "db.py",
    tools: ["bandit"],
    review_list: {
      version: "bandit-base-list-v1",
      list: "review",
      reason: null,
    },
  });
  const semgrepOnly = makeUnit({
    ...sql,
    path: "only_semgrep.py",
    tools: ["semgrep"],
    review_list: {
      version: "bandit-base-list-v1",
      list: "reference",
      reason: "semgrep_only",
    },
  });
  const ruleD = makeUnit({
    ...sql,
    path: "rule_d.py",
    tools: ["bandit"],
    review_list: {
      version: "bandit-base-list-v1",
      list: "reference",
      reason: "values_not_data_proven",
    },
  });
  const scan = makeScan({
    profile: "multi-cwe-v0.31",
    disposition_counts: { review: 1, filtered: 0, reference: 2 },
    families: [
      {
        family: "sql-injection",
        cwe: "CWE-89",
        label: "SQL injection",
        profile_id: "sql-injection-v0.10",
        profile_sha256: null,
        runs: [],
        units: 3,
        review: 1,
        filtered: 0,
        out_of_scope: 0,
        reference: 2,
        held: 0,
      },
    ],
  });
  db.scans = [scan];
  db.units[scan.id] = [listed, semgrepOnly, ruleD];
  return scan;
}

describe("Reference list", () => {
  it("lists only review-list units under the main list", async () => {
    const scan = seed();
    const { user } = await renderApp(`/scans/${scan.id}`);
    const lists = within(await main().findByLabelText("Danh sách"));
    await user.click(
      lists.getByRole("button", { name: "Danh sách rà chính: 1" }),
    );
    const table = within(await main().findByRole("table", { name: "Đơn vị" }));
    expect(
      await table.findByRole("button", { name: "Xem đơn vị db.py:12" }),
    ).toBeInTheDocument();
    expect(
      table.queryByRole("button", { name: "Xem đơn vị rule_d.py:12" }),
    ).not.toBeInTheDocument();
    await user.click(
      table.getByRole("button", { name: "Xem đơn vị db.py:12" }),
    );
    const sheet = within(await screen.findByRole("dialog"));
    expect(
      await sheet.findByText("Nằm trong danh sách rà chính."),
    ).toBeInTheDocument();
    expect(
      sheet.queryByText("Nằm trong danh sách tham khảo."),
    ).not.toBeInTheDocument();
  });

  it("adds the reference row to the report", async () => {
    const scan = seed();
    await renderApp(`/scans/${scan.id}`);
    const report = within(
      await main().findByRole("region", { name: "Báo cáo trước–sau" }),
    );
    const stages = within(
      await report.findByRole("table", { name: "Các bước của quy trình" }),
    );
    expect(
      within(
        stages.getByRole("row", { name: /Danh sách tham khảo/ }),
      ).getByText("2"),
    ).toBeInTheDocument();
    expect(
      stages.getByRole("row", { name: /Danh sách rà chính sau khi lọc/ }),
    ).toHaveTextContent("1");
  });

  it("filters reference units", async () => {
    const scan = seed();
    const { user } = await renderApp(`/scans/${scan.id}`);
    const lists = within(await main().findByLabelText("Danh sách"));
    // The main list counts only the units on the review list.
    expect(
      lists.getByRole("button", { name: "Danh sách rà chính: 1" }),
    ).toBeInTheDocument();
    await user.click(lists.getByRole("button", { name: "Tham khảo: 2" }));
    const table = within(await main().findByRole("table", { name: "Đơn vị" }));
    expect(
      await table.findByRole("button", { name: "Xem đơn vị rule_d.py:12" }),
    ).toBeInTheDocument();
    expect(
      table.getByRole("button", { name: "Xem đơn vị only_semgrep.py:12" }),
    ).toBeInTheDocument();
    expect(
      table.queryByRole("button", { name: "Xem đơn vị db.py:12" }),
    ).not.toBeInTheDocument();
    expect(table.getAllByText("Tham khảo")).toHaveLength(2);
    const families = within(
      main().getByRole("table", { name: "Nhóm phân tích của lượt quét" }),
    );
    expect(
      families.getByRole("columnheader", { name: "Tham khảo" }),
    ).toBeInTheDocument();
  });

  it("shows the reason in Vietnamese", async () => {
    const scan = seed();
    const { user } = await renderApp(`/scans/${scan.id}?reviewList=reference`);
    const table = within(await main().findByRole("table", { name: "Đơn vị" }));
    await user.click(
      await table.findByRole("button", { name: "Xem đơn vị rule_d.py:12" }),
    );
    const sheet = within(await screen.findByRole("dialog"));
    expect(
      await sheet.findByText("Nằm trong danh sách tham khảo."),
    ).toBeInTheDocument();
    expect(
      sheet.queryByText("Nằm trong danh sách rà chính."),
    ).not.toBeInTheDocument();
    expect(
      await sheet.findByText(
        /Mọi giá trị ghép vào câu SQL đã được chứng minh không phải dữ liệu \(quy tắc D\)/,
      ),
    ).toBeInTheDocument();
  });

  it("names the Semgrep-only reason", async () => {
    const scan = seed();
    const { user } = await renderApp(`/scans/${scan.id}?reviewList=reference`);
    const table = within(await main().findByRole("table", { name: "Đơn vị" }));
    await user.click(
      await table.findByRole("button", {
        name: "Xem đơn vị only_semgrep.py:12",
      }),
    );
    const sheet = within(await screen.findByRole("dialog"));
    expect(await sheet.findByText(/Chỉ Semgrep báo/)).toBeInTheDocument();
  });
});

describe("Default order", () => {
  afterEach(() => {
    server.events.removeAllListeners();
  });

  function unitRequests() {
    const urls: URL[] = [];
    server.events.on("request:start", ({ request }) => {
      const url = new URL(request.url);
      if (url.pathname.endsWith("/units")) urls.push(url);
    });
    return urls;
  }

  it("requests the placement order and says so when no list is chosen", async () => {
    const urls = unitRequests();
    const scan = seed();
    await renderApp(`/scans/${scan.id}`);
    expect(
      await main().findByText(
        /Thứ tự mặc định: danh sách rà chính trước, rồi danh sách tham khảo/,
      ),
    ).toBeInTheDocument();
    expect(urls.at(-1)?.searchParams.get("order")).toBe("placement");
    expect(urls.at(-1)?.searchParams.get("review_list")).toBeNull();
  });

  it("sends no placement order and no caption once a list is chosen", async () => {
    const urls = unitRequests();
    const scan = seed();
    const { user } = await renderApp(`/scans/${scan.id}`);
    const lists = within(await main().findByLabelText("Danh sách"));
    await user.click(
      lists.getByRole("button", { name: "Danh sách rà chính: 1" }),
    );
    await main().findByRole("table", { name: "Đơn vị" });
    expect(urls.at(-1)?.searchParams.get("review_list")).toBe("review");
    expect(urls.at(-1)?.searchParams.get("order")).toBeNull();
    expect(
      main().queryByText(/Thứ tự mặc định: danh sách rà chính trước/),
    ).not.toBeInTheDocument();
  });
});
