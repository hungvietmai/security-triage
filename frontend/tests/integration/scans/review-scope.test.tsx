import { describe, expect, it } from "vitest";
import { db, makeScan, makeUnit } from "@/testing/mocks/db";
import {
  mainContent as main,
  renderApp,
  screen,
  within,
} from "@test/support/test-utils";

// multi-cwe-v0.16: a CWE-89 unit in test code is out of the review list, neither reviewed nor filtered.
function seed() {
  const sql = {
    analysis_family: "sql-injection" as const,
    cwe: "CWE-89",
    priority: "U" as const,
    tools: ["bandit", "semgrep"],
    evidence_state: "insufficient" as const,
  };
  const kept = makeUnit({ ...sql, path: "db.py" });
  const outside = makeUnit({
    ...sql,
    path: "tests/test_db.py",
    disposition: "out_of_scope",
    decision_id: "S1_OUTSIDE_REVIEW_SCOPE",
  });
  const scan = makeScan({
    profile: "multi-cwe-v0.16",
    disposition_counts: { review: 1, filtered: 0, out_of_scope: 1 },
    families: [
      {
        family: "sql-injection",
        cwe: "CWE-89",
        label: "SQL injection",
        profile_id: "sql-injection-v0.7",
        profile_sha256: null,
        runs: [],
        units: 2,
        review: 1,
        filtered: 0,
        out_of_scope: 1,
        reference: 0,
        held: 0,
      },
    ],
  });
  db.scans = [scan];
  db.units[scan.id] = [kept, outside];
  return scan;
}

describe("Review scope", () => {
  it("keeps units outside the review scope in their own list, apart from the filtered one", async () => {
    const scan = seed();
    const { user } = await renderApp(`/scans/${scan.id}?list=out_of_scope`);
    const lists = within(main().getByLabelText("Danh sách"));
    expect(
      lists.getByRole("button", { name: "Ngoài phạm vi rà: 1" }),
    ).toHaveAttribute("aria-pressed", "true");
    expect(
      lists.getByRole("button", { name: "Đã lọc: 0" }),
    ).toBeInTheDocument();
    const table = within(await main().findByRole("table", { name: "Đơn vị" }));
    expect(
      table.queryByRole("button", { name: "Xem đơn vị db.py:12" }),
    ).not.toBeInTheDocument();
    expect(table.getByText("Ngoài phạm vi rà")).toBeInTheDocument();
    await user.click(
      table.getByRole("button", { name: "Xem đơn vị tests/test_db.py:12" }),
    );
    const sheet = within(await screen.findByRole("dialog"));
    expect(
      await sheet.findByText(/Ngoài phạm vi rà của nhóm \(mã kiểm thử\)/),
    ).toBeInTheDocument();
  });

  it("counts the units outside the review scope in the family table", async () => {
    const scan = seed();
    await renderApp(`/scans/${scan.id}`);
    const table = within(
      await main().findByRole("table", {
        name: "Nhóm phân tích của lượt quét",
      }),
    );
    const headers = table
      .getAllByRole("columnheader")
      .map((header) => header.textContent);
    const row = within(table.getByRole("row", { name: /CWE-89/ }));
    const cells = row.getAllByRole("cell").map((cell) => cell.textContent);
    expect(cells[headers.indexOf("Ngoài phạm vi rà")]).toBe("1");
    expect(cells[headers.indexOf("Đã lọc")]).toBe("0");
  });

  it("lists the files outside the review scope in the report", async () => {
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
        stages.getByRole("row", { name: /Ngoài phạm vi rà đã khai báo/ }),
      ).getByText("1"),
    ).toBeInTheDocument();
    const files = within(
      report.getByRole("table", { name: "Tệp ngoài phạm vi rà" }),
    );
    const row = within(files.getByRole("row", { name: /tests\/test_db\.py/ }));
    expect(row.getByText("mã kiểm thử (review-scope-v1)")).toBeInTheDocument();
    expect(row.getByText("bandit, semgrep")).toBeInTheDocument();
  });

  it("leaves the files table out when nothing is outside the scope", async () => {
    const scan = makeScan({ profile: "multi-cwe-v0.15" });
    db.scans = [scan];
    db.units[scan.id] = [makeUnit({ path: "db.py" })];
    await renderApp(`/scans/${scan.id}`);
    const report = within(
      await main().findByRole("region", { name: "Báo cáo trước–sau" }),
    );
    await report.findByRole("table", { name: "Các bước của quy trình" });
    expect(
      report.queryByRole("table", { name: "Tệp ngoài phạm vi rà" }),
    ).not.toBeInTheDocument();
  });
});
