import { describe, expect, it } from "vitest";
import type { Schemas } from "@/types/api";
import { db, makeScan } from "@/testing/mocks/db";
import {
  mainContent as main,
  renderApp,
  screen,
  within,
} from "@test/support/test-utils";

type Comparison = Schemas["ScanComparison"];
type Family = Comparison["families"][number];

const BASELINE = "40000000-0000-4000-8000-000000000001";

function alert(
  line: number,
  run: number,
  result: number,
  inBaseline: boolean,
  tool = "bandit-sql-injection",
) {
  return {
    tool: tool.split("-")[0],
    tool_pass: tool,
    rule_id: "B608",
    path: "db.py",
    start_line: line,
    start_column: 5,
    raw_id: `${tool}:0:${result}`,
    sarif_run_index: run,
    sarif_result_index: result,
    in_baseline: inBaseline,
  };
}

function family(overrides: Partial<Family> = {}): Family {
  return {
    family: "sql-injection",
    language: "python",
    scan_member: "sql-injection-v0.5",
    baseline_member: "sql-injection-v0.4",
    scan_steps: [],
    baseline_steps: [],
    complete: true,
    missing: [],
    baseline_units: 2,
    scan_units: 3,
    unchanged: 1,
    merged: [],
    new: [],
    regrouped: [],
    removed: [],
    new_alerts: 2,
    new_alerts_in_merged: 1,
    new_alerts_in_new_units: 1,
    extra_review_items: 1,
    new_out_of_scope: 0,
    new_reference: 0,
    invariant_holds: true,
    ...overrides,
  };
}

function seed() {
  const scan = makeScan({ profile: "multi-cwe-v0.13" });
  db.scans = [scan];
  db.units[scan.id] = [];
  const comparison: Comparison = {
    version: "scan-comparison-v1",
    scan_id: scan.id,
    baseline_id: BASELINE,
    scan_profile: "multi-cwe-v0.13",
    baseline_profile: "multi-cwe-v0.12",
    snapshot_sha256: "c".repeat(64),
    families: [
      family({
        new: [
          {
            unit_id: "50000000-0000-4000-8000-000000000001",
            unit_key: "new-unit",
            baseline_unit_key: null,
            path: "db.py",
            start_line: 3,
            tools: ["bandit"],
            disposition: "review",
            alerts: [alert(3, 1, 0, false)],
          },
        ],
        merged: [
          {
            unit_id: "50000000-0000-4000-8000-000000000002",
            unit_key: "merged-unit",
            baseline_unit_key: "old-unit",
            path: "db.py",
            start_line: 4,
            tools: ["bandit", "semgrep"],
            disposition: "review",
            alerts: [
              alert(4, 1, 1, false),
              alert(4, 0, 0, true, "semgrep-sql-injection"),
            ],
          },
        ],
      }),
      family({
        family: "command-injection",
        baseline_units: 618,
        scan_units: 618,
        unchanged: 618,
        new_alerts: 0,
        complete: false,
        missing: [
          {
            scan: "scan",
            step: "semgrep",
            kind: "detection",
            status: "partial",
            error: null,
            meaning:
              "the tool ran but did not analyse everything; its alerts may be incomplete",
            unanalysed_files: ["Lib/test/test_patma.py"],
          },
        ],
      }),
    ],
  };
  db.comparisons[`${scan.id}/${BASELINE}`] = comparison;
  db.sarif[scan.id] = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: { driver: { name: "semgrep-sql-injection" } },
        results: [{ ruleId: "B608" }],
      },
      {
        tool: { driver: { name: "bandit-sql-injection" } },
        results: [
          {
            ruleId: "B608",
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: "db.py" },
                  region: { startLine: 3 },
                },
              },
            ],
            properties: { securityTriage: { unitKey: "new-unit" } },
          },
          { ruleId: "B608" },
        ],
      },
    ],
  };
  return scan;
}

describe("Scan comparison", () => {
  it("opens from the scan page and lists every family with its changed items", async () => {
    const scan = seed();
    const { user, router } = await renderApp(`/scans/${scan.id}`);
    const form = await main().findByRole("form", {
      name: "So sánh với lượt quét khác",
    });
    await user.type(within(form).getByLabelText("Mã lượt quét mốc"), BASELINE);
    await user.click(within(form).getByRole("button", { name: "So sánh" }));
    expect(router.state.location.pathname).toBe(
      `/scans/${scan.id}/compare/${BASELINE}`,
    );
    const table = within(
      await main().findByRole("table", { name: "So sánh theo nhóm" }),
    );
    const sql = table.getByRole("row", { name: /CWE-89/ });
    expect(
      within(sql)
        .getAllByRole("cell")
        .map((cell) => cell.textContent),
    ).toEqual([
      "CWE-89 · SQL injection",
      "python",
      "2",
      "3",
      "1",
      "1",
      "1",
      "0",
      "0",
      "2",
      "Đủ",
    ]);
    expect(table.getByRole("row", { name: /CWE-78/ })).toHaveTextContent(
      "Thiếu ở 1 bước",
    );
    const changes = within(
      main().getByRole("region", {
        name: "Thay đổi: CWE-89 · SQL injection · python",
      }),
    );
    expect(
      changes.getByText("Mới: chỉ lượt này có, phải rà thêm (1)"),
    ).toBeInTheDocument();
    expect(
      changes.getByText("Đã gộp: mục cũ có thêm cảnh báo (1)"),
    ).toBeInTheDocument();
    expect(changes.getByText(/mục cũ old-unit/)).toBeInTheDocument();
    const missing = within(
      main().getByRole("region", {
        name: "Thay đổi: CWE-78 · Command injection · python",
      }),
    );
    expect(
      missing.getByText(/Lượt này, bước semgrep: partial \(1 tệp/),
    ).toBeInTheDocument();
  });

  it("notes the new units that are only on the reference list", async () => {
    const scan = seed();
    const comparison = db.comparisons[`${scan.id}/${BASELINE}`];
    comparison.families[0].new_reference = 1;
    await renderApp(`/scans/${scan.id}/compare/${BASELINE}`);
    const table = within(
      await main().findByRole("table", { name: "So sánh theo nhóm" }),
    );
    expect(table.getByRole("row", { name: /CWE-89/ })).toHaveTextContent(
      "1 (1 tham khảo)",
    );
  });

  it("traces an alert of a changed item to its result in the scan's SARIF", async () => {
    const scan = seed();
    const { user } = await renderApp(`/scans/${scan.id}/compare/${BASELINE}`);
    const item = within(
      await main().findByRole("article", { name: "Mục db.py:3" }),
    );
    await user.click(
      item.getByRole("button", {
        name: "Xem kết quả SARIF gốc của B608 tại db.py:3",
      }),
    );
    const sheet = within(await screen.findByRole("dialog"));
    expect(sheet.getByText("Kết quả SARIF gốc")).toBeInTheDocument();
    expect(sheet.getByText("bandit-sql-injection")).toBeInTheDocument();
    expect(sheet.getByText("db.py:3")).toBeInTheDocument();
    expect(sheet.getByText("new-unit")).toBeInTheDocument();
    expect(sheet.getByText("bandit-sql-injection:0:0")).toBeInTheDocument();
    expect(sheet.getByLabelText("Kết quả SARIF")).toHaveTextContent(
      '"unitKey": "new-unit"',
    );
  });

  it("checks the baseline ID and says why two scans cannot be compared", async () => {
    const scan = seed();
    const { user } = await renderApp(`/scans/${scan.id}`);
    const form = within(
      await main().findByRole("form", { name: "So sánh với lượt quét khác" }),
    );
    await user.type(form.getByLabelText("Mã lượt quét mốc"), "not-a-scan");
    await user.click(form.getByRole("button", { name: "So sánh" }));
    expect(
      await form.findByText("Nhập mã (UUID) của một lượt quét."),
    ).toBeInTheDocument();

    const other = "40000000-0000-4000-8000-000000000009";
    await renderApp(`/scans/${scan.id}/compare/${other}`);
    expect(
      await screen.findByText(
        /Không so sánh được: The scans read different snapshots/,
      ),
    ).toBeInTheDocument();
  });
});
