import { describe, expect, it } from "vitest";
import { db, makeScan, makeUnit } from "@/testing/mocks/db";
import {
  mainContent as main,
  renderApp,
  screen,
  waitFor,
  within,
} from "@test/support/test-utils";

const REASON =
  "Đã gạn khỏi danh sách rà chính: truy vấn có bằng chứng an toàn không còn báo luồng nào.";

function seed() {
  const scan = makeScan({
    unit_counts: { P1: 1, P2: 0, U: 0, P3: 1, P4: 0 },
    disposition_counts: { review: 1, filtered: 1 },
  });
  const kept = makeUnit({ path: "kept.py", priority: "P3", tools: ["bandit"] });
  const filtered = makeUnit({
    path: "gone.py",
    tools: ["semgrep", "codeql"],
    disposition: "filtered",
    filter_rule: "G1_CODEQL_SAFETY_EVIDENCE",
    adjudication: {
      status: "filtered",
      rule: "G1_CODEQL_SAFETY_EVIDENCE",
      reason: REASON,
      kept_because: [],
      evidence: [
        { tool: "codeql-safety-evidence", refuted_raw_ids: ["codeql:0:0"] },
      ],
    },
    candidate: {
      key: "call-1",
      basis: "same_call_site",
      unit_ids: ["unit-a", "unit-b"],
      tools: ["codeql", "semgrep"],
      priority: "P1",
    },
  });
  db.scans = [scan];
  db.units[scan.id] = [kept, filtered];
  return { scan };
}

describe("Adjudication on the scan page", () => {
  it("lists filtered units separately and reopens the original alert with its reason", async () => {
    const { scan } = seed();
    const { user, router } = await renderApp(`/scans/${scan.id}`);
    await main().findByRole("button", { name: "Xem đơn vị kept.py:12" });
    // Both units are listed until a list is chosen: nothing is hidden by default.
    expect(
      main().getByRole("button", { name: "Xem đơn vị gone.py:12" }),
    ).toBeInTheDocument();

    await user.click(main().getByRole("button", { name: "Đã lọc: 1" }));
    await waitFor(() =>
      expect(router.state.location.search.list).toBe("filtered"),
    );
    const table = within(await main().findByRole("table", { name: "Đơn vị" }));
    await waitFor(() =>
      expect(
        table.queryByRole("button", { name: "Xem đơn vị kept.py:12" }),
      ).not.toBeInTheDocument(),
    );
    expect(
      table.getByText("Đã lọc: Bằng chứng an toàn của CodeQL loại hết luồng"),
    ).toBeInTheDocument();

    await user.click(
      table.getByRole("button", { name: "Xem đơn vị gone.py:12" }),
    );
    const sheet = within(await screen.findByRole("dialog"));
    expect(
      await sheet.findByText(
        "Đã lọc khỏi danh sách rà chính. Cảnh báo gốc vẫn được giữ ở bên dưới.",
      ),
    ).toBeInTheDocument();
    expect(sheet.getByText(REASON)).toBeInTheDocument();
    expect(
      sheet.getByText(/Cùng một lời gọi với 1 đơn vị khác/),
    ).toBeInTheDocument();
    expect(sheet.getByText(/refuted_raw_ids/)).toBeInTheDocument();
    // The original alert of the filtered unit is still there to read.
    expect(sheet.getByText("User input reaches a command")).toBeInTheDocument();
  });

  it("shows the main list with why a unit was kept", async () => {
    const { scan } = seed();
    const { user } = await renderApp(`/scans/${scan.id}?list=review`);
    const table = within(await main().findByRole("table", { name: "Đơn vị" }));
    await table.findByRole("button", { name: "Xem đơn vị kept.py:12" });
    expect(
      table.queryByRole("button", { name: "Xem đơn vị gone.py:12" }),
    ).not.toBeInTheDocument();
    expect(
      main().getByRole("button", { name: "Danh sách rà chính: 1" }),
    ).toHaveAttribute("aria-pressed", "true");
    await user.click(
      table.getByRole("button", { name: "Xem đơn vị kept.py:12" }),
    );
    const sheet = within(await screen.findByRole("dialog"));
    expect(
      await sheet.findByText("Nằm trong danh sách rà chính."),
    ).toBeInTheDocument();
  });

  it("counts evidence results and unranked alerts apart from the alerts", async () => {
    const { scan } = seed();
    db.results[scan.id] = { evidence_results: 4, unranked_alerts: 3 };
    await renderApp(`/scans/${scan.id}`);
    const report = within(
      await main().findByRole("region", { name: "Báo cáo trước–sau" }),
    );
    const stages = within(
      await report.findByRole("table", { name: "Các bước của quy trình" }),
    );
    // Two units and one more alert, plus the three alerts no unit holds.
    expect(
      within(
        stages.getByRole("row", { name: /Cảnh báo của các công cụ phát hiện/ }),
      ).getByText("6"),
    ).toBeInTheDocument();
    expect(
      within(
        stages.getByRole("row", { name: /Kết quả của truy vấn bằng chứng/ }),
      ).getByText("4"),
    ).toBeInTheDocument();
    expect(
      within(
        stages.getByRole("row", { name: /Cảnh báo chưa xếp hạng/ }),
      ).getByText("3"),
    ).toBeInTheDocument();
  });

  it("leaves the exception rows out when there is nothing to report", async () => {
    const { scan } = seed();
    await renderApp(`/scans/${scan.id}`);
    const report = within(
      await main().findByRole("region", { name: "Báo cáo trước–sau" }),
    );
    const stages = within(
      await report.findByRole("table", { name: "Các bước của quy trình" }),
    );
    expect(
      stages.getByRole("row", { name: /Cảnh báo của các công cụ phát hiện/ }),
    ).toBeInTheDocument();
    expect(
      stages.queryByRole("row", { name: /Kết quả của truy vấn bằng chứng/ }),
    ).not.toBeInTheDocument();
    expect(
      stages.queryByRole("row", { name: /Cảnh báo chưa xếp hạng/ }),
    ).not.toBeInTheDocument();
  });

  it("renders the before/after report with export links", async () => {
    const { scan } = seed();
    await renderApp(`/scans/${scan.id}`);
    const report = within(
      await main().findByRole("region", { name: "Báo cáo trước–sau" }),
    );
    const stages = within(
      await report.findByRole("table", { name: "Các bước của quy trình" }),
    );
    expect(
      within(
        stages.getByRole("row", { name: /Danh sách rà chính sau khi lọc/ }),
      ).getByText("1"),
    ).toBeInTheDocument();
    expect(
      within(
        stages.getByRole("row", { name: /Đã lọc vì thỏa điều kiện lọc/ }),
      ).getByText("1"),
    ).toBeInTheDocument();
    const sources = within(
      report.getByRole("table", { name: "Đóng góp của từng công cụ" }),
    );
    // Bandit alone reported kept.py: a candidate no other tool contributed.
    expect(
      within(sources.getByRole("row", { name: /bandit/ })).getAllByText("1"),
    ).toHaveLength(2);
    expect(
      report.getByText("Bằng chứng an toàn của CodeQL loại hết luồng"),
    ).toBeInTheDocument();
    expect(report.getByText("12.3")).toBeInTheDocument();

    const json = report.getByRole("link", { name: "Tải báo cáo JSON" });
    expect(json).toHaveAttribute("download", `scan-report-${scan.id}.json`);
    expect(decodeURIComponent(json.getAttribute("href") ?? "")).toContain(
      '"filtered": 1',
    );
    expect(
      report.getByRole("link", { name: "Tải SARIF hợp nhất" }),
    ).toHaveAttribute("href", `/api/v1/scans/${scan.id}/report.sarif`);
  });

  it("shows the cross-check of rule G7 for a gate kept with a witness", async () => {
    const scan = makeScan({
      unit_counts: { P1: 0, P2: 0, U: 1, P3: 0, P4: 0 },
      disposition_counts: { review: 1, filtered: 0 },
    });
    const gate = makeUnit({
      path: "src/validator/validator.ts",
      priority: "U",
      analysis_family: "parser-differential",
      kept_because: ["interpreters_disagree"],
      adjudication: {
        status: "kept",
        rule: null,
        reason: "Hai bước diễn giải cùng giá trị Content-Type khác nhau.",
        kept_because: ["interpreters_disagree"],
        evidence: [],
        examined: {
          crosscheck: {
            outcome: "inconsistent",
            classes: ["A1"],
            witnesses: [
              {
                reader: "src/utils/body.ts:111",
                media: "multipart/form-data",
                class: "A1",
                value: "multipart/form-data; boundary=x; charset=utf-8",
              },
            ],
          },
        },
      },
    });
    db.scans = [scan];
    db.units[scan.id] = [gate];
    const { user } = await renderApp(`/scans/${scan.id}`);
    const table = within(await main().findByRole("table", { name: "Đơn vị" }));
    await user.click(
      await table.findByRole("button", {
        name: "Xem đơn vị src/validator/validator.ts:12",
      }),
    );
    const sheet = within(await screen.findByRole("dialog"));
    expect(
      await sheet.findByText(
        "Bước kiểm tra bỏ qua một giá trị Content-Type mà bộ đọc body vẫn nhận",
      ),
    ).toBeInTheDocument();
    expect(sheet.getByText("Bằng chứng đối chiếu")).toBeInTheDocument();
    expect(sheet.getByText(/src\/utils\/body\.ts:111/)).toBeInTheDocument();
    // A kept unit has no filter evidence.
    expect(sheet.queryByText("Bằng chứng lọc")).not.toBeInTheDocument();
  });

  it("lists each reason of a per-reason decision with its status", async () => {
    const scan = makeScan({
      unit_counts: { P1: 0, P2: 0, U: 1, P3: 0, P4: 0 },
      disposition_counts: { review: 1, filtered: 0 },
    });
    const call = makeUnit({
      path: "pkg/tools.py",
      priority: "U",
      tools: ["bandit", "semgrep"],
      kept_because: ["constant_proof_contradicted_by_flow_claim"],
      adjudication: {
        status: "kept",
        rule: null,
        version: "adjudicate-v0.7-per-reason",
        reason: "Hai kết quả mâu thuẫn nên giữ lại.",
        kept_because: ["constant_proof_contradicted_by_flow_claim"],
        evidence: [],
        reasons: [
          {
            raw_id: "bandit:0:0",
            tool: "bandit",
            rule_id: "B603",
            claim_family: "audit",
            status: "refuted",
            refuted_by: "G8_CONSTANT_ARGV",
            kept_because: null,
          },
          {
            raw_id: "semgrep:0:0",
            tool: "semgrep",
            rule_id: "dangerous-subprocess-use",
            claim_family: "flow",
            status: "contradicted",
            refuted_by: null,
            kept_because: "constant_proof_contradicted_by_flow_claim",
          },
        ],
      },
    });
    db.scans = [scan];
    db.units[scan.id] = [call];
    const { user } = await renderApp(`/scans/${scan.id}`);
    const table = within(await main().findByRole("table", { name: "Đơn vị" }));
    await user.click(
      await table.findByRole("button", { name: "Xem đơn vị pkg/tools.py:12" }),
    );
    const sheet = within(await screen.findByRole("dialog"));
    const ledger = within(
      await sheet.findByRole("table", { name: "Lý do báo và trạng thái" }),
    );
    const rows = ledger.getAllByRole("row").slice(1);
    expect(rows).toHaveLength(2);
    expect(within(rows[0]).getByText("Đã bác bỏ")).toBeInTheDocument();
    expect(
      within(rows[0]).getByText(
        "Danh sách đối số của lời gọi Python là hằng (hệ thống và Semgrep cùng xác nhận từng phần tử)",
      ),
    ).toBeInTheDocument();
    expect(
      within(rows[1]).getByText("Mâu thuẫn với bằng chứng khác"),
    ).toBeInTheDocument();
    expect(within(rows[1]).getByText("Luồng dữ liệu")).toBeInTheDocument();
  });

  it("lists the flows of a CWE-22 alert, each with its own status", async () => {
    const scan = makeScan({
      unit_counts: { P1: 1, P2: 0, U: 0, P3: 0, P4: 0 },
      disposition_counts: { review: 1, filtered: 0 },
    });
    const sink = makeUnit({
      path: "app/files.py",
      priority: "P1",
      analysis_family: "path-traversal",
      kept_because: ["evidence_query_still_reports_flow"],
      adjudication: {
        status: "kept",
        rule: null,
        version: "safety-evidence-ledger-v1",
        reason:
          "Truy vấn có bằng chứng an toàn vẫn báo 1 luồng trên 2 luồng tới vị trí này.",
        kept_because: ["evidence_query_still_reports_flow"],
        evidence: [],
        reasons: [
          {
            raw_id: "codeql:0:0",
            tool: "codeql",
            rule_id: "st/cwe-22/none",
            claim_family: "flow",
            status: "open",
            refuted_by: null,
            kept_because: "evidence_query_still_reports_flow",
            flows: [
              {
                source: { path: "app/views.py", startLine: 10 },
                status: "open",
              },
              {
                source: { path: "app/views.py", startLine: 20 },
                status: "refuted",
              },
            ],
          },
        ],
      },
    });
    db.scans = [scan];
    db.units[scan.id] = [sink];
    const { user } = await renderApp(`/scans/${scan.id}`);
    const table = within(await main().findByRole("table", { name: "Đơn vị" }));
    await user.click(
      await table.findByRole("button", { name: "Xem đơn vị app/files.py:12" }),
    );
    const sheet = within(await screen.findByRole("dialog"));
    const ledger = within(
      await sheet.findByRole("table", { name: "Lý do báo và trạng thái" }),
    );
    expect(ledger.getByText("Luồng (nguồn)")).toBeInTheDocument();
    expect(ledger.getByText("app/views.py:10 · Còn mở")).toBeInTheDocument();
    expect(ledger.getByText("app/views.py:20 · Đã bác bỏ")).toBeInTheDocument();
  });

  it("traces a kept CWE-22 alert from its ledger row to its result in the scan's SARIF", async () => {
    const scan = makeScan({
      unit_counts: { P1: 1, P2: 0, U: 0, P3: 0, P4: 0 },
      disposition_counts: { review: 1, filtered: 0 },
    });
    const base = makeUnit();
    const sink = makeUnit({
      path: "app/files.py",
      priority: "P1",
      analysis_family: "path-traversal",
      findings: [
        {
          ...base.findings[0]!,
          language: "python",
          raw_id: "codeql:0:0",
          rule_id: "st/cwe-22/none",
          file_path: "app/files.py",
          cwe_ids: ["CWE-22"],
          sarif_run_index: 0,
          sarif_result_index: 0,
        },
      ],
      adjudication: {
        status: "kept",
        rule: null,
        version: "safety-evidence-ledger-v1",
        reason: "Truy vấn có bằng chứng an toàn vẫn báo luồng tới vị trí này.",
        kept_because: ["evidence_query_still_reports_flow"],
        evidence: [],
        reasons: [
          {
            raw_id: "codeql:0:0",
            tool: "codeql",
            rule_id: "st/cwe-22/none",
            claim_family: "flow",
            status: "open",
            refuted_by: null,
            kept_because: "evidence_query_still_reports_flow",
            flows: [
              {
                source: { path: "app/views.py", startLine: 10 },
                status: "open",
              },
            ],
          },
        ],
      },
    });
    db.scans = [scan];
    db.units[scan.id] = [sink];
    db.sarif[scan.id] = {
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: { driver: { name: "codeql" } },
          results: [
            {
              ruleId: "st/cwe-22/none",
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: "app/files.py" },
                    region: { startLine: 12 },
                  },
                },
              ],
              properties: {
                securityTriage: {
                  unitKey: sink.unit_key,
                  reason: { status: "open", claimFamily: "flow" },
                },
              },
            },
          ],
        },
      ],
    };
    const { user } = await renderApp(`/scans/${scan.id}`);
    const table = within(await main().findByRole("table", { name: "Đơn vị" }));
    await user.click(
      await table.findByRole("button", { name: "Xem đơn vị app/files.py:12" }),
    );
    const detail = within(await screen.findByRole("dialog"));
    const ledger = within(
      await detail.findByRole("table", { name: "Lý do báo và trạng thái" }),
    );
    expect(ledger.getByText("codeql:0:0")).toBeInTheDocument();
    await user.click(
      detail.getByRole("button", { name: "Mở kết quả SARIF của codeql:0:0" }),
    );
    const sheet = within(
      await screen.findByRole("dialog", { name: "Kết quả SARIF gốc" }),
    );
    expect(sheet.getByText("st/cwe-22/none")).toBeInTheDocument();
    expect(sheet.getByText("app/files.py:12")).toBeInTheDocument();
    expect(sheet.getByText(sink.unit_key)).toBeInTheDocument();
    expect(sheet.getByLabelText("Kết quả SARIF")).toHaveTextContent(
      '"status": "open"',
    );
  });

  it("shows what rule G6 verified for a kept JavaScript alert whose call is not covered", async () => {
    const scan = makeScan({
      unit_counts: { P1: 0, P2: 0, U: 1, P3: 0, P4: 0 },
      disposition_counts: { review: 1, filtered: 0 },
    });
    const sink = makeUnit({
      path: "routes/upload.js",
      priority: "U",
      analysis_family: "path-traversal",
      kept_because: ["another_alert_in_the_call_not_refuted"],
      adjudication: {
        status: "kept",
        rule: null,
        version: "path-evidence-ledger-v1",
        reason: "Lời gọi còn cảnh báo khác chưa bị bác bỏ.",
        kept_because: ["another_alert_in_the_call_not_refuted"],
        evidence: [],
        reasons: [
          {
            raw_id: "codeql-path-traversal:0:1",
            tool: "codeql",
            rule_id: "js/path-injection",
            claim_family: "flow",
            status: "open",
            refuted_by: null,
            kept_because: "another_alert_in_the_call_not_refuted",
            flows: [],
            g6: {
              conditions: {
                detection_complete: true,
                whole_value_server_chosen: true,
                every_alert_in_call_refuted: false,
              },
              scope: {
                call: { path: "routes/upload.js", startLine: 40 },
                others_in_call: [{ startLine: 40, refuted: false }],
              },
              control_raw_id: "codeql-evidence-path-traversal:0:1",
              evidence_raw_id: "codeql-evidence-path-traversal:1:0",
              assumptions: [{ id: "A-OPERATOR", status: "declared" }],
            },
          },
        ],
      },
    });
    db.scans = [scan];
    db.units[scan.id] = [sink];
    const { user } = await renderApp(`/scans/${scan.id}`);
    const table = within(await main().findByRole("table", { name: "Đơn vị" }));
    await user.click(
      await table.findByRole("button", {
        name: "Xem đơn vị routes/upload.js:12",
      }),
    );
    const sheet = within(await screen.findByRole("dialog"));
    const ledger = within(
      await sheet.findByRole("table", { name: "Lý do báo và trạng thái" }),
    );
    expect(ledger.getByText("Bằng chứng G6")).toBeInTheDocument();
    const conditions = within(
      ledger.getByRole("list", { name: "Điều kiện G6" }),
    );
    expect(
      conditions.getByText("✓ Lượt phát hiện hoàn tất"),
    ).toBeInTheDocument();
    expect(
      conditions.getByText("✗ Mọi cảnh báo trong lời gọi đã bị bác bỏ"),
    ).toBeInTheDocument();
    expect(
      ledger.getByText(
        /Lời gọi: routes\/upload.js:40 · 1\/1 cảnh báo khác chưa bị bác bỏ/,
      ),
    ).toBeInTheDocument();
    expect(
      ledger.getByText(
        "Lời gọi còn cảnh báo khác chưa bị bác bỏ: bằng chứng chỉ bao phủ một phần",
      ),
    ).toBeInTheDocument();
    expect(
      ledger.getByText(/A-OPERATOR \(giả định của quy tắc/),
    ).toBeInTheDocument();
  });
});
