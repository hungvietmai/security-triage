import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { expect, test } from "@playwright/test";
import {
  demoStackRefusal,
  refuseResearchData,
} from "@test/e2e/support/stack-guard";

/**
 * The six-family profile (multi-cwe-v0.7: CWE-78, CWE-22 for Python, CWE-89, CWE-79, CWE-918 and
 * CWE-22 for JavaScript/TypeScript) against the COMPLETE stack (Nginx, API, worker with the real
 * scanners, PostgreSQL, object store). Like the other full-stack tests it needs a running stack and
 * network access for the worker, and is skipped unless FULL_STACK_URL names the frontend:
 *
 *   FULL_STACK_URL=http://127.0.0.1:55173 FULL_STACK_OUTPUT=../artifacts/cwe22js-eval/ui-v07 \
 *     npx playwright test multi-cwe-v07-full-stack
 *
 * The source is development data of the CWE-22 study (GHSA development split, pre-patch commit),
 * never held-out data. The test goes from choosing the profile in the form to downloading the SARIF
 * export. Nothing of the scanned source is executed.
 */
const stack = process.env.FULL_STACK_URL;
// It writes projects and scans: never on the demo stack (tests/e2e/support/stack-guard.ts).
const refusal = demoStackRefusal(stack);
test.skip(refusal !== null, refusal ?? "");
// Nor on a stack that holds research data, e.g. a copy of the demo (FULL_STACK_ALLOW_RESEARCH_DATA).
test.beforeAll(async ({ playwright }) => {
  await refuseResearchData(playwright, stack);
});
const output = process.env.FULL_STACK_OUTPUT;
// visionmedia/send at the parent of its fix commit 9c6ca9b2c0b8: the file-serving library whose
// path handling the two CWE-22 queries report (development split of the GHSA inventory).
const SOURCE = {
  owner: "visionmedia",
  repo: "send",
  commit: "463d1c92267d0b84e5df27f2aecad62859d5a57b",
};
const PROFILE_LABEL =
  "CWE-78 + CWE-22 + CWE-89 + CWE-79 + CWE-918 · Thực nghiệm đã khóa: CWE-22 của JavaScript/TypeScript là nhóm riêng";
const PT_PASS = "codeql-path-traversal-js";
const PT_RULES = ["js/path-injection", "js/zipslip"];
const FAMILY_LABEL = "CWE-22 · Path traversal (JavaScript/TypeScript)";

type UnitDetail = {
  id: string;
  analysis_family: string | null;
  path: string | null;
  start_line: number | null;
  tools: string[];
  disposition: string;
  evidence_state: string;
  findings: { tool_pass: string | null; rule_id: string }[];
};

function save(name: string, content: string) {
  if (!output) return;
  mkdirSync(output, { recursive: true });
  writeFileSync(join(output, name), content, "utf-8");
}

test.describe("six-family scan with CWE-22 for JavaScript on the complete stack", () => {
  test.skip(!stack, "Set FULL_STACK_URL to a running stack to run this test");
  test.setTimeout(45 * 60_000);

  test("creates a multi-cwe-v0.7 scan from the UI, keeps every CWE-22 alert in its own family and exports it", async ({
    page,
  }) => {
    const api = `${stack}/api/v1`;
    const created = await page.request.post(`${api}/projects`, {
      data: { name: `Đa CWE v0.7 E2E ${new Date().toISOString()}` },
    });
    expect(created.status()).toBe(201);
    const project = (await created.json()) as { id: string };

    await page.goto(`${stack}/projects/${project.id}`);
    const main = page.getByRole("main");
    await main.getByRole("button", { name: "Tạo scan" }).click();
    const dialog = page.getByRole("dialog", { name: "Tạo scan mới" });
    // Research and experimental profiles are listed only after this tick.
    await dialog
      .getByRole("checkbox", { name: "Hiện cấu hình nghiên cứu và thử nghiệm" })
      .check();
    await dialog.getByRole("combobox", { name: "Profile" }).click();
    await page.getByRole("option", { name: PROFILE_LABEL }).click();
    await expect(
      dialog.getByText(
        /hai truy vấn chuẩn của CodeQL \(js\/path-injection, js\/zipslip\)/,
      ),
    ).toBeVisible();
    await dialog.getByRole("combobox", { name: "Nguồn" }).click();
    await page.getByRole("option", { name: "GitHub" }).click();
    await dialog.getByLabel("Owner GitHub").fill(SOURCE.owner);
    await dialog.getByLabel("Repo GitHub").fill(SOURCE.repo);
    await dialog.getByLabel("Commit").fill(SOURCE.commit);
    await dialog.getByRole("button", { name: "Tạo scan", exact: true }).click();
    await expect(page).toHaveURL(/\/scans\/[0-9a-f-]{36}/);
    const scanId = new URL(page.url()).pathname.split("/").pop()!;

    const families = main.getByRole("table", {
      name: "Nhóm phân tích của lượt quét",
    });
    await expect(families).toBeVisible({ timeout: 40 * 60_000 });
    const scan = (await (
      await page.request.get(`${api}/scans/${scanId}`)
    ).json()) as {
      status: string;
      profile: string;
      tool_runs: { tool: string; language: string; status: string }[];
      families: {
        family: string;
        profile_id: string;
        units: number;
        review: number;
        filtered: number;
        runs: { language: string; status: string }[];
      }[];
    };
    save("scan.json", JSON.stringify(scan, null, 2));
    expect(scan.profile).toBe("multi-cwe-v0.7");
    expect(scan.status).toBe("completed");
    const ours = scan.families.find(
      (family) => family.family === "path-traversal-js",
    )!;
    expect(ours.profile_id).toBe("path-traversal-js-v0.1");
    // JavaScript/TypeScript only, one pass on that language's database.
    expect(ours.runs.map((run) => [run.language, run.status])).toEqual([
      ["javascript", "completed"],
    ]);
    expect(ours.units).toBeGreaterThan(0);
    expect(ours.review).toBe(ours.units);
    expect(ours.filtered).toBe(0);
    expect(
      scan.tool_runs
        .filter((run) => run.tool === PT_PASS)
        .map((run) => [run.language, run.status]),
    ).toEqual([["javascript", "completed"]]);

    const row = families.getByRole("row", {
      name: new RegExp(FAMILY_LABEL.replace(/[()]/g, "\\$&")),
    });
    await expect(row).toContainText("path-traversal-js-v0.1");
    await expect(row).toContainText("javascript: completed");

    await main
      .getByRole("button", {
        name: new RegExp(
          `^${FAMILY_LABEL.replace(/[()]/g, "\\$&")}: ${ours.units}$`,
        ),
      })
      .click();
    await expect(page).toHaveURL(/family=path-traversal-js/);
    const units = main.getByRole("table", { name: "Đơn vị", exact: true });
    const rows = units.getByRole("row").filter({ hasText: "CWE-22" });
    await expect(rows).toHaveCount(ours.units);
    for (const text of await rows.allInnerTexts()) {
      expect(text).toContain("Danh sách rà chính");
      expect(text).toContain("Chưa đủ bằng chứng");
    }

    const details: UnitDetail[] = [];
    for (let offset = 0; ; offset += 100) {
      const page_ = (await (
        await page.request.get(
          `${api}/scans/${scanId}/units?limit=100&offset=${offset}`,
        )
      ).json()) as { items: { id: string }[]; total: number };
      for (const item of page_.items) {
        details.push(
          (await (
            await page.request.get(`${api}/scans/${scanId}/units/${item.id}`)
          ).json()) as UnitDetail,
        );
      }
      if (offset + 100 >= page_.total) break;
    }
    const ourUnits = details.filter(
      (unit) => unit.analysis_family === "path-traversal-js",
    );
    save("path-traversal-js-units.json", JSON.stringify(ourUnits, null, 2));
    expect(ourUnits.length).toBe(ours.units);
    for (const unit of ourUnits) {
      expect(unit.tools).toEqual(["codeql"]);
      for (const finding of unit.findings) {
        expect(finding.tool_pass).toBe(PT_PASS);
        expect(PT_RULES).toContain(finding.rule_id);
      }
    }
    const target = ourUnits[0];
    await units
      .getByRole("button", {
        name: `Xem đơn vị ${target.path}:${target.start_line}`,
      })
      .click();
    const sheet = page.getByRole("dialog", { name: "Chi tiết đơn vị" });
    await expect(sheet.getByText(FAMILY_LABEL)).toBeVisible();
    await expect(sheet.getByText("Chưa đủ bằng chứng")).toBeVisible();
    await expect(
      sheet.getByText(PT_PASS, { exact: true }).first(),
    ).toBeVisible();
    if (output) await page.screenshot({ path: join(output, "unit.png") });
    await sheet.getByRole("button", { name: "Đóng chi tiết" }).click();

    await page.goto(`${stack}/scans/${scanId}`);
    const report = main.getByRole("region", { name: "Báo cáo trước–sau" });
    const jsonHref = await report
      .getByRole("link", { name: "Tải báo cáo JSON" })
      .getAttribute("href");
    const exported = JSON.parse(
      decodeURIComponent(jsonHref!.replace(/^data:[^,]*,/, "")),
    ) as {
      profile: string;
      stages: Record<string, number>;
      raw_alerts: Record<string, number>;
      families: {
        family: string;
        raw_alerts: number;
        detection_alerts: number;
        units: number;
        main_list: number;
        filtered: number;
      }[];
      composition: { members: { profile_id: string }[] };
    };
    save("report.json", JSON.stringify(exported, null, 2));
    expect(exported.profile).toBe("multi-cwe-v0.7");
    expect(exported.composition.members.map((m) => m.profile_id)).toEqual([
      "command-injection-v0.3",
      "path-traversal-v0.2",
      "sql-injection-v0.3",
      "cross-site-scripting-v0.1",
      "ssrf-v0.1",
      "path-traversal-js-v0.1",
    ]);
    const ourReport = exported.families.find(
      (family) => family.family === "path-traversal-js",
    )!;
    expect(ourReport.raw_alerts).toBe(exported.raw_alerts[PT_PASS] ?? 0);
    expect(ourReport.detection_alerts).toBe(ourReport.raw_alerts);
    expect(ourReport.units).toBe(ourUnits.length);
    expect(ourReport.main_list).toBe(ourReport.units);
    expect(ourReport.filtered).toBe(0);
    expect(
      exported.families.reduce((sum, family) => sum + family.raw_alerts, 0),
    ).toBe(exported.stages.raw_alerts);

    const [download] = await Promise.all([
      page.waitForEvent("download"),
      report.getByRole("link", { name: "Tải SARIF hợp nhất" }).click(),
    ]);
    expect(download.suggestedFilename()).toBe(`scan-${scanId}.sarif`);
    if (output) await download.saveAs(join(output, "report.sarif"));
    const sarif = (await (
      await page.request.get(`${api}/scans/${scanId}/report.sarif`)
    ).json()) as {
      runs: {
        tool: { driver: { name: string } };
        results: {
          ruleId: string;
          suppressions?: unknown[];
          properties: {
            securityTriage: {
              analysisFamily: string;
              cwe: string;
              disposition: string;
              ranked: boolean;
              mappedCwes: string[];
            };
          };
        }[];
      }[];
    };
    const results = sarif.runs.flatMap((run) => run.results);
    expect(results.length).toBe(exported.stages.raw_alerts);
    const ourResults = sarif.runs
      .filter((run) => run.tool.driver.name === PT_PASS)
      .flatMap((run) => run.results);
    expect(ourResults.length).toBe(ourReport.raw_alerts);
    for (const result of ourResults) {
      const triage = result.properties.securityTriage;
      expect(PT_RULES).toContain(result.ruleId);
      expect(triage.analysisFamily).toBe("path-traversal-js");
      expect(triage.cwe).toBe("CWE-22");
      expect(triage.mappedCwes).toEqual(["CWE-22"]);
      expect(triage.disposition).toBe("review");
      expect(triage.ranked).toBe(true);
      expect(result.suppressions).toBeUndefined();
    }
    save(
      "summary.json",
      JSON.stringify(
        {
          scanId,
          status: scan.status,
          families: scan.families,
          stages: exported.stages,
          ourReport,
          ourUnits: ourUnits.length,
          sarifResults: results.length,
          sarifPathTraversalJsResults: ourResults.length,
        },
        null,
        2,
      ),
    );
    if (output)
      await page.screenshot({ path: join(output, "scan.png"), fullPage: true });
  });
});
