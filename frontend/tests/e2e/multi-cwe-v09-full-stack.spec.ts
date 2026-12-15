import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { expect, test } from "@playwright/test";
import {
  demoStackRefusal,
  refuseResearchData,
} from "@test/e2e/support/stack-guard";

/**
 * multi-cwe-v0.9 (multi-cwe-v0.8 with filter rule G6 for CWE-22 on JavaScript/TypeScript) against the
 * COMPLETE stack (Nginx, API, worker with the real scanners, PostgreSQL, object store). Skipped unless
 * FULL_STACK_URL names the frontend:
 *
 *   FULL_STACK_URL=http://127.0.0.1:55173 FULL_STACK_OUTPUT=../artifacts/cwe22js-eval/rule/ui-v09 \
 *     npx playwright test multi-cwe-v09-full-stack
 *
 * The test picks multi-cwe-v0.9 (the measured deep-review profile; the form's default is the standard
 * mode, multi-cwe-v0.21 since 2026-11-25, and the deep mode is multi-cwe-v0.22) and scans a development repository of the G6 study (the
 * `multer` topic source, development split; never measured data): its JavaScript CWE-22 alerts on
 * multer's stored upload path are filtered by G6, and one alert from the request body is kept. The scan
 * page, the before/after report and the downloaded SARIF must show that, with every original alert
 * still in the export. Nothing of the scanned source is executed.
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
const SOURCE = {
  owner: "alibia-phanuel",
  repo: "Integrate-Whatsapp-API-with-Node.js",
  commit: "34ceb297be8b43615decc7c55747135c05d860b8",
};
const PROFILE_LABEL =
  "Rà sâu, bản đã đo · CWE-78 + CWE-22 + CWE-89 + CWE-79 + CWE-918 · Bandit tự viết SARIF; lọc CWE-22 JavaScript/TypeScript theo bằng chứng (G6)";
const RULE = "G6_JS_SERVER_CHOSEN_PATH";

type Scan = {
  status: string;
  profile: string;
  families: {
    family: string;
    cwe: string | null;
    runs: {
      language: string;
      status: string;
      profile_id: string | null;
      units: number;
      review: number;
      filtered: number;
    }[];
  }[];
};
type Sarif = {
  runs: {
    properties: { language: string };
    results: {
      ruleId: string;
      suppressions?: unknown[];
      properties: {
        securityTriage: {
          analysisFamily: string;
          disposition: string;
          filterRule: string | null;
        };
      };
    }[];
  }[];
};

function save(name: string, content: string) {
  if (!output) return;
  mkdirSync(output, { recursive: true });
  writeFileSync(join(output, name), content, "utf-8");
}

test.describe("multi-cwe-v0.9: rule G6 on the complete stack", () => {
  test.skip(!stack, "Set FULL_STACK_URL to a running stack to run this test");
  test.setTimeout(45 * 60_000);

  test("creates a multi-cwe-v0.9 scan from the form, filters the proven upload paths and exports every alert", async ({
    page,
  }) => {
    const api = `${stack}/api/v1`;
    const created = await page.request.post(`${api}/projects`, {
      data: { name: `Đa CWE v0.9 E2E ${new Date().toISOString()}` },
    });
    expect(created.status()).toBe(201);
    const project = (await created.json()) as { id: string };
    await page.goto(`${stack}/projects/${project.id}`);
    const main = page.getByRole("main");
    await main.getByRole("button", { name: "Tạo scan" }).click();
    const dialog = page.getByRole("dialog", { name: "Tạo scan mới" });
    // The form's default is the standard mode (multi-cwe-v0.21); the measured deep profile is picked.
    // Research and experimental profiles are listed only after this tick.
    await dialog
      .getByRole("checkbox", { name: "Hiện cấu hình nghiên cứu và thử nghiệm" })
      .check();
    await dialog.getByRole("combobox", { name: "Profile" }).click();
    await page.getByRole("option", { name: PROFILE_LABEL }).click();
    await expect(dialog.getByRole("combobox", { name: "Profile" })).toHaveText(
      PROFILE_LABEL,
    );
    await expect(dialog.getByText(/cảnh báo gốc vẫn được giữ/)).toBeVisible();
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
    ).json()) as Scan;
    save("scan.json", JSON.stringify(scan, null, 2));
    expect(scan.profile).toBe("multi-cwe-v0.9");
    const cwe22 = scan.families.filter((family) => family.cwe === "CWE-22");
    expect(cwe22.map((family) => family.family)).toEqual(["path-traversal"]);
    const javascript = cwe22[0].runs.find((r) => r.language === "javascript")!;
    expect(javascript.profile_id).toBe("path-traversal-js-v0.3");
    expect(javascript.status).toBe("completed");
    expect([javascript.units, javascript.filtered, javascript.review]).toEqual([
      3, 2, 1,
    ]);

    const report = main.getByRole("region", { name: "Báo cáo trước–sau" });
    await expect(report).toContainText("Đã lọc");
    const [download] = await Promise.all([
      page.waitForEvent("download"),
      report.getByRole("link", { name: "Tải SARIF hợp nhất" }).click(),
    ]);
    expect(download.suggestedFilename()).toBe(`scan-${scanId}.sarif`);
    if (output) await download.saveAs(join(output, "report.sarif"));
    const sarif = (await (
      await page.request.get(`${api}/scans/${scanId}/report.sarif`)
    ).json()) as Sarif;
    const cwe22Results = sarif.runs
      .filter((run) => run.properties.language === "javascript")
      .flatMap((run) => run.results)
      .filter(
        (r) => r.properties.securityTriage.analysisFamily === "path-traversal",
      );
    // Every original alert is in the export; the filtered ones carry the rule and a suppression.
    expect(cwe22Results).toHaveLength(3);
    const filtered = cwe22Results.filter(
      (r) => r.properties.securityTriage.disposition === "filtered",
    );
    expect(filtered).toHaveLength(2);
    for (const result of filtered) {
      expect(result.properties.securityTriage.filterRule).toBe(RULE);
      expect(result.suppressions).toBeDefined();
    }
    const kept = cwe22Results.filter(
      (r) => r.properties.securityTriage.disposition === "review",
    );
    expect(kept).toHaveLength(1);
    expect(kept[0].suppressions).toBeUndefined();
    if (output)
      await page.screenshot({ path: join(output, "scan.png"), fullPage: true });
    save(
      "summary.json",
      JSON.stringify(
        { scanId, javascript, results: cwe22Results.length },
        null,
        2,
      ),
    );
  });
});
