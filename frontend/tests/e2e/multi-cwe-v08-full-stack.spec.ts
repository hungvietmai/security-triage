import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { expect, test, type Page } from "@playwright/test";
import {
  demoStackRefusal,
  refuseResearchData,
} from "@test/e2e/support/stack-guard";

/**
 * multi-cwe-v0.8 (CWE-78, CWE-22, CWE-89, CWE-79, CWE-918; CWE-22 one family with a member per
 * language) against the COMPLETE stack (Nginx, API, worker with the real scanners, PostgreSQL, object
 * store). Skipped unless FULL_STACK_URL names the frontend:
 *
 *   FULL_STACK_URL=http://127.0.0.1:55173 FULL_STACK_OUTPUT=../artifacts/cwe22js-eval/ui-v08 \
 *   FULL_STACK_MIXED_SCAN=<scan id> FULL_STACK_PARTIAL_SCAN=<scan id> \
 *     npx playwright test multi-cwe-v08-full-stack
 *
 * The first test creates a scan from the form, picking multi-cwe-v0.8 (the default is multi-cwe-v0.21), of development data
 * of the CWE-22 study (GHSA development split, pre-patch commit; never held-out data). The second opens
 * multi-cwe-v0.8 scans of the synthetic six-family development input, which has Python and
 * JavaScript, queued through the API: a clean one (FULL_STACK_MIXED_SCAN) and one whose JavaScript
 * CWE-22 run was made incomplete at the tool boundary (FULL_STACK_PARTIAL_SCAN). Nothing of the
 * scanned source is executed.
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
  owner: "visionmedia",
  repo: "send",
  commit: "463d1c92267d0b84e5df27f2aecad62859d5a57b",
};
const PROFILE_LABEL =
  "CWE-78 + CWE-22 + CWE-89 + CWE-79 + CWE-918 · Thử nghiệm: CWE-22 một nhóm cho Python và JavaScript/TypeScript";
const PASS = "codeql-path-traversal";
const FAMILY_LABEL = "CWE-22 · Path traversal";
const MEMBERS: Record<string, string> = {
  python: "path-traversal-v0.2",
  javascript: "path-traversal-js-v0.2",
};

type Scan = {
  status: string;
  profile: string;
  families: {
    family: string;
    cwe: string | null;
    profile_id: string | null;
    units: number;
    filtered: number;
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
    tool: { driver: { name: string } };
    properties: { language: string };
    results: {
      ruleId: string;
      suppressions?: unknown[];
      properties: {
        securityTriage: { analysisFamily: string; disposition: string };
      };
    }[];
  }[];
};

function save(name: string, content: string) {
  if (!output) return;
  mkdirSync(output, { recursive: true });
  writeFileSync(join(output, name), content, "utf-8");
}

/** The scan page shows CWE-22 once, with each language's member, state and counts. */
async function checkOneFamily(page: Page, scanId: string, name: string) {
  const api = `${stack}/api/v1`;
  await page.goto(`${stack}/scans/${scanId}`);
  const main = page.getByRole("main");
  const families = main.getByRole("table", {
    name: "Nhóm phân tích của lượt quét",
  });
  await expect(families).toBeVisible({ timeout: 40 * 60_000 });
  const scan = (await (
    await page.request.get(`${api}/scans/${scanId}`)
  ).json()) as Scan;
  save(`${name}-scan.json`, JSON.stringify(scan, null, 2));
  expect(scan.profile).toBe("multi-cwe-v0.8");
  const cwe22 = scan.families.filter((family) => family.cwe === "CWE-22");
  expect(cwe22.map((family) => family.family)).toEqual(["path-traversal"]);
  const ours = cwe22[0];
  for (const run of ours.runs)
    expect(run.profile_id).toBe(MEMBERS[run.language]);
  await expect(families.getByRole("row", { name: /^CWE-22/ })).toHaveCount(1);
  const row = families.getByRole("row", { name: new RegExp(FAMILY_LABEL) });
  for (const run of ours.runs)
    await expect(row).toContainText(`${run.language}: ${run.status}`);

  const report = main.getByRole("region", { name: "Báo cáo trước–sau" });
  const counts = report.getByRole("table", {
    name: "Trước–sau theo nhóm phân tích",
  });
  await expect(counts.getByRole("row", { name: /^CWE-22/ })).toHaveCount(1);
  const reportRow = counts.getByRole("row", { name: new RegExp(FAMILY_LABEL) });
  for (const run of ours.runs)
    await expect(reportRow).toContainText(
      `${run.language} (${MEMBERS[run.language]}, ${run.status})`,
    );

  const [download] = await Promise.all([
    page.waitForEvent("download"),
    report.getByRole("link", { name: "Tải SARIF hợp nhất" }).click(),
  ]);
  expect(download.suggestedFilename()).toBe(`scan-${scanId}.sarif`);
  if (output) await download.saveAs(join(output, `${name}-report.sarif`));
  const sarif = (await (
    await page.request.get(`${api}/scans/${scanId}/report.sarif`)
  ).json()) as Sarif;
  const byLanguage: Record<string, number> = {};
  for (const run of sarif.runs)
    for (const result of run.results)
      if (
        result.properties.securityTriage.analysisFamily === "path-traversal"
      ) {
        expect(run.tool.driver.name).toBe(PASS);
        byLanguage[run.properties.language] =
          (byLanguage[run.properties.language] ?? 0) + 1;
        if (run.properties.language === "javascript") {
          expect(result.properties.securityTriage.disposition).toBe("review");
          expect(result.suppressions).toBeUndefined();
        }
      }
  if (output)
    await page.screenshot({
      path: join(output, `${name}.png`),
      fullPage: true,
    });
  return { scan, ours, byLanguage };
}

test.describe("multi-cwe-v0.8: CWE-22 as one family on the complete stack", () => {
  test.skip(!stack, "Set FULL_STACK_URL to a running stack to run this test");
  test.setTimeout(45 * 60_000);

  test("creates a multi-cwe-v0.8 scan from the form and keeps every JavaScript CWE-22 alert", async ({
    page,
  }) => {
    const api = `${stack}/api/v1`;
    const created = await page.request.post(`${api}/projects`, {
      data: { name: `Đa CWE v0.8 E2E ${new Date().toISOString()}` },
    });
    expect(created.status()).toBe(201);
    const project = (await created.json()) as { id: string };
    await page.goto(`${stack}/projects/${project.id}`);
    const main = page.getByRole("main");
    await main.getByRole("button", { name: "Tạo scan" }).click();
    const dialog = page.getByRole("dialog", { name: "Tạo scan mới" });
    // The form's default is multi-cwe-v0.21 now; multi-cwe-v0.8 is picked explicitly.
    // Research and experimental profiles are listed only after this tick.
    await dialog
      .getByRole("checkbox", { name: "Hiện cấu hình nghiên cứu và thử nghiệm" })
      .check();
    await dialog.getByRole("combobox", { name: "Profile" }).click();
    await page.getByRole("option", { name: PROFILE_LABEL }).click();
    await expect(dialog.getByRole("combobox", { name: "Profile" })).toHaveText(
      PROFILE_LABEL,
    );
    await expect(
      dialog.getByText(/một thành viên cho mỗi ngôn ngữ/),
    ).toBeVisible();
    await dialog.getByRole("combobox", { name: "Nguồn" }).click();
    await page.getByRole("option", { name: "GitHub" }).click();
    await dialog.getByLabel("Owner GitHub").fill(SOURCE.owner);
    await dialog.getByLabel("Repo GitHub").fill(SOURCE.repo);
    await dialog.getByLabel("Commit").fill(SOURCE.commit);
    await dialog.getByRole("button", { name: "Tạo scan", exact: true }).click();
    await expect(page).toHaveURL(/\/scans\/[0-9a-f-]{36}/);
    const scanId = new URL(page.url()).pathname.split("/").pop()!;
    const { scan, ours, byLanguage } = await checkOneFamily(
      page,
      scanId,
      "form",
    );
    expect(scan.status).toBe("completed");
    const javascript = ours.runs.find((run) => run.language === "javascript")!;
    expect(javascript.status).toBe("completed");
    expect(javascript.units).toBeGreaterThan(0);
    expect(javascript.review).toBe(javascript.units);
    expect(javascript.filtered).toBe(0);
    expect(byLanguage.javascript).toBeGreaterThanOrEqual(javascript.units);
    save(
      "form-summary.json",
      JSON.stringify({ scanId, ours, byLanguage }, null, 2),
    );
  });

  for (const [name, variable] of [
    ["mixed", "FULL_STACK_MIXED_SCAN"],
    ["partial", "FULL_STACK_PARTIAL_SCAN"],
  ] as const) {
    test(`shows CWE-22 once on the mixed input (${name}) and exports the Python results`, async ({
      page,
    }) => {
      const scanId = process.env[variable];
      test.skip(
        !scanId,
        `Set ${variable} to a multi-cwe-v0.8 scan of the mixed input`,
      );
      const { ours, byLanguage } = await checkOneFamily(page, scanId!, name);
      const runs = Object.fromEntries(
        ours.runs.map((run) => [run.language, run]),
      );
      expect(Object.keys(runs).sort()).toEqual(["javascript", "python"]);
      expect(runs.python.status).toBe("completed");
      expect(byLanguage.python).toBeGreaterThan(0);
      expect(runs.javascript.status).toBe(
        name === "partial" ? "partial" : "completed",
      );
      expect(runs.javascript.filtered).toBe(0);
      // One Python and one JavaScript CWE-22 unit: both alerts come from a pass named
      // codeql-path-traversal; the sheet names the language, and with it the tool run and raw SARIF.
      const api = `${stack}/api/v1`;
      const listed = (await (
        await page.request.get(
          `${api}/scans/${scanId}/units?family=path-traversal&limit=100`,
        )
      ).json()) as { items: { id: string }[] };
      const details = [] as {
        path: string;
        start_line: number;
        findings: { language: string; tool_pass: string | null }[];
      }[];
      for (const item of listed.items)
        details.push(
          await (
            await page.request.get(`${api}/scans/${scanId}/units/${item.id}`)
          ).json(),
        );
      await page.goto(`${stack}/scans/${scanId}?family=path-traversal`);
      const main = page.getByRole("main");
      const units = main.getByRole("table", { name: "Đơn vị", exact: true });
      for (const language of ["python", "javascript"]) {
        const unit = details.find(
          (detail) => detail.findings[0]?.language === language,
        )!;
        expect(unit.findings.every((f) => f.tool_pass === PASS)).toBe(true);
        await units
          .getByRole("button", {
            name: `Xem đơn vị ${unit.path}:${unit.start_line}`,
          })
          .click();
        const sheet = page.getByRole("dialog", { name: "Chi tiết đơn vị" });
        await expect(
          sheet.getByText(PASS, { exact: true }).first(),
        ).toBeVisible();
        await expect(
          sheet.getByText(language, { exact: true }).first(),
        ).toBeVisible();
        if (output)
          await page.screenshot({
            path: join(output, `${name}-${language}-unit.png`),
          });
        await sheet.getByRole("button", { name: "Đóng chi tiết" }).click();
      }
      save(
        `${name}-summary.json`,
        JSON.stringify({ scanId, ours, byLanguage }, null, 2),
      );
    });
  }
});
