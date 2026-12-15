import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { expect, type Page, test } from "@playwright/test";
import {
  demoStackRefusal,
  refuseResearchData,
} from "@test/e2e/support/stack-guard";

/**
 * multi-cwe-v0.18 (multi-cwe-v0.12 with CWE-22 members that carry a reason ledger) against the COMPLETE
 * stack, from the form to the report and the downloaded SARIF, for both languages. Skipped unless
 * FULL_STACK_URL names the frontend:
 *
 *   FULL_STACK_URL=http://127.0.0.1:55173 FULL_STACK_OUTPUT=../artifacts/cwe22-completion/acceptance/e2e \
 *     npx playwright test multi-cwe-v018-full-stack
 *
 * Development repositories only, never measured data:
 * - JavaScript: a repository of the G6 study's development split: two alerts on multer's stored upload
 *   path are filtered by G6 with evidence, one alert from the request body is kept because the evidence
 *   query cannot prove its path;
 * - Python: pygoat, whose SSRF lab reads a form field into a path it opens (a true positive with a
 *   supplementary label): kept, its one flow still reported by the evidence query.
 * Each unit sheet shows the ledger; each raw alert opens its result in /report.sarif, and the downloaded
 * export carries the same reason. Nothing of the scanned source is executed.
 *
 * The standard mode is multi-cwe-v0.21 since 2026-11-25 (multi-cwe-v0.19 from 2026-11-24 to 2026-11-25);
 * this spec still picks multi-cwe-v0.18 by its label ("Quét thường, bản trước 24/11"), whose CWE-22
 * members are the same.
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
const PROFILE_LABEL =
  "Quét thường, bản trước 24/11: CWE-78 chưa có sổ lý do · CWE-78 + CWE-22 + CWE-89 + CWE-79 + CWE-918 · CWE-89 Python: CodeQL + Semgrep; CWE-22 có sổ lý do; lọc CWE-22 JavaScript/TypeScript theo bằng chứng (G6)";

type Run = {
  language: string;
  status: string;
  profile_id: string | null;
  units: number;
  review: number;
  filtered: number;
};
type Scan = {
  status: string;
  profile: string;
  families: { family: string; cwe: string | null; runs: Run[] }[];
};
type Result = {
  ruleId: string;
  suppressions?: unknown[];
  properties: {
    securityTriage: {
      analysisFamily: string;
      disposition: string;
      reason?: { status: string; refutedBy: string | null };
    };
  };
};
type Sarif = {
  runs: { properties: { language: string }; results: Result[] }[];
};

function save(name: string, content: string) {
  if (!output) return;
  mkdirSync(output, { recursive: true });
  writeFileSync(join(output, name), content, "utf-8");
}

async function scanFromForm(
  page: Page,
  source: { owner: string; repo: string; commit: string },
  name: string,
) {
  const api = `${stack}/api/v1`;
  const created = await page.request.post(`${api}/projects`, {
    data: { name: `${name} ${new Date().toISOString()}` },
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
  await expect(dialog.getByRole("combobox", { name: "Profile" })).toHaveText(
    PROFILE_LABEL,
  );
  await dialog.getByRole("combobox", { name: "Nguồn" }).click();
  await page.getByRole("option", { name: "GitHub" }).click();
  await dialog.getByLabel("Owner GitHub").fill(source.owner);
  await dialog.getByLabel("Repo GitHub").fill(source.repo);
  await dialog.getByLabel("Commit").fill(source.commit);
  await dialog.getByRole("button", { name: "Tạo scan", exact: true }).click();
  await expect(page).toHaveURL(/\/scans\/[0-9a-f-]{36}/);
  const scanId = new URL(page.url()).pathname.split("/").pop()!;
  await expect(
    main.getByRole("table", { name: "Nhóm phân tích của lượt quét" }),
  ).toBeVisible({ timeout: 40 * 60_000 });
  const scan = (await (
    await page.request.get(`${api}/scans/${scanId}`)
  ).json()) as Scan;
  expect(scan.profile).toBe("multi-cwe-v0.18");
  const run = (language: string) =>
    scan.families
      .filter((family) => family.cwe === "CWE-22")
      .flatMap((family) => family.runs)
      .find((r) => r.language === language)!;
  return { scanId, scan, run };
}

async function openUnit(
  page: Page,
  scanId: string,
  list: string,
  name: string | RegExp,
) {
  await page.goto(
    `${stack}/scans/${scanId}?list=${list}&family=path-traversal`,
  );
  await page
    .getByRole("table", { name: "Đơn vị" })
    .getByRole("button", { name })
    .first()
    .click({ timeout: 60_000 });
  const sheet = page.getByRole("dialog", { name: "Chi tiết đơn vị" });
  const ledger = sheet.getByRole("table", { name: "Lý do báo và trạng thái" });
  await expect(ledger).toBeVisible({ timeout: 60_000 });
  return { sheet, ledger };
}

async function downloadSarif(page: Page, scanId: string, file: string) {
  await page.goto(`${stack}/scans/${scanId}`);
  const report = page
    .getByRole("main")
    .getByRole("region", { name: "Báo cáo trước–sau" });
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    report.getByRole("link", { name: "Tải SARIF hợp nhất" }).click(),
  ]);
  expect(download.suggestedFilename()).toBe(`scan-${scanId}.sarif`);
  if (output) await download.saveAs(join(output, file));
  return (await (
    await page.request.get(`${stack}/api/v1/scans/${scanId}/report.sarif`)
  ).json()) as Sarif;
}

function cwe22(sarif: Sarif, language: string) {
  return sarif.runs
    .filter((run) => run.properties.language === language)
    .flatMap((run) => run.results)
    .filter(
      (r) => r.properties.securityTriage.analysisFamily === "path-traversal",
    );
}

test.describe("multi-cwe-v0.18: CWE-22 reason ledgers on the complete stack", () => {
  test.skip(!stack, "Set FULL_STACK_URL to a running stack to run this test");
  test.setTimeout(45 * 60_000);

  test("JavaScript: G6 filters two proven upload paths with evidence and keeps the unproven one", async ({
    page,
  }) => {
    const { scanId, scan, run } = await scanFromForm(
      page,
      {
        owner: "alibia-phanuel",
        repo: "Integrate-Whatsapp-API-with-Node.js",
        commit: "34ceb297be8b43615decc7c55747135c05d860b8",
      },
      "CWE-22 v0.18 JS E2E",
    );
    save("js-scan.json", JSON.stringify(scan, null, 2));
    const javascript = run("javascript");
    expect(javascript.profile_id).toBe("path-traversal-js-v0.4");
    expect([javascript.units, javascript.filtered, javascript.review]).toEqual([
      3, 2, 1,
    ]);

    // A filtered unit: its alert is refuted by G6, every condition holds.
    const filtered = await openUnit(page, scanId, "filtered", /^Xem đơn vị /);
    await expect(filtered.ledger).toContainText("Đã bác bỏ");
    const conditions = filtered.ledger.getByRole("list", {
      name: "Điều kiện G6",
    });
    await expect(conditions).toContainText(
      "✓ Toàn bộ đường dẫn do máy chủ chọn",
    );
    await expect(conditions).not.toContainText("✗");
    if (output)
      await filtered.ledger.screenshot({
        path: join(output, "js-filtered-ledger.png"),
      });
    const trace = filtered.sheet.getByRole("button", {
      name: /^Mở kết quả SARIF của /,
    });
    await trace.first().click();
    const result = page.getByRole("dialog", { name: "Kết quả SARIF gốc" });
    await expect(result.getByLabel("Kết quả SARIF")).toContainText(
      '"status": "refuted"',
    );
    await page.keyboard.press("Escape");
    await page.keyboard.press("Escape");

    // The kept unit: the evidence could not prove its path.
    const kept = await openUnit(page, scanId, "review", /^Xem đơn vị /);
    await expect(kept.ledger).toContainText("Còn mở");
    await expect(
      kept.ledger.getByRole("list", { name: "Điều kiện G6" }),
    ).toContainText("✗ Toàn bộ đường dẫn do máy chủ chọn");
    if (output)
      await kept.ledger.screenshot({
        path: join(output, "js-kept-ledger.png"),
      });

    const sarif = await downloadSarif(page, scanId, "js-report.sarif");
    const results = cwe22(sarif, "javascript");
    expect(results).toHaveLength(3);
    const reasons = results.map(
      (r) => r.properties.securityTriage.reason?.status,
    );
    expect(reasons.filter((s) => s === "refuted")).toHaveLength(2);
    expect(reasons.filter((s) => s === "open")).toHaveLength(1);
    for (const r of results.filter(
      (r) => r.properties.securityTriage.disposition === "filtered",
    ))
      expect(r.suppressions).toBeDefined();
  });

  test("Python: a true positive stays in the review list with its flow still reported", async ({
    page,
  }) => {
    const { scanId, scan, run } = await scanFromForm(
      page,
      {
        owner: "adeyosemanputra",
        repo: "pygoat",
        commit: "2aa4cc14f251e4a780e94e200aed6b36a5b15c21",
      },
      "CWE-22 v0.18 Python E2E",
    );
    save("py-scan.json", JSON.stringify(scan, null, 2));
    const python = run("python");
    expect(python.profile_id).toBe("path-traversal-v0.5");
    expect([python.units, python.filtered, python.review]).toEqual([3, 0, 3]);
    const kept = await openUnit(
      page,
      scanId,
      "review",
      "Xem đơn vị dockerized_labs/ssrf_lab/app.py:22",
    );
    await expect(kept.ledger).toContainText(
      "dockerized_labs/ssrf_lab/app.py:1 · Còn mở",
    );
    await expect(kept.ledger).toContainText(
      "Truy vấn bằng chứng vẫn báo luồng này",
    );
    if (output)
      await kept.ledger.screenshot({
        path: join(output, "py-kept-ledger.png"),
      });
    await kept.sheet
      .getByRole("button", { name: /^Mở kết quả SARIF của codeql/ })
      .first()
      .click();
    const result = page.getByRole("dialog", { name: "Kết quả SARIF gốc" });
    await expect(result.getByLabel("Kết quả SARIF")).toContainText(
      '"status": "open"',
    );
    await page.keyboard.press("Escape");
    await page.keyboard.press("Escape");
    const sarif = await downloadSarif(page, scanId, "py-report.sarif");
    const results = cwe22(sarif, "python").filter(
      (r) => r.ruleId === "st/cwe-22/none",
    );
    expect(results).toHaveLength(3);
    expect(
      new Set(results.map((r) => r.properties.securityTriage.reason?.status)),
    ).toEqual(new Set(["open"]));
  });
});
