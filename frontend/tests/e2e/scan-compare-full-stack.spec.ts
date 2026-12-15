import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { expect, test, type Page } from "@playwright/test";

/**
 * The comparison of two stored scans against the COMPLETE stack (Nginx, API, PostgreSQL, object store).
 * Nothing is scanned. Skipped unless FULL_STACK_URL names the frontend and FULL_STACK_COMPARE_EXPECTED
 * names the expected values written from stored reports (artifacts/compare-perf/make_e2e_expected.py):
 *
 *   # Read-only: it opens stored scans, so it may point at the demo stack that holds them.
 *   FULL_STACK_URL=http://127.0.0.1:5173 \
 *   FULL_STACK_COMPARE_EXPECTED=../artifacts/compare-perf/e2e-expected.json \
 *   FULL_STACK_OUTPUT=../artifacts/compare-perf/e2e \
 *     npx playwright test scan-compare-full-stack
 *
 * Pairs: cpython (618 units, a partial command-injection-v0.6 run) compared with itself, the comparison
 * that used to exhaust the API's memory; mem0 (multi-cwe-v0.13 against multi-cwe-v0.12), whose stored
 * demo report the page must match row by row (12 new and 19 merged CWE-89 items). Each pair is opened
 * several times in a row, the API must answer its readiness probe afterwards, and for mem0 the published
 * case (the new item mem0/vector_stores/databricks.py:497) is traced to its result in the scan's
 * report.sarif, which must be the result the stored export holds at that place.
 */
const stack = process.env.FULL_STACK_URL;
const expectedPath = process.env.FULL_STACK_COMPARE_EXPECTED;
const output = process.env.FULL_STACK_OUTPUT;
const REPEATS = 3;

type Pair = {
  name: string;
  scan: string;
  baseline: string;
  rows?: string[][];
  python_row_prefix?: string[];
  python_complete?: boolean;
  groups?: { family: string; language: string; new: number; merged: number };
  trace?: {
    unit: string;
    rule: string;
    alert_place: string;
    tool_pass: string;
    rule_id: string;
    location: string;
    unit_key: string;
    raw_id: string;
  };
};

const pairs: Pair[] = expectedPath
  ? (JSON.parse(readFileSync(expectedPath, "utf-8")) as { pairs: Pair[] }).pairs
  : [];

async function familyRows(page: Page): Promise<string[][]> {
  const table = page.getByRole("table", { name: "So sánh theo nhóm" });
  await expect(table).toBeVisible({ timeout: 60_000 });
  const rows = table.locator("tbody tr");
  const count = await rows.count();
  const out: string[][] = [];
  for (let i = 0; i < count; i += 1) {
    out.push(
      (await rows.nth(i).locator("td").allInnerTexts()).map((t) => t.trim()),
    );
  }
  return out;
}

test.describe("comparison of large stored scans (full stack)", () => {
  test.skip(
    !stack || !expectedPath,
    "needs FULL_STACK_URL and FULL_STACK_COMPARE_EXPECTED",
  );

  for (const pair of pairs) {
    test(`${pair.name}: opens again and again, matches the stored report`, async ({
      page,
    }) => {
      test.setTimeout(180_000);
      const seconds: number[] = [];
      for (let i = 0; i < REPEATS; i += 1) {
        const start = Date.now();
        await page.goto(`${stack}/scans/${pair.scan}/compare/${pair.baseline}`);
        const rows = await familyRows(page);
        seconds.push((Date.now() - start) / 1000);
        if (pair.rows) expect(rows).toEqual(pair.rows);
        if (pair.python_row_prefix) {
          const python = rows.find(
            (row) =>
              row[0] === pair.python_row_prefix![0] && row[1] === "python",
          );
          expect(python?.slice(0, pair.python_row_prefix.length)).toEqual(
            pair.python_row_prefix,
          );
          if (pair.python_complete === false)
            expect(python?.at(-1)).toMatch(/^Thiếu ở \d+ bước$/);
        }
      }
      const ready = await page.request.get(`${stack}/api/v1/health/ready`);
      expect(ready.status()).toBe(200);

      if (pair.groups) {
        const changes = page.getByRole("region", {
          name: `Thay đổi: ${pair.groups.family} · ${pair.groups.language}`,
        });
        await expect(
          changes.getByText(
            `Mới: chỉ lượt này có, phải rà thêm (${pair.groups.new})`,
          ),
        ).toBeVisible();
        await expect(
          changes.getByText(
            `Đã gộp: mục cũ có thêm cảnh báo (${pair.groups.merged})`,
          ),
        ).toBeVisible();
      }

      let traced: Record<string, string> | null = null;
      if (pair.trace) {
        const item = page
          .getByRole("article", { name: `Mục ${pair.trace.unit}` })
          .first();
        await item
          .getByRole("button", {
            name: `Xem kết quả SARIF gốc của ${pair.trace.rule} tại ${pair.trace.alert_place}`,
          })
          .first()
          .click();
        const sheet = page.getByRole("dialog");
        await expect(sheet.getByText("Kết quả SARIF gốc")).toBeVisible();
        await expect(
          sheet.getByText(pair.trace.tool_pass, { exact: true }),
        ).toBeVisible({ timeout: 60_000 });
        await expect(
          sheet.getByText(pair.trace.location, { exact: true }),
        ).toBeVisible();
        await expect(
          sheet.getByText(pair.trace.unit_key, { exact: true }),
        ).toBeVisible();
        await expect(
          sheet.getByText(pair.trace.raw_id, { exact: true }),
        ).toBeVisible();
        await expect(sheet.getByLabel("Kết quả SARIF")).toContainText(
          `"ruleId": "${pair.trace.rule_id}"`,
        );
        traced = {
          unit: pair.trace.unit,
          tool_pass: pair.trace.tool_pass,
          location: pair.trace.location,
          unit_key: pair.trace.unit_key,
          raw_id: pair.trace.raw_id,
        };
      }
      if (output) {
        mkdirSync(output, { recursive: true });
        writeFileSync(
          join(output, `${pair.name}.json`),
          JSON.stringify({ pair: pair.name, seconds, traced }, null, 1),
          "utf-8",
        );
      }
    });
  }

  test("the comparison opens from the scan page", async ({ page }) => {
    const pair = pairs.find((p) => p.scan !== p.baseline) ?? pairs[0];
    await page.goto(`${stack}/scans/${pair.scan}`);
    const form = page.getByRole("form", { name: "So sánh với lượt quét khác" });
    await form.getByLabel("Mã lượt quét mốc").fill(pair.baseline);
    await form.getByRole("button", { name: "So sánh" }).click();
    await expect(page).toHaveURL(
      new RegExp(`/scans/${pair.scan}/compare/${pair.baseline}$`),
    );
    await familyRows(page);
  });
});
