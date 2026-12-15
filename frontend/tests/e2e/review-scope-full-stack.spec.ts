import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { expect, test } from "@playwright/test";

/**
 * The CWE-89 review scope (multi-cwe-v0.15 standard, multi-cwe-v0.16 deep) against the COMPLETE stack, on
 * stored scans of sqlalchemy/alembic (artifacts/cwe89-deep-eval/acceptance_api.py). Nothing is scanned.
 * Skipped unless FULL_STACK_URL names the frontend and FULL_STACK_SCOPE_EXPECTED names the expected values
 * (artifacts/cwe89-deep-eval/acceptance-api.json):
 *
 *   # Read-only: it opens stored scans, so it may point at the demo stack that holds them.
 *   FULL_STACK_URL=http://127.0.0.1:5180 \
 *   FULL_STACK_SCOPE_EXPECTED=../artifacts/cwe89-deep-eval/acceptance-api.json \
 *   FULL_STACK_OUTPUT=../artifacts/cwe89-deep-eval/e2e \
 *     npx playwright test review-scope-full-stack
 *
 * For each mode the scan page lists the out-of-scope units in their own list, apart from the review list and
 * the filtered list, the unit sheet says why, and the report names every file outside the review list.
 */
const stack = process.env.FULL_STACK_URL;
const expectedPath = process.env.FULL_STACK_SCOPE_EXPECTED;
const output = process.env.FULL_STACK_OUTPUT;

type Expected = {
  scans: Record<
    string,
    {
      id: string;
      disposition_counts: Record<string, number>;
      sql: { out_of_scope: number } | null;
    }
  >;
};

const expected: Expected | null = expectedPath
  ? (JSON.parse(readFileSync(expectedPath, "utf-8")) as Expected)
  : null;

test.describe("CWE-89 review scope, full stack", () => {
  test.skip(
    !stack || !expected,
    "needs FULL_STACK_URL and FULL_STACK_SCOPE_EXPECTED",
  );

  for (const profile of ["multi-cwe-v0.15", "multi-cwe-v0.16"]) {
    test(`${profile} keeps test code out of the review list and names its files`, async ({
      page,
    }) => {
      const scan = expected!.scans[profile];
      const outside = scan.disposition_counts.out_of_scope ?? 0;
      expect(outside).toBeGreaterThan(0);
      await page.goto(`${stack}/scans/${scan.id}?list=out_of_scope`);
      const lists = page.getByLabel("Danh sách");
      await expect(
        lists.getByRole("button", { name: `Ngoài phạm vi rà: ${outside}` }),
      ).toHaveAttribute("aria-pressed", "true", { timeout: 60_000 });
      await expect(
        lists.getByRole("button", { name: /^Đã lọc: / }),
      ).toBeVisible();
      const table = page.getByRole("table", { name: "Đơn vị" });
      const buttons = table.getByRole("button", { name: /^Xem đơn vị / });
      await expect(buttons.first()).toBeVisible({ timeout: 60_000 });
      const names = await buttons.allTextContents();
      for (const name of names) {
        expect(name).toMatch(
          /(^|\/)(tests?|testing)\/|test_[^/]*\.py|_test\.py|conftest\.py/,
        );
      }
      await buttons.first().click();
      await expect(
        page
          .getByRole("dialog")
          .getByText(/Ngoài phạm vi rà của nhóm \(mã kiểm thử\)/),
      ).toBeVisible();
      await page.keyboard.press("Escape");
      const report = page.getByRole("region", { name: "Báo cáo trước–sau" });
      const files = report.getByRole("table", { name: "Tệp ngoài phạm vi rà" });
      await expect(files).toBeVisible({ timeout: 60_000 });
      const rows = await files.locator("tbody tr").allInnerTexts();
      expect(rows.length).toBeGreaterThan(0);
      for (const row of rows) {
        expect(row).toContain("mã kiểm thử (review-scope-v1)");
      }
      if (output) {
        mkdirSync(output, { recursive: true });
        await page.screenshot({
          path: join(output, `${profile}.png`),
          fullPage: true,
        });
        writeFileSync(
          join(output, `${profile}.json`),
          JSON.stringify(
            { scan: scan.id, outside, units: names, files: rows },
            null,
            1,
          ),
        );
      }
    });
  }
});
