import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { expect, type Locator, test } from "@playwright/test";

/**
 * The CWE-22 reason ledger (path-traversal-v0.4) against the COMPLETE stack, on stored scans
 * (artifacts/cwe22-ledger). Nothing is scanned. Skipped unless FULL_STACK_URL names the frontend and
 * FULL_STACK_LEDGER_EXPECTED names the expected values (artifacts/cwe22-ledger/e2e/expected.json):
 *
 *   # Read-only: it opens stored scans, so it may point at the demo stack that holds them.
 *   FULL_STACK_URL=http://127.0.0.1:5180 \
 *   FULL_STACK_LEDGER_EXPECTED=../artifacts/cwe22-ledger/e2e/expected.json \
 *   FULL_STACK_OUTPUT=../artifacts/cwe22-ledger/e2e/run \
 *     npx playwright test path-traversal-ledger-full-stack
 *
 * For a kept true positive (pygoat), a filtered false positive (pipecat) and a synthetic location
 * with two flows of which one is refuted (a behaviour test), the unit sheet shows each flow's
 * status and the original alert's raw_id, opens that alert's result in /report.sarif, and the
 * downloaded SARIF carries the same reason and the sources the ledger lists.
 */
const stack = process.env.FULL_STACK_URL;
const expectedPath = process.env.FULL_STACK_LEDGER_EXPECTED;
const output = process.env.FULL_STACK_OUTPUT;

type Flow = { path: string; line: number; status: string };
type Case = {
  scan_id: string;
  path: string;
  line: number;
  disposition: string;
  unit_key: string;
  raw_id: string;
  rule_id: string;
  status: string;
  flows: Flow[];
  sarif_run_index: number;
  sarif_result_index: number;
};
type SarifResult = {
  ruleId: string;
  locations: {
    physicalLocation: {
      artifactLocation: { uri: string };
      region: { startLine: number };
    };
  }[];
  relatedLocations?: {
    physicalLocation: { region: { startLine: number } };
  }[];
  properties: {
    securityTriage: { unitKey: string; reason?: { status: string } };
  };
};

const STATUS: Record<string, string> = {
  refuted: "Đã bác bỏ",
  open: "Còn mở",
  not_checked: "Chưa kiểm được (thiếu dữ liệu)",
};

async function settle(locator: Locator) {
  await locator.evaluate((element) =>
    Promise.all(
      element
        .getAnimations({ subtree: true })
        .map((animation) => animation.finished),
    ),
  );
}

const expected: Record<string, Case> | null = expectedPath
  ? (JSON.parse(readFileSync(expectedPath, "utf-8")) as Record<string, Case>)
  : null;

test.describe("CWE-22 reason ledger, full stack", () => {
  test.skip(
    !stack || !expected,
    "needs FULL_STACK_URL and FULL_STACK_LEDGER_EXPECTED",
  );
  if (output) mkdirSync(output, { recursive: true });

  for (const name of [
    "kept_true_positive",
    "filtered_false_positive",
    "two_flows_one_refuted",
  ]) {
    test(`${name}: from the unit sheet to the original SARIF result`, async ({
      page,
    }) => {
      const item = expected![name]!;
      const list = item.disposition === "filtered" ? "filtered" : "review";
      await page.goto(`${stack}/scans/${item.scan_id}?list=${list}`);
      const table = page.getByRole("table", { name: "Đơn vị" });
      await table
        .getByRole("button", { name: `Xem đơn vị ${item.path}:${item.line}` })
        .first()
        .click({ timeout: 60_000 });
      const sheet = page.getByRole("dialog", { name: "Chi tiết đơn vị" });
      const ledger = sheet.getByRole("table", {
        name: "Lý do báo và trạng thái",
      });
      await expect(ledger).toBeVisible({ timeout: 60_000 });
      const row = ledger.getByRole("row").filter({ hasText: item.raw_id });
      await expect(row).toHaveCount(1);
      await expect(row).toContainText(item.rule_id);
      await expect(row).toContainText(STATUS[item.status]!);
      for (const flow of item.flows) {
        await expect(row).toContainText(
          `${flow.path}:${flow.line} · ${STATUS[flow.status]}`,
        );
      }
      // Screenshots wait until the sheet has stopped sliding in.
      await settle(sheet);
      if (output)
        await ledger.screenshot({ path: join(output, `${name}-ledger.png`) });

      await sheet
        .getByRole("button", { name: `Mở kết quả SARIF của ${item.raw_id}` })
        .click();
      const result = page.getByRole("dialog", { name: "Kết quả SARIF gốc" });
      await expect(
        result.getByText(
          `run ${item.sarif_run_index}, result ${item.sarif_result_index}`,
          { exact: false },
        ),
      ).toBeVisible({ timeout: 60_000 });
      await expect(result.getByText(item.rule_id).first()).toBeVisible();
      await expect(
        result.getByText(`${item.path}:${item.line}`).first(),
      ).toBeVisible();
      await expect(result.getByText(item.unit_key).first()).toBeVisible();
      await expect(result.getByLabel("Kết quả SARIF")).toContainText(
        `"status": "${item.status}"`,
      );
      await settle(result);
      if (output)
        await result.screenshot({ path: join(output, `${name}-sarif.png`) });

      const [download] = await Promise.all([
        page.waitForEvent("download"),
        result
          .getByRole("link", { name: "Tải report.sarif của lượt quét" })
          .click(),
      ]);
      const path = output
        ? join(output, `${name}-report.sarif`)
        : await download.path();
      if (output) await download.saveAs(path);
      const sarif = JSON.parse(readFileSync(path, "utf-8")) as {
        runs: { results: SarifResult[] }[];
      };
      const exported =
        sarif.runs[item.sarif_run_index]!.results[item.sarif_result_index]!;
      expect(exported.ruleId).toBe(item.rule_id);
      const location = exported.locations[0]!.physicalLocation;
      expect(location.artifactLocation.uri).toBe(item.path);
      expect(location.region.startLine).toBe(item.line);
      expect(exported.properties.securityTriage.unitKey).toBe(item.unit_key);
      expect(exported.properties.securityTriage.reason?.status).toBe(
        item.status,
      );
      // The flows of the ledger are the sources CodeQL wrote in this result.
      const sources = (exported.relatedLocations ?? [])
        .map((related) => related.physicalLocation.region.startLine)
        .sort((a, b) => a - b);
      expect(item.flows.map((flow) => flow.line)).toEqual(sources);
      if (output)
        writeFileSync(
          join(output, `${name}-result.json`),
          JSON.stringify(exported, null, 2),
          "utf-8",
        );
    });
  }
});
