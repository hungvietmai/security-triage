import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  expect,
  test,
  type APIRequestContext,
  type Page,
} from "@playwright/test";

/**
 * The completed application against the COMPLETE stack (Nginx, API, PostgreSQL, object store and a
 * live worker with its scanners). Skipped unless FULL_STACK_URL names the frontend:
 *
 *   FULL_STACK_URL=http://127.0.0.1:25173 npx playwright test app-completion-full-stack
 *
 * What it checks, in a real browser:
 * - the overview numbers on the dashboard are the numbers `/overview` returns;
 * - the scan list's counts are each scan's own, in the API and on the page (first row with a result);
 * - a folder is uploaded from the project's sources tab (docs/demo/mau-tai-len, a demo input with a
 *   deliberate CWE-78 in Python and JavaScript), scanned under the form default and the result read:
 *   policy card, units, dossier;
 * - a reviewer's verdict is recorded, shown apart from the analysis, exported as CSV, and found on the
 *   system-wide alerts page, whose row opens the same unit (deep link).
 * The scan runs real scanners: allow several minutes.
 */
const stack = process.env.FULL_STACK_URL;
const SAMPLE = resolve(import.meta.dirname, "../../../docs/demo/mau-tai-len");

test.skip(!stack, "Set FULL_STACK_URL to run against the complete stack");
test.use({ baseURL: stack });
// One after the other: the upload test adds a snapshot and a scan, which the counting tests read.
test.describe.configure({ mode: "serial" });

async function api<T>(request: APIRequestContext, path: string): Promise<T> {
  const response = await request.get(`${stack}/api/v1${path}`);
  expect(response.ok(), `${path}: ${response.status()}`).toBeTruthy();
  return (await response.json()) as T;
}

type Overview = {
  projects: number;
  snapshots: number;
  scans: { total: number };
  result_scans: number;
  units: { review: number };
};
type ScanItem = {
  id: string;
  counts: null | {
    units: number;
    review: number;
    reference: number;
    filtered: number;
    out_of_scope: number;
  };
};
type ScanRead = {
  status: string;
  unit_counts: Record<string, number>;
  disposition_counts: Record<string, number>;
};

async function statValue(page: Page, title: string): Promise<string> {
  const card = page
    .locator('[data-slot="card"]')
    .filter({
      has: page.locator('[data-slot="card-description"]', { hasText: title }),
    })
    .first();
  return (await card.locator('[data-slot="card-title"]').innerText()).trim();
}

const digits = (text: string) => text.replace(/\D/g, "");

test("the dashboard shows the numbers the overview endpoint returns", async ({
  page,
  request,
}) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Tổng quan" })).toBeVisible();
  await expect
    .poll(async () => digits(await statValue(page, "Dự án")))
    .not.toBe("");
  const overview = await api<Overview>(request, "/overview");
  expect(digits(await statValue(page, "Dự án"))).toBe(
    String(overview.projects),
  );
  expect(digits(await statValue(page, "Bản mã nguồn"))).toBe(
    String(overview.snapshots),
  );
  expect(digits(await statValue(page, "Lượt quét"))).toBe(
    String(overview.scans.total),
  );
  // No scan with a result: "—", never a 0 that reads as "no findings".
  const review = await statValue(page, "Mục cần rà");
  if (overview.result_scans === 0) expect(review).toBe("—");
  else expect(digits(review)).toBe(String(overview.units.review));
});

test("each listed scan shows the counts of its own scan page", async ({
  page,
  request,
}) => {
  const listed = await api<{ items: ScanItem[] }>(request, "/scans?limit=10");
  for (const item of listed.items.filter((scan) => scan.counts)) {
    const scan = await api<ScanRead>(request, `/scans/${item.id}`);
    const units = Object.values(scan.unit_counts).reduce((a, b) => a + b, 0);
    expect(item.counts?.units).toBe(units);
    for (const bucket of ["review", "reference", "filtered"] as const)
      expect(item.counts?.[bucket]).toBe(scan.disposition_counts[bucket] ?? 0);
  }

  // The page shows them: the first listed scan with a result, read from its row.
  await page.goto("/scans");
  const rows = page.getByRole("main").getByRole("table").locator("tbody tr");
  // Loaded rows, not the skeleton: a loaded row links to its scan.
  await expect(rows.getByRole("link").first()).toBeVisible();
  const row = rows
    .filter({ has: page.locator('[data-count="review"]') })
    .first();
  test.skip(
    (await row.count()) === 0,
    "No scan on the first page of /scans holds a result",
  );
  const href = await row.getByRole("link").first().getAttribute("href");
  const scanId = href?.match(/\/scans\/([0-9a-f-]{36})/)?.[1];
  expect(scanId, `scan link of the row: ${href}`).toBeTruthy();
  const scan = await api<ScanRead>(request, `/scans/${scanId}`);
  for (const bucket of ["review", "reference", "filtered"] as const) {
    const shown = await row.locator(`[data-count="${bucket}"] dd`).innerText();
    expect(digits(shown), bucket).toBe(
      String(scan.disposition_counts[bucket] ?? 0),
    );
  }
});

test("upload a folder, scan it, review a unit and find it system-wide", async ({
  page,
  request,
}) => {
  test.setTimeout(15 * 60_000);
  const name = `E2E tải lên ${new Date().toISOString()}`;
  const created = await request.post(`${stack}/api/v1/projects`, {
    data: { name, description: "Kiểm thử đầu cuối (app-completion)" },
  });
  expect(created.status()).toBe(201);
  const project = (await created.json()) as { id: string };

  // Upload the demo folder from the sources tab.
  await page.goto(`/projects/${project.id}?tab=sources`);
  await page.getByRole("button", { name: "Tải mã nguồn lên" }).first().click();
  const dialog = page.getByRole("dialog", { name: "Tải mã nguồn lên" });
  await dialog.getByRole("tab", { name: "Thư mục" }).click();
  await dialog.getByLabel("Chọn thư mục").setInputFiles(SAMPLE);
  await expect(dialog.getByText("app.py")).toBeVisible();
  await dialog.getByRole("button", { name: "Tải lên", exact: true }).click();
  await expect(
    dialog.getByRole("button", { name: "Quét bản này" }),
  ).toBeVisible({
    timeout: 120_000,
  });

  // Scan the uploaded snapshot under the form's default profile.
  await dialog.getByRole("button", { name: "Quét bản này" }).click();
  const scanDialog = page.getByRole("dialog", { name: "Tạo scan mới" });
  await scanDialog.getByRole("button", { name: "Tạo scan" }).click();
  await page.waitForURL(/\/scans\/[0-9a-f-]{36}/, { timeout: 60_000 });
  const scanId = page.url().match(/scans\/([0-9a-f-]{36})/)?.[1] ?? "";
  await expect
    .poll(
      async () => (await api<ScanRead>(request, `/scans/${scanId}`)).status,
      {
        timeout: 12 * 60_000,
        intervals: [5_000],
      },
    )
    .toMatch(/^(completed|partial)$/);
  const scan = await api<ScanRead>(request, `/scans/${scanId}`);
  expect(scan.status).toBe("completed");
  await page.reload();

  // The policy card of minimal-v0.x and the units of the demo input.
  await expect(page.getByText("Đầy đủ: có")).toBeVisible({ timeout: 60_000 });
  const units = page
    .getByRole("main")
    .getByRole("table", { name: "Đơn vị", exact: true });
  await expect(units.getByText("app.py").first()).toBeVisible();
  await expect(units.getByText("server.js").first()).toBeVisible();

  // Open the P1 unit in app.py and record a verdict.
  await units
    .getByRole("button", { name: /^Xem đơn vị .*app\.py/ })
    .first()
    .click();
  const sheet = page.getByRole("dialog", { name: "Chi tiết đơn vị" });
  await expect(
    sheet.getByText("Trạng thái này mô tả bằng chứng của quy tắc"),
  ).toBeVisible();
  const form = sheet.getByRole("form", { name: "Ghi kết luận" });
  await form.getByLabel("Lỗ hổng thật").check();
  await form.getByLabel(/Ghi chú/).fill("Tham số host đi thẳng vào os.system");
  await form.getByLabel(/Người rà/).fill("E2E");
  await form.getByRole("button", { name: "Lưu kết luận" }).click();
  await expect(
    sheet
      .getByRole("region", { name: "Phiếu thẩm định của người rà" })
      .getByText("Lỗ hổng thật"),
  ).toBeVisible();
  const unitId = new URL(page.url()).searchParams.get("unit");
  expect(unitId).toBeTruthy();
  await sheet.getByRole("button", { name: "Đóng chi tiết" }).click();

  // The review sheet card counts it and exports it.
  const card = page.getByRole("region", { name: "Phiếu thẩm định" });
  await expect(card.getByText(/Đã thẩm định 1\//)).toBeVisible();
  const download = page.waitForEvent("download");
  await card.getByRole("button", { name: "Tải phiếu (CSV)" }).click();
  const csv = readFileSync(await (await download).path(), "utf-8");
  expect(csv.charCodeAt(0)).toBe(0xfeff);
  expect(csv).toContain("app.py");
  expect(csv).toContain("Lỗ hổng thật");

  // The verdict changed nothing the analysis wrote.
  const after = await api<ScanRead>(request, `/scans/${scanId}`);
  expect(after.disposition_counts).toEqual(scan.disposition_counts);

  // The system-wide alerts page finds the unit by its verdict and opens the same unit.
  await page.goto(`/findings?verdict=confirmed&project=${project.id}`);
  const rows = page.getByRole("table", { name: "Mục cảnh báo" });
  await expect(rows.getByText("app.py").first()).toBeVisible({
    timeout: 30_000,
  });
  await rows
    .getByRole("link", { name: /^Mở mục .*app\.py/ })
    .first()
    .click();
  await page.waitForURL(new RegExp(`/scans/${scanId}\\?.*unit=${unitId}`));
  await expect(
    page.getByRole("dialog", { name: "Chi tiết đơn vị" }),
  ).toBeVisible();
});
