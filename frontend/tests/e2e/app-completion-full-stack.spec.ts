import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  expect,
  test,
  type APIRequestContext,
  type Page,
} from "@playwright/test";
import {
  demoStackRefusal,
  refuseResearchData,
} from "@test/e2e/support/stack-guard";

/**
 * The completed application against the COMPLETE stack (Nginx, API, PostgreSQL, object store and a
 * live worker with its scanners). Skipped unless FULL_STACK_URL names the frontend:
 *
 *   FULL_STACK_URL=http://127.0.0.1:55173 npx playwright test app-completion-full-stack
 *
 * What it checks, in a real browser:
 * - the overview numbers on the dashboard are the numbers `/overview` returns for the configuration
 *   the page shows (the form's default, minimal-v0.3, unless the URL names another);
 * - "all configurations" never shows one total of units: in normal use the dashboard lists the
 *   standard configurations present in `by_profile` (each row its own `/overview`), counts the
 *   others in one hidden line, and its cards are the overview of the standard set; in the research
 *   view it lists every `by_profile` entry, scans without a configuration included;
 * - a number of that table opens the alerts page with the same configuration, scope and view, and
 *   the same count;
 * - a number of the overview opens the alerts page with the same configuration and list, and the
 *   same count;
 * - the scan list's counts are each scan's own, in the API and on the page (first row with a result);
 * - a folder is uploaded from the project's sources tab (docs/demo/mau-tai-len, a demo input with a
 *   deliberate CWE-78 in Python and JavaScript), scanned under the form default and the result read:
 *   policy card, units, dossier;
 * - a reviewer's verdict is recorded, shown apart from the analysis, exported as CSV, and found on the
 *   system-wide alerts page, whose row opens the same unit (deep link).
 * The scan runs real scanners: allow several minutes.
 *
 * Test data stays out of the demo: the suite refuses the demo stack (127.0.0.1:5180 or :8080, and the former 5173 or :8000)
 * unless FULL_STACK_ALLOW_DEMO=1, and after its last test it cancels, trashes and permanently
 * deletes every project it created (through the data-management API), so a run leaves nothing
 * behind; `python -m scripts.check_integrity` on the stack is clean afterwards.
 */
const stack = process.env.FULL_STACK_URL;
const SAMPLE = resolve(import.meta.dirname, "../../../docs/demo/mau-tai-len");
const refusal = demoStackRefusal(stack);
// Projects this run created; deleted after the last test, whatever its result.
const created: string[] = [];

test.skip(!stack, "Set FULL_STACK_URL to run against the complete stack");
test.skip(refusal !== null, refusal ?? "");
// Nor on a stack that holds research data, e.g. a copy of the demo (FULL_STACK_ALLOW_RESEARCH_DATA).
test.beforeAll(async ({ playwright }) => {
  await refuseResearchData(playwright, stack);
});
test.use({ baseURL: stack });
// One after the other: the upload test adds a snapshot and a scan, which the counting tests read.
test.describe.configure({ mode: "serial" });

async function api<T>(request: APIRequestContext, path: string): Promise<T> {
  const response = await request.get(`${stack}/api/v1${path}`);
  expect(response.ok(), `${path}: ${response.status()}`).toBeTruthy();
  return (await response.json()) as T;
}

type Counts = { review: number; reference: number; filtered: number };
type ProfileTotals = {
  profile: string | null;
  scans: { total: number };
  result_scans: number;
  snapshots_with_result: number;
  units: Counts;
};
type Overview = {
  projects: number;
  snapshots: number;
  profile: string | null;
  profiles: string[] | null;
  scans: { total: number };
  result_scans: number;
  units: Counts;
  by_profile: ProfileTotals[];
};
// The configuration the overview and the alerts page show when the URL names none.
const DEFAULT_PROFILE = "minimal-v0.3";
// The configurations of normal use (frontend utils/profiles.ts STANDARD_PROFILES), in table order.
const STANDARD = ["minimal-v0.3", "minimal-v0.2"];
const RESEARCH_LABEL = "Hiện cấu hình nghiên cứu và thử nghiệm";
const UNRECORDED = "Lượt quét không ghi cấu hình";
const escape = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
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

/** Cancel what still runs, move to the trash and delete permanently, with the preview's
 * confirmation text: the same path the interface takes. */
async function removeProject(request: APIRequestContext, projectId: string) {
  const base = `${stack}/api/v1`;
  const scans = await request.get(`${base}/projects/${projectId}/scans`, {
    params: { limit: 100, include_archived: true },
  });
  if (scans.status() === 404) return;
  const items = (
    (await scans.json()) as { items: { id: string; status: string }[] }
  ).items;
  for (const scan of items.filter((item) =>
    ["queued", "running"].includes(item.status),
  ))
    await request.post(`${base}/scans/${scan.id}/cancel`);
  await request.post(`${base}/data/projects/${projectId}/trash`);
  const impact = await request.get(
    `${base}/data/projects/${projectId}/impact`,
    {
      params: { action: "purge" },
    },
  );
  expect(
    impact.ok(),
    `impact of ${projectId}: ${impact.status()}`,
  ).toBeTruthy();
  const { confirmation_text } = (await impact.json()) as {
    confirmation_text: string | null;
  };
  const purge = await request.post(`${base}/data/projects/${projectId}/purge`, {
    data: { confirmation: confirmation_text },
  });
  expect(
    purge.ok(),
    `purge of ${projectId}: ${await purge.text()}`,
  ).toBeTruthy();
}

test.afterAll(async ({ playwright }) => {
  if (!stack || refusal !== null || created.length === 0) return;
  const request = await playwright.request.newContext();
  try {
    for (const projectId of created.splice(0))
      await removeProject(request, projectId);
  } finally {
    await request.dispose();
  }
});

test("the dashboard shows the numbers the overview endpoint returns", async ({
  page,
  request,
}) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Tổng quan" })).toBeVisible();
  await expect
    .poll(async () => digits(await statValue(page, "Dự án")))
    .not.toBe("");
  // The page's default configuration, asked of the API by name.
  await expect(
    page.getByRole("combobox", { name: "Cấu hình phân tích" }),
  ).toContainText(DEFAULT_PROFILE);
  const overview = await api<Overview>(
    request,
    `/overview?profile=${DEFAULT_PROFILE}`,
  );
  expect(overview.profile).toBe(DEFAULT_PROFILE);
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
  const review = await statValue(page, "Đơn vị cảnh báo cần rà");
  if (overview.result_scans === 0) expect(review).toBe("—");
  else expect(digits(review)).toBe(String(overview.units.review));
});

/** The rows of the per-configuration table: one per entry, each with that entry's numbers. */
async function expectRows(page: Page, entries: ProfileTotals[]) {
  const table = page.getByRole("table", { name: "Số liệu theo cấu hình" });
  const rows = table.locator("tbody tr");
  await expect(rows).toHaveCount(entries.length);
  for (const entry of entries) {
    const name =
      entry.profile === null
        ? new RegExp(`^${UNRECORDED}$`)
        : new RegExp(`(^|· )${escape(entry.profile)}$`);
    const row = rows.filter({ has: page.getByRole("cell", { name }) });
    await expect(row, String(entry.profile)).toHaveCount(1);
    const cells = row.locator("td");
    // Cấu hình, Lượt quét, Lượt quét có kết quả được tính, Bản mã nguồn có kết quả, then units.
    expect(digits(await cells.nth(1).innerText())).toBe(
      String(entry.scans.total),
    );
    expect(digits(await cells.nth(2).innerText())).toBe(
      String(entry.result_scans),
    );
    if (entry.result_scans > 0)
      expect(digits(await cells.nth(4).innerText())).toBe(
        String(entry.units.review),
      );
  }
}

test("all standard configurations: their rows, the hidden ones counted, and cards of the same set", async ({
  page,
  request,
}) => {
  const everything = await api<Overview>(request, "/overview");
  const standard = await api<Overview>(
    request,
    `/overview?${STANDARD.map((name) => `profile=${name}`).join("&")}`,
  );
  expect(standard.profiles).toEqual([...STANDARD].sort());
  // by_profile is complete whatever is asked; each standard row is that configuration's overview.
  expect(standard.by_profile).toEqual(everything.by_profile);
  const shown = everything.by_profile.filter(
    (entry) => entry.profile !== null && STANDARD.includes(entry.profile),
  );
  const hidden = everything.by_profile.filter(
    (entry) => entry.profile !== null && !STANDARD.includes(entry.profile),
  ).length;
  const unrecorded = everything.by_profile.some(
    (entry) => entry.profile === null,
  );
  for (const entry of shown) {
    const own = await api<Overview>(
      request,
      `/overview?profile=${entry.profile}`,
    );
    expect(own.units).toEqual(entry.units);
  }

  await page.goto("/?profile=all");
  await expect(
    page.getByRole("combobox", { name: "Cấu hình phân tích" }),
  ).toContainText("Tất cả cấu hình chuẩn");
  // No headline adds the units of several configurations.
  await expect(page.getByText("Đơn vị cảnh báo cần rà")).toHaveCount(0);
  // The cards count the standard configurations only, as the table lists them.
  await expect
    .poll(async () => digits(await statValue(page, "Lượt quét")))
    .toBe(String(standard.scans.total));
  if (shown.length > 0) await expectRows(page, shown);
  else
    await expect(
      page.getByText(
        everything.by_profile.length === 0
          ? "Chưa có lượt quét nào ở cấu hình nào."
          : "Chưa có lượt quét nào ở cấu hình dùng thông thường.",
      ),
    ).toBeVisible();
  const parts = [
    ...(hidden > 0 ? [`${hidden} cấu hình nghiên cứu, thử nghiệm khác`] : []),
    ...(unrecorded ? [UNRECORDED.toLowerCase()] : []),
  ];
  if (parts.length > 0)
    await expect(
      page.getByText(
        `${parts.join(" và ")} (đang ẩn); đánh dấu “${RESEARCH_LABEL}” để xem từng cấu hình.`,
        { exact: true },
      ),
    ).toBeVisible();
  else await expect(page.getByText(/\(đang ẩn\)/)).toHaveCount(0);
});

test("every configuration in the research view: one row per by_profile entry, unrecorded scans included", async ({
  page,
  request,
}) => {
  const everything = await api<Overview>(request, "/overview");
  expect(everything.profiles).toBeNull();
  await page.goto("/?profile=all&research=true");
  await expect(
    page.getByRole("combobox", { name: "Cấu hình phân tích" }),
  ).toContainText("Mọi cấu hình (kể cả nghiên cứu, thử nghiệm)");
  await expect(page.getByText("Đơn vị cảnh báo cần rà")).toHaveCount(0);
  await expect
    .poll(async () => digits(await statValue(page, "Lượt quét")))
    .toBe(String(everything.scans.total));
  if (everything.by_profile.length > 0)
    await expectRows(page, everything.by_profile);
  else
    await expect(
      page.getByText("Chưa có lượt quét nào ở cấu hình nào."),
    ).toBeVisible();
  await expect(page.getByText(/\(đang ẩn\)/)).toHaveCount(0);
});

test("a number of the per-configuration table opens the alerts page with its scope and view, and the same count", async ({
  page,
  request,
}) => {
  const everything = await api<Overview>(request, "/overview?scope=all");
  const entry = everything.by_profile.find(
    (item) => item.profile !== null && item.units.review > 0,
  );
  test.skip(!entry, "No configuration has a unit on the review list");
  const profile = entry!.profile!;
  await page.goto("/findings?profile=all&scope=all&research=true");
  const link = page
    .getByRole("region", { name: "Số liệu tổng" })
    .getByRole("link", {
      name: new RegExp(
        `^\\S+ đơn vị Danh sách rà chính của .*${escape(profile)}: `,
      ),
    });
  const shownCount = digits(await link.innerText());
  expect(shownCount).toBe(String(entry!.units.review));
  await link.click();
  await page.waitForURL(/\/findings\?/);
  const url = new URL(page.url());
  expect(url.searchParams.get("profile")).toBe(profile);
  expect(url.searchParams.get("list")).toBe("review");
  expect(url.searchParams.get("scope")).toBe("all");
  expect(url.searchParams.get("research")).toBe("true");
  const units = await api<{ total: number }>(
    request,
    `/units?profile=${profile}&list=review&scope=all&limit=1`,
  );
  expect(String(units.total)).toBe(shownCount);
  const shown = page
    .getByRole("region", { name: "Số liệu tổng" })
    .getByText("Danh sách rà chính:")
    .locator("xpath=following-sibling::dd[1]");
  await expect
    .poll(async () => digits(await shown.innerText()))
    .toBe(shownCount);
});

test("an overview number opens the alerts page with the same configuration and count", async ({
  page,
  request,
}) => {
  const overview = await api<Overview>(
    request,
    `/overview?profile=${DEFAULT_PROFILE}`,
  );
  test.skip(
    overview.result_scans === 0,
    `No ${DEFAULT_PROFILE} scan holds a result`,
  );
  await page.goto("/");
  await page
    .getByRole("link", { name: "Mở danh sách rà chính ở trang Cảnh báo" })
    .click();
  await page.waitForURL(/\/findings\?/);
  const url = new URL(page.url());
  expect(url.searchParams.get("profile")).toBe(DEFAULT_PROFILE);
  expect(url.searchParams.get("list")).toBe("review");
  const units = await api<{ total: number }>(
    request,
    `/units?profile=${DEFAULT_PROFILE}&list=review&limit=1`,
  );
  expect(units.total).toBe(overview.units.review);
  const shown = page
    .getByRole("region", { name: "Số liệu tổng" })
    .getByText("Danh sách rà chính:")
    .locator("xpath=following-sibling::dd[1]");
  expect(digits(await shown.innerText())).toBe(String(overview.units.review));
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

  // The page shows them: the first listed scan with a result, read from its row. A new test stack
  // has no scan before the upload test below: nothing to compare yet.
  test.skip(
    !listed.items.some((scan) => scan.counts),
    "No listed scan holds a result",
  );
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
  const response = await request.post(`${stack}/api/v1/projects`, {
    data: { name, description: "Kiểm thử đầu cuối (app-completion)" },
  });
  expect(response.status()).toBe(201);
  const project = (await response.json()) as { id: string };
  created.push(project.id);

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
