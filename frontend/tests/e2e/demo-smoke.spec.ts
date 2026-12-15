import { expect, test, type Page } from "@playwright/test";

/**
 * READ-ONLY smoke test of a running stack, safe for the demo (it holds the thesis's research data):
 *
 *   DEMO_SMOKE_URL=http://127.0.0.1:5180 npx playwright test demo-smoke
 *
 * It opens the main pages, a scan with a result, one unit's sheet (with its dossier when the scan's
 * profile has one) and checks the scan's SARIF download answers. It never writes: every request
 * the page makes other than GET/HEAD is aborted and counted, and the test fails if there was one.
 * It creates, uploads, scans, reviews and deletes nothing, so it leaves no data behind.
 */
const stack = process.env.DEMO_SMOKE_URL;

test.skip(!stack, "Set DEMO_SMOKE_URL to run the read-only smoke test");
test.use({ baseURL: stack });
test.describe.configure({ mode: "serial" });

const writes: string[] = [];

async function readOnly(page: Page) {
  await page.route("**/*", (route) => {
    const method = route.request().method();
    if (method === "GET" || method === "HEAD") return route.continue();
    writes.push(`${method} ${route.request().url()}`);
    return route.abort();
  });
}

test.beforeEach(async ({ page }) => {
  await readOnly(page);
});

test.afterAll(() => {
  expect(writes, "requests other than GET/HEAD were attempted").toEqual([]);
});

type ScanItem = {
  id: string;
  profile: string | null;
  counts: null | { units: number };
};

test("the main pages open", async ({ page }) => {
  for (const [path, heading] of [
    ["/", "Tổng quan"],
    ["/projects", "Dự án"],
    ["/scans", "Lượt quét"],
    ["/findings", "Cảnh báo"],
    ["/trash", "Thùng rác"],
    ["/system", "Hệ thống"],
  ] as const) {
    await page.goto(path);
    await expect(
      page.getByRole("heading", { name: heading, level: 1 }),
      path,
    ).toBeVisible();
  }
  await page.goto("/projects");
  const first = page
    .getByRole("main")
    .getByRole("table")
    .getByRole("link")
    .first();
  if ((await first.count()) > 0) {
    await first.click();
    await expect(page.getByRole("tab", { name: "Mã nguồn" })).toBeVisible();
  }
});

test("a scan's unit sheet and SARIF answer", async ({ page, request }) => {
  const listed = await request.get(`${stack}/api/v1/scans`, {
    params: { limit: 50 },
  });
  expect(listed.ok()).toBeTruthy();
  const scan = ((await listed.json()) as { items: ScanItem[] }).items.find(
    (item) => (item.counts?.units ?? 0) > 0,
  );
  test.skip(!scan, "No listed scan holds a unit");
  const scanId = scan!.id;

  await page.goto(`/scans/${scanId}`);
  const units = page
    .getByRole("main")
    .getByRole("table", { name: "Đơn vị", exact: true });
  await expect(units.getByRole("button").first()).toBeVisible({
    timeout: 30_000,
  });
  await units
    .getByRole("button", { name: /^Xem đơn vị / })
    .first()
    .click();
  const sheet = page.getByRole("dialog", { name: "Chi tiết đơn vị" });
  await expect(sheet).toBeVisible();
  await expect(sheet.getByText("Phiếu thẩm định").first()).toBeVisible();
  // A profile with a safety policy (minimal-v0.x) gives every unit an evidence dossier.
  if (scan!.profile?.startsWith("minimal-"))
    await expect(
      sheet.getByRole("region", {
        name: "Hồ sơ bằng chứng và trạng thái chính sách",
      }),
    ).toBeVisible({ timeout: 30_000 });

  const sarif = await request.get(
    `${stack}/api/v1/scans/${scanId}/report.sarif`,
  );
  expect(sarif.status()).toBe(200);
  const log = (await sarif.json()) as { version: string; runs: unknown[] };
  expect(log.version).toBe("2.1.0");
  expect(Array.isArray(log.runs)).toBeTruthy();
});
