import { expect, test, type Page } from "@playwright/test";
import { makeScan } from "@/testing/mocks/db";
import type { Schemas } from "@/types/api";

type Scan = Schemas["ScanRead"];

/** Mocked HTTP API (no backend): a running scan that is cancelled, then started again. */
async function installLifecycleApi(page: Page) {
  const scan: Scan = makeScan({
    status: "running",
    finished_at: null,
    worker: "celery@worker-1",
    lease_expires_at: "2026-12-01T08:03:00Z",
    tool_runs: [],
  });
  let retry: Scan | undefined;
  const unhandled: string[] = [];
  let retryRequests = 0;
  await page.route("**/api/v1/**", async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname.replace("/api/v1", "");
    const reply = (json: unknown, status = 200) =>
      route.fulfill({ status, json });
    if (path === "/health/ready")
      return reply({
        status: "ok",
        checks: { postgres: "ok", redis: "ok", storage: "ok", worker: "ok" },
        workers: [],
      } satisfies Schemas["Readiness"]);
    if (path === `/scans/${scan.id}` && request.method() === "GET")
      return reply(scan);
    if (path === `/scans/${scan.id}/cancel` && request.method() === "POST") {
      Object.assign(scan, {
        status: "cancelled",
        finished_at: "2026-12-01T08:01:00Z",
        error_message:
          "Cancelled by the user before the scan finished; no result was stored.",
        lease_expires_at: null,
      } satisfies Partial<Scan>);
      return reply(scan);
    }
    if (path === `/scans/${scan.id}/retry` && request.method() === "POST") {
      retryRequests++;
      retry ??= makeScan({
        status: "queued",
        started_at: null,
        finished_at: null,
        tool_runs: [],
        retry_of: scan.id,
      });
      scan.retried_by = retry.id;
      return reply(
        {
          scan_id: retry.id,
          snapshot_id: retry.snapshot.id,
          status: retry.status,
        } satisfies Schemas["ScanAccepted"],
        202,
      );
    }
    if (retry && path === `/scans/${retry.id}`) return reply(retry);
    unhandled.push(`${request.method()} ${path}`);
    return reply({ detail: "Unexpected browser test API request" }, 500);
  });
  return {
    scan,
    get retry() {
      return retry;
    },
    get retryRequests() {
      return retryRequests;
    },
    assertHandled() {
      expect(unhandled).toEqual([]);
    },
  };
}

test("cancels a running scan, then starts it again once and follows the new scan", async ({
  page,
}) => {
  const api = await installLifecycleApi(page);
  await page.goto(`/scans/${api.scan.id}`);
  const main = page.getByRole("main");
  await expect(
    main.getByText(/Worker celery@worker-1 đang chạy/),
  ).toBeVisible();
  await main.getByRole("button", { name: "Hủy lượt quét" }).click();
  await expect(main.getByText("Lượt quét đã bị hủy")).toBeVisible();
  await expect(main.getByText("Đã hủy", { exact: true })).toBeVisible();
  // A scan without a result shows no list, counts or comparison form.
  await expect(main.getByRole("table")).toHaveCount(0);
  await expect(main.getByLabel("Mã lượt quét mốc")).toHaveCount(0);

  await main.getByRole("button", { name: "Quét lại" }).click();
  await expect(page).toHaveURL(new RegExp(`/scans/${api.retry!.id}(\\?|$)`));
  await expect(main.getByText(/Lượt quét này chạy lại lượt/)).toBeVisible();
  await expect(main.getByText("Đang chờ", { exact: true })).toBeVisible();

  // Back on the cancelled scan the page links the retry instead of offering another one.
  await page.goto(`/scans/${api.scan.id}`);
  await expect(
    main.getByRole("link", { name: "Mở lượt quét lại" }),
  ).toBeVisible();
  await expect(main.getByRole("button", { name: "Quét lại" })).toHaveCount(0);
  expect(api.retryRequests).toBe(1);
  api.assertHandled();
});
