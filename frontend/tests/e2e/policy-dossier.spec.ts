import { expect, test, type Page } from "@playwright/test";
import { makeScan, makeUnit } from "@/testing/mocks/db";
import { makeDossier, makePolicy } from "@/testing/mocks/policy-data";
import type { Schemas } from "@/types/api";

/** Mocked HTTP API (no backend): a policy scan with one unit on the reference list. */
async function installPolicyApi(page: Page) {
  const scan = makeScan({
    profile: "minimal-v0.2",
    unit_counts: { P1: 0, P2: 0, U: 0, P3: 1, P4: 0 },
    disposition_counts: { review: 1, filtered: 0, reference: 1 },
  });
  const unit = makeUnit({
    path: "app.py",
    priority: "P3",
    tools: ["bandit"],
    review_list: {
      version: "evidence-list-py-v1",
      list: "reference",
      reason: null,
    },
  });
  const policy = makePolicy(scan.id);
  const dossier = makeDossier(unit.id, {
    state: "conditional",
    list: "reference",
    assumptions: [
      { id: "library_model", applies_to: "A-LIBRARY", declared: false },
    ],
  });
  const dossierPath = `/scans/${scan.id}/units/${unit.id}/dossier`;
  const unhandled: string[] = [];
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
    if (path === `/scans/${scan.id}`) return reply(scan);
    if (path === `/scans/${scan.id}/units`)
      return reply({
        items: [unit],
        total: 1,
        limit: 20,
        offset: 0,
      } satisfies Schemas["UnitPage"]);
    if (path === `/scans/${scan.id}/units/${unit.id}`) return reply(unit);
    if (path === `/scans/${scan.id}/report`)
      return reply({ detail: "n/a" }, 404);
    if (path === `/scans/${scan.id}/policy`) return reply(policy);
    if (path === dossierPath) return reply(dossier);
    // The review sheet (a reviewer's verdicts): none recorded in this fixture.
    if (path === `/scans/${scan.id}/reviews`)
      return reply({
        scan_id: scan.id,
        scan_status: scan.status,
        profile: scan.profile,
        counts: {
          units: 0,
          review_list: 0,
          reviewed: 0,
          reviewed_on_review_list: 0,
          confirmed: 0,
          false_positive: 0,
          uncertain: 0,
        },
        items: [],
      } satisfies Schemas["ScanReviewSheet"]);
    if (path === `/scans/${scan.id}/units/${unit.id}/reviews`)
      return reply({
        unit_id: unit.id,
        unit_key: unit.unit_key,
        current: null,
        history: [],
      } satisfies Schemas["UnitReviewHistory"]);
    unhandled.push(`${request.method()} ${path}`);
    return reply({ detail: "Unexpected browser test API request" }, 500);
  });
  return { scan, unit, dossierPath, unhandled };
}

test.describe("Mocked HTTP API (no backend): policy state and dossier", () => {
  test("shows the policy card and a unit's state, assumptions and dossier link", async ({
    page,
  }) => {
    const api = await installPolicyApi(page);
    await page.goto(`/scans/${api.scan.id}`);
    const main = page.getByRole("main");
    await expect(
      main.getByLabel("Chính sách lọc theo bằng chứng").getByText("Đầy đủ: có"),
    ).toBeVisible();

    await main.getByRole("button", { name: "Xem đơn vị app.py:12" }).click();
    const section = page.getByRole("dialog").getByRole("region", {
      name: "Hồ sơ bằng chứng và trạng thái chính sách",
    });
    await expect(
      section.getByText("Có điều kiện: cần các giả định dưới đây"),
    ).toBeVisible();
    await expect(section.getByText("library_model").first()).toBeVisible();
    await expect(
      section.getByText(
        "Trạng thái này mô tả bằng chứng của quy tắc, không phải kết luận rằng mã an toàn.",
      ),
    ).toBeVisible();
    await expect(
      section.getByRole("link", { name: "Tải hồ sơ (JSON)" }),
    ).toHaveAttribute("href", `/api/v1${api.dossierPath}`);
    expect(api.unhandled).toEqual([]);
  });
});
