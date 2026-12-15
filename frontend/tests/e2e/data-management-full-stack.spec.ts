import { expect, test, type APIRequestContext } from "@playwright/test";
import { zipSync, strToU8 } from "fflate";
import {
  demoStackRefusal,
  refuseResearchData,
} from "@test/e2e/support/stack-guard";

/**
 * Data management in a real browser against the COMPLETE stack (API, PostgreSQL, SeaweedFS, Redis):
 *
 *   FULL_STACK_URL=http://127.0.0.1:55173 npx playwright test data-management-full-stack
 *
 * Two projects are made through the API: one with an uploaded source (an archive in the object
 * store), one the user protects. Selecting both on the project list and moving them to the trash
 * moves the first and refuses the protected one with its reason; the first is then deleted
 * permanently from the trash page after typing its name, and the API no longer knows it. The
 * protected project is unprotected and deleted after the test. It refuses the demo stack
 * (tests/e2e/support/stack-guard.ts) and leaves nothing behind.
 */
const stack = process.env.FULL_STACK_URL;
const refusal = demoStackRefusal(stack);
const created: string[] = [];

test.skip(!stack, "Set FULL_STACK_URL to run against the complete stack");
test.skip(refusal !== null, refusal ?? "");
// Nor on a stack that holds research data, e.g. a copy of the demo (FULL_STACK_ALLOW_RESEARCH_DATA).
test.beforeAll(async ({ playwright }) => {
  await refuseResearchData(playwright, stack);
});
test.use({ baseURL: stack });

const api = (path: string) => `${stack}/api/v1${path}`;

async function project(request: APIRequestContext, name: string) {
  const response = await request.post(api("/projects"), { data: { name } });
  expect(response.status()).toBe(201);
  const { id } = (await response.json()) as { id: string };
  created.push(id);
  return id;
}

test.afterAll(async ({ playwright }) => {
  if (!stack || refusal !== null) return;
  const request = await playwright.request.newContext();
  try {
    for (const id of created.splice(0)) {
      const found = await request.get(api(`/projects/${id}`));
      if (found.status() === 404) continue;
      await request.put(api(`/projects/${id}/protection`), {
        data: { protection: null, confirm_removal: true },
      });
      await request.post(api(`/data/projects/${id}/trash`));
      const impact = await request.get(api(`/data/projects/${id}/impact`), {
        params: { action: "purge" },
      });
      const { confirmation_text } = (await impact.json()) as {
        confirmation_text: string | null;
      };
      const purge = await request.post(api(`/data/projects/${id}/purge`), {
        data: { confirmation: confirmation_text },
      });
      expect(purge.ok(), await purge.text()).toBeTruthy();
    }
  } finally {
    await request.dispose();
  }
});

test("trash a selection, see the protected one refused, then delete from the trash", async ({
  page,
  request,
}) => {
  const stamp = new Date().toISOString();
  const freeName = `E2E quản lý dữ liệu ${stamp}`;
  const keptName = `E2E được bảo vệ ${stamp}`;
  const free = await project(request, freeName);
  const kept = await project(request, keptName);
  const archive = zipSync({ "mau/app.py": strToU8("print('xin chao')\n") });
  const upload = await request.post(api(`/projects/${free}/snapshots`), {
    multipart: {
      file: {
        name: "mau.zip",
        mimeType: "application/zip",
        buffer: Buffer.from(archive),
      },
    },
  });
  expect(upload.status()).toBe(201);
  const protect = await request.put(api(`/projects/${kept}/protection`), {
    data: { protection: "user", reason: "Kiểm thử bảo vệ" },
  });
  expect(protect.ok()).toBeTruthy();

  await page.goto("/projects");
  const main = page.getByRole("main");
  await main.getByRole("checkbox", { name: `Chọn dự án ${freeName}` }).check();
  await main.getByRole("checkbox", { name: `Chọn dự án ${keptName}` }).check();
  const bar = main.getByRole("region", {
    name: "Thao tác với các mục đã chọn",
  });
  await expect(bar.getByText("Đã chọn 2 mục")).toBeVisible();
  await bar.getByRole("button", { name: "Chuyển vào Thùng rác" }).click();

  const dialog = page.getByRole("dialog", { name: "Chuyển vào Thùng rác" });
  await expect(
    dialog.getByText(/đang được bảo vệ: Kiểm thử bảo vệ/),
  ).toBeVisible();
  // The preview counts what goes: one project, its uploaded source and its stored archive.
  await expect(dialog.getByRole("region", { name: "Phạm vi" })).toBeVisible();
  await dialog
    .getByRole("button", { name: "Chuyển vào Thùng rác 1 mục" })
    .click();
  await expect(
    dialog.getByText(/Đã thực hiện 1 mục, 1 mục không thực hiện được/),
  ).toBeVisible();
  await dialog.getByRole("button", { name: "Đóng" }).click();

  const trashed = await request.get(api("/projects"), {
    params: { state: "trashed", limit: 100 },
  });
  const names = (
    (await trashed.json()) as { items: { name: string }[] }
  ).items.map((p) => p.name);
  expect(names).toContain(freeName);
  expect(names).not.toContain(keptName);

  await page.goto("/trash");
  await page
    .getByRole("button", { name: `Xóa vĩnh viễn: ${freeName}` })
    .click();
  const purge = page.getByRole("dialog", { name: "Xóa vĩnh viễn" });
  await expect(
    purge.getByText("Không thể hoàn tác", { exact: true }),
  ).toBeVisible();
  const confirm = purge.getByRole("button", { name: "Xóa vĩnh viễn" });
  await expect(confirm).toBeDisabled();
  await purge.getByLabel(`Gõ «${freeName}» để xác nhận`).fill(freeName);
  await confirm.click();
  await expect(purge.getByText(/Đã thực hiện 1 mục/)).toBeVisible();
  await purge.getByRole("button", { name: "Đóng" }).click();

  expect((await request.get(api(`/projects/${free}`))).status()).toBe(404);
  expect((await request.get(api(`/projects/${kept}`))).status()).toBe(200);

  // Removing a user protection asks first; the API refuses it without the confirmation.
  const unconfirmed = await request.put(api(`/projects/${kept}/protection`), {
    data: { protection: null },
  });
  expect(unconfirmed.status()).toBe(409);
  await page.goto(`/projects/${kept}`);
  await page.getByRole("button", { name: "Bỏ bảo vệ" }).click();
  const unprotect = page.getByRole("dialog", { name: "Bỏ bảo vệ dự án?" });
  await expect(unprotect.getByText(`dự án «${keptName}»`)).toBeVisible();
  await unprotect.getByRole("button", { name: "Bỏ bảo vệ" }).click();
  await expect(
    page.getByRole("button", { name: "Bảo vệ dự án" }),
  ).toBeVisible();
  const after = (await (
    await request.get(api(`/projects/${kept}`))
  ).json()) as { protection: string | null };
  expect(after.protection).toBeNull();
});
