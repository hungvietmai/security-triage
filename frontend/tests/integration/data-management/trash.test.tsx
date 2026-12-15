import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";
import { env } from "@/config/env";
import { db, makeScan } from "@/testing/mocks/db";
import { server } from "@test/support/server";
import {
  mainContent as main,
  makeProject,
  renderApp,
  screen,
  waitFor,
  within,
} from "@test/support/test-utils";

const TRASHED = "2026-12-15T08:00:00Z";

describe("Trash page", () => {
  it("restores a project, which comes back to the projects in use", async () => {
    db.projects = [
      makeProject({ name: "Thử nghiệm E2E", trashed_at: TRASHED }),
    ];
    const { user, router } = await renderApp("/trash");

    expect(
      await main().findByRole("heading", { name: "Thùng rác", level: 1 }),
    ).toBeInTheDocument();
    const table = await main().findByRole("table", {
      name: "Mục trong Thùng rác",
    });
    expect(
      within(table).getByRole("link", { name: "Thử nghiệm E2E" }),
    ).toBeInTheDocument();

    await user.click(
      within(table).getByRole("button", { name: "Khôi phục: Thử nghiệm E2E" }),
    );
    const dialog = await screen.findByRole("dialog", { name: "Khôi phục" });
    await user.click(
      await within(dialog).findByRole("button", { name: "Khôi phục" }),
    );
    await within(dialog).findByText(/Đã thực hiện 1 mục/);
    await user.click(within(dialog).getByRole("button", { name: "Đóng" }));
    expect(await main().findByText("Thùng rác trống")).toBeInTheDocument();

    await router.navigate({ to: "/projects", search: { page: 1 } });
    expect(await main().findByText("Thử nghiệm E2E")).toBeInTheDocument();
  });

  it("deletes permanently only when the exact name is typed", async () => {
    const project = makeProject({ name: "Dữ liệu rác", trashed_at: TRASHED });
    db.projects = [project];
    db.scans = [makeScan({ project_id: project.id })];
    const { user } = await renderApp("/trash");

    await user.click(
      await main().findByRole("button", { name: "Xóa vĩnh viễn: Dữ liệu rác" }),
    );
    const dialog = await screen.findByRole("dialog", { name: "Xóa vĩnh viễn" });
    expect(
      await within(dialog).findByText("Không thể hoàn tác"),
    ).toBeInTheDocument();
    const input = within(dialog).getByLabelText("Gõ «Dữ liệu rác» để xác nhận");
    const confirm = within(dialog).getByRole("button", {
      name: "Xóa vĩnh viễn",
    });
    expect(confirm).toBeDisabled();
    await user.type(input, "dữ liệu rác");
    expect(confirm).toBeDisabled();
    await user.clear(input);
    await user.type(input, "Dữ liệu rác");
    expect(confirm).toBeEnabled();

    await user.click(confirm);
    await within(dialog).findByText(/Đã thực hiện 1 mục/);
    await user.click(within(dialog).getByRole("button", { name: "Đóng" }));
    expect(await main().findByText("Thùng rác trống")).toBeInTheDocument();
    expect(db.projects).toEqual([]);
    expect(db.scans).toEqual([]);
  });

  it("counts the files no record names, and says when it could not", async () => {
    const project = makeProject({ name: "Có tệp lẻ", trashed_at: TRASHED });
    db.projects = [project];
    db.scans = [
      makeScan({ project_id: project.id }),
      makeScan({ project_id: project.id, status: "failed", tool_runs: [] }),
    ];
    const { user } = await renderApp("/trash");

    await user.click(
      await main().findByRole("button", { name: "Xóa vĩnh viễn: Có tệp lẻ" }),
    );
    const dialog = await screen.findByRole("dialog", { name: "Xóa vĩnh viễn" });
    const counts = await within(dialog).findByLabelText("Phạm vi ảnh hưởng");
    const label =
      "Tệp chưa được ghi nhận trong thư mục lượt quét (cũng bị xóa)";
    const row = within(counts).getByText(label).closest("div") as HTMLElement;
    expect(within(row).getByText("1 (512 B)")).toBeInTheDocument();
  });

  it("says which removals the system finishes in the background", async () => {
    const project = makeProject({ name: "Lớn", trashed_at: TRASHED });
    db.projects = [project];
    db.scans = [makeScan({ project_id: project.id })];
    server.use(
      http.post(`${env.API_URL}/data/actions`, async ({ request }) => {
        const body = (await request.json()) as { items: { id: string }[] };
        db.projects = [];
        return HttpResponse.json({
          action: "purge",
          results: [
            {
              kind: "project",
              id: body.items[0].id,
              label: "Lớn",
              outcome: "done",
              detail: null,
              blockers: [],
            },
          ],
          done: 1,
          refused: 0,
          pending_storage_deletions: 3,
          scheduled_storage_deletions: 1,
        });
      }),
    );
    const { user } = await renderApp("/trash");

    await user.click(
      await main().findByRole("button", { name: "Xóa vĩnh viễn: Lớn" }),
    );
    const dialog = await screen.findByRole("dialog", { name: "Xóa vĩnh viễn" });
    await user.type(
      await within(dialog).findByLabelText("Gõ «Lớn» để xác nhận"),
      "Lớn",
    );
    await user.click(
      within(dialog).getByRole("button", { name: "Xóa vĩnh viễn" }),
    );
    expect(
      await within(dialog).findByText(
        /3 mục lưu trữ \(tệp hoặc thư mục lượt quét\) chưa xóa xong/,
      ),
    ).toBeInTheDocument();
    expect(
      within(dialog).getByText(/Thư mục của 1 lượt quét vừa có worker/),
    ).toBeInTheDocument();
  });

  it("deletes a selection only while it is the set the preview showed", async () => {
    const one = makeProject({ name: "Một", trashed_at: TRASHED });
    const two = makeProject({ name: "Hai", trashed_at: TRASHED });
    db.projects = [one, two];
    const { user } = await renderApp("/trash");

    await user.click(
      await main().findByRole("checkbox", { name: "Chọn mọi mục trên trang" }),
    );
    await user.click(
      within(
        main().getByRole("region", { name: "Thao tác với các mục đã chọn" }),
      ).getByRole("button", { name: "Xóa vĩnh viễn" }),
    );
    const dialog = await screen.findByRole("dialog", { name: "Xóa vĩnh viễn" });
    const label = await within(dialog).findByText(
      /^Gõ «xóa vĩnh viễn 2 mục #[0-9a-f]{6}» để xác nhận$/,
    );
    const text = /«(.+)»/.exec(label.textContent ?? "")?.[1];
    const shown = within(dialog).getByLabelText(label.textContent ?? "");
    // Another tab restores one of the two before the deletion runs.
    two.trashed_at = null;
    await user.type(shown, text ?? "");
    await user.click(
      within(dialog).getByRole("button", { name: "Xóa vĩnh viễn" }),
    );

    expect(
      await within(dialog).findByText(/Phạm vi xóa đã thay đổi/),
    ).toBeInTheDocument();
    expect(db.projects).toHaveLength(2); // nothing deleted
    // The new preview names the new set; its text must be typed again.
    const again = await within(dialog).findByLabelText(
      /^Gõ «xóa vĩnh viễn 1 mục #[0-9a-f]{6}» để xác nhận$/,
    );
    expect(again).toHaveValue("");
  });

  it("restores a project and a scan trashed inside it in one action", async () => {
    const project = makeProject({ name: "Chứa", trashed_at: TRASHED });
    db.projects = [project];
    const scan = makeScan({
      project_id: project.id,
      lifecycle: {
        state: "trashed",
        archived_at: null,
        trashed_at: "2026-12-15T07:00:00Z",
        held_by: null,
        protection: null,
        protection_reason: null,
      },
    });
    db.scans = [scan];
    const { user } = await renderApp("/trash");

    await user.click(
      await main().findByRole("checkbox", { name: "Chọn mọi mục trên trang" }),
    );
    await user.click(
      within(
        main().getByRole("region", { name: "Thao tác với các mục đã chọn" }),
      ).getByRole("button", { name: "Khôi phục" }),
    );
    const dialog = await screen.findByRole("dialog", { name: "Khôi phục" });
    const restore = await within(dialog).findByRole("button", {
      name: "Khôi phục",
    });
    // Nothing is refused for "the project is in the trash": it comes back first.
    expect(within(dialog).queryByText("Không thực hiện được")).toBeNull();
    await user.click(restore);
    expect(
      await within(dialog).findByText(/Đã thực hiện 2 mục/),
    ).toBeInTheDocument();
    expect(db.projects[0].trashed_at).toBeNull();
    expect(db.scans[0].lifecycle?.trashed_at).toBeNull();
  });

  it("restores a scan only after the project that holds it", async () => {
    const project = makeProject({ name: "Chứa", trashed_at: TRASHED });
    db.projects = [project];
    const scan = makeScan({
      project_id: project.id,
      lifecycle: {
        state: "trashed",
        archived_at: null,
        trashed_at: "2026-12-15T07:00:00Z",
        held_by: null,
        protection: null,
        protection_reason: null,
      },
    });
    db.scans = [scan];
    await renderApp("/trash");

    const label = `lượt quét ${scan.id.slice(0, 8)} · ${scan.profile}`;
    const restore = await main().findByRole("button", {
      name: `Khôi phục: ${label}`,
    });
    expect(restore).toBeDisabled();
    await waitFor(() =>
      expect(
        main().getByText(
          "Nằm trong một dự án hoặc bản mã nguồn cũng ở Thùng rác: khôi phục mục chứa nó trước.",
        ),
      ).toBeInTheDocument(),
    );
    expect(
      main().getByRole("button", { name: "Khôi phục: Chứa" }),
    ).toBeEnabled();
  });
});
