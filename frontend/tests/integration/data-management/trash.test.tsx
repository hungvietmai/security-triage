import { describe, expect, it } from "vitest";
import { db, makeScan } from "@/testing/mocks/db";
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
