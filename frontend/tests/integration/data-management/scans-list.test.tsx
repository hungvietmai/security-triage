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

const ARCHIVED = {
  state: "archived" as const,
  archived_at: "2026-12-15T08:00:00Z",
  trashed_at: null,
  held_by: null,
  protection: null,
  protection_reason: null,
};

function rows() {
  return main().getAllByRole("row").slice(1);
}

describe("Scan list and data management", () => {
  it("shows archived scans only when asked, marked as archived", async () => {
    const project = makeProject({ name: "Alpha" });
    db.projects = [project];
    db.scans = [
      makeScan({ project_id: project.id, created_at: "2026-12-02T00:00:00Z" }),
      makeScan({
        project_id: project.id,
        created_at: "2026-12-01T00:00:00Z",
        lifecycle: ARCHIVED,
      }),
    ];
    const { user, router } = await renderApp("/scans");
    await waitFor(() => expect(rows()).toHaveLength(1));

    await user.click(
      main().getByRole("checkbox", { name: "Hiện lượt quét đã lưu trữ" }),
    );
    await waitFor(() => expect(rows()).toHaveLength(2));
    expect(router.state.location.search).toMatchObject({
      include_archived: true,
    });
    expect(within(rows()[1]).getByText("Lưu trữ")).toBeInTheDocument();
  });

  it("moves the selected scans to the trash", async () => {
    const project = makeProject({ name: "Alpha" });
    db.projects = [project];
    const first = makeScan({ project_id: project.id });
    const second = makeScan({
      project_id: project.id,
      status: "failed",
      tool_runs: [],
    });
    db.scans = [first, second];
    const { user } = await renderApp("/scans");
    await waitFor(() => expect(rows()).toHaveLength(2));

    await user.click(
      main().getByRole("checkbox", { name: "Chọn mọi lượt quét trên trang" }),
    );
    const bar = main().getByRole("region", {
      name: "Thao tác với các mục đã chọn",
    });
    await user.click(
      within(bar).getByRole("button", { name: "Chuyển vào Thùng rác" }),
    );
    const dialog = await screen.findByRole("dialog", {
      name: "Chuyển vào Thùng rác",
    });
    expect(
      await within(dialog).findByText("2 mục đã chọn"),
    ).toBeInTheDocument();
    await user.click(
      await within(dialog).findByRole("button", {
        name: "Chuyển vào Thùng rác",
      }),
    );
    await within(dialog).findByText(/Đã thực hiện 2 mục/);
    await user.click(within(dialog).getByRole("button", { name: "Đóng" }));
    expect(await main().findByText("Chưa có lượt quét")).toBeInTheDocument();
    expect(db.scans.every((scan) => scan.lifecycle?.trashed_at)).toBe(true);
  });

  it("says on a scan's page that it is in the trash and restores it", async () => {
    const project = makeProject({ name: "Alpha" });
    db.projects = [project];
    const scan = makeScan({
      project_id: project.id,
      lifecycle: {
        ...ARCHIVED,
        state: "trashed",
        archived_at: null,
        trashed_at: "2026-12-15T08:00:00Z",
      },
    });
    db.scans = [scan];
    const { user } = await renderApp(`/scans/${scan.id}`);

    expect(
      await main().findByText("Lượt quét này đang ở Thùng rác"),
    ).toBeInTheDocument();
    await user.click(
      main().getByRole("button", {
        name: `Khôi phục: lượt quét ${scan.id.slice(0, 8)}`,
      }),
    );
    const dialog = await screen.findByRole("dialog", { name: "Khôi phục" });
    await user.click(
      await within(dialog).findByRole("button", { name: "Khôi phục" }),
    );
    await within(dialog).findByText(/Đã thực hiện 1 mục/);
    await user.click(within(dialog).getByRole("button", { name: "Đóng" }));
    await waitFor(() =>
      expect(
        main().queryByText("Lượt quét này đang ở Thùng rác"),
      ).not.toBeInTheDocument(),
    );
    expect(
      main().getByRole("button", {
        name: `Chuyển vào Thùng rác: lượt quét ${scan.id.slice(0, 8)}`,
      }),
    ).toBeInTheDocument();
  });

  it("names the project when a scan is in the trash with it", async () => {
    const project = makeProject({
      name: "Alpha",
      trashed_at: "2026-12-15T08:00:00Z",
    });
    db.projects = [project];
    const scan = makeScan({ project_id: project.id });
    db.scans = [scan];
    await renderApp(`/scans/${scan.id}`);
    expect(
      await main().findByText(/Nằm trong dự án ở Thùng rác\./),
    ).toBeInTheDocument();
    expect(
      main().queryByRole("button", { name: /^Khôi phục:/ }),
    ).not.toBeInTheDocument();
  });
});
