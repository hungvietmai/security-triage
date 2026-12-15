import { describe, expect, it } from "vitest";
import { db, makeScan, makeUnit } from "@/testing/mocks/db";
import { makeSnapshot, sourcesDb } from "@/testing/mocks/sources-data";
import {
  mainContent as main,
  makeProject,
  renderApp,
  screen,
  waitFor,
  within,
} from "@test/support/test-utils";

function seed({ running = false } = {}) {
  const project = makeProject({ name: "Ứng dụng web" });
  db.projects = [project];
  const snapshot = makeSnapshot({ project_id: project.id });
  sourcesDb.snapshots = [snapshot];
  const source = { ...makeScan().snapshot, id: snapshot.id };
  const completed = makeScan({ project_id: project.id, snapshot: source });
  const other = makeScan({
    project_id: project.id,
    snapshot: source,
    status: running ? "running" : "failed",
    tool_runs: [],
  });
  db.scans = [completed, other];
  db.units[completed.id] = [makeUnit(), makeUnit(), makeUnit()];
  return { project, completed, other };
}

describe("Impact dialog", () => {
  it("shows everything a project holds before it goes to the trash", async () => {
    const { project } = seed();
    const { user } = await renderApp(`/projects/${project.id}`);

    await user.click(
      await main().findByRole("button", {
        name: "Chuyển vào Thùng rác: Ứng dụng web",
      }),
    );
    const dialog = await screen.findByRole("dialog", {
      name: "Chuyển vào Thùng rác",
    });
    const counts = await within(dialog).findByLabelText("Phạm vi ảnh hưởng");
    const row = (label: string) =>
      within(counts).getByText(label).closest("div") as HTMLElement;
    expect(within(row("Bản mã nguồn")).getByText("1")).toBeInTheDocument();
    expect(
      within(row("Lượt quét")).getByText("2 (Hoàn tất 1, Thất bại 1)"),
    ).toBeInTheDocument();
    expect(within(row("Đơn vị cảnh báo")).getByText("3")).toBeInTheDocument();
    expect(
      within(row("Archive mã nguồn")).getByText(/^1 \(/),
    ).toBeInTheDocument();

    await user.click(
      within(dialog).getByRole("button", { name: "Chuyển vào Thùng rác" }),
    );
    expect(
      await within(dialog).findByText(/Đã thực hiện 1 mục/),
    ).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Đóng" }));
    expect(
      await main().findByText("Dự án này đang ở Thùng rác"),
    ).toBeInTheDocument();
    expect(
      main().getByRole("button", { name: "Khôi phục: Ứng dụng web" }),
    ).toBeInTheDocument();
    expect(
      main().getByText(
        "Dự án đang ở Thùng rác: khôi phục để quét hay tải mã nguồn lên.",
      ),
    ).toBeInTheDocument();
  });

  it("names a running scan as the reason and keeps the action disabled", async () => {
    const { project, other } = seed({ running: true });
    const { user } = await renderApp(`/projects/${project.id}`);

    await user.click(
      await main().findByRole("button", {
        name: "Chuyển vào Thùng rác: Ứng dụng web",
      }),
    );
    const dialog = await screen.findByRole("dialog", {
      name: "Chuyển vào Thùng rác",
    });
    expect(
      await within(dialog).findByText("Không thực hiện được"),
    ).toBeInTheDocument();
    expect(
      within(dialog).getByText(
        `Còn 1 lượt quét đang chờ hoặc đang chạy (${other.id.slice(0, 8)}). Hủy các lượt quét này trước.`,
      ),
    ).toBeInTheDocument();
    expect(
      within(dialog).getByRole("button", { name: "Chuyển vào Thùng rác" }),
    ).toBeDisabled();
    expect(db.projects[0].trashed_at).toBeNull();
  });

  it("cancels the running scan from the dialog, then the project can go to the trash", async () => {
    const { project, other } = seed({ running: true });
    const { user } = await renderApp(`/projects/${project.id}`);

    await user.click(
      await main().findByRole("button", {
        name: "Chuyển vào Thùng rác: Ứng dụng web",
      }),
    );
    const dialog = await screen.findByRole("dialog", {
      name: "Chuyển vào Thùng rác",
    });
    await user.click(
      await within(dialog).findByRole("button", {
        name: "Hủy lượt quét trước (1)",
      }),
    );
    // Cancelling ends a scan without a result: the scans are named and confirmed first.
    const asking = within(dialog).getByRole("group", {
      name: "Xác nhận hủy lượt quét",
    });
    expect(
      within(asking).getByRole("list", { name: "Lượt quét sẽ bị hủy" }),
    ).toHaveTextContent(other.id.slice(0, 8));
    expect(db.scans.find((scan) => scan.id === other.id)?.status).toBe(
      "running",
    );
    await user.click(
      within(asking).getByRole("button", { name: "Xác nhận hủy 1 lượt quét" }),
    );
    // The preview is asked again: nothing blocks any more.
    const confirm = within(dialog).getByRole("button", {
      name: "Chuyển vào Thùng rác",
    });
    await waitFor(() => expect(confirm).toBeEnabled());
    expect(db.scans.find((scan) => scan.id === other.id)?.status).toBe(
      "cancelled",
    );
    expect(within(dialog).queryByText("Không thực hiện được")).toBeNull();

    await user.click(confirm);
    expect(
      await within(dialog).findByText(/Đã thực hiện 1 mục/),
    ).toBeInTheDocument();
    expect(db.projects[0].trashed_at).not.toBeNull();
  });

  it("never offers to cancel the scans of protected data", async () => {
    const { project } = seed({ running: true });
    project.protection = "user";
    project.protection_reason = "đang trình diễn";
    db.projects.push(makeProject({ name: "Thử khác" }));
    const { user } = await renderApp("/projects");

    for (const name of ["Ứng dụng web", "Thử khác"])
      await user.click(
        await main().findByRole("checkbox", { name: `Chọn dự án ${name}` }),
      );
    await user.click(
      within(
        main().getByRole("region", { name: "Thao tác với các mục đã chọn" }),
      ).getByRole("button", { name: "Chuyển vào Thùng rác" }),
    );
    const dialog = await screen.findByRole("dialog", {
      name: "Chuyển vào Thùng rác",
    });
    const refused = (
      await within(dialog).findByText("Không thực hiện được")
    ).closest("li") as HTMLElement;
    expect(
      within(refused).getByText(/đang được bảo vệ: đang trình diễn/),
    ).toBeInTheDocument();
    // Its running scan is not a reason to name: cancelling would not unblock it.
    expect(
      within(dialog).queryByRole("button", { name: /Hủy lượt quét trước/ }),
    ).toBeNull();
    expect(within(dialog).queryByText(/đang chờ hoặc đang chạy/)).toBeNull();
  });
});
