import { describe, expect, it } from "vitest";
import {
  db,
  mainContent as main,
  makeProject,
  renderApp,
  screen,
  waitFor,
  within,
} from "@test/support/test-utils";

describe("Bulk actions on the project list", () => {
  it("trashes the allowed projects and names the refused one", async () => {
    db.projects = [
      makeProject({ name: "Thử A" }),
      makeProject({ name: "Thử B" }),
      makeProject({
        name: "Đề án",
        protection: "research",
        protection_reason: "hồ sơ thực nghiệm",
      }),
    ];
    const { user, router } = await renderApp("/projects");

    for (const name of ["Thử A", "Thử B", "Đề án"])
      await user.click(
        await main().findByRole("checkbox", { name: `Chọn dự án ${name}` }),
      );
    const bar = main().getByRole("region", {
      name: "Thao tác với các mục đã chọn",
    });
    expect(within(bar).getByText("Đã chọn 3 mục")).toBeInTheDocument();
    await user.click(
      within(bar).getByRole("button", { name: "Chuyển vào Thùng rác" }),
    );

    const dialog = await screen.findByRole("dialog", {
      name: "Chuyển vào Thùng rác",
    });
    const refused = (
      await within(dialog).findByText("Không thực hiện được")
    ).closest("li") as HTMLElement;
    expect(within(refused).getByText("Đề án")).toBeInTheDocument();
    expect(
      within(refused).getByText(
        "Dự án «Đề án» chứa dữ liệu nghiên cứu được bảo vệ (hồ sơ thực nghiệm). Không thể chuyển vào Thùng rác hay xóa vĩnh viễn; chỉ có thể lưu trữ.",
      ),
    ).toBeInTheDocument();
    await user.click(
      within(dialog).getByRole("button", {
        name: "Chuyển vào Thùng rác 2 mục",
      }),
    );

    const results = await within(dialog).findByRole("list", {
      name: "Kết quả từng mục",
    });
    expect(within(results).getAllByText("Đã thực hiện").length).toBe(2);
    expect(
      within(results).getByText("Không thực hiện được"),
    ).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Đóng" }));

    await waitFor(() =>
      expect(main().queryByText("Thử A")).not.toBeInTheDocument(),
    );
    expect(main().getByText("Đề án")).toBeInTheDocument();
    expect(
      main().queryByRole("region", { name: "Thao tác với các mục đã chọn" }),
    ).not.toBeInTheDocument();

    await user.click(main().getByRole("button", { name: "Thùng rác" }));
    expect(router.state.location.search).toEqual({ page: 1, state: "trashed" });
    expect(await main().findByText("Thử A")).toBeInTheDocument();
    expect(main().getByText("Thử B")).toBeInTheDocument();
    expect(main().queryByText("Đề án")).not.toBeInTheDocument();
  });

  it("lists archived projects only under their own filter", async () => {
    db.projects = [
      makeProject({ name: "Dự án hiện hành" }),
      makeProject({ name: "Cũ", archived_at: "2026-12-15T00:00:00Z" }),
    ];
    const { user } = await renderApp("/projects");
    expect(await main().findByText("Dự án hiện hành")).toBeInTheDocument();
    expect(main().queryByText("Cũ")).not.toBeInTheDocument();

    await user.click(main().getByRole("button", { name: "Lưu trữ" }));
    const row = (await main().findByText("Cũ")).closest("tr") as HTMLElement;
    expect(within(row).getByText("Lưu trữ")).toBeInTheDocument();
    expect(main().queryByText("Dự án hiện hành")).not.toBeInTheDocument();
  });
});
