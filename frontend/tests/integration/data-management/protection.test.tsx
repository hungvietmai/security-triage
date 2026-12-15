import { describe, expect, it } from "vitest";
import {
  db,
  mainContent as main,
  makeProject,
  renderApp,
  screen,
  within,
} from "@test/support/test-utils";

const RESEARCH_REASON =
  "Dữ liệu có trước ngày 15/12/2026 — hồ sơ thực nghiệm của đề án";

describe("Protected data", () => {
  it("shows research data as protected: no trash, no deletion, archive allowed", async () => {
    const project = makeProject({
      name: "CWE-78 held-out H3",
      protection: "research",
      protection_reason: RESEARCH_REASON,
    });
    db.projects = [project];
    const { user } = await renderApp(`/projects/${project.id}`);

    const trash = await main().findByRole("button", {
      name: "Chuyển vào Thùng rác: CWE-78 held-out H3",
    });
    expect(trash).toBeDisabled();
    expect(
      main().getByText(
        "Dữ liệu nghiên cứu được bảo vệ: chỉ có thể lưu trữ, không thể chuyển vào Thùng rác hay xóa vĩnh viễn.",
      ),
    ).toBeInTheDocument();
    expect(main().getAllByText("Dữ liệu nghiên cứu").length).toBeGreaterThan(0);
    expect(
      main().queryByRole("button", { name: "Bảo vệ dự án" }),
    ).not.toBeInTheDocument();
    expect(
      main().queryByRole("button", { name: "Bỏ bảo vệ" }),
    ).not.toBeInTheDocument();

    await user.click(
      main().getByRole("button", { name: "Lưu trữ: CWE-78 held-out H3" }),
    );
    const dialog = await screen.findByRole("dialog", { name: "Lưu trữ" });
    await user.click(
      await within(dialog).findByRole("button", { name: "Lưu trữ" }),
    );
    await within(dialog).findByText(/Đã thực hiện 1 mục/);
    await user.click(within(dialog).getByRole("button", { name: "Đóng" }));
    expect(
      await main().findByText("Dự án này đang được lưu trữ"),
    ).toBeInTheDocument();
    expect(db.projects[0].archived_at).not.toBeNull();
    expect(db.projects[0].protection).toBe("research");
  });

  it("marks protected projects in the list and refuses them in a bulk trash", async () => {
    db.projects = [
      makeProject({
        name: "Đề án",
        protection: "research",
        protection_reason: RESEARCH_REASON,
      }),
    ];
    const { user } = await renderApp("/projects");
    const row = (await main().findByText("Đề án")).closest("tr") as HTMLElement;
    expect(within(row).getByText("Dữ liệu nghiên cứu")).toBeInTheDocument();
    expect(within(row).getByText(`: ${RESEARCH_REASON}`)).toBeInTheDocument();

    await user.click(
      main().getByRole("checkbox", { name: "Chọn dự án Đề án" }),
    );
    expect(
      main().getByText(
        "1 mục được bảo vệ: chỉ lưu trữ được, sẽ bị từ chối khi chuyển vào Thùng rác hay xóa vĩnh viễn.",
      ),
    ).toBeInTheDocument();
  });

  it("lets the user protect a project and remove the protection", async () => {
    const project = makeProject({ name: "Khách hàng A" });
    db.projects = [project];
    const { user } = await renderApp(`/projects/${project.id}`);

    await user.type(
      await main().findByLabelText("Lý do bảo vệ (không bắt buộc)"),
      "Kết quả đã gửi",
    );
    await user.click(main().getByRole("button", { name: "Bảo vệ dự án" }));
    expect(
      await main().findByText("Lý do: Kết quả đã gửi"),
    ).toBeInTheDocument();
    expect(
      main().getByRole("button", {
        name: "Chuyển vào Thùng rác: Khách hàng A",
      }),
    ).toBeDisabled();

    // Removing it asks first; keeping it changes nothing.
    await user.click(main().getByRole("button", { name: "Bỏ bảo vệ" }));
    let dialog = await screen.findByRole("dialog", {
      name: "Bỏ bảo vệ dự án?",
    });
    expect(
      within(dialog).getByText(
        "Sau khi bỏ bảo vệ, dự án «Khách hàng A» cùng mọi bản mã nguồn và lượt quét của nó có thể bị chuyển vào Thùng rác và xóa vĩnh viễn.",
      ),
    ).toBeInTheDocument();
    await user.click(
      within(dialog).getByRole("button", { name: "Giữ bảo vệ" }),
    );
    expect(db.projects[0].protection).toBe("user");

    await user.click(main().getByRole("button", { name: "Bỏ bảo vệ" }));
    dialog = await screen.findByRole("dialog", { name: "Bỏ bảo vệ dự án?" });
    await user.click(within(dialog).getByRole("button", { name: "Bỏ bảo vệ" }));
    expect(
      await main().findByRole("button", { name: "Bảo vệ dự án" }),
    ).toBeInTheDocument();
    expect(
      main().getByRole("button", {
        name: "Chuyển vào Thùng rác: Khách hàng A",
      }),
    ).toBeEnabled();
    expect(db.projects[0].protection).toBeNull();
  });
});
