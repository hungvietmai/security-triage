import { describe, expect, it } from "vitest";
import { db, makeScan } from "@/testing/mocks/db";
import { listsDb } from "@/testing/mocks/lists-data";
import {
  mainContent as main,
  makeProject,
  renderApp,
  waitFor,
  within,
} from "@test/support/test-utils";

describe("Project scans tab", () => {
  it("lists only this project's scans and keeps the create-scan button", async () => {
    const mine = makeProject({ name: "Của tôi" });
    const other = makeProject({ name: "Của người khác" });
    db.projects = [mine, other];
    const own = makeScan({
      project_id: mine.id,
      profile: "multi-cwe-v0.26",
      created_at: "2026-10-02T00:00:00Z",
    });
    const foreign = makeScan({
      project_id: other.id,
      created_at: "2026-10-03T00:00:00Z",
    });
    db.scans = [foreign, own];

    await renderApp(`/projects/${mine.id}?tab=scans`);

    expect(
      await main().findByRole("button", { name: "Tạo scan" }),
    ).toBeInTheDocument();
    const rows = await main().findAllByRole("row");
    expect(rows).toHaveLength(2);
    expect(within(rows[1]!).getAllByRole("link")[0]).toHaveAttribute(
      "href",
      `/scans/${own.id}`,
    );
    // The project is the page itself, so the column is gone.
    expect(
      main().queryByRole("columnheader", { name: "Dự án" }),
    ).not.toBeInTheDocument();
    expect(main().queryByText("Của người khác")).not.toBeInTheDocument();
    expect(listsDb.requests.at(-1)).toContain(`/projects/${mine.id}/scans`);
    expect(main().queryByText(/API chưa hỗ trợ/)).not.toBeInTheDocument();
  });

  it("pages within the tab", async () => {
    const project = makeProject();
    db.projects = [project];
    db.scans = Array.from({ length: 22 }, (_, index) =>
      makeScan({
        project_id: project.id,
        created_at: new Date(Date.UTC(2026, 9, 1, 0, 30 - index)).toISOString(),
      }),
    );
    const { user } = await renderApp(`/projects/${project.id}?tab=scans`);
    expect(await main().findByText("1–20 / 22")).toBeInTheDocument();
    await user.click(main().getByRole("button", { name: "Trang sau" }));
    expect(await main().findByText("21–22 / 22")).toBeInTheDocument();
    await waitFor(() => expect(main().getAllByRole("row")).toHaveLength(3));
  });

  it("offers the create button when the project has no scans yet", async () => {
    const project = makeProject();
    db.projects = [project];
    await renderApp(`/projects/${project.id}?tab=scans`);
    expect(await main().findByText("Chưa có lượt quét")).toBeInTheDocument();
    expect(
      main().getByRole("button", { name: "Tạo scan" }),
    ).toBeInTheDocument();
  });
});
