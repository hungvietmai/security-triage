import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";
import { db, makeScan } from "@/testing/mocks/db";
import { listsDb } from "@/testing/mocks/lists-data";
import {
  mainContent as main,
  makeProject,
  renderApp,
  screen,
  server,
  waitFor,
  within,
} from "@test/support/test-utils";

function seed() {
  const alpha = makeProject({ name: "Alpha" });
  const beta = makeProject({ name: "Beta" });
  db.projects = [alpha, beta];
  const completed = makeScan({
    project_id: alpha.id,
    created_at: "2026-10-03T00:00:00Z",
    profile: "multi-cwe-v0.27",
    disposition_counts: { review: 12, reference: 3, filtered: 5 },
    unit_counts: { P1: 4, P2: 8, U: 8 },
  });
  const failed = makeScan({
    project_id: beta.id,
    status: "failed",
    created_at: "2026-10-02T00:00:00Z",
    profile: "custom-profile-x",
    finished_at: null,
    error_message: "boom",
    snapshot: {
      ...makeScan().snapshot,
      source_coordinate: "npm:left-pad@1.3.0",
      source_kind: "npm",
    },
  });
  const uploaded = makeScan({
    project_id: alpha.id,
    created_at: "2026-10-01T00:00:00Z",
  });
  db.scans = [uploaded, failed, completed];
  listsDb.uploadNames[uploaded.id] = "my-source.zip";
  listsDb.verdicts[completed.id] = {
    reviewed: 4,
    reviewed_on_review_list: 3,
    confirmed: 1,
    false_positive: 2,
    uncertain: 1,
  };
  return { alpha, beta, completed, failed, uploaded };
}

describe("Scan list page", () => {
  it("lists every scan with source, mode, status, counts and verdicts", async () => {
    const { completed, failed, uploaded } = seed();
    await renderApp("/scans");

    await main().findByText("my-source.zip");
    const rows = main().getAllByRole("row");
    // header + 3 scans, newest first
    expect(rows).toHaveLength(4);
    const [first, second, third] = rows.slice(1).map((row) => within(row));

    expect(first.getByText("Hoàn tất")).toBeInTheDocument();
    expect(first.getByText("Alpha")).toBeInTheDocument();
    // A known mode shows its human name with the id below; the id is the raw mono text.
    expect(first.getByText("Rà sâu")).toBeInTheDocument();
    expect(first.getByText("multi-cwe-v0.27")).toBeInTheDocument();
    expect(first.getByText("Rà").nextElementSibling).toHaveTextContent("12");
    expect(first.getByText("Tham khảo").nextElementSibling).toHaveTextContent(
      "3",
    );
    expect(first.getByText("Đã lọc").nextElementSibling).toHaveTextContent("5");
    expect(first.getByText("3/12 mục rà chính")).toBeInTheDocument();
    // The commit is cut for display; the full coordinate stays in the title.
    expect(first.getByTestId("scan-source")).toHaveTextContent(
      "github:owner/repo@aaaaaaa",
    );
    expect(first.getByTestId("scan-source")).toHaveAttribute(
      "title",
      `github:owner/repo@${"a".repeat(40)}`,
    );

    // Failed scan: no result, so no counts and no zero; unknown mode shows the raw id.
    expect(second.getByText("Thất bại")).toBeInTheDocument();
    expect(second.getByText("custom-profile-x")).toBeInTheDocument();
    expect(second.getByText("npm:left-pad@1.3.0")).toBeInTheDocument();
    expect(second.queryByText("Rà")).not.toBeInTheDocument();
    expect(second.getAllByText("—")).toHaveLength(2);

    expect(third.getByText("my-source.zip")).toBeInTheDocument();
    expect(third.getByText("Tải lên")).toBeInTheDocument();

    const link = first.getAllByRole("link")[0];
    expect(link).toHaveAttribute("href", `/scans/${completed.id}`);
    expect(within(rows[2]!).getAllByRole("link")[0]).toHaveAttribute(
      "href",
      `/scans/${failed.id}`,
    );
    expect(within(rows[3]!).getAllByRole("link")[0]).toHaveAttribute(
      "href",
      `/scans/${uploaded.id}`,
    );
  });

  it("explains a missing result in a tooltip", async () => {
    seed();
    const { user } = await renderApp("/scans");
    await main().findByText("Thất bại");
    const rows = main().getAllByRole("row");
    const dash = within(rows[2]!).getAllByText("—")[0]!;
    await user.hover(dash);
    expect(
      (await screen.findAllByText("Lượt quét không có kết quả")).length,
    ).toBeGreaterThan(0);
  });

  it("puts every explanation in the row itself, not only in a hover tooltip", async () => {
    seed();
    await renderApp("/scans");
    await main().findByText("Thất bại");
    const [header, first, second] = main().getAllByRole("row");
    // The reviewer's column carries the reviewer's name, never the analysis term.
    expect(
      within(header!).getByRole("columnheader", { name: "Kết luận người rà" }),
    ).toBeInTheDocument();
    expect(
      within(header!).queryByRole("columnheader", { name: "Thẩm định" }),
    ).not.toBeInTheDocument();
    // Without hovering: the no-result dashes and each count say what they mean.
    expect(
      within(second!).getAllByText("Lượt quét không có kết quả"),
    ).toHaveLength(2);
    expect(
      within(first!).getByText("(Mục ở danh sách rà chính)", { exact: false }),
    ).toHaveClass("sr-only");
    expect(
      within(first!).getByText(/không phải kết quả phân tích/),
    ).toHaveClass("sr-only");
  });

  it("puts the status filter in the URL and the request", async () => {
    seed();
    const { user, router } = await renderApp("/scans");
    await main().findByText("my-source.zip");

    await user.click(main().getByRole("combobox", { name: "Trạng thái" }));
    await user.click(await screen.findByRole("option", { name: "Thất bại" }));

    await waitFor(() =>
      expect(router.state.location.search).toMatchObject({
        status: "failed",
        page: 1,
      }),
    );
    await waitFor(() => expect(main().getAllByRole("row")).toHaveLength(2));
    expect(listsDb.requests.at(-1)).toContain("status=failed");
    expect(main().queryByText("Hoàn tất")).not.toBeInTheDocument();
  });

  it("filters by configuration, offering research ones taken from /scan-profiles only when asked", async () => {
    seed();
    const { user, router } = await renderApp("/scans");
    await main().findByText("my-source.zip");

    const select = main().getByRole("combobox", { name: "Cấu hình phân tích" });
    expect(select).toHaveTextContent("Mọi cấu hình");
    await user.click(select);
    expect(
      screen.getAllByRole("option").map((option) => option.textContent),
    ).toEqual([
      "Cấu hình cải tiến đang dùng (mặc định) · minimal-v0.3",
      "Cấu hình thực nghiệm đề án · minimal-v0.2",
      "Mọi cấu hình",
    ]);
    await user.keyboard("{Escape}");

    await user.click(
      main().getByRole("checkbox", {
        name: "Hiện cấu hình nghiên cứu và thử nghiệm",
      }),
    );
    await waitFor(() =>
      expect(router.state.location.search.research).toBe(true),
    );
    await user.click(select);
    await user.click(
      await screen.findByRole("option", {
        name: "Rà sâu · multi-cwe-v0.27 (nghiên cứu, thử nghiệm)",
      }),
    );
    await waitFor(() =>
      expect(router.state.location.search.profile).toBe("multi-cwe-v0.27"),
    );
    await waitFor(() => expect(main().getAllByRole("row")).toHaveLength(2));
    expect(listsDb.requests.at(-1)).toContain("profile=multi-cwe-v0.27");

    // Hiding them again goes back to every configuration.
    await user.click(
      main().getByRole("checkbox", {
        name: "Hiện cấu hình nghiên cứu và thử nghiệm",
      }),
    );
    await waitFor(() =>
      expect(router.state.location.search.profile).toBeUndefined(),
    );
    expect(router.state.location.search.research).toBeUndefined();
  });

  it("reads profile=all from a statistics link as every configuration", async () => {
    seed();
    await renderApp("/scans?profile=all");
    await main().findByText("my-source.zip");
    expect(listsDb.requests.at(-1)).not.toContain("profile=");
    expect(
      main().getByRole("combobox", { name: "Cấu hình phân tích" }),
    ).toHaveTextContent("Mọi cấu hình");
    expect(main().queryByRole("button", { name: "Bỏ bộ lọc" })).toBeNull();
  });

  it("searches after a pause and keeps the term in the URL", async () => {
    seed();
    const { user, router } = await renderApp("/scans?q=left");
    expect(main().getByLabelText("Tìm kiếm")).toHaveValue("left");
    await waitFor(() => expect(main().getAllByRole("row")).toHaveLength(2));

    await user.clear(main().getByLabelText("Tìm kiếm"));
    await user.type(main().getByLabelText("Tìm kiếm"), "Alpha");
    await waitFor(() => expect(router.state.location.search.q).toBe("Alpha"));
    await waitFor(() => expect(main().getAllByRole("row")).toHaveLength(3));
    expect(listsDb.requests.at(-1)).toContain("q=Alpha");
    // One request per pause, not one per key.
    expect(listsDb.requests.filter((r) => r.includes("q=Al"))).toHaveLength(1);
  });

  it("toggles the sort order", async () => {
    const { uploaded } = seed();
    const { user, router } = await renderApp("/scans");
    await main().findByText("my-source.zip");

    await user.click(main().getByRole("button", { name: "Mới nhất trước" }));
    await waitFor(() =>
      expect(router.state.location.search.sort).toBe("created_at"),
    );
    await waitFor(() =>
      expect(
        within(main().getAllByRole("row")[1]!).getAllByRole("link")[0],
      ).toHaveAttribute("href", `/scans/${uploaded.id}`),
    );
    expect(listsDb.requests.at(-1)).toContain("sort=created_at");
  });

  it("pages through more than one page of scans", async () => {
    const project = makeProject({ name: "Alpha" });
    db.projects = [project];
    db.scans = Array.from({ length: 25 }, (_, index) =>
      makeScan({
        project_id: project.id,
        created_at: new Date(Date.UTC(2026, 9, 1, 0, 25 - index)).toISOString(),
      }),
    );
    const { user, router } = await renderApp("/scans");
    expect(await main().findByText("1–20 / 25")).toBeInTheDocument();
    expect(main().getAllByRole("row")).toHaveLength(21);

    await user.click(main().getByRole("button", { name: "Trang sau" }));
    expect(await main().findByText("21–25 / 25")).toBeInTheDocument();
    expect(router.state.location.search.page).toBe(2);
    expect(main().getAllByRole("row")).toHaveLength(6);
    expect(listsDb.requests.at(-1)).toContain("offset=20");
  });

  it("separates an empty system from an empty filter result", async () => {
    await renderApp("/scans");
    expect(await main().findByText("Chưa có lượt quét")).toBeInTheDocument();
    expect(main().getByRole("link", { name: "Dự án" })).toHaveAttribute(
      "href",
      "/projects?page=1",
    );
  });

  it("says when no scan matches the filters", async () => {
    seed();
    const { user } = await renderApp("/scans?status=cancelled");
    expect(
      await main().findByText("Không có lượt quét khớp bộ lọc"),
    ).toBeInTheDocument();
    await user.click(main().getByRole("button", { name: "Bỏ bộ lọc" }));
    await waitFor(() => expect(main().getAllByRole("row")).toHaveLength(4));
  });

  it("shows the API error with a retry", async () => {
    server.use(
      http.get("/api/v1/scans", () =>
        HttpResponse.json({ detail: "database down" }, { status: 500 }),
      ),
    );
    await renderApp("/scans");
    expect(await main().findByText("database down")).toBeInTheDocument();
    expect(main().getByRole("button", { name: /Thử lại/ })).toBeInTheDocument();
  });

  it("polls while a listed scan is queued or running, and stops when none is", async () => {
    const project = makeProject();
    db.projects = [project];
    const scan = makeScan({ project_id: project.id, status: "running" });
    db.scans = [scan];
    await renderApp("/scans");
    await main().findByText("Đang quét");
    const before = listsDb.requests.length;
    await waitFor(
      () => expect(listsDb.requests.length).toBeGreaterThan(before),
      { timeout: 5_000 },
    );

    // The scan ends: the next poll shows it, then the list stops asking.
    scan.status = "completed";
    expect(
      await main().findByText("Hoàn tất", undefined, { timeout: 5_000 }),
    ).toBeInTheDocument();
    const settled = listsDb.requests.length;
    await new Promise((resolve) => setTimeout(resolve, 4_000));
    expect(listsDb.requests.length).toBe(settled);
  }, 20_000);

  it("keeps the search box in step with the URL, without losing what is being typed", async () => {
    seed();
    const { user, router } = await renderApp("/scans?q=left");
    const box = main().getByLabelText("Tìm kiếm");
    expect(box).toHaveValue("left");
    expect(box).toHaveAttribute("maxLength", "100");

    // The URL changes from outside the box (a link, Back): the box follows.
    await router.navigate({ to: "/scans", search: { page: 1, q: "Alpha" } });
    await waitFor(() => expect(box).toHaveValue("Alpha"));
    await router.navigate({ to: "/scans", search: { page: 1 } });
    await waitFor(() => expect(box).toHaveValue(""));
    router.history.back();
    await waitFor(() => expect(box).toHaveValue("Alpha"));

    // Typing: after the pause the URL takes the term; the box keeps focus and the text as typed,
    // trailing space included, and typing goes on.
    await user.clear(box);
    await user.type(box, "Beta ");
    await waitFor(() => expect(router.state.location.search.q).toBe("Beta"));
    expect(main().getByLabelText("Tìm kiếm")).toBe(box);
    expect(box).toHaveFocus();
    expect(box).toHaveValue("Beta ");
    await user.type(box, "x");
    expect(box).toHaveValue("Beta x");
    await waitFor(() => expect(router.state.location.search.q).toBe("Beta x"));

    // Back within the pause after a keystroke: the term typed is dropped, not written over the
    // entry gone back to.
    await router.navigate({ to: "/scans", search: { page: 1, q: "Gamma" } });
    await waitFor(() => expect(box).toHaveValue("Gamma"));
    await user.type(box, "z");
    router.history.back();
    await waitFor(() => expect(box).toHaveValue("Beta x"));
    await new Promise((resolve) => setTimeout(resolve, 500));
    expect(router.state.location.search.q).toBe("Beta x");
    expect(box).toHaveValue("Beta x");
  });

  it("drops a search term or mode longer than the API accepts", async () => {
    seed();
    const { router } = await renderApp(
      `/scans?q=${"a".repeat(101)}&profile=${"p".repeat(81)}`,
    );
    await main().findByText("my-source.zip");
    expect(router.state.location.search.q).toBeUndefined();
    expect(router.state.location.search.profile).toBeUndefined();
    expect(main().getByLabelText("Tìm kiếm")).toHaveValue("");
    expect(listsDb.requests.at(-1)).not.toContain("q=");
  });
});
