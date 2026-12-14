import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";
import { db, makeScan, makeUnit } from "@/testing/mocks/db";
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

function card(title: string) {
  const description = main().getByText(title, { selector: "[data-slot]" });
  return within(description.closest("[data-slot=card]") as HTMLElement);
}

function seed() {
  const project = makeProject({ name: "Alpha" });
  db.projects = [project, makeProject()];
  const snapshot = makeScan().snapshot;
  const older = makeScan({
    project_id: project.id,
    snapshot,
    created_at: "2026-10-01T00:00:00Z",
    disposition_counts: { review: 9, filtered: 1 },
  });
  // Same snapshot and profile: only the newer one counts in the default scope.
  const newer = makeScan({
    project_id: project.id,
    snapshot,
    created_at: "2026-10-02T00:00:00Z",
    disposition_counts: { review: 7, reference: 2, filtered: 4 },
    unit_counts: { P1: 13 },
  });
  const running = makeScan({
    project_id: project.id,
    snapshot: { ...snapshot, id: "20000000-0000-4000-8000-000000000002" },
    status: "running",
    created_at: "2026-10-03T00:00:00Z",
  });
  const queued = makeScan({
    project_id: project.id,
    snapshot: { ...snapshot, id: "20000000-0000-4000-8000-000000000003" },
    status: "queued",
    created_at: "2026-10-04T00:00:00Z",
  });
  db.scans = [older, newer, running, queued];
  listsDb.verdicts[newer.id] = {
    reviewed: 3,
    reviewed_on_review_list: 3,
    confirmed: 1,
    false_positive: 1,
    uncertain: 1,
  };
}

describe("Dashboard overview", () => {
  it("shows the numbers of /overview in the latest scope", async () => {
    seed();
    await renderApp("/");

    const projects = card("Dự án");
    expect(await projects.findByText("2")).toBeInTheDocument();
    expect(card("Bản mã nguồn").getByText("3")).toBeInTheDocument();
    const scans = card("Lượt quét");
    expect(scans.getByText("4")).toBeInTheDocument();
    expect(scans.getByText("2 đang chạy/chờ")).toBeInTheDocument();

    // 7 on the review list from the newer scan only; the older scan of the same code is not added.
    const review = card("Mục cần rà");
    expect(review.getByText("7")).toBeInTheDocument();
    expect(
      review.getByText(
        /Tham khảo 2 · Đã lọc 4 · Ngoài phạm vi 0\. Chỉ tính lượt quét mới nhất có kết quả/,
      ),
    ).toBeInTheDocument();
    expect(card("Đã thẩm định").getByText("3 / 7")).toBeInTheDocument();
    expect(main().queryByText(/Chưa có API/)).not.toBeInTheDocument();
  });

  it("lists the five newest scans and the finished pipeline steps", async () => {
    seed();
    const [project] = db.projects;
    // Two more, older than the four seeded: six in all, so the list must leave one out.
    db.scans.push(
      makeScan({
        project_id: project!.id,
        created_at: "2026-09-02T00:00:00Z",
        disposition_counts: { review: 5 },
      }),
      makeScan({
        project_id: project!.id,
        created_at: "2026-09-01T00:00:00Z",
        disposition_counts: { review: 99 },
      }),
    );
    await renderApp("/");
    const recent = card("Lượt quét gần đây");
    const items = await recent.findAllByRole("listitem");
    expect(items).toHaveLength(5);
    expect(within(items[0]!).getByText("Đang chờ")).toBeInTheDocument();
    expect(within(items[0]!).getByText("—")).toBeInTheDocument();
    expect(within(items[3]!).getByText("Rà 9")).toBeInTheDocument();
    expect(within(items[4]!).getByText("Rà 5")).toBeInTheDocument();
    // The oldest scan is the sixth: not listed.
    expect(recent.queryByText("Rà 99")).not.toBeInTheDocument();
    expect(
      main().getByText("Danh sách lượt quét và số liệu tổng quan"),
    ).toBeInTheDocument();
    expect(
      main().queryByText("Chưa có", { exact: true }),
    ).not.toBeInTheDocument();
  });

  it("shows the cause and a retry, and no invented numbers, when the overview cannot be loaded", async () => {
    seed();
    let fail = true;
    server.use(
      http.get("/api/v1/overview", () =>
        fail
          ? HttpResponse.json({ detail: "database down" }, { status: 500 })
          : undefined,
      ),
    );
    const { user } = await renderApp("/");
    const alert = within(await main().findByRole("alert"));
    expect(
      alert.getByText("Không tải được số liệu tổng quan"),
    ).toBeInTheDocument();
    expect(alert.getByText("database down")).toBeInTheDocument();
    expect(card("Lượt quét").getByText("—")).toBeInTheDocument();
    expect(card("Mục cần rà").getByText("—")).toBeInTheDocument();

    fail = false;
    await user.click(alert.getByRole("button", { name: "Thử lại" }));
    expect(await card("Mục cần rà").findByText("7")).toBeInTheDocument();
    expect(main().queryByRole("alert")).not.toBeInTheDocument();
  });

  it("shows no count of units or verdicts while no scan holds a result", async () => {
    const project = makeProject();
    db.projects = [project];
    db.scans = [
      makeScan({ project_id: project.id, status: "running" }),
      makeScan({ project_id: project.id, status: "failed" }),
    ];
    await renderApp("/");
    expect(await card("Lượt quét").findByText("2")).toBeInTheDocument();
    for (const title of ["Mục cần rà", "Đã thẩm định"]) {
      const stat = card(title);
      expect(stat.getByText("—")).toBeInTheDocument();
      expect(
        stat.getByText("Chưa có lượt quét nào có kết quả"),
      ).toBeInTheDocument();
      expect(stat.queryByText(/\b0\b/)).not.toBeInTheDocument();
    }
  });

  it("polls the overview while a scan is queued or running, and stops when none is", async () => {
    const project = makeProject();
    db.projects = [project];
    const scan = makeScan({ project_id: project.id, status: "running" });
    db.scans = [scan];
    let requests = 0;
    server.use(
      http.get("/api/v1/overview", () => {
        requests += 1;
        return undefined;
      }),
    );
    await renderApp("/");
    expect(await card("Lượt quét").findByText("1 đang chạy/chờ")).toBeVisible();
    const first = requests;
    await waitFor(() => expect(requests).toBeGreaterThan(first), {
      timeout: 5_000,
    });

    // The scan ends: the next poll sees it and polling stops.
    scan.status = "completed";
    scan.finished_at = "2026-10-08T00:00:10Z";
    expect(
      await card("Lượt quét").findByText("0 đang chạy/chờ", undefined, {
        timeout: 5_000,
      }),
    ).toBeVisible();
    const settled = requests;
    await new Promise((resolve) => setTimeout(resolve, 4_000));
    expect(requests).toBe(settled);
  }, 20_000);

  it("refetches the overview after a scan is created", async () => {
    seed();
    const [project] = db.projects;
    const { user, router, queryClient } = await renderApp("/");
    expect(await card("Lượt quét").findByText("4")).toBeInTheDocument();
    // Cached numbers stay fresh unless something invalidates them: only the mutation can.
    queryClient.setQueryDefaults(["overview"], { staleTime: Infinity });

    await router.navigate({
      to: "/projects/$projectId",
      params: { projectId: project!.id },
    });
    await user.click(await main().findByRole("button", { name: "Tạo scan" }));
    const dialog = within(screen.getByRole("dialog", { name: "Tạo scan mới" }));
    await user.type(dialog.getByLabelText("Tên npm"), "left-pad");
    await user.type(dialog.getByLabelText("Phiên bản"), "1.3.0");
    await user.click(dialog.getByRole("button", { name: "Tạo scan" }));
    await waitFor(() =>
      expect(router.state.location.pathname).toMatch(/^\/scans\//),
    );

    await router.navigate({ to: "/" });
    expect(await card("Lượt quét").findByText("5")).toBeInTheDocument();
    expect(card("Lượt quét").getByText("3 đang chạy/chờ")).toBeInTheDocument();
  });

  it("counts a verdict recorded on a scan page on the dashboard and the scan list", async () => {
    const project = makeProject();
    db.projects = [project];
    const scan = makeScan({
      project_id: project.id,
      disposition_counts: { review: 2 },
      unit_counts: { P1: 2 },
    });
    db.scans = [scan];
    db.units[scan.id] = [
      makeUnit({ path: "src/run.js", start_line: 12 }),
      makeUnit({ path: "src/other.js", start_line: 30 }),
    ];
    const { user, router, queryClient } = await renderApp("/");
    expect(await card("Đã thẩm định").findByText("0 / 2")).toBeInTheDocument();
    await router.navigate({ to: "/scans" });
    expect(await main().findByText("0/2 mục rà chính")).toBeInTheDocument();
    // Both stay cached as they are unless the verdict invalidates them.
    queryClient.setQueryDefaults(["overview"], { staleTime: Infinity });
    queryClient.setQueryDefaults(["scans", "list"], { staleTime: Infinity });

    await router.navigate({
      to: "/scans/$scanId",
      params: { scanId: scan.id },
      search: { unit: db.units[scan.id]![0]!.id },
    });
    const sheet = within(await screen.findByRole("dialog"));
    const section = within(
      await sheet.findByRole("region", {
        name: "Phiếu thẩm định của người rà",
      }),
    );
    await user.click(
      await section.findByRole("radio", { name: "Lỗ hổng thật" }),
    );
    await user.click(section.getByRole("button", { name: "Lưu kết luận" }));
    await section.findByLabelText("Kết luận người rà: Lỗ hổng thật");

    await router.navigate({ to: "/scans" });
    expect(await main().findByText("1/2 mục rà chính")).toBeInTheDocument();
    await router.navigate({ to: "/" });
    expect(await card("Đã thẩm định").findByText("1 / 2")).toBeInTheDocument();
  });
});
