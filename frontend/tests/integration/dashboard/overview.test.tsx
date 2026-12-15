import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";
import { ALL_PROFILES_NOTE, OVERVIEW_SCOPE_NOTE } from "@/features/scans/types";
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
  // A card's own title or description, never a table header that reads the same.
  const description = main().getByText(title, {
    selector: "[data-slot=card-description], [data-slot=card-title]",
  });
  return within(description.closest("[data-slot=card]") as HTMLElement);
}

const IMPROVED = "minimal-v0.3";
const THESIS = "minimal-v0.2";

/**
 * Project Alpha's snapshot scanned twice under minimal-v0.3 (only the newer counts) and once under
 * minimal-v0.2; two more minimal-v0.3 scans are running and queued on other snapshots, and one
 * failed. A second project has no scan.
 */
function seed() {
  const project = makeProject({ name: "Alpha" });
  db.projects = [project, makeProject()];
  const snapshot = makeScan().snapshot;
  const older = makeScan({
    project_id: project.id,
    profile: IMPROVED,
    snapshot,
    created_at: "2026-10-01T00:00:00Z",
    disposition_counts: { review: 9, filtered: 1 },
  });
  // Same snapshot and profile: only the newer one counts.
  const newer = makeScan({
    project_id: project.id,
    profile: IMPROVED,
    snapshot,
    created_at: "2026-10-02T00:00:00Z",
    disposition_counts: { review: 7, reference: 2, filtered: 4 },
    unit_counts: { P1: 13 },
  });
  // The same code under the thesis's configuration: counted under that configuration only.
  const thesis = makeScan({
    project_id: project.id,
    profile: THESIS,
    snapshot,
    created_at: "2026-10-02T12:00:00Z",
    disposition_counts: { review: 5, reference: 1 },
    unit_counts: { P1: 6 },
  });
  const running = makeScan({
    project_id: project.id,
    profile: IMPROVED,
    snapshot: { ...snapshot, id: "20000000-0000-4000-8000-000000000002" },
    status: "running",
    created_at: "2026-10-03T00:00:00Z",
  });
  const queued = makeScan({
    project_id: project.id,
    profile: IMPROVED,
    snapshot: { ...snapshot, id: "20000000-0000-4000-8000-000000000003" },
    status: "queued",
    created_at: "2026-10-04T00:00:00Z",
  });
  const failed = makeScan({
    project_id: project.id,
    profile: IMPROVED,
    status: "failed",
    created_at: "2026-10-05T00:00:00Z",
  });
  db.scans = [older, newer, thesis, running, queued, failed];
  listsDb.verdicts[newer.id] = {
    reviewed: 3,
    reviewed_on_review_list: 3,
    confirmed: 1,
    false_positive: 1,
    uncertain: 1,
  };
  return { project, older, newer, thesis };
}

const lastOverview = () =>
  new URL(listsDb.overviewRequests.at(-1)!, "http://x").searchParams;

async function choose(
  user: Awaited<ReturnType<typeof renderApp>>["user"],
  option: string | RegExp,
) {
  await user.click(
    main().getByRole("combobox", { name: "Cấu hình phân tích" }),
  );
  await user.click(screen.getByRole("option", { name: option }));
}

describe("Dashboard overview", () => {
  it("counts the default configuration only, the newest result of each snapshot", async () => {
    seed();
    await renderApp("/");

    const projects = card("Dự án");
    expect(await projects.findByText("2")).toBeInTheDocument();
    expect(lastOverview().get("profile")).toBe(IMPROVED);
    expect(
      main().getByRole("combobox", { name: "Cấu hình phân tích" }),
    ).toHaveTextContent(`Cấu hình cải tiến đang dùng (mặc định) · ${IMPROVED}`);
    expect(main().getByText(OVERVIEW_SCOPE_NOTE.latest)).toBeInTheDocument();
    // Snapshots do not depend on the configuration; the ones with a counted result do.
    const snapshots = card("Bản mã nguồn");
    expect(snapshots.getByText("3")).toBeInTheDocument();
    expect(
      snapshots.getByText("1 bản có kết quả được tính ở cấu hình này"),
    ).toBeInTheDocument();
    // Five minimal-v0.3 scans, of which two are running or queued and one is counted.
    const scans = card("Lượt quét");
    expect(scans.getByText("5")).toBeInTheDocument();
    expect(scans.getByText("2 đang chạy/chờ")).toBeInTheDocument();
    expect(
      scans.getByText("1 lượt quét có kết quả được tính"),
    ).toBeInTheDocument();
    expect(
      scans.getByRole("link", { name: "Xem lượt quét của cấu hình này" }),
    ).toHaveAttribute("href", `/scans?profile=${IMPROVED}`);

    // 7 from the newer scan only: neither the older scan of the same code nor minimal-v0.2.
    const review = card("Đơn vị cảnh báo cần rà");
    expect(review.getByText("7")).toBeInTheDocument();
    expect(review.getByRole("link", { name: "Tham khảo 2" })).toHaveAttribute(
      "href",
      `/findings?profile=${IMPROVED}&list=reference`,
    );
    expect(review.getByRole("link", { name: "Đã lọc 4" })).toBeInTheDocument();
    expect(
      review.getByRole("link", { name: "Ngoài phạm vi rà 0" }),
    ).toBeInTheDocument();
    expect(
      card("Đã có kết luận người rà").getByText("3 / 7"),
    ).toBeInTheDocument();
    expect(main().queryByText(/Chưa có API/)).not.toBeInTheDocument();
  });

  it("switches to the thesis configuration and keeps the choice in the URL", async () => {
    seed();
    const { user, router } = await renderApp("/");
    expect(await card("Đơn vị cảnh báo cần rà").findByText("7")).toBeVisible();
    await choose(user, `Cấu hình thực nghiệm đề án · ${THESIS}`);
    await waitFor(() =>
      expect(router.state.location.search).toEqual({ profile: THESIS }),
    );
    expect(await card("Đơn vị cảnh báo cần rà").findByText("5")).toBeVisible();
    expect(lastOverview().get("profile")).toBe(THESIS);
    expect(card("Lượt quét").getByText("1")).toBeInTheDocument();
    expect(card("Đã có kết luận người rà").getByText("0 / 5")).toBeVisible();

    // A reload (or a shared link) opens the same configuration.
    await router.navigate({ to: "/projects", search: { page: 1 } });
    await router.navigate({ to: "/", search: { profile: THESIS } });
    expect(await card("Đơn vị cảnh báo cần rà").findByText("5")).toBeVisible();
  });

  it("shows every configuration apart and never one total of units", async () => {
    seed();
    const { user, router } = await renderApp("/");
    expect(await card("Đơn vị cảnh báo cần rà").findByText("7")).toBeVisible();
    await choose(user, "Tất cả cấu hình chuẩn");
    await waitFor(() =>
      expect(router.state.location.search.profile).toBe("all"),
    );
    const table = await main().findByRole("table", {
      name: "Số liệu theo cấu hình",
    });
    // Normal use counts the standard configurations, asked of the API by name.
    await waitFor(() =>
      expect(lastOverview().getAll("profile")).toEqual([IMPROVED, THESIS]),
    );
    // No headline that adds the two configurations' units (7 + 5) as if they were 12 locations.
    expect(
      main().queryByText("Đơn vị cảnh báo cần rà"),
    ).not.toBeInTheDocument();
    expect(main().queryByText("12")).not.toBeInTheDocument();
    expect(main().getByText(ALL_PROFILES_NOTE)).toBeInTheDocument();
    const rows = within(table).getAllByRole("row").slice(1);
    // The improved configuration first, then the thesis's.
    expect(rows).toHaveLength(2);
    const improved = within(rows[0]!);
    expect(
      improved.getByText(
        `Cấu hình cải tiến đang dùng (mặc định) · ${IMPROVED}`,
      ),
    ).toBeInTheDocument();
    expect(improved.getByText("3 / 7")).toBeInTheDocument();
    expect(
      improved.getByRole("link", { name: /^7 đơn vị Danh sách rà chính/ }),
    ).toHaveAttribute("href", `/findings?profile=${IMPROVED}&list=review`);
    const thesis = within(rows[1]!);
    expect(
      thesis.getByRole("link", { name: /^5 đơn vị Danh sách rà chính/ }),
    ).toHaveAttribute("href", `/findings?profile=${THESIS}&list=review`);
    // Scans are distinct runs: their total over every configuration is a real count.
    expect(card("Lượt quét").getByText("6")).toBeInTheDocument();
    expect(
      card("Bản mã nguồn").getByText(/ở ít nhất một cấu hình/),
    ).toBeVisible();
  });

  it("names the configurations that have results when the chosen one has none", async () => {
    const project = makeProject();
    db.projects = [project];
    db.scans = [
      makeScan({
        project_id: project.id,
        profile: THESIS,
        disposition_counts: { review: 2 },
      }),
    ];
    const { user, router } = await renderApp("/");
    const notice = within(await main().findByRole("status"));
    expect(
      notice.getByText(/chưa có lượt quét nào có kết quả/),
    ).toBeInTheDocument();
    expect(
      notice.getByText(
        new RegExp(`Cấu hình có kết quả: .*${THESIS} \\(1 lượt quét\\)`),
      ),
    ).toBeInTheDocument();
    expect(card("Đơn vị cảnh báo cần rà").getByText("—")).toBeInTheDocument();
    await user.click(
      notice.getByRole("button", { name: "Xem tất cả cấu hình chuẩn" }),
    );
    await waitFor(() =>
      expect(router.state.location.search.profile).toBe("all"),
    );
    expect(
      await main().findByRole("table", { name: "Số liệu theo cấu hình" }),
    ).toBeInTheDocument();
  });

  it("offers research configurations only when asked, and keeps that in the URL", async () => {
    seed();
    db.scans.push(
      makeScan({
        profile: "multi-cwe-v0.26",
        disposition_counts: { review: 4 },
        created_at: "2026-10-06T00:00:00Z",
      }),
    );
    const { user, router } = await renderApp("/");
    await card("Đơn vị cảnh báo cần rà").findByText("7");
    await user.click(
      main().getByRole("combobox", { name: "Cấu hình phân tích" }),
    );
    expect(
      screen.getAllByRole("option").map((option) => option.textContent),
    ).toEqual([
      `Cấu hình cải tiến đang dùng (mặc định) · ${IMPROVED}`,
      `Cấu hình thực nghiệm đề án · ${THESIS}`,
      "Tất cả cấu hình chuẩn",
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
    await choose(user, /multi-cwe-v0\.26 \(nghiên cứu, thử nghiệm\)$/);
    await waitFor(() =>
      expect(router.state.location.search).toEqual({
        profile: "multi-cwe-v0.26",
        research: true,
      }),
    );
    expect(await card("Đơn vị cảnh báo cần rà").findByText("4")).toBeVisible();

    // Hiding them again leaves no hidden configuration selected.
    await user.click(
      main().getByRole("checkbox", {
        name: "Hiện cấu hình nghiên cứu và thử nghiệm",
      }),
    );
    await waitFor(() =>
      expect(router.state.location.search).toEqual({ profile: IMPROVED }),
    );
  });

  it("lists research configurations under every configuration only when asked", async () => {
    seed();
    db.scans.push(
      makeScan({
        profile: "multi-cwe-v0.26",
        disposition_counts: { review: 4 },
        created_at: "2026-10-06T00:00:00Z",
      }),
    );
    const { user, router } = await renderApp("/?profile=all");
    const table = await main().findByRole("table", {
      name: "Số liệu theo cấu hình",
    });
    // Normal use: the two standard rows, and the hidden one only counted.
    expect(within(table).getAllByRole("row")).toHaveLength(3);
    expect(
      within(table).queryByText(/multi-cwe-v0\.26/),
    ).not.toBeInTheDocument();
    expect(
      main().getByText(/^1 cấu hình nghiên cứu, thử nghiệm khác \(đang ẩn\)/),
    ).toBeInTheDocument();
    // The cards count what the table lists: the hidden configuration's scan is not among them.
    expect(
      main().getByRole("combobox", { name: "Cấu hình phân tích" }),
    ).toHaveTextContent("Tất cả cấu hình chuẩn");
    expect(card("Lượt quét").getByText("6")).toBeInTheDocument();
    expect(lastOverview().getAll("profile")).toEqual([IMPROVED, THESIS]);
    // The scan list filters one configuration at a time: one link per standard configuration.
    for (const profile of [IMPROVED, THESIS])
      expect(
        card("Lượt quét").getByRole("link", { name: profile }),
      ).toHaveAttribute("href", `/scans?profile=${profile}`);

    await user.click(
      main().getByRole("checkbox", {
        name: "Hiện cấu hình nghiên cứu và thử nghiệm",
      }),
    );
    await waitFor(() =>
      expect(router.state.location.search).toEqual({
        profile: "all",
        research: true,
      }),
    );
    // The research view counts every configuration.
    expect(
      main().getByRole("combobox", { name: "Cấu hình phân tích" }),
    ).toHaveTextContent("Mọi cấu hình (kể cả nghiên cứu, thử nghiệm)");
    expect(await card("Lượt quét").findByText("7")).toBeInTheDocument();
    expect(lastOverview().has("profile")).toBe(false);
    expect(
      card("Lượt quét").getByRole("link", { name: "Xem mọi lượt quét" }),
    ).toHaveAttribute("href", "/scans?research=true");
    const research = within(
      main().getByRole("table", { name: "Số liệu theo cấu hình" }),
    )
      .getByText("Quét thường · multi-cwe-v0.26")
      .closest("tr") as HTMLElement;
    expect(
      within(research).getByRole("link", {
        name: /^4 đơn vị Danh sách rà chính/,
      }),
    ).toHaveAttribute(
      "href",
      "/findings?profile=multi-cwe-v0.26&list=review&research=true",
    );
  });

  it("shows scans without a configuration only in the research view, never as a research configuration", async () => {
    seed();
    db.scans.push(
      makeScan({
        profile: "multi-cwe-v0.26",
        disposition_counts: { review: 4 },
        created_at: "2026-10-06T00:00:00Z",
      }),
      makeScan({
        profile: null,
        snapshot: {
          ...makeScan().snapshot,
          id: "20000000-0000-4000-8000-000000000009",
        },
        disposition_counts: { review: 3 },
        created_at: "2026-10-07T00:00:00Z",
      }),
    );
    const { user } = await renderApp("/?profile=all");
    const table = await main().findByRole("table", {
      name: "Số liệu theo cấu hình",
    });
    expect(within(table).getAllByRole("row")).toHaveLength(3);
    // One research configuration is hidden; the scans without one are named apart, not counted
    // as a second research configuration.
    expect(
      main().getByText(
        /^1 cấu hình nghiên cứu, thử nghiệm khác và lượt quét không ghi cấu hình \(đang ẩn\)/,
      ),
    ).toBeInTheDocument();
    expect(
      within(table).queryByText("Lượt quét không ghi cấu hình"),
    ).not.toBeInTheDocument();
    // Neither the hidden configuration nor the unrecorded scans are in the cards.
    expect(card("Lượt quét").getByText("6")).toBeInTheDocument();

    await user.click(
      main().getByRole("checkbox", {
        name: "Hiện cấu hình nghiên cứu và thử nghiệm",
      }),
    );
    expect(await card("Lượt quét").findByText("8")).toBeInTheDocument();
    const rows = within(
      main().getByRole("table", { name: "Số liệu theo cấu hình" }),
    )
      .getAllByRole("row")
      .slice(1);
    expect(
      rows.map((row) => (row as HTMLTableRowElement).cells[0]?.textContent),
    ).toEqual([
      `Cấu hình cải tiến đang dùng (mặc định) · ${IMPROVED}`,
      `Cấu hình thực nghiệm đề án · ${THESIS}`,
      "Quét thường · multi-cwe-v0.26",
      "Lượt quét không ghi cấu hình",
    ]);
    // No filter names them, so their counts are not links; the page says where their units are.
    const unrecorded = within(rows[3]!);
    expect(unrecorded.getByText("3")).toBeInTheDocument();
    expect(unrecorded.queryByRole("link")).not.toBeInTheDocument();
    expect(
      main().getByText(/^Lượt quét không ghi cấu hình: lượt quét không lưu/),
    ).toBeInTheDocument();
    expect(main().queryByText(/\(đang ẩn\)/)).not.toBeInTheDocument();
  });

  it("names a hidden configuration with results only by count", async () => {
    const project = makeProject();
    db.projects = [project];
    db.scans = [
      makeScan({
        project_id: project.id,
        profile: "multi-cwe-v0.27",
        disposition_counts: { review: 2 },
      }),
    ];
    await renderApp("/");
    const notice = within(await main().findByRole("status"));
    expect(
      notice.getByText(/Có kết quả ở 1 cấu hình nghiên cứu, thử nghiệm khác/),
    ).toBeInTheDocument();
    expect(notice.queryByText(/multi-cwe-v0\.27/)).not.toBeInTheDocument();
  });

  it("names a configuration it does not know and offers the default, not a retry", async () => {
    seed();
    const { user, router } = await renderApp("/?profile=no-such-profile");
    const alert = within(await main().findByRole("alert"));
    expect(
      alert.getByText("Không có cấu hình phân tích tên “no-such-profile”"),
    ).toBeInTheDocument();
    // Asking again cannot change a 404: no retry, and no cards of "—" that read as missing data.
    expect(
      alert.queryByRole("button", { name: "Thử lại" }),
    ).not.toBeInTheDocument();
    expect(
      main().queryByText("Đơn vị cảnh báo cần rà"),
    ).not.toBeInTheDocument();
    expect(
      main().getByRole("combobox", { name: "Cấu hình phân tích" }),
    ).toHaveTextContent("no-such-profile (không có cấu hình này)");
    expect(
      listsDb.overviewRequests.filter((path) =>
        path.includes("no-such-profile"),
      ),
    ).toHaveLength(1);

    await user.click(
      alert.getByRole("button", {
        name: `Chuyển về cấu hình mặc định (${IMPROVED})`,
      }),
    );
    await waitFor(() => expect(router.state.location.search).toEqual({}));
    expect(await card("Đơn vị cảnh báo cần rà").findByText("7")).toBeVisible();
    expect(main().queryByRole("alert")).not.toBeInTheDocument();
  });

  it("lists the five newest scans of every configuration, each named", async () => {
    seed();
    await renderApp("/");
    const recent = card("Lượt quét gần đây");
    const items = await recent.findAllByRole("listitem");
    expect(items).toHaveLength(5);
    expect(within(items[0]!).getByText("Thất bại")).toBeInTheDocument();
    expect(within(items[0]!).getByText("—")).toBeInTheDocument();
    expect(within(items[1]!).getByText("Đang chờ")).toBeInTheDocument();
    // Each row names its configuration: the list mixes them, each scan counts only itself.
    expect(within(items[3]!).getByText("Rà 5")).toBeInTheDocument();
    expect(
      within(items[3]!).getByText(`Cấu hình thực nghiệm đề án · ${THESIS}`),
    ).toBeInTheDocument();
    expect(within(items[4]!).getByText("Rà 7")).toBeInTheDocument();
    // The oldest scan is the sixth: not listed.
    expect(recent.queryByText("Rà 9")).not.toBeInTheDocument();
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
    expect(card("Đơn vị cảnh báo cần rà").getByText("—")).toBeInTheDocument();

    fail = false;
    await user.click(alert.getByRole("button", { name: "Thử lại" }));
    expect(
      await card("Đơn vị cảnh báo cần rà").findByText("7"),
    ).toBeInTheDocument();
    expect(main().queryByRole("alert")).not.toBeInTheDocument();
  });

  it("shows no count of units or verdicts while no scan holds a result", async () => {
    const project = makeProject();
    db.projects = [project];
    db.scans = [
      makeScan({
        project_id: project.id,
        profile: IMPROVED,
        status: "running",
      }),
      makeScan({ project_id: project.id, profile: IMPROVED, status: "failed" }),
    ];
    await renderApp("/");
    expect(await card("Lượt quét").findByText("2")).toBeInTheDocument();
    for (const title of ["Đơn vị cảnh báo cần rà", "Đã có kết luận người rà"]) {
      const stat = card(title);
      expect(stat.getByText("—")).toBeInTheDocument();
      expect(
        stat.getByText("Cấu hình này chưa có lượt quét nào có kết quả"),
      ).toBeInTheDocument();
      expect(stat.queryByText(/\b0\b/)).not.toBeInTheDocument();
    }
  });

  it("polls the overview while a scan is queued or running, and stops when none is", async () => {
    const project = makeProject();
    db.projects = [project];
    const scan = makeScan({
      project_id: project.id,
      profile: IMPROVED,
      status: "running",
    });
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
    expect(await card("Lượt quét").findByText("5")).toBeInTheDocument();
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

    // Created under the form's default configuration, which the overview shows by default.
    await router.navigate({ to: "/" });
    expect(await card("Lượt quét").findByText("6")).toBeInTheDocument();
    expect(card("Lượt quét").getByText("3 đang chạy/chờ")).toBeInTheDocument();
  });

  it("counts a verdict recorded on a scan page on the dashboard and the scan list", async () => {
    const project = makeProject();
    db.projects = [project];
    const scan = makeScan({
      project_id: project.id,
      profile: IMPROVED,
      disposition_counts: { review: 2 },
      unit_counts: { P1: 2 },
    });
    db.scans = [scan];
    db.units[scan.id] = [
      makeUnit({ path: "src/run.js", start_line: 12 }),
      makeUnit({ path: "src/other.js", start_line: 30 }),
    ];
    const { user, router, queryClient } = await renderApp("/");
    expect(
      await card("Đã có kết luận người rà").findByText("0 / 2"),
    ).toBeInTheDocument();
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
    expect(
      await card("Đã có kết luận người rà").findByText("1 / 2"),
    ).toBeInTheDocument();
  });
});
