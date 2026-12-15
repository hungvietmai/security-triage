import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";
import {
  ALL_PROFILES_NOTE,
  OVERVIEW_SCOPE_NOTE,
  VERDICT_DISCLAIMER,
} from "@/features/scans/types";
import { db, makeProject, makeScan, makeUnit } from "@/testing/mocks/db";
import { listsDb } from "@/testing/mocks/lists-data";
import { addReview, reviewDb } from "@/testing/mocks/review-data";
import {
  mainContent as main,
  renderApp,
  screen,
  server,
  waitFor,
  within,
} from "@test/support/test-utils";

const IMPROVED = "minimal-v0.3";
const THESIS = "minimal-v0.2";

/**
 * Two projects, every scan under the default configuration (minimal-v0.3). The shop has two scans
 * of one snapshot: only the newer counts in the `latest` scope. The warehouse has one scan of
 * another snapshot.
 */
function seed() {
  const shop = makeProject({ name: "Cửa hàng" });
  const warehouse = makeProject({ name: "Kho hàng" });
  const older = makeScan({
    project_id: shop.id,
    profile: IMPROVED,
    created_at: "2026-10-01T00:00:00Z",
    unit_counts: { P1: 1, P2: 0, U: 0, P3: 0, P4: 0 },
    disposition_counts: { review: 1, filtered: 0 },
  });
  const newer = makeScan({
    project_id: shop.id,
    profile: IMPROVED,
    created_at: "2026-10-05T00:00:00Z",
    unit_counts: { P1: 1, P2: 1, U: 0, P3: 1, P4: 1 },
    disposition_counts: {
      review: 1,
      reference: 1,
      filtered: 1,
      out_of_scope: 1,
    },
  });
  const other = makeScan({
    project_id: warehouse.id,
    profile: IMPROVED,
    created_at: "2026-10-03T00:00:00Z",
    snapshot: {
      ...older.snapshot,
      id: "20000000-0000-4000-8000-000000000002",
      source_coordinate: "npm:kho@1.0.0",
    },
    unit_counts: { P1: 0, P2: 0, U: 1, P3: 0, P4: 0 },
    disposition_counts: { review: 1, filtered: 0 },
  });
  const units = {
    legacy: makeUnit({ path: "old/legacy.js" }),
    run: makeUnit({ path: "src/run.js" }),
    reference: makeUnit({
      path: "src/ref.js",
      priority: "P2",
      tools: ["semgrep"],
      review_list: {
        version: "bandit-base-list-v1",
        list: "reference",
        reason: "semgrep_only",
      },
    }),
    filtered: makeUnit({
      path: "src/safe.js",
      priority: "P3",
      disposition: "filtered",
      filter_rule: "G4_JS_CONSTANT_COMMAND",
      evidence_state: "refuted",
    }),
    outside: makeUnit({
      path: "tests/t.js",
      priority: "P4",
      disposition: "out_of_scope",
    }),
    sql: makeUnit({
      path: "lib/b.py",
      priority: "U",
      tools: ["bandit"],
      analysis_family: "sql-injection",
      cwe: "CWE-89",
    }),
  };
  db.projects = [shop, warehouse];
  db.scans = [older, newer, other];
  db.units[older.id] = [units.legacy];
  db.units[newer.id] = [
    units.run,
    units.reference,
    units.filtered,
    units.outside,
  ];
  db.units[other.id] = [units.sql];
  addReview({
    scan_id: newer.id,
    unit_key: units.run.unit_key,
    verdict: "confirmed",
    reviewer: "Minh",
  });
  listsDb.verdicts[newer.id] = {
    reviewed: 1,
    reviewed_on_review_list: 1,
    confirmed: 1,
    false_positive: 0,
    uncertain: 0,
  };
  return { shop, warehouse, older, newer, other, units };
}

const table = () => within(main().getByRole("table", { name: "Mục cảnh báo" }));
const rowOf = (path: string) =>
  within(
    table()
      .getByRole("link", { name: new RegExp(`^Mở mục ${path}:`) })
      .closest("tr")!,
  );
const lastRequest = () => new URL(reviewDb.unitRequests.at(-1)!, "http://x");

async function choose(
  user: Awaited<ReturnType<typeof renderApp>>["user"],
  label: string,
  option: string,
) {
  await user.click(main().getByRole("combobox", { name: label }));
  await user.click(screen.getByRole("option", { name: option }));
}

describe("The alerts page", () => {
  it("lists the units of the newest scan of each snapshot and links each row to its sheet", async () => {
    const { newer, other, units } = seed();
    await renderApp("/findings");
    await main().findByRole("table", { name: "Mục cảnh báo" });
    expect(main().getByText(OVERVIEW_SCOPE_NOTE.latest)).toBeInTheDocument();
    expect(lastRequest().searchParams.get("scope")).toBe("latest");
    // The default configuration, sent to /units as to /overview.
    expect(lastRequest().searchParams.get("profile")).toBe(IMPROVED);

    // Review list first (by tier), then reference, then filtered and out of scope.
    const links = table()
      .getAllByRole("link", { name: /^Mở mục / })
      .map((link) => link.textContent);
    expect(links).toEqual([
      "src/run.js:12",
      "lib/b.py:12",
      "src/ref.js:12",
      "src/safe.js:12",
      "tests/t.js:12",
    ]);
    // The older scan of the same snapshot and profile is not counted twice.
    expect(table().queryByText("old/legacy.js:12")).not.toBeInTheDocument();

    const run = rowOf("src/run.js");
    expect(
      run.getByRole("link", { name: "Mở mục src/run.js:12" }),
    ).toHaveAttribute("href", `/scans/${newer.id}?unit=${units.run.id}`);
    expect(run.getByRole("link", { name: "Cửa hàng" })).toBeInTheDocument();
    expect(run.getByText(/^github:owner\/repo@aaaaaaa$/)).toBeInTheDocument();
    expect(run.getByText("CWE-78")).toBeInTheDocument();
    expect(run.getByText("P1")).toBeInTheDocument();
    expect(run.getByText("Danh sách rà chính")).toBeInTheDocument();
    expect(run.getByText("Semgrep, CodeQL")).toBeInTheDocument();
    expect(
      run.getByLabelText("Kết luận người rà: Lỗ hổng thật"),
    ).toBeInTheDocument();

    const sql = rowOf("lib/b.py");
    expect(
      sql.getByRole("link", { name: "Mở mục lib/b.py:12" }),
    ).toHaveAttribute("href", `/scans/${other.id}?unit=${units.sql.id}`);
    expect(sql.getByText("Kho hàng")).toBeInTheDocument();
    expect(sql.getByText("CWE-89")).toBeInTheDocument();
    expect(sql.getByText("Bandit")).toBeInTheDocument();
    expect(sql.getByText("Chưa có kết luận")).toBeInTheDocument();
    // Exposed with whose verdict it is, not as a bare word next to the analysis columns.
    expect(
      sql.getByRole("img", { name: "Kết luận người rà: Chưa có kết luận" }),
    ).toBeInTheDocument();
    expect(
      run.getByRole("img", { name: "Kết luận người rà: Lỗ hổng thật" }),
    ).toBeInTheDocument();
    expect(rowOf("src/ref.js").getByText("Tham khảo")).toBeInTheDocument();
    expect(rowOf("src/safe.js").getByText("Đã lọc")).toBeInTheDocument();
    expect(
      rowOf("tests/t.js").getByText("Ngoài phạm vi rà"),
    ).toBeInTheDocument();

    // Totals from /overview, in the same scope, with the verdicts in a block of their own.
    const summary = within(
      main().getByRole("region", { name: "Số liệu tổng" }),
    );
    expect(
      summary.getByText(
        /^Tính trên 2 lượt quét có kết quả được tính của Cấu hình cải tiến đang dùng \(mặc định\) · minimal-v0\.3, thuộc 2 bản mã nguồn\./,
      ),
    ).toBeInTheDocument();
    expect(summary.getByText(VERDICT_DISCLAIMER)).toBeInTheDocument();
    const lists = within(
      summary.getByLabelText("Đơn vị cảnh báo theo danh sách"),
    );
    expect(
      lists.getByText("Danh sách rà chính:").nextSibling,
    ).toHaveTextContent("2");
    expect(lists.getByText("Tham khảo:").nextSibling).toHaveTextContent("1");
    const verdicts = within(summary.getByLabelText("Kết luận người rà"));
    expect(verdicts.getByText("Lỗ hổng thật:").nextSibling).toHaveTextContent(
      "1",
    );
  });

  it("keeps every filter in the URL and sends it to /units", async () => {
    seed();
    // The research view, the only one that offers the cumulative scope.
    const { user, router } = await renderApp("/findings?page=2&research=true");
    // A page past the end says so; it never reads as an empty list.
    expect(
      await main().findByText(
        "Trang này không có mục; danh sách khớp bộ lọc có 5 mục.",
      ),
    ).toBeInTheDocument();
    expect(
      main().queryByText("Không có mục nào khớp bộ lọc"),
    ).not.toBeInTheDocument();
    // No pager reading "21–5 / 5": the notice offers the way back instead.
    expect(
      main().queryByRole("navigation", { name: "Phân trang" }),
    ).not.toBeInTheDocument();
    expect(
      main().getByRole("button", { name: "Về trang đầu" }),
    ).toBeInTheDocument();

    await choose(user, "Phạm vi", "Mọi lượt quét có kết quả");
    await waitFor(() => expect(router.state.location.search.scope).toBe("all"));
    expect(router.state.location.search.page).toBe(1);
    expect(
      await main().findByRole("link", { name: "Mở mục old/legacy.js:12" }),
    ).toBeInTheDocument();
    expect(main().getByText(OVERVIEW_SCOPE_NOTE.all)).toBeInTheDocument();
    expect(lastRequest().searchParams.get("scope")).toBe("all");

    await choose(user, "Danh sách", "Danh sách rà chính");
    await choose(user, "Kết luận người rà", "Chưa có kết luận");
    await waitFor(() =>
      expect(router.state.location.search).toMatchObject({
        scope: "all",
        list: "review",
        verdict: "unreviewed",
      }),
    );
    await waitFor(() =>
      expect(
        table()
          .getAllByRole("link", { name: /^Mở mục / })
          .map((link) => link.textContent),
      ).toEqual(["old/legacy.js:12", "lib/b.py:12"]),
    );

    await user.type(main().getByLabelText("Đường dẫn tệp chứa"), "LIB/");
    await user.click(main().getByRole("button", { name: "Tìm" }));
    await waitFor(() => expect(router.state.location.search.q).toBe("LIB/"));
    await waitFor(() =>
      expect(
        table()
          .getAllByRole("link", { name: /^Mở mục / })
          .map((link) => link.textContent),
      ).toEqual(["lib/b.py:12"]),
    );
    expect(Object.fromEntries(lastRequest().searchParams)).toMatchObject({
      scope: "all",
      list: "review",
      verdict: "unreviewed",
      q: "LIB/",
      offset: "0",
    });

    await choose(user, "Công cụ", "CodeQL");
    await choose(user, "Nhóm", "CWE-78 · Command injection");
    await choose(user, "Mức ưu tiên", "P1");
    await waitFor(() =>
      expect(router.state.location.search).toMatchObject({
        tool: "codeql",
        family: "command-injection",
        tier: "P1",
      }),
    );
    expect(Object.fromEntries(lastRequest().searchParams)).toMatchObject({
      tool: "codeql",
      family: "command-injection",
      tier: "P1",
    });
  });

  it("reads the filters and the project from the URL and drops invalid values", async () => {
    const { shop } = seed();
    const { user, router } = await renderApp(
      `/findings?tier=P9&verdict=confirmed&scope=bogus&project=${shop.id}`,
    );
    expect(await main().findByText("Cửa hàng")).toBeInTheDocument();
    expect(router.state.location.search).toEqual({
      page: 1,
      scope: "latest",
      verdict: "confirmed",
      project: shop.id,
    });
    await waitFor(() =>
      expect(
        table()
          .getAllByRole("link", { name: /^Mở mục / })
          .map((link) => link.textContent),
      ).toEqual(["src/run.js:12"]),
    );
    expect(Object.fromEntries(lastRequest().searchParams)).toMatchObject({
      project_id: shop.id,
      verdict: "confirmed",
    });
    expect(lastRequest().searchParams.has("tier")).toBe(false);
    // The project's totals: one counted scan.
    expect(
      main().getByText(
        /^Tính trên 1 lượt quét có kết quả được tính .* và dự án/,
      ),
    ).toBeInTheDocument();

    await user.click(main().getByRole("button", { name: "Bỏ lọc dự án" }));
    await waitFor(() =>
      expect(router.state.location.search.project).toBeUndefined(),
    );
    expect(lastRequest().searchParams.has("project_id")).toBe(false);
  });

  // The line "Chỉ dự án: …" with its buttons.
  const projectFilter = () =>
    within(main().getByText(/^Chỉ dự án:/).parentElement as HTMLElement);

  it("tells a project that does not exist from one whose name failed to load", async () => {
    seed();
    await renderApp("/findings?project=00000000-0000-4000-8000-999999999999");
    expect(await main().findByText("không tìm thấy dự án")).toBeInTheDocument();
    expect(
      projectFilter().queryByRole("button", { name: "Thử lại" }),
    ).not.toBeInTheDocument();
  });

  it("shows why the project name failed to load and retries it", async () => {
    const { shop } = seed();
    let fail = true;
    server.use(
      http.get("/api/v1/projects/:projectId", () =>
        fail
          ? HttpResponse.json({ detail: "database down" }, { status: 500 })
          : undefined,
      ),
    );
    const { user } = await renderApp(`/findings?project=${shop.id}`);
    expect(
      await main().findByText("không tải được tên dự án (database down)"),
    ).toBeInTheDocument();
    expect(main().queryByText("không tìm thấy dự án")).not.toBeInTheDocument();
    fail = false;
    await user.click(projectFilter().getByRole("button", { name: "Thử lại" }));
    expect(await projectFilter().findByText("Cửa hàng")).toBeInTheDocument();
  });

  it("says that an empty list is not a proof that the code is safe", async () => {
    seed();
    await renderApp("/findings?verdict=false_positive");
    expect(
      await main().findByText("Không có mục nào khớp bộ lọc"),
    ).toBeInTheDocument();
    expect(
      main().getByText(/không có nghĩa là mã nguồn an toàn/),
    ).toBeInTheDocument();
    expect(main().queryByRole("table")).not.toBeInTheDocument();
  });

  it("shows no counts, never zeros, when no scan has a result", async () => {
    const project = makeProject();
    db.projects = [project];
    db.scans = [
      makeScan({ project_id: project.id, profile: IMPROVED, status: "failed" }),
    ];
    await renderApp("/findings");
    expect(
      await main().findByText(
        /minimal-v0\.3 chưa có lượt quét nào có kết quả trong phạm vi này\.$/,
      ),
    ).toBeInTheDocument();
    const summary = within(
      main().getByRole("region", { name: "Số liệu tổng" }),
    );
    expect(summary.queryByText("0")).not.toBeInTheDocument();
    expect(summary.getAllByText("—").length).toBeGreaterThan(0);
    expect(
      await main().findByText("Không có mục nào khớp bộ lọc"),
    ).toBeInTheDocument();
  });

  it("lists each configuration apart and says a location may appear once per configuration", async () => {
    const { newer, units } = seed();
    // The shop's snapshot under the thesis's configuration: the same location, another unit.
    const thesis = makeScan({
      project_id: newer.project_id,
      profile: THESIS,
      snapshot: newer.snapshot,
      created_at: "2026-10-06T00:00:00Z",
      unit_counts: { P1: 1, P2: 0, U: 0, P3: 0, P4: 0 },
      disposition_counts: { review: 1 },
    });
    db.scans.push(thesis);
    const again = makeUnit({ path: units.run.path, unit_key: "again" });
    db.units[thesis.id] = [again];

    const { user, router } = await renderApp("/findings");
    await main().findByRole("table", { name: "Mục cảnh báo" });
    // The default configuration: the thesis's unit is not listed.
    expect(
      table().getAllByRole("link", { name: "Mở mục src/run.js:12" }),
    ).toHaveLength(1);

    await choose(user, "Cấu hình phân tích", "Tất cả cấu hình chuẩn");
    await waitFor(() =>
      expect(router.state.location.search.profile).toBe("all"),
    );
    await waitFor(() =>
      expect(
        table().getAllByRole("link", { name: "Mở mục src/run.js:12" }),
      ).toHaveLength(2),
    );
    // Normal use lists the standard configurations, asked of the API by name.
    expect(lastRequest().searchParams.getAll("profile")).toEqual([
      IMPROVED,
      THESIS,
    ]);
    expect(
      main().getByText(/tổng số mục không phải số vị trí lỗi duy nhất/),
    ).toBeInTheDocument();
    const summary = within(
      main().getByRole("region", { name: "Số liệu tổng" }),
    );
    expect(summary.getByText(ALL_PROFILES_NOTE)).toBeInTheDocument();
    const rows = within(
      summary.getByRole("table", { name: "Số liệu theo cấu hình" }),
    )
      .getAllByRole("row")
      .slice(1);
    expect(
      rows.map((row) => (row as HTMLTableRowElement).cells[0]?.textContent),
    ).toEqual([
      `Cấu hình cải tiến đang dùng (mặc định) · ${IMPROVED}`,
      `Cấu hình thực nghiệm đề án · ${THESIS}`,
    ]);
    // No line adds the two configurations into one count of units.
    expect(
      summary.queryByLabelText("Đơn vị cảnh báo theo danh sách"),
    ).not.toBeInTheDocument();

    // A count of the table opens that configuration's list.
    await user.click(
      within(rows[1]!).getByRole("link", {
        name: /^1 đơn vị Danh sách rà chính/,
      }),
    );
    await waitFor(() =>
      expect(router.state.location.search).toMatchObject({
        profile: THESIS,
        list: "review",
      }),
    );
    await waitFor(() =>
      expect(
        table()
          .getAllByRole("link", { name: /^Mở mục / })
          .map((link) => link.textContent),
      ).toEqual(["src/run.js:12"]),
    );
    expect(Object.fromEntries(lastRequest().searchParams)).toMatchObject({
      profile: THESIS,
      list: "review",
    });
  });

  it("keeps research configurations out of all standard configurations, and lists them in the research view", async () => {
    const { shop } = seed();
    const research = makeScan({
      project_id: shop.id,
      profile: "multi-cwe-v0.26",
      created_at: "2026-10-07T00:00:00Z",
      disposition_counts: { review: 1 },
    });
    db.scans.push(research);
    db.units[research.id] = [makeUnit({ path: "src/research.js" })];

    const { user, router } = await renderApp("/findings?profile=all");
    await main().findByRole("table", { name: "Mục cảnh báo" });
    expect(
      table().queryByRole("link", { name: /^Mở mục src\/research\.js/ }),
    ).not.toBeInTheDocument();
    expect(lastRequest().searchParams.getAll("profile")).toEqual([
      IMPROVED,
      THESIS,
    ]);
    expect(
      main().getByText(/^Danh sách gồm đơn vị cảnh báo của các cấu hình chuẩn/),
    ).toBeInTheDocument();
    const summary = within(
      main().getByRole("region", { name: "Số liệu tổng" }),
    );
    expect(
      summary.getByText(/^1 cấu hình nghiên cứu, thử nghiệm khác \(đang ẩn\)/),
    ).toBeInTheDocument();

    await user.click(
      main().getByRole("checkbox", {
        name: "Hiện cấu hình nghiên cứu và thử nghiệm",
      }),
    );
    await waitFor(() =>
      expect(router.state.location.search.research).toBe(true),
    );
    expect(
      await main().findByRole("link", { name: /^Mở mục src\/research\.js/ }),
    ).toBeInTheDocument();
    expect(lastRequest().searchParams.has("profile")).toBe(false);
    expect(
      main().getByText(/^Danh sách gồm đơn vị cảnh báo của mọi cấu hình/),
    ).toBeInTheDocument();
  });

  it("opens a breakdown number with the same configuration, scope and view, and the same total", async () => {
    seed();
    const { user, router } = await renderApp(
      "/findings?profile=all&scope=all&research=true",
    );
    const summary = within(
      await main().findByRole("region", { name: "Số liệu tổng" }),
    );
    // The cumulative scope counts the older scan of the shop's snapshot too: 3 review units.
    const link = await summary.findByRole("link", {
      name: /^3 đơn vị Danh sách rà chính .*minimal-v0\.3/,
    });
    expect(link).toHaveAttribute(
      "href",
      `/findings?profile=${IMPROVED}&list=review&research=true&scope=all`,
    );
    await user.click(link);
    await waitFor(() =>
      expect(router.state.location.search).toMatchObject({
        profile: IMPROVED,
        list: "review",
        scope: "all",
        research: true,
      }),
    );
    await waitFor(() =>
      expect(
        table()
          .getAllByRole("link", { name: /^Mở mục / })
          .map((link) => link.textContent),
      ).toEqual(["src/run.js:12", "old/legacy.js:12", "lib/b.py:12"]),
    );
    expect(Object.fromEntries(lastRequest().searchParams)).toMatchObject({
      profile: IMPROVED,
      list: "review",
      scope: "all",
    });
    expect(
      within(main().getByLabelText("Đơn vị cảnh báo theo danh sách")).getByText(
        "Danh sách rà chính:",
      ).nextSibling,
    ).toHaveTextContent("3");
  });

  it("links a breakdown number without a scope in normal use, where only the newest result counts", async () => {
    seed();
    await renderApp("/findings?profile=all&scope=all");
    const summary = within(
      await main().findByRole("region", { name: "Số liệu tổng" }),
    );
    expect(
      await summary.findByRole("link", {
        name: /^2 đơn vị Danh sách rà chính .*minimal-v0\.3/,
      }),
    ).toHaveAttribute("href", `/findings?profile=${IMPROVED}&list=review`);
  });

  it("offers the cumulative scope only in the research view and counts the newest result otherwise", async () => {
    seed();
    const { router } = await renderApp("/findings?scope=all");
    await main().findByRole("table", { name: "Mục cảnh báo" });
    // A link with scope=all but no research view: the newest result of each snapshot.
    expect(router.state.location.search.scope).toBe("latest");
    expect(lastRequest().searchParams.get("scope")).toBe("latest");
    expect(
      main().queryByRole("combobox", { name: "Phạm vi" }),
    ).not.toBeInTheDocument();
    expect(main().getAllByText(OVERVIEW_SCOPE_NOTE.latest)).not.toHaveLength(0);
    expect(main().queryByText(OVERVIEW_SCOPE_NOTE.all)).not.toBeInTheDocument();
    expect(
      table().queryByRole("link", { name: "Mở mục old/legacy.js:12" }),
    ).not.toBeInTheDocument();

    // The research view keeps the cumulative scope the link asked for, and says what it is.
    await router.navigate({
      to: "/findings",
      search: { page: 1, scope: "all", research: true },
    });
    expect(
      await main().findByRole("link", { name: "Mở mục old/legacy.js:12" }),
    ).toBeInTheDocument();
    expect(main().getByRole("combobox", { name: "Phạm vi" })).toHaveTextContent(
      "Mọi lượt quét có kết quả",
    );
    expect(lastRequest().searchParams.get("scope")).toBe("all");
    expect(main().getAllByText(OVERVIEW_SCOPE_NOTE.all)).not.toHaveLength(0);
  });

  it("opens from an overview number with the same configuration and list, and the same count", async () => {
    seed();
    const { user, router } = await renderApp("/");
    const review = await main().findByText("Đơn vị cảnh báo cần rà", {
      selector: "[data-slot=card-description]",
    });
    const card = within(review.closest("[data-slot=card]") as HTMLElement);
    expect(await card.findByText("2")).toBeInTheDocument();
    await user.click(
      card.getByRole("link", {
        name: "Mở danh sách rà chính ở trang Cảnh báo",
      }),
    );
    await waitFor(() =>
      expect(router.state.location.pathname).toBe("/findings"),
    );
    expect(router.state.location.search).toMatchObject({
      profile: IMPROVED,
      list: "review",
    });
    await waitFor(() =>
      expect(
        table()
          .getAllByRole("link", { name: /^Mở mục / })
          .map((link) => link.textContent),
      ).toEqual(["src/run.js:12", "lib/b.py:12"]),
    );
    expect(Object.fromEntries(lastRequest().searchParams)).toMatchObject({
      profile: IMPROVED,
      list: "review",
    });
    const summary = within(
      main().getByRole("region", { name: "Số liệu tổng" }),
    );
    expect(
      within(
        summary.getByLabelText("Đơn vị cảnh báo theo danh sách"),
      ).getByText("Danh sách rà chính:").nextSibling,
    ).toHaveTextContent("2");
  });

  it("names a configuration it does not know once, and switches to the default", async () => {
    seed();
    // The list's answer first: the page still says it once, never with a retry.
    server.use(
      http.get("/api/v1/overview", async () => {
        await new Promise((resolve) => setTimeout(resolve, 50));
        return undefined;
      }),
    );
    const { user, router } = await renderApp(
      "/findings?profile=typo&list=review",
    );
    const alert = within(await main().findByRole("alert"));
    expect(
      alert.getByText("Không có cấu hình phân tích tên “typo”"),
    ).toBeInTheDocument();
    expect(
      main().queryByRole("button", { name: "Thử lại" }),
    ).not.toBeInTheDocument();
    expect(main().getAllByRole("alert")).toHaveLength(1);
    expect(
      main().queryByRole("table", { name: "Mục cảnh báo" }),
    ).not.toBeInTheDocument();

    await user.click(
      alert.getByRole("button", {
        name: `Chuyển về cấu hình mặc định (${IMPROVED})`,
      }),
    );
    await waitFor(() =>
      expect(router.state.location.search.profile).toBeUndefined(),
    );
    // The other filters stay.
    expect(router.state.location.search.list).toBe("review");
    await waitFor(() =>
      expect(
        table()
          .getAllByRole("link", { name: /^Mở mục / })
          .map((link) => link.textContent),
      ).toEqual(["src/run.js:12", "lib/b.py:12"]),
    );
  });

  it("does not call a missing project an unknown configuration", async () => {
    seed();
    await renderApp("/findings?project=00000000-0000-4000-8000-999999999999");
    expect(await main().findByText("không tìm thấy dự án")).toBeInTheDocument();
    expect(
      main().queryByText(/^Không có cấu hình phân tích tên/),
    ).not.toBeInTheDocument();
  });

  it("names the configuration that has results when the chosen one has none", async () => {
    seed();
    await renderApp(`/findings?profile=${THESIS}`);
    expect(
      await main().findByText(
        new RegExp(
          `minimal-v0\\.2 chưa có lượt quét nào có kết quả trong phạm vi này\\. Cấu hình có kết quả: .*${IMPROVED}`,
        ),
      ),
    ).toBeInTheDocument();
    expect(
      await main().findByText("Không có mục nào khớp bộ lọc"),
    ).toBeInTheDocument();
    expect(lastRequest().searchParams.get("profile")).toBe(THESIS);
  });
});
