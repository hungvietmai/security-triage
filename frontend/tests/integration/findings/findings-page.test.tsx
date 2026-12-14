import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";
import {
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

/**
 * Two projects. The shop has two scans of one snapshot and profile: only the newer counts in the
 * `latest` scope. The warehouse has one scan of another snapshot.
 */
function seed() {
  const shop = makeProject({ name: "Cửa hàng" });
  const warehouse = makeProject({ name: "Kho hàng" });
  const older = makeScan({
    project_id: shop.id,
    created_at: "2026-10-01T00:00:00Z",
    unit_counts: { P1: 1, P2: 0, U: 0, P3: 0, P4: 0 },
    disposition_counts: { review: 1, filtered: 0 },
  });
  const newer = makeScan({
    project_id: shop.id,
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
    profile: "sql-injection-v0.10",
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
      summary.getByText(/^Tính trên 2 lượt quét có kết quả\./),
    ).toBeInTheDocument();
    expect(summary.getByText(VERDICT_DISCLAIMER)).toBeInTheDocument();
    const lists = within(summary.getByLabelText("Kết quả phân tích"));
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
    const { user, router } = await renderApp("/findings?page=2");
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
      main().getByText(/^Tính trên 1 lượt quét có kết quả\. .* và dự án/),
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
    db.scans = [makeScan({ project_id: project.id, status: "failed" })];
    await renderApp("/findings");
    expect(
      await main().findByText(
        "Chưa có lượt quét nào có kết quả trong phạm vi này.",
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
});
