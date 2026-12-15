import { describe, expect, it } from "vitest";
import { OVERVIEW_SCOPE_NOTE } from "@/features/scans/types";
import { db, makeProject, makeScan, makeUnit } from "@/testing/mocks/db";
import { addReview, reviewDb } from "@/testing/mocks/review-data";
import {
  mainContent as main,
  renderApp,
  screen,
  waitFor,
  within,
} from "@test/support/test-utils";

const IMPROVED = "minimal-v0.3";
const THESIS = "minimal-v0.2";

function seed() {
  const shop = makeProject({ name: "Cửa hàng" });
  const warehouse = makeProject({ name: "Kho hàng" });
  const mine = makeScan({
    project_id: shop.id,
    profile: IMPROVED,
    unit_counts: { P1: 1, P2: 0, U: 0, P3: 1, P4: 0 },
    disposition_counts: { review: 1, filtered: 1 },
  });
  const theirs = makeScan({
    project_id: warehouse.id,
    profile: IMPROVED,
    snapshot: {
      ...mine.snapshot,
      id: "20000000-0000-4000-8000-000000000002",
    },
    unit_counts: { P1: 1, P2: 0, U: 0, P3: 0, P4: 0 },
    disposition_counts: { review: 1, filtered: 0 },
  });
  const run = makeUnit({ path: "src/run.js" });
  const safe = makeUnit({
    path: "src/safe.js",
    priority: "P3",
    disposition: "filtered",
    filter_rule: "G4_JS_CONSTANT_COMMAND",
    evidence_state: "refuted",
  });
  db.projects = [shop, warehouse];
  db.scans = [mine, theirs];
  db.units[mine.id] = [run, safe];
  db.units[theirs.id] = [makeUnit({ path: "kho/other.js" })];
  addReview({
    scan_id: mine.id,
    unit_key: safe.unit_key,
    verdict: "false_positive",
  });
  return { shop, warehouse, mine, run, safe };
}

const paths = () =>
  within(main().getByRole("table", { name: "Mục cảnh báo" }))
    .getAllByRole("link", { name: /^Mở mục / })
    .map((link) => link.textContent);

describe("The alerts tab of a project", () => {
  it("lists only the project's units with its totals and links each to its sheet", async () => {
    const { shop, mine, run } = seed();
    await renderApp(`/projects/${shop.id}?tab=findings`);
    await waitFor(() =>
      expect(paths()).toEqual(["src/run.js:12", "src/safe.js:12"]),
    );
    expect(
      new URL(reviewDb.unitRequests.at(-1)!, "http://x").searchParams.get(
        "project_id",
      ),
    ).toBe(shop.id);
    const table = within(main().getByRole("table", { name: "Mục cảnh báo" }));
    // Every row is of this project: no project column.
    expect(
      table.queryByRole("columnheader", { name: "Dự án" }),
    ).not.toBeInTheDocument();
    expect(
      table.getByRole("link", { name: "Mở mục src/run.js:12" }),
    ).toHaveAttribute("href", `/scans/${mine.id}?unit=${run.id}`);
    expect(
      table.getByLabelText("Kết luận người rà: Cảnh báo sai"),
    ).toBeInTheDocument();
    // The filtered unit is still "filtered": the verdict does not move it.
    const safeRow = within(
      table.getByRole("link", { name: "Mở mục src/safe.js:12" }).closest("tr")!,
    );
    expect(safeRow.getByText("Đã lọc")).toBeInTheDocument();

    const summary = within(
      main().getByRole("region", { name: "Số liệu tổng" }),
    );
    expect(
      summary.getByText(
        /^Tính trên 1 lượt quét có kết quả được tính .* và dự án/,
      ),
    ).toBeInTheDocument();
    expect(
      within(
        summary.getByLabelText("Đơn vị cảnh báo theo danh sách"),
      ).getByText("Đã lọc:").nextSibling,
    ).toHaveTextContent("1");
    expect(main().getByText(OVERVIEW_SCOPE_NOTE.latest)).toBeInTheDocument();
  });

  it("filters inside the tab without changing the page URL", async () => {
    const { shop } = seed();
    const { user, router } = await renderApp(
      `/projects/${shop.id}?tab=findings`,
    );
    await waitFor(() => expect(paths()).toHaveLength(2));
    await user.click(main().getByRole("combobox", { name: "Mức ưu tiên" }));
    await user.click(screen.getByRole("option", { name: "P3" }));
    await waitFor(() => expect(paths()).toEqual(["src/safe.js:12"]));
    const request = new URL(reviewDb.unitRequests.at(-1)!, "http://x");
    expect(request.searchParams.get("tier")).toBe("P3");
    expect(request.searchParams.get("project_id")).toBe(shop.id);
    expect(router.state.location.search).toEqual({ tab: "findings" });
  });

  it("says a project without results has no counts and that no unit is no proof of safety", async () => {
    const empty = makeProject({ name: "Dự án trống" });
    db.projects = [empty];
    await renderApp(`/projects/${empty.id}?tab=findings`);
    expect(
      await main().findByText("Không có mục nào khớp bộ lọc"),
    ).toBeInTheDocument();
    expect(
      main().getByText(/không có nghĩa là mã nguồn an toàn/),
    ).toBeInTheDocument();
    expect(
      main().getByText(
        /minimal-v0\.3 chưa có lượt quét nào có kết quả trong phạm vi này của dự án\.$/,
      ),
    ).toBeInTheDocument();
  });

  it("filters the tab by configuration in the page URL and keeps it across tabs", async () => {
    const { shop, mine } = seed();
    const thesis = makeScan({
      project_id: shop.id,
      profile: THESIS,
      snapshot: mine.snapshot,
      created_at: "2026-10-09T00:00:00Z",
      unit_counts: { P1: 1, P2: 0, U: 0, P3: 0, P4: 0 },
      disposition_counts: { review: 1 },
    });
    db.scans.push(thesis);
    db.units[thesis.id] = [makeUnit({ path: "src/thesis.js" })];
    const { user, router } = await renderApp(
      `/projects/${shop.id}?tab=findings`,
    );
    await waitFor(() =>
      expect(paths()).toEqual(["src/run.js:12", "src/safe.js:12"]),
    );
    await user.click(
      main().getByRole("combobox", { name: "Cấu hình phân tích" }),
    );
    await user.click(
      screen.getByRole("option", {
        name: `Cấu hình thực nghiệm đề án · ${THESIS}`,
      }),
    );
    await waitFor(() => expect(paths()).toEqual(["src/thesis.js:12"]));
    expect(router.state.location.search).toEqual({
      tab: "findings",
      profile: THESIS,
    });
    const request = new URL(reviewDb.unitRequests.at(-1)!, "http://x");
    expect(request.searchParams.get("profile")).toBe(THESIS);
    expect(request.searchParams.get("project_id")).toBe(shop.id);

    await user.click(main().getByRole("tab", { name: "Lượt quét" }));
    await user.click(main().getByRole("tab", { name: "Cảnh báo" }));
    await waitFor(() =>
      expect(router.state.location.search).toEqual({
        tab: "findings",
        profile: THESIS,
      }),
    );
    await waitFor(() => expect(paths()).toEqual(["src/thesis.js:12"]));
  });

  it("opens a breakdown number on the alerts page with the tab's scope and view, and the same total", async () => {
    const { shop, mine } = seed();
    const older = makeScan({
      project_id: shop.id,
      profile: IMPROVED,
      snapshot: mine.snapshot,
      created_at: "2026-09-01T00:00:00Z",
      unit_counts: { P1: 1, P2: 0, U: 0, P3: 0, P4: 0 },
      disposition_counts: { review: 1 },
    });
    db.scans.push(older);
    db.units[older.id] = [makeUnit({ path: "src/old.js" })];
    const { user, router } = await renderApp(
      `/projects/${shop.id}?tab=findings&profile=all&research=true`,
    );
    await user.click(await main().findByRole("combobox", { name: "Phạm vi" }));
    await user.click(
      screen.getByRole("option", { name: "Mọi lượt quét có kết quả" }),
    );
    await waitFor(() => expect(paths()).toContain("src/old.js:12"));
    const link = await within(
      main().getByRole("table", { name: "Số liệu theo cấu hình" }),
    ).findByRole("link", {
      name: /^2 đơn vị Danh sách rà chính .*minimal-v0\.3/,
    });
    await user.click(link);
    await waitFor(() =>
      expect(router.state.location.pathname).toBe("/findings"),
    );
    expect(router.state.location.search).toMatchObject({
      profile: IMPROVED,
      list: "review",
      project: shop.id,
      scope: "all",
      research: true,
    });
    // The same two units (the older scan's included), and the same total in the summary.
    await waitFor(() =>
      expect(paths()).toEqual(["src/run.js:12", "src/old.js:12"]),
    );
    expect(
      within(main().getByLabelText("Đơn vị cảnh báo theo danh sách")).getByText(
        "Danh sách rà chính:",
      ).nextSibling,
    ).toHaveTextContent("2");
  });

  it("starts again from the first page when the configuration changes by Back or Forward", async () => {
    const { shop, mine } = seed();
    db.units[mine.id] = Array.from({ length: 23 }, (_, index) =>
      makeUnit({ path: `src/m${String(index).padStart(2, "0")}.js` }),
    );
    const thesis = makeScan({
      project_id: shop.id,
      profile: THESIS,
      snapshot: mine.snapshot,
      created_at: "2026-10-09T00:00:00Z",
      disposition_counts: { review: 1 },
    });
    db.scans.push(thesis);
    db.units[thesis.id] = [makeUnit({ path: "src/thesis.js" })];
    const { user, router } = await renderApp(
      `/projects/${shop.id}?tab=findings`,
    );
    await waitFor(() => expect(paths()).toHaveLength(20));
    await user.click(main().getByRole("button", { name: "Trang sau" }));
    await waitFor(() => expect(paths()).toHaveLength(3));

    await router.navigate({
      to: "/projects/$projectId",
      params: { projectId: shop.id },
      search: { tab: "findings", profile: THESIS },
    });
    await waitFor(() => expect(paths()).toEqual(["src/thesis.js:12"]));
    router.history.back();
    await waitFor(() => expect(paths()).toHaveLength(20));
    expect(paths()[0]).toBe("src/m00.js:12");
    expect(
      main().queryByText(/^Trang này không có mục/),
    ).not.toBeInTheDocument();
  });

  it("names a configuration it does not know and switches to the default", async () => {
    const { shop } = seed();
    const { user, router } = await renderApp(
      `/projects/${shop.id}?tab=findings&profile=typo`,
    );
    const alert = within(await main().findByRole("alert"));
    expect(
      alert.getByText("Không có cấu hình phân tích tên “typo”"),
    ).toBeInTheDocument();
    expect(
      main().queryByRole("button", { name: "Thử lại" }),
    ).not.toBeInTheDocument();
    await user.click(
      alert.getByRole("button", {
        name: `Chuyển về cấu hình mặc định (${IMPROVED})`,
      }),
    );
    await waitFor(() =>
      expect(router.state.location.search).toEqual({ tab: "findings" }),
    );
    await waitFor(() =>
      expect(paths()).toEqual(["src/run.js:12", "src/safe.js:12"]),
    );
  });

  it("offers the cumulative scope only in the research view, and drops it when leaving that view", async () => {
    const { shop, mine } = seed();
    const older = makeScan({
      project_id: shop.id,
      profile: IMPROVED,
      snapshot: mine.snapshot,
      created_at: "2026-09-01T00:00:00Z",
      unit_counts: { P1: 1, P2: 0, U: 0, P3: 0, P4: 0 },
      disposition_counts: { review: 1 },
    });
    db.scans.push(older);
    db.units[older.id] = [makeUnit({ path: "src/old.js" })];
    const { user } = await renderApp(`/projects/${shop.id}?tab=findings`);
    await waitFor(() => expect(paths()).toHaveLength(2));
    expect(
      main().queryByRole("combobox", { name: "Phạm vi" }),
    ).not.toBeInTheDocument();

    const toggle = () =>
      main().getByRole("checkbox", {
        name: "Hiện cấu hình nghiên cứu và thử nghiệm",
      });
    await user.click(toggle());
    await user.click(await main().findByRole("combobox", { name: "Phạm vi" }));
    await user.click(
      screen.getByRole("option", { name: "Mọi lượt quét có kết quả" }),
    );
    await waitFor(() => expect(paths()).toContain("src/old.js:12"));

    // Leaving the research view counts the newest result of each snapshot again.
    await user.click(toggle());
    await waitFor(() =>
      expect(paths()).toEqual(["src/run.js:12", "src/safe.js:12"]),
    );
    const request = new URL(reviewDb.unitRequests.at(-1)!, "http://x");
    expect(request.searchParams.get("scope")).toBe("latest");
    expect(
      main().queryByRole("combobox", { name: "Phạm vi" }),
    ).not.toBeInTheDocument();
  });
});
