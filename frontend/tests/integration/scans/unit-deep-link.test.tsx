import { http } from "msw";
import { describe, expect, it } from "vitest";
import { db, makeProject, makeScan, makeUnit } from "@/testing/mocks/db";
import {
  mainContent as main,
  renderApp,
  screen,
  server,
  waitFor,
  within,
} from "@test/support/test-utils";

function seed() {
  const project = makeProject({ name: "Cửa hàng" });
  const scan = makeScan({
    project_id: project.id,
    unit_counts: { P1: 1, P2: 1, U: 0, P3: 0, P4: 0 },
    disposition_counts: { review: 2, filtered: 0 },
  });
  const units = [
    makeUnit({ path: "src/run.js", reason: "Lý do của src/run.js" }),
    makeUnit({
      path: "src/other.js",
      priority: "P2",
      reason: "Lý do của src/other.js",
    }),
  ];
  db.projects = [project];
  db.scans = [scan];
  db.units[scan.id] = units;
  return { scan, units };
}

/** Hold the scan back until the shell is up: an open sheet hides `main` from role queries. */
async function renderHeld(path: string) {
  let release!: () => void;
  const gate = new Promise<void>((resolve) => (release = resolve));
  server.use(
    http.get("/api/v1/scans/:scanId", async () => {
      await gate;
    }),
  );
  const app = await renderApp(path);
  release();
  return app;
}

describe("A link to one unit of a scan", () => {
  it("opens the sheet of the unit named in the URL", async () => {
    const { scan, units } = seed();
    const { router } = await renderHeld(
      `/scans/${scan.id}?unit=${units[1]!.id}`,
    );
    const sheet = within(await screen.findByRole("dialog"));
    expect(
      await sheet.findByText("Lý do của src/other.js"),
    ).toBeInTheDocument();
    expect(sheet.queryByText("Lý do của src/run.js")).not.toBeInTheDocument();
    expect(router.state.location.search).toMatchObject({
      page: 1,
      unit: units[1]!.id,
    });
  });

  it("puts the opened unit in the URL and removes it when the sheet closes", async () => {
    const { scan, units } = seed();
    const { user, router } = await renderApp(`/scans/${scan.id}?tier=P1`);
    await user.click(
      await main().findByRole("button", { name: "Xem đơn vị src/run.js:12" }),
    );
    const sheet = within(await screen.findByRole("dialog"));
    expect(await sheet.findByText("Lý do của src/run.js")).toBeInTheDocument();
    // Opening a unit keeps the filters of the page.
    expect(router.state.location.search).toMatchObject({
      tier: "P1",
      unit: units[0]!.id,
    });
    await user.click(sheet.getByRole("button", { name: "Đóng chi tiết" }));
    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
    );
    expect(router.state.location.search.unit).toBeUndefined();
    expect(router.state.location.search.tier).toBe("P1");
  });

  it("drops a malformed unit and says when the unit is not in the scan", async () => {
    const { scan } = seed();
    const { router } = await renderApp(`/scans/${scan.id}?unit=not-a-uuid`);
    await main().findByRole("table", { name: "Đơn vị" });
    expect(router.state.location.search.unit).toBeUndefined();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();

    await router.navigate({
      to: "/scans/$scanId",
      params: { scanId: scan.id },
      search: { unit: "30000000-0000-4000-8000-999999999999" },
    });
    const sheet = within(await screen.findByRole("dialog"));
    expect(
      await sheet.findByText("Không tìm thấy đơn vị trong scan này."),
    ).toBeInTheDocument();
  });

  it("is where a row of the alerts page leads", async () => {
    const { scan, units } = seed();
    // The alerts page of the scan's own configuration (the default view shows minimal-v0.3).
    const { user, router } = await renderApp(
      `/findings?profile=${scan.profile}`,
    );
    await user.click(
      await main().findByRole("link", { name: "Mở mục src/other.js:12" }),
    );
    const sheet = within(await screen.findByRole("dialog"));
    expect(
      await sheet.findByText("Lý do của src/other.js"),
    ).toBeInTheDocument();
    expect(router.state.location.pathname).toBe(`/scans/${scan.id}`);
    expect(router.state.location.search.unit).toBe(units[1]!.id);
  });
});
