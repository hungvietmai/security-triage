import { http, HttpResponse } from "msw";
import { beforeEach, describe, expect, it } from "vitest";
import { db, makeScan, makeUnit } from "@/testing/mocks/db";
import {
  makeDossier,
  makePolicy,
  policyDb,
  resetPolicyDb,
} from "@/testing/mocks/policy-data";
import {
  mainContent as main,
  renderApp,
  screen,
  server,
  within,
} from "@test/support/test-utils";

const DISCLAIMER =
  "Trạng thái này mô tả bằng chứng của quy tắc, không phải kết luận rằng mã an toàn.";
const SECTION = "Hồ sơ bằng chứng và trạng thái chính sách";

beforeEach(() => resetPolicyDb());

type State = Parameters<typeof makeDossier>[1]["state"];
type Seed = {
  path: string;
  state: State;
  list?: "review" | "reference" | null;
  assumptions?: Record<string, unknown>[];
  gaps?: string[];
};

function seed(units: Seed[], scanOverrides = {}) {
  const scan = makeScan({
    profile: "minimal-v0.2",
    unit_counts: { P1: 0, P2: 0, U: 0, P3: units.length, P4: 0 },
    disposition_counts: { review: units.length, filtered: 0 },
    ...scanOverrides,
  });
  const made = units.map((item) =>
    makeUnit({ path: item.path, priority: "P3", tools: ["bandit"] }),
  );
  db.scans = [scan];
  db.units[scan.id] = made;
  policyDb.policies[scan.id] = makePolicy(scan.id);
  made.forEach((unit, index) => {
    const item = units[index]!;
    policyDb.dossiers[unit.id] = makeDossier(unit.id, {
      state: item.state,
      path: item.path,
      list: item.list,
      assumptions: item.assumptions,
      gaps: item.gaps,
    });
  });
  return { scan, units: made };
}

async function openSheet(scanId: string, path: string) {
  const { user } = await renderApp(`/scans/${scanId}`);
  const table = within(await main().findByRole("table", { name: "Đơn vị" }));
  await user.click(
    await table.findByRole("button", { name: `Xem đơn vị ${path}:12` }),
  );
  const sheet = within(await screen.findByRole("dialog"));
  return {
    sheet,
    section: within(await sheet.findByRole("region", { name: SECTION })),
  };
}

describe("The policy state and evidence dossier of a unit", () => {
  it("words a state as evidence, with the disclaimer and no claim that the code is safe", async () => {
    const { scan } = seed([{ path: "a.py", state: "safe_on_evidence" }]);
    const { section } = await openSheet(scan.id, "a.py");
    expect(
      await section.findByText(
        "Quy tắc đề xuất lọc; bằng chứng được nêu không cần giả định nào",
      ),
    ).toBeInTheDocument();
    expect(section.getByText(DISCLAIMER)).toBeInTheDocument();
    expect(section.getByText("Không có giả định nào được nêu")).toBeVisible();
    // The only mention of "an toàn" is the disclaimer that denies a verdict.
    const mentions = section.queryAllByText(/an toàn/);
    expect(mentions.map((node) => node.textContent)).toEqual([DISCLAIMER]);
    // A neutral badge: no positive colour, no check mark.
    const badge = section.getByText(/^Quy tắc đề xuất lọc;/);
    expect(badge.className).not.toMatch(/green|emerald/);
    expect(section.queryByText(/✓|✔/)).not.toBeInTheDocument();
  });

  it("lists every named assumption of a conditional state", async () => {
    const { scan } = seed([
      {
        path: "b.py",
        state: "conditional",
        assumptions: [
          {
            id: "program_search_path",
            applies_to: "A1",
            declared: true,
            condition_met: null,
            basis: null,
          },
          {
            id: "library_model",
            applies_to: "A-LIBRARY",
            declared: false,
            condition_met: null,
            basis: null,
          },
        ],
      },
    ]);
    const { section } = await openSheet(scan.id, "b.py");
    expect(
      await section.findByText("Có điều kiện: cần các giả định dưới đây"),
    ).toBeInTheDocument();
    const assumed = within(
      await section
        .findByRole("heading", { name: "Giả định được nêu" })
        .then((heading) => heading.parentElement as HTMLElement),
    );
    expect(assumed.getByText("program_search_path")).toBeInTheDocument();
    expect(assumed.getByText("library_model")).toBeInTheDocument();
    expect(assumed.getByText(/chưa khai báo/)).toBeInTheDocument();
    expect(section.getByText(DISCLAIMER)).toBeInTheDocument();
  });

  it("says nothing about a declaration the dossier does not record", async () => {
    const { scan } = seed([
      {
        path: "n.py",
        state: "conditional",
        assumptions: [{ id: "undeclared_field_missing", applies_to: "A2" }],
      },
    ]);
    const { section } = await openSheet(scan.id, "n.py");
    const assumed = within(
      (await section.findByRole("heading", { name: "Giả định được nêu" }))
        .parentElement as HTMLElement,
    );
    const item = assumed.getByText("undeclared_field_missing").closest("li")!;
    expect(item).toHaveTextContent(/· — ·/);
    expect(item).not.toHaveTextContent("khai báo");
    const table = within(
      section.getByRole("table", { name: "Giả định của hồ sơ" }),
    );
    const row = table.getByText("undeclared_field_missing").closest("tr")!;
    expect(within(row).getAllByRole("cell")[2]).toHaveTextContent(/^—$/);
  });

  it("shows a failing policy request with its cause instead of hiding the section", async () => {
    const { scan } = seed([{ path: "f.py", state: "safe_on_evidence" }]);
    server.use(
      http.get("/api/v1/scans/:scanId/policy", () =>
        HttpResponse.json({ detail: "policy store down" }, { status: 500 }),
      ),
    );
    const { user } = await renderApp(`/scans/${scan.id}`);
    const table = within(await main().findByRole("table", { name: "Đơn vị" }));
    await user.click(
      await table.findByRole("button", { name: "Xem đơn vị f.py:12" }),
    );
    const sheet = within(await screen.findByRole("dialog"));
    const alert = within(await sheet.findByRole("alert"));
    expect(
      alert.getByText("Không tải được chính sách lọc của lượt quét"),
    ).toBeInTheDocument();
    expect(alert.getByText("policy store down")).toBeInTheDocument();
    expect(alert.getByRole("button", { name: "Thử lại" })).toBeInTheDocument();
    expect(
      sheet.queryByRole("region", { name: SECTION }),
    ).not.toBeInTheDocument();
  });

  it("shows the gaps of a state with not enough evidence", async () => {
    const { scan } = seed([
      {
        path: "c.py",
        state: "not_enough_evidence",
        gaps: ["execution_input_cwd_not_determined"],
      },
    ]);
    const { section } = await openSheet(scan.id, "c.py");
    expect(await section.findByText("Chưa đủ bằng chứng")).toBeInTheDocument();
    const gaps = within(
      (await section.findByRole("heading", { name: "Bằng chứng còn thiếu" }))
        .parentElement as HTMLElement,
    );
    expect(
      gaps.getByText("execution_input_cwd_not_determined"),
    ).toBeInTheDocument();
    expect(section.getByText(DISCLAIMER)).toBeInTheDocument();
  });

  it("says no rule proposed a filter when the state is empty", async () => {
    const { scan } = seed([{ path: "d.py", state: null }]);
    const { section } = await openSheet(scan.id, "d.py");
    expect(
      await section.findByText("Không quy tắc nào đề xuất lọc mục này"),
    ).toBeInTheDocument();
    expect(section.getByText(DISCLAIMER)).toBeInTheDocument();
  });

  it("renders the eight parts readably and links the JSON dossier", async () => {
    const { scan, units } = seed([{ path: "e.py", state: "safe_on_evidence" }]);
    const dossier = policyDb.dossiers[units[0]!.id]!;
    // A field this version does not know is shown, not dropped or fatal.
    dossier.dossier.future_part = { note: "kept" };
    const { section } = await openSheet(scan.id, "e.py");
    await section.findByText(
      "Quy tắc đề xuất lọc; bằng chứng được nêu không cần giả định nào",
    );
    for (const name of [
      /^Nguồn báo/,
      /^Vị trí/,
      /^Bằng chứng trong mã/,
      /^Điều kiện/,
      /^Giả định/,
      /^Phạm vi phân tích/,
      /^Ưu tiên/,
      /^Quyết định/,
    ])
      expect(section.getAllByText(name).length).toBeGreaterThan(0);
    const sources = within(section.getByRole("table", { name: "Nguồn báo" }));
    expect(sources.getByText("B603")).toBeInTheDocument();
    const evidence = within(
      section.getByRole("table", { name: "Bằng chứng trong mã" }),
    );
    expect(evidence.getAllByText("e.py:62").length).toBeGreaterThan(0);
    const steps = within(
      section.getByRole("table", { name: "Các bước phân tích" }),
    );
    expect(steps.getByText("sink-locator")).toBeInTheDocument();
    expect(section.getByText("Trường khác của hồ sơ (1)")).toBeInTheDocument();
    expect(section.getByText("future_part")).toBeInTheDocument();
    const link = section.getByRole("link", { name: "Tải hồ sơ (JSON)" });
    expect(link).toHaveAttribute(
      "href",
      `/api/v1/scans/${scan.id}/units/${units[0]!.id}/dossier`,
    );
  });

  it.each([
    ["review", "Danh sách rà"],
    ["reference", "Tham khảo"],
  ] as const)(
    "shows the %s list of a unit under review",
    async (list, label) => {
      const { scan } = seed([
        { path: "l.py", state: "not_enough_evidence", list },
      ]);
      const { section } = await openSheet(scan.id, "l.py");
      const priority = within(
        (await section.findByText(/^Ưu tiên/)).closest(
          "details",
        ) as HTMLElement,
      );
      expect(priority.getByText(label)).toBeInTheDocument();
    },
  );

  it("says neutrally that a policy scan has no dossier for a unit", async () => {
    const { scan, units } = seed([{ path: "g.py", state: "conditional" }]);
    delete policyDb.dossiers[units[0]!.id];
    const { section } = await openSheet(scan.id, "g.py");
    expect(
      await section.findByText("Không có hồ sơ bằng chứng cho mục này"),
    ).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });
});

describe("The policy card of a scan", () => {
  it("keeps the evidence count apart from the conditional counts", async () => {
    const { scan } = seed([{ path: "a.py", state: "safe_on_evidence" }]);
    policyDb.policies[scan.id] = makePolicy(scan.id, {
      filtered_counts: {
        on_evidence: 4,
        under_declared_assumptions: 7,
        under_recorded_rule_conditions: 0,
        state_not_derived: 0,
      },
      kept_by_policy: 2,
    });
    await renderApp(`/scans/${scan.id}`);
    const card = within(
      await main().findByRole("region", {
        name: "Chính sách lọc theo bằng chứng",
      }),
    );
    expect(card.getByText("Đầy đủ: có")).toBeInTheDocument();
    const count = (label: string) =>
      card.getByText(label).parentElement?.querySelector("dd")?.textContent;
    expect(count("Lọc theo bằng chứng (không cần giả định)")).toBe("4");
    expect(count("Lọc theo giả định đã khai báo")).toBe("7");
    expect(count("Chính sách giữ lại để rà")).toBe("2");
    expect(card.queryByText("11")).not.toBeInTheDocument();
    expect(card.getByText(DISCLAIMER)).toBeInTheDocument();
  });

  it("marks a partial scan as not complete and its counts as from finished steps", async () => {
    const { scan } = seed([{ path: "a.py", state: null }], {
      status: "partial",
    });
    policyDb.policies[scan.id] = makePolicy(scan.id, {
      scan_status: "partial",
      complete: false,
    });
    await renderApp(`/scans/${scan.id}`);
    const card = within(
      await main().findByLabelText("Chính sách lọc theo bằng chứng"),
    );
    expect(card.getByText("Đầy đủ: không")).toBeInTheDocument();
    expect(
      card.getByText(/các số đếm chỉ từ các bước đã hoàn tất/),
    ).toBeInTheDocument();
  });

  it("asks no policy for a scan that is running or holds no result", async () => {
    for (const status of ["running", "interrupted", "failed"] as const) {
      resetPolicyDb();
      const scan = makeScan({
        status,
        profile: "minimal-v0.2",
        error_message: status === "running" ? null : "stopped",
        finished_at: status === "running" ? null : "2026-10-08T00:00:10Z",
      });
      db.scans = [scan];
      policyDb.policies[scan.id] = makePolicy(scan.id);
      const { unmount } = await renderApp(`/scans/${scan.id}`);
      await main().findByText("Chi tiết lượt quét");
      expect(
        main().queryByLabelText("Chính sách lọc theo bằng chứng"),
      ).not.toBeInTheDocument();
      expect(policyDb.policyRequests).toEqual([]);
      unmount();
    }
  });
});

describe("A scan whose profile names no safety policy", () => {
  it("makes one policy request, shows no error and adds no section", async () => {
    const scan = makeScan({
      unit_counts: { P1: 0, P2: 0, U: 0, P3: 1, P4: 0 },
    });
    db.scans = [scan];
    db.units[scan.id] = [makeUnit({ path: "plain.py", priority: "P3" })];
    const { user } = await renderApp(`/scans/${scan.id}`);
    const table = within(await main().findByRole("table", { name: "Đơn vị" }));
    await user.click(
      await table.findByRole("button", { name: "Xem đơn vị plain.py:12" }),
    );
    const sheet = within(await screen.findByRole("dialog"));
    await sheet.findByText("Nằm trong danh sách rà chính.");
    expect(
      screen.queryByLabelText("Chính sách lọc theo bằng chứng"),
    ).not.toBeInTheDocument();
    expect(
      sheet.queryByRole("region", { name: SECTION }),
    ).not.toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(policyDb.policyRequests).toEqual([scan.id]);
  });
});
