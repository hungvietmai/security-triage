import { http, HttpResponse } from "msw";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { REVIEWER_STORAGE_KEY } from "@/features/scans/types";
import { db, makeScan, makeUnit } from "@/testing/mocks/db";
import { addReview, reviewDb } from "@/testing/mocks/review-data";
import {
  mainContent as main,
  renderApp,
  screen,
  server,
  waitFor,
  within,
} from "@test/support/test-utils";

const SECTION = "Phiếu thẩm định của người rà";
const DISCLAIMER =
  "Đây là kết luận của người rà, ghi riêng; nó không thay đổi kết quả phân tích (danh sách, mức ưu tiên, bằng chứng).";

function seed(status: "completed" | "failed" = "completed") {
  const scan = makeScan({
    status,
    unit_counts: { P1: 1, P2: 1, U: 0, P3: 1, P4: 0 },
    disposition_counts: { review: 2, filtered: 1 },
  });
  const units = [
    makeUnit({ path: "src/run.js", start_line: 12 }),
    makeUnit({ path: "src/other.js", start_line: 30, priority: "P2" }),
    makeUnit({
      path: "src/safe.js",
      start_line: 7,
      priority: "P3",
      disposition: "filtered",
      filter_rule: "G4_JS_CONSTANT_COMMAND",
      evidence_state: "refuted",
    }),
  ];
  db.scans = [scan];
  db.units[scan.id] = units;
  return { scan, units };
}

/**
 * Render a unit link (`?unit=`). The scan is held back until the app shell is up: the sheet opens
 * as soon as the scan loads and hides the rest of the page from role queries, `main` included.
 */
async function renderUnitLink(scanId: string, unitId: string) {
  let release!: () => void;
  const gate = new Promise<void>((resolve) => (release = resolve));
  server.use(
    // Returning nothing hands the request on to the default handler, once the gate opens.
    http.get("/api/v1/scans/:scanId", async () => {
      await gate;
    }),
  );
  const app = await renderApp(`/scans/${scanId}?unit=${unitId}`);
  release();
  return app;
}

async function openSheet() {
  const sheet = within(await screen.findByRole("dialog"));
  return {
    sheet,
    section: within(await sheet.findByRole("region", { name: SECTION })),
  };
}

beforeEach(() => localStorage.clear());
afterEach(() => server.events.removeAllListeners());

describe("The review sheet of a unit", () => {
  it("records a verdict as current, keeps the earlier one as history and remembers the reviewer", async () => {
    const { scan, units } = seed();
    addReview({
      scan_id: scan.id,
      unit_key: units[0]!.unit_key,
      verdict: "uncertain",
      reviewer: "Lan",
      note: "Thiếu nguồn dữ liệu",
    });
    const { user } = await renderUnitLink(scan.id, units[0]!.id);
    const { section } = await openSheet();
    expect(section.getByText(DISCLAIMER)).toBeInTheDocument();
    expect(
      await section.findByLabelText("Kết luận người rà: Cần xem thêm"),
    ).toBeInTheDocument();
    expect(section.getByText(/^Lan ·/)).toBeInTheDocument();
    // One verdict: no history to expand.
    expect(
      section.queryByRole("button", { name: /lịch sử thẩm định/ }),
    ).not.toBeInTheDocument();

    await user.click(section.getByRole("radio", { name: "Lỗ hổng thật" }));
    await user.type(
      section.getByLabelText(/Ghi chú/),
      "Tham số req.query tới exec, không có bước chặn",
    );
    await user.type(section.getByLabelText(/Người rà/), "Minh");
    await user.click(section.getByRole("button", { name: "Lưu kết luận" }));

    expect(
      await screen.findByText("Đã lưu kết luận “Lỗ hổng thật”."),
    ).toBeInTheDocument();
    expect(
      await section.findByLabelText("Kết luận người rà: Lỗ hổng thật"),
    ).toBeInTheDocument();
    expect(section.getByText(/^Minh ·/)).toBeInTheDocument();
    expect(reviewDb.reviews.at(-1)).toMatchObject({
      scan_id: scan.id,
      unit_key: units[0]!.unit_key,
      verdict: "confirmed",
      note: "Tham số req.query tới exec, không có bước chặn",
      reviewer: "Minh",
    });
    // The history lists both verdicts, newest first, once expanded.
    await user.click(
      section.getByRole("button", { name: "Xem lịch sử thẩm định (2 lần)" }),
    );
    const history = within(
      section.getByRole("list", { name: "Lịch sử thẩm định, mới nhất trước" }),
    );
    const entries = history.getAllByRole("listitem");
    expect(entries).toHaveLength(2);
    expect(entries[0]).toHaveTextContent("Lỗ hổng thật");
    expect(entries[0]).toHaveTextContent("Minh");
    expect(entries[1]).toHaveTextContent("Cần xem thêm");
    expect(entries[1]).toHaveTextContent("Thiếu nguồn dữ liệu");

    // The name is remembered for the next verdict, on another unit too.
    expect(localStorage.getItem(REVIEWER_STORAGE_KEY)).toBe("Minh");
    await user.click(screen.getByRole("button", { name: "Đóng chi tiết" }));
    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
    );
    await user.click(
      main().getByRole("button", { name: "Xem đơn vị src/other.js:30" }),
    );
    const next = await openSheet();
    expect(await next.section.findByLabelText(/Người rà/)).toHaveValue("Minh");
    expect(
      await next.section.findByText(/chưa người rà nào ghi kết luận/),
    ).toBeInTheDocument();
  });

  it("shows the verdict in its own column and card without changing any analysis result", async () => {
    const { scan, units } = seed();
    // Every request the page sends that is not a read: only the verdict may be written.
    const writes: { method: string; path: string; body: unknown }[] = [];
    server.events.on("request:start", ({ request }) => {
      if (request.method === "GET") return;
      const path = new URL(request.url).pathname;
      void request
        .clone()
        .json()
        .then((body: unknown) =>
          writes.push({ method: request.method, path, body }),
        );
    });
    const { user } = await renderApp(`/scans/${scan.id}`);
    const card = within(
      await main().findByRole("region", { name: "Phiếu thẩm định" }),
    );
    expect(
      await card.findByText("Đã thẩm định 0/2 mục của danh sách rà chính"),
    ).toBeInTheDocument();
    // The card and the table's verdict column share one sheet request.
    await main().findByRole("table", { name: "Đơn vị" });
    expect(reviewDb.sheetRequests).toEqual([scan.id]);
    await user.click(
      await main().findByRole("button", { name: "Xem đơn vị src/run.js:12" }),
    );
    const { sheet, section } = await openSheet();
    const analysisBefore = sheet.getByText("Nằm trong danh sách rà chính.");
    expect(analysisBefore).toBeInTheDocument();

    await user.click(section.getByRole("radio", { name: "Cảnh báo sai" }));
    await user.click(section.getByRole("button", { name: "Lưu kết luận" }));
    await section.findByLabelText("Kết luận người rà: Cảnh báo sai");

    // The analysis in the sheet is unchanged: same list, same evidence state.
    expect(
      sheet.getByText("Nằm trong danh sách rà chính."),
    ).toBeInTheDocument();
    expect(sheet.getAllByText("Chưa đủ bằng chứng").length).toBeGreaterThan(0);
    await user.click(screen.getByRole("button", { name: "Đóng chi tiết" }));

    // The card counts the verdict; the list counts of the scan stay as they were.
    expect(
      await card.findByText("Đã thẩm định 1/2 mục của danh sách rà chính"),
    ).toBeInTheDocument();
    expect(card.getByText("Cảnh báo sai:").nextSibling).toHaveTextContent("1");
    expect(
      main().getByRole("button", { name: "Danh sách rà chính: 2" }),
    ).toBeInTheDocument();
    expect(
      main().getByRole("button", { name: "Đã lọc: 1" }),
    ).toBeInTheDocument();

    // In the table the verdict sits in the reviewer's column; the analysis columns are untouched.
    const table = within(main().getByRole("table", { name: "Đơn vị" }));
    expect(
      table.getByRole("columnheader", { name: "Kết luận người rà" }),
    ).toBeInTheDocument();
    const row = table
      .getByRole("button", { name: "Xem đơn vị src/run.js:12" })
      .closest("tr")!;
    const cells = within(row).getAllByRole("cell");
    expect(cells.at(-1)).toHaveTextContent("Cảnh báo sai");
    expect(
      within(row).getByLabelText("Kết luận người rà: Cảnh báo sai"),
    ).toBeInTheDocument();
    expect(within(row).getByText("Danh sách rà chính")).toBeInTheDocument();
    expect(within(row).getByText("P1")).toBeInTheDocument();
    // Other rows say "not reviewed"; the filtered unit stays filtered.
    const filtered = table
      .getByRole("button", { name: "Xem đơn vị src/safe.js:7" })
      .closest("tr")!;
    expect(within(filtered).getByText(/^Đã lọc:/)).toBeInTheDocument();
    expect(within(filtered).getAllByRole("cell").at(-1)).toHaveTextContent(
      "Chưa có kết luận",
    );
    // The page wrote nothing but the verdict: one POST to the unit's reviews, carrying only the
    // reviewer's fields, so no analysis result could have been changed through it.
    await waitFor(() => expect(writes).toHaveLength(1));
    expect(writes[0]).toMatchObject({
      method: "POST",
      path: `/api/v1/scans/${scan.id}/units/${units[0]!.id}/reviews`,
      body: { verdict: "false_positive" },
    });
    expect(
      Object.keys(writes[0]!.body as object).every((key) =>
        ["verdict", "note", "reviewer"].includes(key),
      ),
    ).toBe(true);
  });

  it("asks for a verdict, and explains a 409 and a 422 inside the form without a toast", async () => {
    const { scan, units } = seed();
    const { user } = await renderUnitLink(scan.id, units[0]!.id);
    const { section } = await openSheet();
    await section.findByText(/chưa người rà nào ghi kết luận/);

    await user.click(section.getByRole("button", { name: "Lưu kết luận" }));
    expect(await section.findByText("Chọn một kết luận.")).toBeInTheDocument();
    expect(reviewDb.reviews).toHaveLength(0);

    const conflict =
      "Only a unit of a completed or partial scan can be reviewed";
    server.use(
      http.post("/api/v1/scans/:scanId/units/:unitId/reviews", () =>
        HttpResponse.json({ detail: conflict }, { status: 409 }),
      ),
    );
    await user.click(section.getByRole("radio", { name: "Cần xem thêm" }));
    await user.click(section.getByRole("button", { name: "Lưu kết luận" }));
    expect(
      await section.findByText(
        /Lượt quét này không có kết quả nên không ghi được kết luận/,
      ),
    ).toBeInTheDocument();
    expect(screen.queryByText(conflict)).not.toBeInTheDocument();

    server.use(
      http.post("/api/v1/scans/:scanId/units/:unitId/reviews", () =>
        HttpResponse.json(
          {
            detail: [
              {
                type: "string_too_long",
                loc: ["body", "note"],
                msg: "String should have at most 4000 characters",
              },
            ],
          },
          { status: 422 },
        ),
      ),
    );
    await user.click(section.getByRole("button", { name: "Lưu kết luận" }));
    expect(
      await section.findByText(
        "Dữ liệu chưa hợp lệ: note: String should have at most 4000 characters",
      ),
    ).toBeInTheDocument();
    expect(reviewDb.reviews).toHaveLength(0);
  });

  it("shows no review form, card or sheet request for a failed scan, even from a unit link", async () => {
    const { scan, units } = seed("failed");
    scan.error_message = "Worker lost";
    await renderApp(`/scans/${scan.id}?unit=${units[0]!.id}`);
    expect(await main().findByText("Worker lost")).toBeInTheDocument();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Lưu kết luận" }),
    ).not.toBeInTheDocument();
    expect(
      main().queryByRole("region", { name: "Phiếu thẩm định" }),
    ).not.toBeInTheDocument();
    expect(reviewDb.sheetRequests).toEqual([]);
  });
});

describe("Downloading the review sheet", () => {
  const blobs: Blob[] = [];
  const names: string[] = [];

  beforeEach(() => {
    blobs.length = 0;
    names.length = 0;
    // jsdom has no object URLs and does not download; record what would be saved.
    URL.createObjectURL = (blob: Blob) => {
      blobs.push(blob);
      return `blob:sheet-${blobs.length}`;
    };
    URL.revokeObjectURL = () => {};
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (
      this: HTMLAnchorElement,
    ) {
      names.push(this.download);
    });
  });
  afterEach(() => vi.restoreAllMocks());

  function bytes(blob: Blob) {
    return new Promise<Uint8Array>((resolve) => {
      const reader = new FileReader();
      reader.onload = () =>
        resolve(new Uint8Array(reader.result as ArrayBuffer));
      reader.readAsArrayBuffer(blob);
    });
  }

  it("saves the CSV with a UTF-8 BOM and quoted, formula-safe cells, and the JSON sheet", async () => {
    const { scan, units } = seed();
    addReview({
      scan_id: scan.id,
      unit_key: units[1]!.unit_key,
      verdict: "false_positive",
      reviewer: "Trần Thị Hà",
      note: '=HYPERLINK("x"), dòng 1\ndòng 2',
    });
    addReview({
      scan_id: scan.id,
      unit_key: units[0]!.unit_key,
      verdict: "confirmed",
      reviewer: null,
      note: null,
    });
    // A path comes from the scanned code, so it can start like a formula too.
    units[2]!.path = "=cmd|' /C calc'!A0.js";
    addReview({
      scan_id: scan.id,
      unit_key: units[2]!.unit_key,
      verdict: "uncertain",
    });
    const { user } = await renderApp(`/scans/${scan.id}`);
    const card = within(
      await main().findByRole("region", { name: "Phiếu thẩm định" }),
    );
    await user.click(
      await card.findByRole("button", { name: "Tải phiếu (CSV)" }),
    );
    expect(names).toEqual([`phieu-tham-dinh-${scan.id}.csv`]);
    expect(blobs[0]!.type).toBe("text/csv;charset=utf-8");
    const csv = await bytes(blobs[0]!);
    expect([...csv.slice(0, 3)]).toEqual([0xef, 0xbb, 0xbf]);
    const text = new TextDecoder("utf-8", { ignoreBOM: true }).decode(csv);
    const lines = text.slice(1).split("\r\n");
    expect(lines[0]).toBe(
      "unit_key,path,start_line,family,cwe,priority,list,tools,verdict,note,reviewer,reviewed_at",
    );
    // Queue order: the P1 unit first, then the P2 one.
    expect(lines[1]).toBe(
      `${units[0]!.unit_key},src/run.js,12,command-injection,CWE-78,P1,Danh sách rà chính,semgrep codeql,Lỗ hổng thật,,,${reviewDb.reviews[1]!.created_at}`,
    );
    expect(text).toContain(
      `src/other.js,30,command-injection,CWE-78,P2,Danh sách rà chính,semgrep codeql,Cảnh báo sai,"'=HYPERLINK(""x""), dòng 1\ndòng 2",Trần Thị Hà,`,
    );
    expect(text).toContain(`${units[2]!.unit_key},'=cmd|' /C calc'!A0.js,7,`);
    expect(text).not.toMatch(/,=cmd/);

    await user.click(card.getByRole("button", { name: "Tải phiếu (JSON)" }));
    expect(names.at(-1)).toBe(`phieu-tham-dinh-${scan.id}.json`);
    const json = JSON.parse(
      new TextDecoder().decode(await bytes(blobs[1]!)),
    ) as { scan_id: string; items: { verdict: string }[] };
    expect(json.scan_id).toBe(scan.id);
    expect(json.items.map((item) => item.verdict)).toEqual([
      "confirmed",
      "false_positive",
      "uncertain",
    ]);
  });
});
