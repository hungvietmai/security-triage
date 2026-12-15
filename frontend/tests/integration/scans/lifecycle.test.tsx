import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";
import { env } from "@/config/env";
import { db, makeProject, makeScan } from "@/testing/mocks/db";
import { readyResponse } from "@/testing/mocks/handlers/health";
import {
  mainContent as main,
  renderApp,
  screen,
  server,
  waitFor,
  within,
} from "@test/support/test-utils";

// Audit E, D1/D3/D6/D18/D21: every terminal state is named apart, a scan without a result says
// so instead of showing an empty list, and the page reports what did not run.
describe("Scan lifecycle", () => {
  it("names an interrupted scan apart, shows no result and starts it again once", async () => {
    const scan = makeScan({
      status: "interrupted",
      error_message:
        "Interrupted: the scan worker (celery@w1) restarted while this scan was running; the analysis did not complete and no result was stored.",
      tool_runs: [],
    });
    db.scans = [scan];
    const { user, router } = await renderApp(`/scans/${scan.id}`);

    expect(
      await main().findByText(
        "Lượt quét bị gián đoạn: phân tích chưa hoàn tất",
      ),
    ).toBeInTheDocument();
    expect(main().getByText("Bị gián đoạn")).toHaveAttribute(
      "data-status",
      "interrupted",
    );
    expect(main().getByText(/celery@w1\) restarted/)).toBeInTheDocument();
    expect(
      main().getByText(/không phải là “không có lỗi”/),
    ).toBeInTheDocument();
    // No list, no counts, no comparison: there is no result to read.
    expect(main().queryByRole("table", { name: "Đơn vị" })).toBeNull();
    expect(main().queryByRole("button", { name: /^P1:/ })).toBeNull();
    expect(main().queryByLabelText("Mã lượt quét mốc")).toBeNull();

    await user.click(main().getByRole("button", { name: "Quét lại" }));
    await waitFor(() =>
      expect(router.state.location.pathname).not.toBe(`/scans/${scan.id}`),
    );
    const retry = db.scans.find((other) => other.retry_of === scan.id)!;
    expect(router.state.location.pathname).toBe(`/scans/${retry.id}`);
    expect(
      await main().findByText(/Lượt quét này chạy lại lượt/),
    ).toBeInTheDocument();
    expect(main().getByText("Đang chờ")).toBeInTheDocument();
    expect(db.scans.filter((other) => other.retry_of === scan.id)).toHaveLength(
      1,
    );
  });

  it("cancels a running scan and then offers to start it again", async () => {
    const scan = makeScan({
      status: "running",
      finished_at: null,
      worker: "celery@w1",
      lease_expires_at: "2026-10-08T00:03:00Z",
      tool_runs: [],
    });
    db.scans = [scan];
    const { user } = await renderApp(`/scans/${scan.id}`);
    expect(
      await main().findByText(/Worker celery@w1 đang chạy/),
    ).toBeInTheDocument();
    // While the scan runs there are no counts: "P1: 0" would read as "no findings".
    expect(main().queryByRole("button", { name: /^P1:/ })).toBeNull();
    expect(
      main().queryByRole("button", { name: /^Danh sách rà chính/ }),
    ).toBeNull();
    await user.click(main().getByRole("button", { name: "Hủy lượt quét" }));
    expect(await main().findByText("Lượt quét đã bị hủy")).toBeInTheDocument();
    expect(main().getByText(/Cancelled by the user/)).toBeInTheDocument();
    expect(
      main().getByRole("button", { name: "Quét lại" }),
    ).toBeInTheDocument();
  });

  it("says why a cancel was refused", async () => {
    const scan = makeScan({
      status: "running",
      finished_at: null,
      tool_runs: [],
    });
    db.scans = [scan];
    server.use(
      http.post(`${env.API_URL}/scans/:scanId/cancel`, () =>
        HttpResponse.json(
          {
            detail:
              "Only a queued or running scan can be cancelled; this one is completed",
          },
          { status: 409 },
        ),
      ),
    );
    const { user } = await renderApp(`/scans/${scan.id}`);
    await user.click(
      await main().findByRole("button", { name: "Hủy lượt quét" }),
    );
    expect(
      await main().findByText(/Không hủy được: Only a queued or running scan/),
    ).toBeInTheDocument();
  });

  it("links a scan that was already started again instead of making another", async () => {
    const retry = makeScan({
      status: "queued",
      started_at: null,
      finished_at: null,
    });
    const scan = makeScan({
      status: "failed",
      error_message:
        "Not queued: the scan queue (Redis) could not be reached (OperationalError); nothing was analysed.",
      retried_by: retry.id,
      tool_runs: [],
    });
    db.scans = [scan, retry];
    await renderApp(`/scans/${scan.id}`);
    expect(
      await main().findByText("Lượt quét thất bại: không có kết quả"),
    ).toBeInTheDocument();
    expect(main().getByText(/Not queued: the scan queue/)).toBeInTheDocument();
    expect(
      main().getByRole("link", { name: "Mở lượt quét lại" }),
    ).toHaveAttribute("href", `/scans/${retry.id}`);
    expect(main().queryByRole("button", { name: "Quét lại" })).toBeNull();
  });

  it("names the files a partial run did not analyse and the steps that gave no evidence", async () => {
    const scan = makeScan({
      status: "partial",
      error_message: null,
      tool_runs: [
        {
          tool: "codeql",
          language: "python",
          status: "partial",
          tool_version: "2.23.3",
          exit_code: 0,
          error_message: null,
          unanalysed_files: ["app/broken.py"],
        },
        {
          tool: "semgrep",
          language: "javascript",
          status: "partial",
          tool_version: "1.150.0",
          exit_code: 0,
          error_message: null,
          unanalysed_files: null,
        },
      ],
      families: [
        {
          family: "command-injection",
          cwe: "CWE-78",
          label: "Command injection",
          profile_id: "command-injection-v0.12",
          profile_sha256: "c".repeat(64),
          runs: [
            {
              language: "python",
              status: "completed",
              error: null,
              raw_findings: 3,
              evidence_steps: {
                "codeql-evidence": "completed",
                "joern-confirm": "failed",
              },
              units: 0,
              review: 0,
              filtered: 0,
              out_of_scope: 0,
              reference: 0,
              held: 0,
            },
          ],
          units: 0,
          review: 0,
          filtered: 0,
          out_of_scope: 0,
          reference: 0,
          held: 0,
        },
      ],
    });
    db.scans = [scan];
    db.units[scan.id] = [];
    await renderApp(`/scans/${scan.id}`);
    expect(
      await main().findByText("Hoàn tất một phần: kết quả chưa đầy đủ"),
    ).toBeInTheDocument();
    expect(
      main().getAllByText(/tệp không được phân tích: app\/broken\.py/i).length,
    ).toBeGreaterThan(0);
    expect(
      main().getByText(/công cụ không nêu tên tệp bị bỏ qua/),
    ).toBeInTheDocument();
    // Joern is named only as a step that did not complete, never as evidence.
    expect(
      main().getByText("Một số bước bằng chứng không hoàn tất"),
    ).toBeInTheDocument();
    expect(
      main().getByText("Command injection · python · joern-confirm: failed"),
    ).toBeInTheDocument();
  });
});

describe("System page", () => {
  it("reports a stopped worker and the tools a live worker lacks", async () => {
    server.use(
      http.get(`${env.API_URL}/health/ready`, () =>
        HttpResponse.json({
          status: "degraded",
          checks: {
            postgres: "ok",
            redis: "ok",
            storage: "ok",
            worker: "unavailable",
          },
          workers: [],
        }),
      ),
    );
    await renderApp("/system");
    expect(
      await main().findByText(/Không có worker quét nào đang chạy/),
    ).toBeInTheDocument();
    expect(
      main().getByText(/Không có worker nào đang báo sống/),
    ).toBeInTheDocument();
  });

  it("shows each tool of the live worker, a missing Joern as missing", async () => {
    await renderApp("/system");
    expect(await main().findByText(/celery@worker-1/)).toBeInTheDocument();
    expect(main().getByText(/có, phiên bản 2.23.3/)).toBeInTheDocument();
    expect(main().getByText("không có")).toBeInTheDocument();
    expect(
      main().getByText(/bước joern-confirm \(quy tắc G9\)/),
    ).toBeInTheDocument();
  });
});

describe("Create scan", () => {
  it("says the queue is down when the API cannot queue the scan", async () => {
    db.projects = [makeProject()];
    server.use(
      http.post(`${env.API_URL}/projects/:projectId/scans`, () =>
        HttpResponse.json(
          {
            detail:
              "The scan queue (Redis) is unavailable; scan 1 was recorded as failed and nothing was analysed. Start it again when the queue is back.",
          },
          { status: 503 },
        ),
      ),
    );
    const { user } = await renderApp(`/projects/${db.projects[0]!.id}`);
    await user.click(await main().findByRole("button", { name: "Tạo scan" }));
    const dialog = within(screen.getByRole("dialog", { name: "Tạo scan mới" }));
    // Research and experimental profiles are one explicit tick away.
    await user.click(
      dialog.getByRole("checkbox", {
        name: "Hiện cấu hình nghiên cứu và thử nghiệm",
      }),
    );
    await user.type(dialog.getByLabelText("Tên npm"), "demo");
    await user.type(dialog.getByLabelText("Phiên bản"), "1.0.0");
    await user.click(dialog.getByRole("button", { name: "Tạo scan" }));
    expect(
      await dialog.findByText(/Hàng đợi quét \(Redis\) không sẵn sàng/),
    ).toBeInTheDocument();
  });

  it("warns that a deep scan gets no Joern confirmation on a worker without Joern", async () => {
    db.projects = [makeProject()];
    server.use(
      http.get(`${env.API_URL}/health/ready`, () =>
        HttpResponse.json({
          ...readyResponse,
          workers: [
            {
              ...readyResponse.workers![0]!,
              joern_profiles: ["multi-cwe-v0.27"],
            },
          ],
        }),
      ),
    );
    const { user } = await renderApp(`/projects/${db.projects[0]!.id}`);
    await user.click(await main().findByRole("button", { name: "Tạo scan" }));
    const dialog = within(screen.getByRole("dialog", { name: "Tạo scan mới" }));
    // Research and experimental profiles are one explicit tick away.
    await user.click(
      dialog.getByRole("checkbox", {
        name: "Hiện cấu hình nghiên cứu và thử nghiệm",
      }),
    );
    expect(dialog.queryByText(/Worker hiện không có Joern/)).toBeNull();
    await user.click(dialog.getByRole("combobox", { name: "Profile" }));
    await user.click(await screen.findByRole("option", { name: /^Rà sâu · / }));
    expect(
      await dialog.findByText(/Worker hiện không có Joern/),
    ).toBeInTheDocument();
  });
});
