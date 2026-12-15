import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";
import { db, makeScan } from "@/testing/mocks/db";
import {
  mainContent,
  makeProject,
  renderApp,
  screen,
  server,
  waitFor,
  within,
} from "@test/support/test-utils";
import type { Schemas } from "@/types/api";

const RESEARCH = "Hiện cấu hình nghiên cứu và thử nghiệm";

/** Opens the form; `research` ticks the box that lists the research and experimental profiles. */
async function openForm({ research = false }: { research?: boolean } = {}) {
  const project = makeProject();
  db.projects = [project];
  const app = await renderApp(`/projects/${project.id}`);
  await app.user.click(
    await mainContent().findByRole("button", { name: "Tạo scan" }),
  );
  const dialog = within(screen.getByRole("dialog", { name: "Tạo scan mới" }));
  if (research)
    await app.user.click(dialog.getByRole("checkbox", { name: RESEARCH }));
  return { ...app, project, dialog };
}

describe("Create scan dialog", () => {
  it("blocks invalid npm names and version ranges without sending a request", async () => {
    let calls = 0;
    server.use(
      http.post("/api/v1/projects/:projectId/scans", () => {
        calls++;
        return HttpResponse.json({});
      }),
    );
    const { user, dialog } = await openForm();
    await user.type(dialog.getByLabelText("Tên npm"), "@Scope/pkg");
    await user.type(dialog.getByLabelText("Phiên bản"), "^1.2.3");
    await user.click(dialog.getByRole("button", { name: "Tạo scan" }));
    expect(
      await dialog.findByText(
        "Tên npm không hợp lệ (có thể dùng @scope/package).",
        { exact: true },
      ),
    ).toBeInTheDocument();
    expect(dialog.getByLabelText("Tên npm")).toHaveAttribute(
      "aria-invalid",
      "true",
    );
    expect(dialog.getByLabelText("Phiên bản")).toHaveAttribute(
      "aria-invalid",
      "true",
    );
    expect(calls).toBe(0);
  });

  it("creates a scoped npm package at an exact version and opens the accepted scan", async () => {
    let input: Schemas["ScanCreate"] | undefined;
    server.use(
      http.post(
        "/api/v1/projects/:projectId/scans",
        async ({ request, params }) => {
          input = (await request.json()) as Schemas["ScanCreate"];
          const scan = makeScan({ project_id: String(params.projectId) });
          db.scans = [scan];
          return HttpResponse.json(
            {
              scan_id: scan.id,
              snapshot_id: scan.snapshot.id,
              status: "queued",
            },
            { status: 202 },
          );
        },
      ),
    );
    const { user, router, dialog } = await openForm();
    await user.type(dialog.getByLabelText("Tên npm"), "@scope/package");
    await user.type(dialog.getByLabelText("Phiên bản"), "1.2.3-beta.1+build.2");
    await user.click(dialog.getByRole("button", { name: "Tạo scan" }));
    expect(
      await mainContent().findByRole("heading", {
        level: 1,
        name: "Chi tiết lượt quét",
      }),
    ).toBeInTheDocument();
    expect(router.state.location.pathname).toBe(`/scans/${db.scans[0].id}`);
    expect(input).toEqual({
      source: {
        kind: "npm",
        package: "@scope/package",
        version: "1.2.3-beta.1+build.2",
      },
      // The form's default since 2026-12-15: minimal-v0.3 (minimal-v0.2 with the JavaScript sink
      // reader v2), the configuration that removes no alert on evidence.
      profile: "minimal-v0.3",
    });
  });

  it("offers minimal-v0.3 as the default and shows no limitation note for it", async () => {
    const { user, dialog } = await openForm();
    const select = dialog.getByRole("combobox", { name: "Profile" });
    expect(select).toHaveTextContent(/^Cấu hình tối giản \(mặc định\)/);
    expect(dialog.queryByText(/giới hạn đã biết/)).not.toBeInTheDocument();
    expect(
      dialog.queryByText(/lỗi định vị CF-10 đã biết/),
    ).not.toBeInTheDocument();
    await user.click(select);
    expect(
      screen.getByRole("option", { name: /^Cấu hình tối giản \(mặc định\)/ }),
    ).toBeInTheDocument();
  });

  it("keeps minimal-v0.2 for reproducing the thesis and names its own limitation", async () => {
    const { user, dialog } = await openForm();
    await user.click(dialog.getByRole("combobox", { name: "Profile" }));
    await user.click(
      screen.getByRole("option", {
        name: /^Cấu hình tối giản v0\.2 · bản tái lập/,
      }),
    );
    expect(dialog.getByText(/lỗi định vị CF-10 đã biết/)).toBeInTheDocument();
    // Not the note of the modes whose filter rules have known bypasses: v0.2 filters nothing.
    expect(dialog.queryByText(/lọc bỏ nhầm/)).not.toBeInTheDocument();
  });

  it.each([
    ["multi-cwe-v0.26", /^Quét thường · /],
    ["multi-cwe-v0.27", /^Rà sâu · /],
  ])(
    "keeps %s selectable and says it has known limitations",
    async (_id, name) => {
      const { user, dialog } = await openForm({ research: true });
      await user.click(dialog.getByRole("combobox", { name: "Profile" }));
      await user.click(screen.getByRole("option", { name }));
      expect(dialog.getByText(/giới hạn đã biết/)).toBeInTheDocument();
      expect(
        dialog.getByText(/Không chế độ nào được khẳng định là an toàn/),
      ).toBeInTheDocument();
    },
  );

  it("sends the chosen CWE-22 profile and keeps it when the source kind changes", async () => {
    let input: Schemas["ScanCreate"] | undefined;
    server.use(
      http.post(
        "/api/v1/projects/:projectId/scans",
        async ({ request, params }) => {
          input = (await request.json()) as Schemas["ScanCreate"];
          const scan = makeScan({ project_id: String(params.projectId) });
          db.scans = [scan];
          return HttpResponse.json(
            {
              scan_id: scan.id,
              snapshot_id: scan.snapshot.id,
              status: "queued",
            },
            { status: 202 },
          );
        },
      ),
    );
    const { user, dialog } = await openForm({ research: true });
    await user.click(dialog.getByRole("combobox", { name: "Profile" }));
    await user.click(
      screen.getByRole("option", {
        name: "CWE-22 · Path traversal (bằng chứng an toàn)",
      }),
    );
    expect(dialog.getByText(/CodeQL cho Python/)).toBeInTheDocument();
    await user.click(dialog.getByRole("combobox", { name: "Nguồn" }));
    await user.click(screen.getByRole("option", { name: "GitHub" }));
    await user.type(dialog.getByLabelText("Owner GitHub"), "pipecat-ai");
    await user.type(dialog.getByLabelText("Repo GitHub"), "pipecat");
    await user.type(dialog.getByLabelText("Commit"), "a".repeat(40));
    await user.click(dialog.getByRole("button", { name: "Tạo scan" }));
    await waitFor(() =>
      expect(input).toEqual({
        source: {
          kind: "github",
          owner: "pipecat-ai",
          repo: "pipecat",
          commit: "a".repeat(40),
        },
        profile: "path-traversal-v0.2",
      }),
    );
  });

  it("lists the standard mode first, as the default, then deep review and multi-cwe-v0.8", async () => {
    let input: Schemas["ScanCreate"] | undefined;
    server.use(
      http.post(
        "/api/v1/projects/:projectId/scans",
        async ({ request, params }) => {
          input = (await request.json()) as Schemas["ScanCreate"];
          const scan = makeScan({ project_id: String(params.projectId) });
          db.scans = [scan];
          return HttpResponse.json(
            {
              scan_id: scan.id,
              snapshot_id: scan.snapshot.id,
              status: "queued",
            },
            { status: 202 },
          );
        },
      ),
    );
    const { user, dialog } = await openForm({ research: true });
    await user.click(dialog.getByRole("combobox", { name: "Profile" }));
    const all = screen.getAllByRole("option").map((o) => o.textContent);
    // The first entry, and the default, is minimal-v0.3 (2026-12-15); the scan modes follow v0.2.
    expect(all[0]).toMatch(/^Cấu hình tối giản \(mặc định\) · /);
    // Since 2026-12-15 the default is minimal-v0.3; minimal-v0.2 follows it, kept to reproduce the
    // thesis's experiments.
    expect(all[1]).toMatch(
      /^Cấu hình tối giản v0\.2 · bản tái lập thực nghiệm của đề án · /,
    );
    const options = all.slice(2);
    // The two modes since 2026-11-26: the CWE-78 member adds project rules and a review scope for
    // JavaScript/TypeScript; the Python side is that of the modes of 2026-11-25.
    expect(options[0]).toMatch(
      /^Quét thường · .*CWE-78 Python: sổ lý do, quy tắc G8, mã kiểm thử ngoài phạm vi rà; CWE-89 Python: CodeQL \+ Semgrep; CWE-22 có sổ lý do/,
    );
    expect(options[1]).toMatch(
      /^Rà sâu · .*CWE-78 Python thêm quy tắc G9 \(Joern xác nhận\), mã kiểm thử ngoài phạm vi rà; CWE-89 Python thêm Bandit và bước gộp/,
    );
    // Exactly one entry is the standard mode and one the deep mode.
    expect(options.filter((o) => /^Quét thường · /.test(o ?? ""))).toHaveLength(
      1,
    );
    expect(options.filter((o) => /^Rà sâu · /.test(o ?? ""))).toHaveLength(1);
    // The measured deep-review profile stays listed after them.
    expect(options[2]).toMatch(/^Rà sâu, bản đã đo · .*Bandit tự viết SARIF/);
    // The evidence-ordered deep mode (experimental, measured once, not integrated) follows it.
    expect(options[3]).toMatch(
      /^Rà sâu, thử nghiệm: xếp danh sách rà theo bằng chứng/,
    );
    // The two modes with the CWE-89 member's declared file scope (experimental) follow it.
    expect(options[4]).toMatch(
      /^Quét thường, thử nghiệm: phạm vi tệp CWE-89 khai báo/,
    );
    expect(options[5]).toMatch(
      /^Rà sâu, thử nghiệm: phạm vi tệp CWE-89 khai báo/,
    );
    expect(options[6]).toMatch(
      /^Rà sâu, thử nghiệm: phạm vi tệp CWE-89 và gộp cùng điểm/,
    );
    // The two modes whose CWE-89 member also has the review scope (experimental) follow them.
    expect(options[7]).toMatch(
      /^Quét thường, thử nghiệm: phạm vi rà CWE-78 và CWE-89/,
    );
    expect(options[8]).toMatch(
      /^Rà sâu, thử nghiệm: phạm vi rà CWE-78 và CWE-89/,
    );
    // The deep mode whose CWE-89 member filters by rule G10 (experimental) follows them.
    expect(options[9]).toMatch(
      /^Rà sâu, thử nghiệm: lọc CWE-89 theo bằng chứng \(G10\)/,
    );
    // The modes of 2026-11-25 to 2026-11-26 (CWE-78 JavaScript/TypeScript without the project rules).
    expect(options[10]).toMatch(
      /^Quét thường, bản trước 26\/11: CWE-78 JS\/TS chưa có luật của dự án · /,
    );
    expect(options[11]).toMatch(
      /^Rà sâu, bản trước 26\/11: CWE-78 JS\/TS chưa có luật của dự án · /,
    );
    // The previous modes follow, newest first: those of 2026-11-24 to 2026-11-25 (the same CWE-78
    // members without the review scope), those before 2026-11-24 (CWE-78 member
    // command-injection-v0.3), then the standard mode before 2026-11-23, without CWE-22 reason ledgers.
    expect(options[12]).toMatch(
      /^Quét thường, bản trước 25\/11: CWE-78 chưa có phạm vi rà · .*CWE-78 Python: sổ lý do và quy tắc G8/,
    );
    expect(options[13]).toMatch(
      /^Rà sâu, bản trước 25\/11: CWE-78 chưa có phạm vi rà · .*CWE-78 Python thêm quy tắc G9/,
    );
    expect(options[14]).toMatch(
      /^Quét thường, bản trước 24\/11: CWE-78 chưa có sổ lý do/,
    );
    expect(options[15]).toMatch(
      /^Rà sâu, bản trước 24\/11: CWE-78 chưa có G8 và G9/,
    );
    expect(options[16]).toMatch(/^Quét thường, bản trước 23\/11/);
    expect(options[17]).toMatch(/CWE-22 một nhóm cho Python và JavaScript/);
    // The CWE-1471 pilot is listed after them, never the default.
    expect(options[18]).toMatch(/CWE-1471 · Thí điểm/);
    // The standard mode (no longer the default), once chosen, says what its CWE-78 member does, and
    // that a unit out of scope is not a filtered one.
    await user.click(screen.getByRole("option", { name: /^Quét thường · / }));
    expect(
      dialog.getByText(/quy tắc G8 lọc lời gọi subprocess/),
    ).toBeInTheDocument();
    expect(
      dialog.getByText(/đếm riêng là ngoài phạm vi rà, không tính là đã lọc/),
    ).toBeInTheDocument();
    expect(
      dialog.getByText(/về phát hiện thì chưa đủ dữ liệu/),
    ).toBeInTheDocument();
    // The mode it replaced stays one choice away and names its successor.
    await user.click(dialog.getByRole("combobox", { name: "Profile" }));
    await user.click(
      screen.getByRole("option", { name: /^Quét thường, bản trước 25\/11/ }),
    );
    expect(
      dialog.getByText(
        /Chế độ quét thường từ 24\/11 tới 25\/11; từ 25\/11 là multi-cwe-v0\.21/,
      ),
    ).toBeInTheDocument();
    await user.click(dialog.getByRole("combobox", { name: "Profile" }));
    // The standard mode of 2026-11-25 names the mode that replaced it.
    await user.click(
      screen.getByRole("option", { name: /^Quét thường, bản trước 26\/11/ }),
    );
    expect(
      dialog.getByText(
        /Chế độ quét thường từ 25\/11 tới 26\/11; từ 26\/11 là multi-cwe-v0\.26/,
      ),
    ).toBeInTheDocument();
    await user.click(dialog.getByRole("combobox", { name: "Profile" }));
    // The deep mode says where Bandit's alerts come from and what it needs for rule G9.
    await user.click(screen.getByRole("option", { name: /^Rà sâu · / }));
    expect(
      dialog.getByText(/Bandit của nhóm CWE-89 Python xuất báo cáo JSON/),
    ).toBeInTheDocument();
    expect(
      dialog.getByText(/worker không có Joern vẫn quét xong/),
    ).toBeInTheDocument();
    expect(dialog.getByText(/kể cả bởi G9, giữ nguyên/)).toBeInTheDocument();
    await user.click(dialog.getByRole("combobox", { name: "Profile" }));
    // The same scan without G6 stays one choice away.
    await user.click(
      screen.getByRole("option", { name: /CWE-22 một nhóm cho Python/ }),
    );
    expect(
      dialog.getByText(/mọi cảnh báo ở danh sách rà chính/),
    ).toBeInTheDocument();
    await user.type(dialog.getByLabelText("Tên npm"), "demo");
    await user.type(dialog.getByLabelText("Phiên bản"), "1.0.0");
    await user.click(dialog.getByRole("button", { name: "Tạo scan" }));
    await waitFor(() =>
      expect(input).toEqual({
        source: { kind: "npm", package: "demo", version: "1.0.0" },
        profile: "multi-cwe-v0.8",
      }),
    );
  });

  it.each([
    ["source", "npm", "version"],
    ["source", "npm"],
  ])("attaches a 422 issue at %j to the version field", async (...location) => {
    server.use(
      http.post("/api/v1/projects/:projectId/scans", () =>
        HttpResponse.json(
          {
            detail: [
              {
                loc: ["body", ...location],
                msg: "Value error, npm version must be an exact SemVer version",
                type: "value_error",
              },
            ],
          },
          { status: 422 },
        ),
      ),
    );
    const { user, dialog } = await openForm();
    await user.type(dialog.getByLabelText("Tên npm"), "demo");
    await user.type(dialog.getByLabelText("Phiên bản"), "1.2.3");
    await user.click(dialog.getByRole("button", { name: "Tạo scan" }));
    await waitFor(() =>
      expect(dialog.getByLabelText("Phiên bản")).toHaveAccessibleDescription(
        "Value error, npm version must be an exact SemVer version",
      ),
    );
  });

  it("validates GitHub owner/repo and lowercase 40-character commits before submitting", async () => {
    let received: Schemas["ScanCreate"] | undefined;
    server.use(
      http.post("/api/v1/projects/:projectId/scans", async ({ request }) => {
        received = (await request.json()) as Schemas["ScanCreate"];
        return HttpResponse.json({ detail: "Try again" }, { status: 503 });
      }),
    );
    const { user, dialog } = await openForm();
    await user.click(dialog.getByRole("combobox", { name: "Nguồn" }));
    await user.click(screen.getByRole("option", { name: "GitHub" }));
    await user.type(dialog.getByLabelText("Owner GitHub"), "-owner");
    await user.type(dialog.getByLabelText("Repo GitHub"), "..");
    await user.type(dialog.getByLabelText("Commit"), "A".repeat(40));
    await user.click(dialog.getByRole("button", { name: "Tạo scan" }));
    await waitFor(() =>
      expect(dialog.getByLabelText("Commit")).toHaveAttribute(
        "aria-invalid",
        "true",
      ),
    );
    expect(dialog.getByLabelText("Owner GitHub")).toHaveAttribute(
      "aria-invalid",
      "true",
    );
    expect(dialog.getByLabelText("Repo GitHub")).toHaveAttribute(
      "aria-invalid",
      "true",
    );
    expect(received).toBeUndefined();
    await user.clear(dialog.getByLabelText("Owner GitHub"));
    await user.type(dialog.getByLabelText("Owner GitHub"), "owner");
    await user.clear(dialog.getByLabelText("Repo GitHub"));
    await user.type(dialog.getByLabelText("Repo GitHub"), "repo");
    await user.clear(dialog.getByLabelText("Commit"));
    await user.type(dialog.getByLabelText("Commit"), "a".repeat(40));
    await user.click(dialog.getByRole("button", { name: "Tạo scan" }));
    await dialog.findByText("Try again");
    expect(received?.source).toEqual({
      kind: "github",
      owner: "owner",
      repo: "repo",
      commit: "a".repeat(40),
    });
  });
});
