import { strToU8, zipSync } from "fflate";
import { http, HttpResponse } from "msw";
import { describe, expect, it, vi } from "vitest";
import { db } from "@/testing/mocks/db";
import { makeSnapshot, sourcesDb } from "@/testing/mocks/sources-data";
import type { Schemas } from "@/types/api";
import {
  mainContent,
  makeProject,
  renderApp,
  screen,
  server,
  waitFor,
  within,
} from "@test/support/test-utils";

function zipFile(name: string, files: Record<string, string>) {
  const bytes = zipSync(
    Object.fromEntries(
      Object.entries(files).map(([path, text]) => [path, strToU8(text)]),
    ),
    // A fixed time stamp: equal contents must give equal bytes, or the duplicate test is flaky.
    { mtime: new Date("2026-01-01T00:00:00Z") },
  );
  return new File([bytes as BlobPart], name, { type: "application/zip" });
}

function folderFile(path: string, content = "x") {
  const file = new File([content], path.split("/").at(-1)!);
  Object.defineProperty(file, "webkitRelativePath", { value: path });
  return file;
}

async function openUpload() {
  const project = makeProject();
  db.projects = [project];
  const app = await renderApp(`/projects/${project.id}?tab=sources`);
  await app.user.click(
    await mainContent().findByRole("button", { name: "Tải mã nguồn lên" }),
  );
  return {
    ...app,
    project,
    dialog: within(screen.getByRole("dialog", { name: "Tải mã nguồn lên" })),
  };
}

describe("Upload a ZIP", () => {
  it("uploads a ZIP and shows the result with a hash, then scans that snapshot", async () => {
    const { user, project, dialog, router } = await openUpload();
    expect(
      dialog.getByText(/không bao giờ được chạy hay cài đặt/),
    ).toBeInTheDocument();
    expect(dialog.getByLabelText("Chọn tệp ZIP")).toHaveAttribute(
      "accept",
      ".zip,application/zip",
    );
    await user.upload(
      dialog.getByLabelText("Chọn tệp ZIP"),
      zipFile("service.zip", { "src/a.js": "a", "src/b.js": "b" }),
    );
    await user.click(dialog.getByRole("button", { name: "Tải lên" }));

    const result = await dialog.findByTestId("upload-result");
    expect(
      within(result).getByText("Đã tải lên bản mã nguồn mới"),
    ).toBeInTheDocument();
    expect(within(result).getByText(/2 tệp/)).toBeInTheDocument();
    const [stored] = sourcesDb.snapshots;
    expect(stored.project_id).toBe(project.id);
    expect(
      within(result).getByText(stored.sha256!.slice(0, 12)),
    ).toBeInTheDocument();
    expect(sourcesDb.uploads).toMatchObject([{ name: null }]);

    await user.click(
      within(result).getByRole("button", { name: "Quét bản này" }),
    );
    const scanDialog = within(
      await screen.findByRole("dialog", { name: "Tạo scan mới" }),
    );
    expect(scanDialog.getByTestId("snapshot-summary")).toHaveTextContent(
      stored.sha256!.slice(0, 12),
    );
    await user.click(scanDialog.getByRole("button", { name: "Tạo scan" }));
    await waitFor(() =>
      expect(router.state.location.pathname).toBe(`/scans/${db.scans[0].id}`),
    );
  });

  it("shows the server's reason verbatim when the archive is rejected (422)", async () => {
    const { user, dialog } = await openUpload();
    await user.upload(
      dialog.getByLabelText("Chọn tệp ZIP"),
      new File(["this is not a zip"], "broken.zip", {
        type: "application/zip",
      }),
    );
    await user.click(dialog.getByRole("button", { name: "Tải lên" }));
    expect(
      await dialog.findByText(
        "Tệp bị từ chối: The file is not a valid ZIP archive",
      ),
    ).toBeInTheDocument();
    expect(sourcesDb.snapshots).toHaveLength(0);
    // The dialog stays open so the user can pick another file.
    expect(dialog.getByRole("button", { name: "Tải lên" })).toBeEnabled();
  });

  it.each([
    [
      "storage down (503)",
      () =>
        HttpResponse.json(
          { detail: "Object storage is down" },
          { status: 503 },
        ),
      "Kho lưu trữ chưa sẵn sàng, chưa lưu được tệp: Object storage is down",
    ],
    [
      "too large (413)",
      () => HttpResponse.json({ detail: "Archive too big" }, { status: 413 }),
      "Tệp quá lớn (giới hạn 50 MB): Archive too big",
    ],
    ["no connection", () => HttpResponse.error(), "Không kết nối được API."],
  ])("maps %s to a message in the dialog", async (_name, respond, message) => {
    server.use(http.post("/api/v1/projects/:projectId/snapshots", respond));
    const { user, dialog } = await openUpload();
    await user.upload(
      dialog.getByLabelText("Chọn tệp ZIP"),
      zipFile("a.zip", { "a.js": "1" }),
    );
    await user.click(dialog.getByRole("button", { name: "Tải lên" }));
    expect(await dialog.findByText(message)).toBeInTheDocument();
  });

  it("says when the same bytes already exist and returns the existing snapshot", async () => {
    const { user, project, dialog } = await openUpload();
    const first = zipFile("same.zip", { "a.txt": "same" });
    await user.upload(dialog.getByLabelText("Chọn tệp ZIP"), first);
    await user.click(dialog.getByRole("button", { name: "Tải lên" }));
    await dialog.findByText("Đã tải lên bản mã nguồn mới");
    await user.click(dialog.getByRole("button", { name: "Đóng" }));

    await user.click(
      await mainContent().findByRole("button", { name: "Tải mã nguồn lên" }),
    );
    const again = within(
      screen.getByRole("dialog", { name: "Tải mã nguồn lên" }),
    );
    await user.upload(
      again.getByLabelText("Chọn tệp ZIP"),
      zipFile("copy.zip", { "a.txt": "same" }),
    );
    await user.click(again.getByRole("button", { name: "Tải lên" }));
    expect(
      await again.findByText("Bản mã nguồn này đã có trong dự án"),
    ).toBeInTheDocument();
    expect(
      sourcesDb.snapshots.filter((s) => s.project_id === project.id),
    ).toHaveLength(1);
  });

  it("says the server is checking the file once every byte is sent", async () => {
    let release!: () => void;
    const held = new Promise<void>((resolve) => (release = resolve));
    server.use(
      http.post("/api/v1/projects/:projectId/snapshots", ({ params }) => {
        const answer: Schemas["SnapshotUploaded"] = {
          snapshot: makeSnapshot({
            project_id: String(params.projectId),
            source_kind: "upload",
            source_coordinate: null,
            upload_name: "slow.zip",
          }),
          created: true,
          skipped_symlinks: 0,
          skipped_metadata: 0,
        };
        // The body is sent (upload progress reaches 100 %) but the answer is held back, as while
        // the server validates and converts a large archive.
        const body = new ReadableStream<Uint8Array>({
          async start(controller) {
            await held;
            controller.enqueue(
              new TextEncoder().encode(JSON.stringify(answer)),
            );
            controller.close();
          },
        });
        return new HttpResponse(body, {
          status: 201,
          headers: { "Content-Type": "application/json" },
        });
      }),
    );
    const { user, dialog } = await openUpload();
    await user.upload(
      dialog.getByLabelText("Chọn tệp ZIP"),
      zipFile("slow.zip", { "a.js": "1" }),
    );
    await user.click(dialog.getByRole("button", { name: "Tải lên" }));
    const status = dialog.getByRole("status");
    await waitFor(() =>
      expect(status).toHaveTextContent(
        "Máy chủ đang kiểm tra và chuyển đổi tệp…",
      ),
    );
    expect(status).not.toHaveTextContent("100%");
    release();
    expect(await dialog.findByTestId("upload-result")).toBeInTheDocument();
  });

  it("cancels an upload with Hủy, keeps the chosen file and shows no error", async () => {
    let release!: () => void;
    const held = new Promise<void>((resolve) => (release = resolve));
    let received = 0;
    server.use(
      http.post("/api/v1/projects/:projectId/snapshots", async () => {
        received += 1;
        await held;
        return HttpResponse.json({ detail: "late answer" }, { status: 500 });
      }),
    );
    const { user, dialog, queryClient } = await openUpload();
    await user.upload(
      dialog.getByLabelText("Chọn tệp ZIP"),
      zipFile("big.zip", { "a.js": "1" }),
    );
    await user.click(dialog.getByRole("button", { name: "Tải lên" }));
    await waitFor(() => expect(received).toBe(1));
    expect(dialog.getByRole("status")).toHaveTextContent("Đang tải lên… 0%");

    await user.click(dialog.getByRole("button", { name: "Hủy" }));
    expect(dialog.getByRole("status")).toHaveTextContent("Đã hủy tải lên.");
    // The request itself was aborted, while the server still holds it: the upload ended with the
    // cancellation, not with an answer.
    await waitFor(() =>
      expect(
        queryClient.getMutationCache().getAll().at(-1)?.state.error,
      ).toMatchObject({ name: "AbortError" }),
    );
    // Still open, with the same file, ready to send again.
    expect(dialog.getByText(/^big\.zip ·/)).toBeInTheDocument();
    expect(dialog.getByRole("button", { name: "Tải lên" })).toBeEnabled();

    // The server's late answer is never shown: the request was dropped.
    release();
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(dialog.queryByText("late answer")).not.toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(dialog.queryByTestId("upload-result")).not.toBeInTheDocument();
  });

  it("refuses a ZIP above the size limit before sending anything", async () => {
    const { user, dialog } = await openUpload();
    const big = new File([new Uint8Array(1)], "huge.zip", {
      type: "application/zip",
    });
    Object.defineProperty(big, "size", { value: 51 * 1024 * 1024 });
    await user.upload(dialog.getByLabelText("Chọn tệp ZIP"), big);
    expect(dialog.getByText(/lớn hơn giới hạn/)).toBeInTheDocument();
    expect(dialog.getByRole("button", { name: "Tải lên" })).toBeDisabled();
    expect(sourcesDb.uploads).toHaveLength(0);
  });
});

describe("Upload a folder", () => {
  async function pick(paths: string[]) {
    const ctx = await openUpload();
    await ctx.user.click(ctx.dialog.getByRole("tab", { name: "Thư mục" }));
    const input = ctx.dialog.getByLabelText("Chọn thư mục");
    expect(input).toHaveAttribute("webkitdirectory");
    await ctx.user.upload(
      input,
      paths.map((path) => folderFile(path)),
    );
    return ctx;
  }

  it("counts files, lets the user toggle excluded folders, and filters the path list", async () => {
    const { user, dialog } = await pick([
      "app/src/index.js",
      "app/src/util/helper.js",
      "app/node_modules/dep/index.js",
      "app/node_modules/dep/package.json",
      "app/.git/HEAD",
      "app/my-build/out.js",
    ]);
    // node_modules and .git are excluded by default; my-build is not a match for build/.
    expect(dialog.getByTestId("folder-summary")).toHaveTextContent(
      "app: 3 tệp",
    );
    expect(dialog.getByTestId("folder-summary")).toHaveTextContent(
      "đã chọn 6 tệp",
    );
    const nodeModules = dialog.getByRole("button", {
      name: /^node_modules\/ · 2 tệp/,
    });
    expect(nodeModules).toHaveAttribute("aria-pressed", "true");
    expect(
      dialog.getByRole("button", { name: /^\.git\/ · 1 tệp/ }),
    ).toBeInTheDocument();
    expect(
      dialog.queryByRole("button", { name: /^build\// }),
    ).not.toBeInTheDocument();
    const list = dialog.getByRole("list", { name: "Tệp sẽ được tải lên" });
    expect(
      within(list).queryByText("app/node_modules/dep/index.js"),
    ).not.toBeInTheDocument();

    await user.click(nodeModules);
    expect(nodeModules).toHaveAttribute("aria-pressed", "false");
    expect(dialog.getByTestId("folder-summary")).toHaveTextContent(
      "app: 5 tệp",
    );
    expect(
      within(list).getByText("app/node_modules/dep/index.js"),
    ).toBeInTheDocument();

    await user.type(dialog.getByLabelText("Lọc đường dẫn"), "util");
    expect(within(list).getAllByRole("listitem")).toHaveLength(1);
    expect(
      within(list).getByText("app/src/util/helper.js"),
    ).toBeInTheDocument();
  });

  it("packs the kept files into a ZIP and sends it with the folder name", async () => {
    const { user, dialog } = await pick([
      "app/src/index.js",
      "app/node_modules/dep/index.js",
    ]);
    await user.click(dialog.getByRole("button", { name: "Tải lên" }));
    const result = await dialog.findByTestId("upload-result");
    expect(sourcesDb.uploads).toMatchObject([
      { name: "app", members: ["app/src/index.js"] },
    ]);
    // The excluded folder never reached the server.
    expect(within(result).getByText("app")).toBeInTheDocument();
    expect(within(result).getByText(/1 tệp/)).toBeInTheDocument();
  });

  it("Escape while packing closes the dialog and sends nothing", async () => {
    let release!: () => void;
    const held = new Promise<void>((resolve) => (release = resolve));
    const slow = folderFile("app/src/slow.js");
    vi.spyOn(slow, "arrayBuffer").mockImplementation(async () => {
      await held;
      return new ArrayBuffer(1);
    });
    const ctx = await openUpload();
    await ctx.user.click(ctx.dialog.getByRole("tab", { name: "Thư mục" }));
    await ctx.user.upload(ctx.dialog.getByLabelText("Chọn thư mục"), [
      folderFile("app/src/a.js"),
      slow,
    ]);
    await ctx.user.click(ctx.dialog.getByRole("button", { name: "Tải lên" }));
    await waitFor(() =>
      expect(ctx.dialog.getByRole("status")).toHaveTextContent(
        /^Đang đóng gói thư mục thành ZIP…/,
      ),
    );

    await ctx.user.keyboard("{Escape}");
    await waitFor(() =>
      expect(
        screen.queryByRole("dialog", { name: "Tải mã nguồn lên" }),
      ).not.toBeInTheDocument(),
    );
    release();
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(sourcesDb.uploads).toHaveLength(0);
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("names a file that can no longer be read", async () => {
    const gone = folderFile("app/src/gone.js");
    vi.spyOn(gone, "arrayBuffer").mockRejectedValue(
      new DOMException(
        "The requested file could not be read",
        "NotReadableError",
      ),
    );
    const ctx = await openUpload();
    await ctx.user.click(ctx.dialog.getByRole("tab", { name: "Thư mục" }));
    await ctx.user.upload(ctx.dialog.getByLabelText("Chọn thư mục"), [
      folderFile("app/src/a.js"),
      gone,
    ]);
    await ctx.user.click(ctx.dialog.getByRole("button", { name: "Tải lên" }));
    expect(
      await ctx.dialog.findByText(
        "Không đọc được tệp app/src/gone.js: The requested file could not be read",
      ),
    ).toBeInTheDocument();
    expect(sourcesDb.uploads).toHaveLength(0);
  });

  it("blocks the upload when every file is excluded", async () => {
    const { dialog } = await pick(["app/node_modules/dep/index.js"]);
    expect(
      dialog.getByText("Không còn tệp nào để tải lên."),
    ).toBeInTheDocument();
    expect(dialog.getByRole("button", { name: "Tải lên" })).toBeDisabled();
  });

  it("warns before upload when the folder is over the file limit", async () => {
    const { dialog } = await pick(
      Array.from({ length: 20_001 }, (_, i) => `big/f${i}.txt`),
    );
    expect(dialog.getByText(/vượt giới hạn 20\.000 tệp/)).toBeInTheDocument();
    expect(dialog.getByRole("button", { name: "Tải lên" })).toBeDisabled();
  });
});

it("keeps an existing snapshot visible next to a new upload", async () => {
  const project = makeProject();
  db.projects = [project];
  sourcesDb.snapshots = [makeSnapshot({ project_id: project.id })];
  const app = await renderApp(`/projects/${project.id}?tab=sources`);
  await mainContent().findByRole("table");
  await app.user.click(
    screen.getByRole("button", { name: "Tải mã nguồn lên" }),
  );
  const dialog = within(
    screen.getByRole("dialog", { name: "Tải mã nguồn lên" }),
  );
  await app.user.upload(
    dialog.getByLabelText("Chọn tệp ZIP"),
    zipFile("new.zip", { "a.js": "1" }),
  );
  await app.user.click(dialog.getByRole("button", { name: "Tải lên" }));
  await dialog.findByTestId("upload-result");
  await app.user.click(dialog.getByRole("button", { name: "Đóng" }));
  // The list was invalidated: both rows appear.
  await waitFor(() =>
    expect(within(screen.getByRole("table")).getAllByRole("row")).toHaveLength(
      3,
    ),
  );
});
