import { strToU8, zipSync } from "fflate";
import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";
import { db } from "@/testing/mocks/db";
import { makeSnapshot, sourcesDb } from "@/testing/mocks/sources-data";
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

async function openSources() {
  const project = makeProject();
  db.projects = [project];
  const npm = makeSnapshot({
    project_id: project.id,
    created_at: "2026-12-01T08:00:00Z",
    scan_count: 2,
    latest_scan: {
      id: "40000000-0000-4000-8000-000000000001",
      status: "completed",
      profile: "minimal-v0.2",
      created_at: "2026-12-02T08:00:00Z",
    },
  });
  const upload = makeSnapshot({
    project_id: project.id,
    source_kind: "upload",
    source_coordinate: null,
    upload_name: "my-service",
    provenance_kind: "user_upload",
    created_at: "2026-12-03T08:00:00Z",
    file_count: 41,
    size_bytes: 3 * 1024 * 1024,
  });
  const failed = makeSnapshot({
    project_id: project.id,
    source_kind: "github_tarball",
    source_coordinate: "github:owner/repo@" + "c".repeat(40),
    status: "failed",
    error_message: "Download failed",
    created_at: "2026-11-30T08:00:00Z",
    sha256: null,
    size_bytes: null,
    file_count: null,
  });
  sourcesDb.snapshots = [npm, upload, failed];
  const app = await renderApp(`/projects/${project.id}?tab=sources`);
  return { ...app, project, npm, upload, failed };
}

describe("Project source snapshots", () => {
  it("lists the snapshots newest first with source, status, size, hash and latest scan", async () => {
    const { npm, upload } = await openSources();
    const table = await mainContent().findByRole("table");
    const rows = within(table).getAllByRole("row").slice(1);
    expect(rows).toHaveLength(3);
    // Newest first: the upload, then the npm package, then the failed download.
    expect(within(rows[0]).getByText("my-service")).toBeInTheDocument();
    expect(within(rows[0]).getByText("Tải lên")).toBeInTheDocument();
    expect(within(rows[0]).getByText("41")).toBeInTheDocument();
    expect(within(rows[0]).getByText("3 MB")).toBeInTheDocument();
    expect(within(rows[0]).getByText("Chưa quét")).toBeInTheDocument();
    expect(
      within(rows[0]).getByText(upload.sha256!.slice(0, 12)),
    ).toBeInTheDocument();

    expect(
      within(rows[1]).getByText(npm.source_coordinate!),
    ).toBeInTheDocument();
    expect(within(rows[1]).getByText("Gói npm")).toBeInTheDocument();
    expect(within(rows[1]).getByText("Sẵn sàng")).toBeInTheDocument();
    const link = within(rows[1]).getByRole("link", {
      name: /Lượt quét gần nhất: Hoàn tất/,
    });
    expect(link).toHaveAttribute(
      "href",
      `/scans/${npm.latest_scan!.id}?page=1`,
    );

    expect(within(rows[2]).getByText("Commit GitHub")).toBeInTheDocument();
    expect(within(rows[2]).getByText("Thất bại")).toBeInTheDocument();
    expect(within(rows[2]).getByText("Download failed")).toBeInTheDocument();
  });

  it("disables 'Quét bản này' with a reason when the snapshot is not ready", async () => {
    const { failed } = await openSources();
    const table = await mainContent().findByRole("table");
    const rows = within(table).getAllByRole("row").slice(1);
    // Each row's button names its snapshot, so the buttons are told apart without the table.
    expect(
      within(rows[0]).getByRole("button", { name: "Quét bản này: my-service" }),
    ).toBeEnabled();
    const blocked = within(rows[2]).getByRole("button", {
      name: `Quét bản này: ${failed.source_coordinate}`,
    });
    expect(blocked).toBeDisabled();
    expect(
      within(rows[2]).getByText(/thất bại khi tải về nên chưa quét được/),
    ).toBeInTheDocument();
  });

  it("scans an existing snapshot: read-only summary, snapshot source in the request, then the new scan", async () => {
    let input: Schemas["ScanCreate"] | undefined;
    server.use(
      http.post("/api/v1/projects/:projectId/scans", async ({ request }) => {
        input = (await request.clone().json()) as Schemas["ScanCreate"];
        return undefined;
      }),
    );
    const { user, router, upload } = await openSources();
    const table = await mainContent().findByRole("table");
    const row = within(table).getAllByRole("row")[1];
    await user.click(
      within(row).getByRole("button", { name: "Quét bản này: my-service" }),
    );

    const dialog = within(screen.getByRole("dialog", { name: "Tạo scan mới" }));
    const summary = dialog.getByTestId("snapshot-summary");
    expect(within(summary).getByText("my-service")).toBeInTheDocument();
    // The source is fixed: no package or commit fields, no source select.
    expect(dialog.queryByLabelText("Tên npm")).not.toBeInTheDocument();
    expect(
      dialog.queryByRole("combobox", { name: "Nguồn" }),
    ).not.toBeInTheDocument();
    await user.click(dialog.getByRole("button", { name: "Tạo scan" }));

    expect(
      await mainContent().findByRole("heading", {
        level: 1,
        name: "Chi tiết lượt quét",
      }),
    ).toBeInTheDocument();
    expect(input).toEqual({
      source: { kind: "snapshot", snapshot_id: upload.id },
      profile: "minimal-v0.2",
    });
    expect(router.state.location.pathname).toBe(`/scans/${db.scans[0].id}`);
  });

  it("returns focus to the button that opened the scan dialog", async () => {
    const { user } = await openSources();
    const table = await mainContent().findByRole("table");
    const opener = within(table).getByRole("button", {
      name: "Quét bản này: my-service",
    });
    await user.click(opener);
    await screen.findByRole("dialog", { name: "Tạo scan mới" });
    await user.keyboard("{Escape}");
    await waitFor(() =>
      expect(
        screen.queryByRole("dialog", { name: "Tạo scan mới" }),
      ).not.toBeInTheDocument(),
    );
    await waitFor(() => expect(opener).toHaveFocus());
  });

  it("after an upload, returns focus to the upload button, the result's button being gone", async () => {
    const { user } = await openSources();
    await mainContent().findByRole("table");
    const upload = screen.getByRole("button", { name: "Tải mã nguồn lên" });
    await user.click(upload);
    const dialog = within(
      screen.getByRole("dialog", { name: "Tải mã nguồn lên" }),
    );
    await user.upload(
      dialog.getByLabelText("Chọn tệp ZIP"),
      new File([zipSync({ "a.js": strToU8("1") }) as BlobPart], "a.zip", {
        type: "application/zip",
      }),
    );
    await user.click(dialog.getByRole("button", { name: "Tải lên" }));
    await user.click(
      await dialog.findByRole("button", { name: "Quét bản này" }),
    );
    await screen.findByRole("dialog", { name: "Tạo scan mới" });
    await user.keyboard("{Escape}");
    await waitFor(() =>
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
    );
    await waitFor(() => expect(upload).toHaveFocus());
  });

  it("shows the server's answer when the snapshot is no longer ready (409)", async () => {
    const { user, upload } = await openSources();
    await mainContent().findByRole("table");
    // The row still says ready, but the server has moved on.
    const stale = sourcesDb.snapshots.find((item) => item.id === upload.id)!;
    stale.status = "validating";
    await user.click(
      within(
        within(screen.getByRole("table")).getAllByRole("row")[1],
      ).getByRole("button", { name: "Quét bản này: my-service" }),
    );
    const dialog = within(screen.getByRole("dialog", { name: "Tạo scan mới" }));
    await user.click(dialog.getByRole("button", { name: "Tạo scan" }));
    expect(
      await dialog.findByText("The snapshot is not ready to scan"),
    ).toBeInTheDocument();
  });

  it("offers the project's ready snapshots as a source choice in the normal dialog", async () => {
    let input: Schemas["ScanCreate"] | undefined;
    server.use(
      http.post("/api/v1/projects/:projectId/scans", async ({ request }) => {
        input = (await request.clone().json()) as Schemas["ScanCreate"];
        return undefined;
      }),
    );
    const { user, npm } = await openSources();
    await user.click(await screen.findByRole("tab", { name: "Tổng quan" }));
    await user.click(
      await mainContent().findByRole("button", { name: "Tạo scan" }),
    );
    const dialog = within(screen.getByRole("dialog", { name: "Tạo scan mới" }));
    await user.click(dialog.getByRole("combobox", { name: "Nguồn" }));
    await user.click(
      screen.getByRole("option", { name: "Bản mã nguồn đã có" }),
    );
    await user.click(dialog.getByRole("combobox", { name: "Bản mã nguồn" }));
    // Only ready snapshots can be chosen.
    expect(screen.getAllByRole("option")).toHaveLength(2);
    await user.click(
      screen.getByRole("option", { name: new RegExp(npm.source_coordinate!) }),
    );
    await user.click(dialog.getByRole("button", { name: "Tạo scan" }));
    await waitFor(() => expect(input).toBeDefined());
    expect(input?.source).toEqual({ kind: "snapshot", snapshot_id: npm.id });
    expect(
      await mainContent().findByRole("heading", {
        level: 1,
        name: "Chi tiết lượt quét",
      }),
    ).toBeInTheDocument();
  });

  it("says when the snapshot choice holds only the newest 100 of more", async () => {
    const project = makeProject();
    db.projects = [project];
    sourcesDb.snapshots = Array.from({ length: 101 }, (_, index) =>
      makeSnapshot({
        project_id: project.id,
        created_at: new Date(Date.UTC(2026, 10, 1, 0, index)).toISOString(),
      }),
    );
    const { user } = await renderApp(`/projects/${project.id}`);
    await user.click(
      await mainContent().findByRole("button", { name: "Tạo scan" }),
    );
    const dialog = within(screen.getByRole("dialog", { name: "Tạo scan mới" }));
    await user.click(dialog.getByRole("combobox", { name: "Nguồn" }));
    await user.click(
      screen.getByRole("option", { name: "Bản mã nguồn đã có" }),
    );
    expect(
      await dialog.findByText(/^Hiện 100 bản mới nhất \(dự án có 101 bản\)/),
    ).toBeInTheDocument();
  });

  it("shows an empty state when the project holds no snapshot", async () => {
    const project = makeProject();
    db.projects = [project];
    await renderApp(`/projects/${project.id}?tab=sources`);
    expect(
      await mainContent().findByText("Chưa có bản mã nguồn"),
    ).toBeInTheDocument();
  });

  it("reports a failing list instead of an empty table", async () => {
    server.use(
      http.get("/api/v1/projects/:projectId/snapshots", () =>
        HttpResponse.json({ detail: "boom" }, { status: 500 }),
      ),
    );
    const project = makeProject();
    db.projects = [project];
    await renderApp(`/projects/${project.id}?tab=sources`);
    expect(await mainContent().findByRole("alert")).toBeInTheDocument();
    expect(
      mainContent().queryByText("Chưa có bản mã nguồn"),
    ).not.toBeInTheDocument();
  });
});
