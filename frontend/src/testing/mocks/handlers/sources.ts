import { unzipSync } from "fflate";
import { http, HttpResponse } from "msw";
import { env } from "@/config/env";
import { ownOf, snapshotLifecycleOf } from "@/testing/mocks/data-state";
import { db, makeScan } from "@/testing/mocks/db";
import { makeSnapshot, sourcesDb } from "@/testing/mocks/sources-data";
import type { Schemas } from "@/types/api";

const NOT_FOUND = HttpResponse.json(
  { detail: "Project not found" },
  { status: 404 },
);

function reject(detail: string) {
  return HttpResponse.json({ detail }, { status: 422 });
}

interface FormPart {
  filename: string | null;
  bytes: Uint8Array;
}

function indexOf(haystack: Uint8Array, needle: Uint8Array, from: number) {
  outer: for (let i = from; i <= haystack.length - needle.length; i++) {
    for (let j = 0; j < needle.length; j++)
      if (haystack[i + j] !== needle[j]) continue outer;
    return i;
  }
  return -1;
}

/**
 * The parts of a multipart/form-data body, by field name. Read from the raw bytes instead of
 * `request.formData()`: since Node 24.2x the runtime's parser fails an internal check on the File
 * it builds while jsdom provides the globals, so every upload test failed on newer Node.
 */
async function readMultipart(request: Request): Promise<Map<string, FormPart>> {
  const type = request.headers.get("content-type") ?? "";
  const match = /boundary=(?:"([^"]+)"|([^;\s]+))/i.exec(type);
  const parts = new Map<string, FormPart>();
  if (!match) return parts;
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();
  const body = new Uint8Array(await request.arrayBuffer());
  const delimiter = encoder.encode(`--${match[1] ?? match[2]}`);
  const headerEnd = encoder.encode("\r\n\r\n");
  let start = indexOf(body, delimiter, 0);
  while (start !== -1) {
    const headersFrom = start + delimiter.length + 2; // past "\r\n" (or "--" at the end)
    const next = indexOf(body, delimiter, headersFrom);
    if (next === -1) break;
    const split = indexOf(body, headerEnd, headersFrom);
    if (split !== -1 && split < next) {
      const headers = decoder.decode(body.subarray(headersFrom, split));
      const name = /name="([^"]*)"/i.exec(headers)?.[1];
      const filename = /filename="([^"]*)"/i.exec(headers)?.[1] ?? null;
      // The part's content ends with the "\r\n" that precedes the next delimiter.
      if (name !== undefined)
        parts.set(name, {
          filename,
          bytes: body.slice(split + headerEnd.length, next - 2),
        });
    }
    start = next;
  }
  return parts;
}

async function sha256Hex(bytes: Uint8Array) {
  const digest = await crypto.subtle.digest("SHA-256", bytes as BufferSource);
  return Array.from(new Uint8Array(digest), (b) =>
    b.toString(16).padStart(2, "0"),
  ).join("");
}

export const sourcesHandlers = [
  http.get(
    `${env.API_URL}/projects/:projectId/snapshots`,
    ({ params, request }) => {
      if (!db.projects.some((project) => project.id === params.projectId))
        return NOT_FOUND.clone();
      const url = new URL(request.url);
      const limit = Number(url.searchParams.get("limit") ?? 20);
      const offset = Number(url.searchParams.get("offset") ?? 0);
      // Newest first, as the API orders them.
      const includeArchived =
        url.searchParams.get("include_archived") === "true";
      const all = sourcesDb.snapshots
        .filter((snapshot) => snapshot.project_id === params.projectId)
        // On the project's own page only the snapshot's own state hides it.
        .filter((snapshot) => {
          const own = ownOf(snapshot);
          return !own.trashed_at && (includeArchived || !own.archived_at);
        })
        .map((snapshot) => ({
          ...snapshot,
          lifecycle: snapshotLifecycleOf(snapshot),
        }))
        .sort((a, b) => b.created_at.localeCompare(a.created_at));
      const page: Schemas["SnapshotPage"] = {
        items: all.slice(offset, offset + limit),
        total: all.length,
        limit,
        offset,
      };
      return HttpResponse.json(page);
    },
  ),
  http.post(
    `${env.API_URL}/projects/:projectId/snapshots`,
    async ({ params, request }) => {
      const projectId = String(params.projectId);
      if (!db.projects.some((project) => project.id === projectId))
        return NOT_FOUND.clone();
      const form = await readMultipart(request);
      const file = form.get("file");
      const name = form.get("name");
      // A field without a filename is text, as FastAPI reads it: the file must be a file part.
      if (file === undefined || file.filename === null)
        return HttpResponse.json(
          { detail: [{ loc: ["body", "file"], msg: "Field required" }] },
          { status: 422 },
        );
      const bytes = file.bytes;
      const formName =
        name === undefined ? null : new TextDecoder().decode(name.bytes);
      const filename = file.filename || "upload.zip";
      if (bytes.byteLength > 50 * 1024 * 1024)
        return HttpResponse.json(
          { detail: "The archive is larger than 50 MB" },
          { status: 413 },
        );
      let members: string[];
      try {
        members = Object.keys(unzipSync(bytes)).filter(
          (path) => !path.endsWith("/"),
        );
      } catch {
        sourcesDb.uploads.push({
          filename,
          name: formName,
          bytes: bytes.byteLength,
          members: [],
        });
        return reject("The file is not a valid ZIP archive");
      }
      sourcesDb.uploads.push({
        filename,
        name: formName,
        bytes: bytes.byteLength,
        members,
      });
      if (members.some((path) => path.startsWith("/") || path.includes("..")))
        return reject("The archive has a path outside its own folder");
      const sha256 = await sha256Hex(bytes);
      const existing = sourcesDb.snapshots.find(
        (snapshot) =>
          snapshot.project_id === projectId && snapshot.sha256 === sha256,
      );
      if (existing)
        return HttpResponse.json(
          {
            snapshot: existing,
            created: false,
            skipped_symlinks: 0,
            skipped_metadata: 0,
          } satisfies Schemas["SnapshotUploaded"],
          { status: 200 },
        );
      const snapshot = makeSnapshot({
        project_id: projectId,
        source_kind: "upload",
        source_coordinate: null,
        upload_name: formName || filename,
        provenance_kind: "user_upload",
        sha256,
        size_bytes: bytes.byteLength,
        file_count: members.length,
        created_at: new Date().toISOString(),
      });
      sourcesDb.snapshots.push(snapshot);
      return HttpResponse.json(
        {
          snapshot,
          created: true,
          skipped_symlinks: 0,
          skipped_metadata: 0,
        } satisfies Schemas["SnapshotUploaded"],
        { status: 201 },
      );
    },
  ),
  // A scan of a snapshot the project holds; any other source falls through to the scans handler.
  http.post(
    `${env.API_URL}/projects/:projectId/scans`,
    async ({ params, request }) => {
      const input = (await request.clone().json()) as Schemas["ScanCreate"];
      if (input.source.kind !== "snapshot") return undefined;
      const snapshotId = input.source.snapshot_id;
      const snapshot = sourcesDb.snapshots.find(
        (item) =>
          item.id === snapshotId && item.project_id === params.projectId,
      );
      if (!snapshot)
        return HttpResponse.json(
          { detail: "Snapshot not found" },
          { status: 404 },
        );
      if (snapshot.status !== "ready")
        return HttpResponse.json(
          { detail: "The snapshot is not ready to scan" },
          { status: 409 },
        );
      const scan = makeScan({
        project_id: String(params.projectId),
        status: "queued",
        started_at: null,
        finished_at: null,
        profile: input.profile,
        tool_runs: [],
        snapshot: {
          id: snapshot.id,
          status: snapshot.status,
          source_kind: snapshot.source_kind,
          source_coordinate: snapshot.source_coordinate,
          sha256: snapshot.sha256,
          provenance_kind: snapshot.provenance_kind,
          error_message: null,
        },
      });
      db.scans.push(scan);
      snapshot.scan_count += 1;
      snapshot.latest_scan = {
        id: scan.id,
        status: "queued",
        profile: scan.profile,
        created_at: scan.created_at,
      };
      return HttpResponse.json(
        {
          scan_id: scan.id,
          snapshot_id: snapshot.id,
          status: scan.status,
        } satisfies Schemas["ScanAccepted"],
        { status: 202 },
      );
    },
  ),
];
