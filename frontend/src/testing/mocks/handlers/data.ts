import { http, HttpResponse } from "msw";
import { env } from "@/config/env";
import {
  ownOf,
  projectOf,
  scanLifecycleOf,
  snapshotLifecycleOf,
  projectLifecycleOf,
} from "@/testing/mocks/data-state";
import { db } from "@/testing/mocks/db";
import { ACTIVE_LIFECYCLE } from "@/testing/mocks/lifecycle-data";
import { sourcesDb } from "@/testing/mocks/sources-data";
import type { Schemas } from "@/types/api";

type Action = Schemas["ActionRequest"]["action"];
type Kind = Schemas["ItemRef"]["kind"];
type Blocker = Schemas["Blocker"];
type Counts = Schemas["ImpactCounts"];
type Lifecycle = Schemas["LifecycleRead"];

const KINDS: Record<string, Kind> = {
  projects: "project",
  snapshots: "snapshot",
  scans: "scan",
};
const HOLDERS = { project: "Dự án", snapshot: "Bản mã nguồn" } as const;
const ACTIVE = new Set(["queued", "running"]);

/** One requested record, found or not, with the snapshots and scans it holds. */
interface Target {
  kind: Kind;
  id: string;
  label: string | null;
  projectId: string | null;
  /** The snapshot holding a scan. */
  snapshotId?: string;
  lifecycle: Lifecycle | null;
  snapshotIds: string[];
  scanIds: string[];
}

const DEPTH: Record<Kind, number> = { project: 0, snapshot: 1, scan: 2 };

/** The records holding the target, as `kind:id` (its project, and a scan's snapshot). */
function holdersOf(target: Target): ["project" | "snapshot", string][] {
  const holders: ["project" | "snapshot", string][] = [];
  if (target.kind !== "project" && target.projectId)
    holders.push(["project", target.projectId]);
  if (target.kind === "scan" && target.snapshotId)
    holders.push(["snapshot", target.snapshotId]);
  return holders;
}

const WITH_HOLDER = {
  trash: (holder: string) =>
    `Chuyển vào Thùng rác cùng ${holder} chứa nó; khôi phục ${holder} là nó trở lại.`,
  restore: (holder: string) => `Trở lại cùng ${holder} chứa nó.`,
};

function snapshotLabel(snapshot: Schemas["SnapshotListItem"]) {
  return (
    snapshot.upload_name ??
    snapshot.source_coordinate ??
    `bản ${snapshot.id.slice(0, 8)}`
  );
}

function find(kind: Kind, id: string): Target {
  const empty = {
    kind,
    id,
    label: null,
    projectId: null,
    lifecycle: null,
    snapshotIds: [],
    scanIds: [],
  };
  if (kind === "project") {
    const project = projectOf(id);
    if (!project) return empty;
    return {
      ...empty,
      label: project.name,
      projectId: id,
      lifecycle: projectLifecycleOf(project),
      snapshotIds: sourcesDb.snapshots
        .filter((snapshot) => snapshot.project_id === id)
        .map((snapshot) => snapshot.id),
      scanIds: db.scans
        .filter((scan) => scan.project_id === id)
        .map((scan) => scan.id),
    };
  }
  if (kind === "snapshot") {
    const snapshot = sourcesDb.snapshots.find((item) => item.id === id);
    if (!snapshot) return empty;
    return {
      ...empty,
      label: snapshotLabel(snapshot),
      projectId: snapshot.project_id,
      lifecycle: snapshotLifecycleOf(snapshot),
      snapshotIds: [id],
      scanIds: db.scans
        .filter((scan) => scan.snapshot.id === id)
        .map((scan) => scan.id),
    };
  }
  const scan = db.scans.find((item) => item.id === id);
  if (!scan) return empty;
  return {
    ...empty,
    label: `lượt quét ${id.slice(0, 8)}`,
    projectId: scan.project_id,
    snapshotId: scan.snapshot.id,
    lifecycle: scanLifecycleOf(scan),
    scanIds: [id],
  };
}

function protectionBlocker(projectId: string): Blocker | null {
  const project = projectOf(projectId);
  if (project?.protection === "research")
    return {
      code: "protected",
      message: `Dự án «${project.name}» chứa dữ liệu nghiên cứu được bảo vệ (${project.protection_reason ?? "dữ liệu thực nghiệm"}). Không thể chuyển vào Thùng rác hay xóa vĩnh viễn; chỉ có thể lưu trữ.`,
      scan_ids: [],
    };
  if (project?.protection === "user")
    return {
      code: "protected",
      message: `Dự án «${project.name}» đang được bảo vệ${project.protection_reason ? `: ${project.protection_reason}` : ""}. Bỏ bảo vệ trước khi chuyển vào Thùng rác hay xóa vĩnh viễn.`,
      scan_ids: [],
    };
  return null;
}

function activeBlocker(target: Target): Blocker | null {
  const active = db.scans
    .filter((scan) => target.scanIds.includes(scan.id))
    .filter((scan) => ACTIVE.has(scan.status))
    .map((scan) => scan.id);
  if (!active.length) return null;
  return {
    code: "active_scans",
    message: `Còn ${active.length} lượt quét đang chờ hoặc đang chạy (${active.map((id) => id.slice(0, 8)).join(", ")}). Hủy các lượt quét này trước.`,
    scan_ids: active,
  };
}

function parentBlocker(holder: "project" | "snapshot"): Blocker {
  return {
    code: "parent_in_trash",
    message: `${HOLDERS[holder]} chứa mục này đang ở Thùng rác; khôi phục ${HOLDERS[holder].toLowerCase()} trước.`,
    scan_ids: [],
  };
}

/** The blockers of `action` for the target, and whether it would change nothing. */
function assess(
  target: Target,
  action: Action,
): { blockers: Blocker[]; unchanged: boolean } {
  const lifecycle = target.lifecycle;
  if (!lifecycle || !target.projectId)
    return { blockers: [], unchanged: false };
  const blockers: Blocker[] = [];
  const parent =
    lifecycle.state === "trashed" && lifecycle.held_by
      ? lifecycle.held_by
      : null;
  const own = lifecycle;
  const keep = (blocker: Blocker | null) => blocker && blockers.push(blocker);
  if (action === "archive" || action === "unarchive") {
    if (own.trashed_at)
      blockers.push({
        code: "in_trash",
        message: "Mục này đang ở Thùng rác; khôi phục nó trước.",
        scan_ids: [],
      });
    else if (parent) blockers.push(parentBlocker(parent));
    return {
      blockers,
      unchanged:
        !blockers.length && Boolean(own.archived_at) === (action === "archive"),
    };
  }
  if (action === "trash") {
    if (own.trashed_at) return { blockers, unchanged: true };
    if (parent) blockers.push(parentBlocker(parent));
    // Protected data is refused whatever runs: its scans are not offered for cancelling.
    if (!keep(protectionBlocker(target.projectId))) keep(activeBlocker(target));
    return { blockers, unchanged: false };
  }
  if (action === "restore") {
    if (parent && (own.trashed_at || lifecycle.state === "trashed"))
      blockers.push(parentBlocker(parent));
    return { blockers, unchanged: !blockers.length && !own.trashed_at };
  }
  if (lifecycle.state !== "trashed")
    blockers.push({
      code: "not_in_trash",
      message:
        "Chỉ xóa vĩnh viễn được mục đã ở Thùng rác; chuyển nó vào Thùng rác trước.",
      scan_ids: [],
    });
  if (!keep(protectionBlocker(target.projectId))) keep(activeBlocker(target));
  return { blockers, unchanged: false };
}

function counts(targets: Target[], action?: Action): Counts {
  const projects = new Set(
    targets.filter((t) => t.kind === "project").map((t) => t.id),
  );
  const snapshots = new Set(targets.flatMap((t) => t.snapshotIds));
  const scanIds = new Set(targets.flatMap((t) => t.scanIds));
  const scans = db.scans.filter((scan) => scanIds.has(scan.id));
  const byStatus = {
    queued: 0,
    running: 0,
    completed: 0,
    partial: 0,
    failed: 0,
    interrupted: 0,
    cancelled: 0,
  };
  for (const scan of scans) byStatus[scan.status] += 1;
  const units = scans.reduce(
    (sum, scan) => sum + (db.units[scan.id]?.length ?? 0),
    0,
  );
  const results = scans.filter(
    (scan) => scan.status === "completed" || scan.status === "partial",
  ).length;
  return {
    projects: projects.size,
    snapshots: snapshots.size,
    scans: scans.length,
    scans_by_status: byStatus,
    units,
    assessments: units,
    dossiers: 0,
    findings: units,
    tool_runs: scans.reduce((sum, scan) => sum + scan.tool_runs.length, 0),
    reviews: 0,
    sarif_files: results,
    sarif_bytes: results * 2048,
    artifact_files: results * 2,
    artifact_bytes: results * 4096,
    archives: snapshots.size,
    archive_bytes: snapshots.size * 20_480,
    shared_archives: 0,
    // A failed attempt may leave files no record names; only a deletion counts them.
    unrecorded_files:
      action === "purge"
        ? scans.filter((scan) => scan.status === "failed").length
        : null,
    unrecorded_bytes:
      action === "purge"
        ? scans.filter((scan) => scan.status === "failed").length * 512
        : null,
  };
}

function unique(items: Schemas["ItemRef"][]): Schemas["ItemRef"][] {
  const seen = new Set<string>();
  return items.filter(({ kind, id }) => {
    const key = `${kind}:${id}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

/** Six hex digits naming the set (the API uses SHA-256; any stable hash serves the mock). */
function digest(targets: Target[]): string {
  const text = targets
    .map((target) => `${target.kind}:${target.id}`)
    .sort()
    .join("\n");
  let hash = 0x811c9dc5;
  for (let index = 0; index < text.length; index += 1) {
    hash ^= text.charCodeAt(index);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash.toString(16).padStart(8, "0").slice(0, 6);
}

/** The record's name for a request about one record, else the count and the set's digest. */
function confirmationText(allowed: Target[], requested: number): string | null {
  if (!allowed.length) return null;
  return requested === 1
    ? (allowed[0].label ?? "")
    : `xóa vĩnh viễn ${allowed.length} mục #${digest(allowed)}`;
}

/** A selection's deletion whose confirmation names another set: nothing is deleted (409). */
class ScopeChanged extends Error {}

/**
 * Each target's assessment, holders first: a record restored with its holder is not refused for
 * the holder being in the trash (the API restores the holder first).
 */
function assessAll(
  targets: Target[],
  action: Action,
): { blockers: Blocker[]; unchanged: boolean; note: string | null }[] {
  const ids = new Set(targets.map((t) => `${t.kind}:${t.id}`));
  const results = targets.map(() => ({
    blockers: [] as Blocker[],
    unchanged: false,
    note: null as string | null,
  }));
  const order = targets
    .map((_, index) => index)
    .sort((a, b) => DEPTH[targets[a].kind] - DEPTH[targets[b].kind]);
  for (const index of order) {
    const target = targets[index];
    const assessed = { ...assess(target, action), note: null as string | null };
    const holder = holdersOf(target).find(([kind, id]) =>
      ids.has(`${kind}:${id}`),
    );
    if (
      action === "restore" &&
      holder &&
      assessed.blockers.every((b) => b.code === "parent_in_trash")
    ) {
      // The holder comes back first in the same request.
      const ownTrashed = Boolean(target.lifecycle?.trashed_at);
      assessed.blockers = [];
      assessed.unchanged = false;
      if (!ownTrashed)
        assessed.note = WITH_HOLDER.restore(HOLDERS[holder[0]].toLowerCase());
    }
    results[index] = assessed;
  }
  if (action === "trash") {
    const going = new Set(
      targets
        .filter(
          (t, index) =>
            t.lifecycle &&
            !results[index].blockers.length &&
            !results[index].unchanged,
        )
        .map((t) => `${t.kind}:${t.id}`),
    );
    targets.forEach((target, index) => {
      const holder = holdersOf(target).find(([kind, id]) =>
        going.has(`${kind}:${id}`),
      );
      if (holder && going.has(`${target.kind}:${target.id}`))
        results[index].note = WITH_HOLDER.trash(
          HOLDERS[holder[0]].toLowerCase(),
        );
    });
  }
  return results;
}

function preview(
  action: Action,
  refs: Schemas["ItemRef"][],
): Schemas["Impact"] {
  const targets = unique(refs).map(({ kind, id }) => find(kind, id));
  const assessments = assessAll(targets, action);
  const items = targets.map((target, index) => {
    const { blockers } = assessments[index];
    return {
      kind: target.kind,
      id: target.id,
      found: target.lifecycle !== null,
      label: target.label,
      project_id: target.projectId,
      project_name: target.projectId
        ? (projectOf(target.projectId)?.name ?? null)
        : null,
      lifecycle: target.lifecycle,
      allowed: target.lifecycle !== null && blockers.length === 0,
      blockers,
      counts: counts(target.lifecycle ? [target] : [], action),
    };
  });
  const allowed = targets.filter((_, index) => items[index].allowed);
  return {
    action,
    items,
    totals: counts(allowed, action),
    allowed: allowed.length,
    refused: items.length - allowed.length,
    confirmation_text:
      action === "purge" ? confirmationText(allowed, targets.length) : null,
  };
}

function setOwn(target: Target, change: Partial<Lifecycle>) {
  const now = new Date().toISOString();
  const stamp = (value: boolean) => (value ? now : null);
  const values = {
    ...("archived_at" in change && {
      archived_at: stamp(Boolean(change.archived_at)),
    }),
    ...("trashed_at" in change && {
      trashed_at: stamp(Boolean(change.trashed_at)),
    }),
  };
  if (target.kind === "project") {
    const project = projectOf(target.id);
    if (project) Object.assign(project, values);
    return;
  }
  const record =
    target.kind === "snapshot"
      ? sourcesDb.snapshots.find((item) => item.id === target.id)
      : db.scans.find((item) => item.id === target.id);
  if (!record) return;
  record.lifecycle = {
    ...(record.lifecycle ?? ACTIVE_LIFECYCLE),
    ...ownOf(record),
    ...values,
  };
}

function purge(targets: Target[]) {
  const scans = new Set(targets.flatMap((t) => t.scanIds));
  const snapshots = new Set(targets.flatMap((t) => t.snapshotIds));
  const projects = new Set(
    targets.filter((t) => t.kind === "project").map((t) => t.id),
  );
  db.scans = db.scans.filter((scan) => !scans.has(scan.id));
  sourcesDb.snapshots = sourcesDb.snapshots.filter(
    (snapshot) => !snapshots.has(snapshot.id),
  );
  db.projects = db.projects.filter((project) => !projects.has(project.id));
}

function run(
  action: Action,
  refs: Schemas["ItemRef"][],
  confirmation: string | null | undefined,
): Schemas["ActionResult"] {
  const targets = unique(refs).map(({ kind, id }) => find(kind, id));
  const assessed = assessAll(targets, action);
  if (action === "purge") {
    const allowed = targets.filter(
      (target, index) => target.lifecycle && !assessed[index].blockers.length,
    );
    const expected = confirmationText(allowed, targets.length);
    const typed = (confirmation ?? "").trim();
    if (expected !== null && typed !== expected && targets.length > 1)
      throw new ScopeChanged(
        "Phạm vi xóa đã thay đổi so với bản xem trước (có mục nay bị chặn hay được phép). Không mục nào bị xóa: xem lại phạm vi rồi gõ câu xác nhận mới.",
      );
    if (expected !== null && typed !== expected)
      assessed.forEach((entry, index) => {
        if (targets[index].lifecycle && !entry.blockers.length)
          entry.blockers.push({
            code: "confirmation",
            message: `Xác nhận không khớp: hãy gõ đúng «${expected}» để xóa vĩnh viễn.`,
            scan_ids: [],
          });
      });
  }
  const results = targets.map((target, index) => {
    const { blockers, unchanged, note } = assessed[index];
    const outcome = !target.lifecycle
      ? "not_found"
      : blockers.length
        ? "refused"
        : unchanged
          ? "unchanged"
          : "done";
    return {
      kind: target.kind,
      id: target.id,
      label: target.label,
      outcome,
      detail:
        outcome === "refused"
          ? blockers.map((blocker) => blocker.message).join(" ")
          : outcome === "unchanged"
            ? "Mục đã ở trạng thái này."
            : outcome === "not_found"
              ? "Không tìm thấy mục này (có thể đã bị xóa)."
              : note,
      blockers,
    } satisfies Schemas["ItemResult"];
  });
  const done = targets.filter((_, index) => results[index].outcome === "done");
  if (action === "purge") purge(done);
  else
    targets.forEach((target, index) => {
      // A record that went (or came back) with its holder keeps no state of its own.
      if (results[index].outcome !== "done" || assessed[index].note) return;
      setOwn(
        target,
        action === "archive"
          ? { archived_at: "x" }
          : action === "unarchive"
            ? { archived_at: null }
            : action === "trash"
              ? { trashed_at: "x" }
              : { trashed_at: null },
      );
    });
  return {
    action,
    results,
    done: done.length,
    refused: results.filter((result) => result.outcome === "refused").length,
    pending_storage_deletions: 0,
    scheduled_storage_deletions: 0,
  };
}

function trashItems(): Schemas["TrashItem"][] {
  const items: Schemas["TrashItem"][] = [];
  for (const project of db.projects.filter((p) => p.trashed_at))
    items.push({
      kind: "project",
      id: project.id,
      label: project.name,
      project_id: project.id,
      project_name: project.name,
      trashed_at: project.trashed_at ?? "",
      inside_trash: false,
      snapshots: sourcesDb.snapshots.filter((s) => s.project_id === project.id)
        .length,
      scans: db.scans.filter((s) => s.project_id === project.id).length,
    });
  for (const snapshot of sourcesDb.snapshots.filter(
    (s) => s.lifecycle?.trashed_at,
  )) {
    const project = projectOf(snapshot.project_id);
    items.push({
      kind: "snapshot",
      id: snapshot.id,
      label: snapshotLabel(snapshot),
      project_id: snapshot.project_id,
      project_name: project?.name ?? "Dự án",
      trashed_at: snapshot.lifecycle.trashed_at ?? "",
      inside_trash: Boolean(project?.trashed_at),
      snapshots: 0,
      scans: db.scans.filter((s) => s.snapshot.id === snapshot.id).length,
    });
  }
  for (const scan of db.scans.filter((s) => s.lifecycle?.trashed_at)) {
    const project = projectOf(scan.project_id);
    const lifecycle = scanLifecycleOf(scan);
    items.push({
      kind: "scan",
      id: scan.id,
      label: `lượt quét ${scan.id.slice(0, 8)}${scan.profile ? ` · ${scan.profile}` : ""}`,
      project_id: scan.project_id,
      project_name: project?.name ?? "Dự án",
      trashed_at: scan.lifecycle?.trashed_at ?? "",
      inside_trash: lifecycle.held_by !== null,
      snapshots: 0,
      scans: 1,
    });
  }
  return items.sort((a, b) => b.trashed_at.localeCompare(a.trashed_at));
}

export const dataHandlers = [
  http.post(`${env.API_URL}/data/impact`, async ({ request }) => {
    const body = (await request.json()) as Schemas["ImpactRequest"];
    return HttpResponse.json(preview(body.action, body.items));
  }),
  http.post(`${env.API_URL}/data/actions`, async ({ request }) => {
    const body = (await request.json()) as Schemas["ActionRequest"];
    try {
      return HttpResponse.json(run(body.action, body.items, body.confirmation));
    } catch (error) {
      if (error instanceof ScopeChanged)
        return HttpResponse.json({ detail: error.message }, { status: 409 });
      throw error;
    }
  }),
  http.get(`${env.API_URL}/data/trash`, ({ request }) => {
    const url = new URL(request.url);
    const limit = Number(url.searchParams.get("limit") ?? 20);
    const offset = Number(url.searchParams.get("offset") ?? 0);
    const all = trashItems();
    return HttpResponse.json({
      items: all.slice(offset, offset + limit),
      total: all.length,
      limit,
      offset,
    } satisfies Schemas["TrashPage"]);
  }),
  http.get(
    `${env.API_URL}/data/:collection/:itemId/impact`,
    ({ params, request }) => {
      const kind = KINDS[String(params.collection)];
      const action = (new URL(request.url).searchParams.get("action") ??
        "trash") as Action;
      const impact = preview(action, [{ kind, id: String(params.itemId) }]);
      return impact.items[0].found
        ? HttpResponse.json(impact)
        : HttpResponse.json(
            { detail: "Không tìm thấy mục này" },
            { status: 404 },
          );
    },
  ),
  http.post(
    `${env.API_URL}/data/:collection/:itemId/:action`,
    async ({ params, request }) => {
      const kind = KINDS[String(params.collection)];
      const body = (await request.text()) || "{}";
      const { confirmation } = JSON.parse(body) as { confirmation?: string };
      const result = run(
        params.action as Action,
        [{ kind, id: String(params.itemId) }],
        confirmation,
      );
      const outcome = result.results[0];
      if (outcome.outcome === "not_found")
        return HttpResponse.json(
          { detail: "Không tìm thấy mục này" },
          { status: 404 },
        );
      if (outcome.outcome === "refused")
        return HttpResponse.json({ detail: outcome.detail }, { status: 409 });
      return HttpResponse.json(result);
    },
  ),
  http.put(
    `${env.API_URL}/projects/:projectId/protection`,
    async ({ params, request }) => {
      const project = projectOf(String(params.projectId));
      if (!project)
        return HttpResponse.json(
          { detail: "Project not found" },
          { status: 404 },
        );
      const body = (await request.json()) as Schemas["ProtectionUpdate"];
      if (project.protection === "research")
        return HttpResponse.json(
          {
            detail:
              "Bảo vệ «nghiên cứu» do migration đặt cho dữ liệu thực nghiệm của đề án; không thể đổi hay bỏ qua API",
          },
          { status: 409 },
        );
      if (project.trashed_at)
        return HttpResponse.json(
          { detail: "Dự án đang ở Thùng rác; khôi phục trước khi bảo vệ." },
          { status: 409 },
        );
      if (
        !body.protection &&
        project.protection === "user" &&
        !body.confirm_removal
      )
        return HttpResponse.json(
          {
            detail: `Bỏ bảo vệ dự án «${project.name}» cần xác nhận: sau đó dự án và mọi thứ trong nó có thể bị chuyển vào Thùng rác và xóa vĩnh viễn. Gửi lại với confirm_removal = true.`,
          },
          { status: 409 },
        );
      project.protection = body.protection ?? null;
      project.protection_reason = body.protection
        ? (body.reason ?? null)
        : null;
      return HttpResponse.json(project);
    },
  ),
];
