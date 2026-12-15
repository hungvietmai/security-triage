import { db } from "@/testing/mocks/db";
import { ACTIVE_LIFECYCLE } from "@/testing/mocks/lifecycle-data";
import { sourcesDb } from "@/testing/mocks/sources-data";
import type { Schemas } from "@/types/api";

type Project = Schemas["ProjectRead"];
type Snapshot = Schemas["SnapshotListItem"];
type Scan = Schemas["ScanRead"];
type Lifecycle = Schemas["LifecycleRead"];
type Own = { archived_at: string | null; trashed_at: string | null };

/**
 * The data-management states as the API computes them, over the mock records. A record keeps its
 * own timestamps (a project in its fields, a snapshot or scan in its `lifecycle`); what holds it
 * decides what it shows, as `app.core.lifecycle.state_of` and `visibility` do on the backend.
 */
function stateOf(...chain: (Own | undefined)[]): Lifecycle["state"] {
  const records = chain.filter((record): record is Own => Boolean(record));
  if (records.some((record) => record.trashed_at)) return "trashed";
  if (records.some((record) => record.archived_at)) return "archived";
  return "active";
}

function heldBy(
  chain: [Lifecycle["held_by"] & string, Own | undefined][],
  own: Own,
): Lifecycle["held_by"] {
  const ownState = stateOf(own);
  for (const [kind, record] of chain) {
    if (!record) continue;
    const state = stateOf(record);
    if (state === "trashed" || (state === "archived" && ownState === "active"))
      return kind;
  }
  return null;
}

export function projectOf(projectId: string): Project | undefined {
  return db.projects.find((project) => project.id === projectId);
}

export function snapshotRecord(snapshotId: string): Snapshot | undefined {
  return sourcesDb.snapshots.find((snapshot) => snapshot.id === snapshotId);
}

export function ownOf(record: { lifecycle?: Lifecycle | null }): Own {
  return {
    archived_at: record.lifecycle?.archived_at ?? null,
    trashed_at: record.lifecycle?.trashed_at ?? null,
  };
}

function protectionOf(project: Project | undefined) {
  return {
    protection: project?.protection ?? null,
    protection_reason: project?.protection_reason ?? null,
  };
}

export function projectLifecycleOf(project: Project): Lifecycle {
  return {
    ...ACTIVE_LIFECYCLE,
    state: stateOf(project),
    archived_at: project.archived_at,
    trashed_at: project.trashed_at,
    ...protectionOf(project),
  };
}

export function snapshotLifecycleOf(snapshot: Snapshot): Lifecycle {
  const project = projectOf(snapshot.project_id);
  const own = ownOf(snapshot);
  return {
    state: stateOf(project, own),
    ...own,
    held_by: heldBy([["project", project]], own),
    ...protectionOf(project),
  };
}

export function scanLifecycleOf(scan: Scan): Lifecycle {
  const project = projectOf(scan.project_id);
  const snapshot = snapshotRecord(scan.snapshot.id);
  const snapshotOwn = snapshot ? ownOf(snapshot) : undefined;
  const own = ownOf(scan);
  return {
    state: stateOf(project, snapshotOwn, own),
    ...own,
    held_by: heldBy(
      [
        ["project", project],
        ["snapshot", snapshotOwn],
      ],
      own,
    ),
    ...protectionOf(project),
  };
}

/** Shown by a list: never in the trash; archived only on request. */
export function shown(lifecycle: Lifecycle, includeArchived: boolean) {
  return (
    lifecycle.state === "active" ||
    (includeArchived && lifecycle.state === "archived")
  );
}

/** A list asked for one project shows its contents whatever the project's own state. */
export function scanShown(
  scan: Scan,
  includeArchived: boolean,
  projectScoped: boolean,
) {
  if (!projectScoped) return shown(scanLifecycleOf(scan), includeArchived);
  const snapshot = snapshotRecord(scan.snapshot.id);
  return shown(
    {
      ...ACTIVE_LIFECYCLE,
      state: stateOf(snapshot ? ownOf(snapshot) : undefined, ownOf(scan)),
    },
    includeArchived,
  );
}
