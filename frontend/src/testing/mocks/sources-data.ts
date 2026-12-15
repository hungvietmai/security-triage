import { ACTIVE_LIFECYCLE } from "@/testing/mocks/lifecycle-data";
import type { Schemas } from "@/types/api";

type Snapshot = Schemas["SnapshotListItem"];

/**
 * Source snapshots served by the MSW handlers, across projects. `uploads` records what each upload
 * request carried so a test can assert on the multipart fields. `resetDb` calls `resetSourcesDb`.
 */
export const sourcesDb = {
  snapshots: [] as Snapshot[],
  uploads: [] as {
    filename: string;
    name: string | null;
    bytes: number;
    /** File paths inside the archive, empty when it is not a ZIP. */
    members: string[];
  }[],
};

export function resetSourcesDb() {
  sourcesDb.snapshots = [];
  sourcesDb.uploads = [];
  sequence = 0;
}

let sequence = 0;

export function makeSnapshot(overrides: Partial<Snapshot> = {}): Snapshot {
  sequence += 1;
  const n = String(sequence).padStart(12, "0");
  return {
    id: `30000000-0000-4000-8000-${n}`,
    project_id: "00000000-0000-4000-8000-000000000001",
    status: "ready",
    source_kind: "npm_tarball",
    source_coordinate: `npm:left-pad@1.${sequence}.0`,
    upload_name: null,
    sha256: String(sequence).padStart(2, "0").repeat(32),
    size_bytes: 20_480,
    file_count: 12,
    provenance_kind: "publisher_verified",
    error_message: null,
    created_at: `2026-12-0${Math.min(sequence, 9)}T08:00:00Z`,
    scan_count: 0,
    latest_scan: null,
    lifecycle: ACTIVE_LIFECYCLE,
    ...overrides,
  };
}
