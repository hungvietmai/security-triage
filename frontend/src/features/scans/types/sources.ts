import type { Schemas } from "@/types/api";

export type Snapshot = Schemas["SnapshotListItem"];
export type SnapshotPage = Schemas["SnapshotPage"];
export type SnapshotUploaded = Schemas["SnapshotUploaded"];

/** Server limits for an uploaded archive (backend upload_archive.py); checked here before packing. */
export const UPLOAD_LIMITS = {
  archiveBytes: 50 * 1024 * 1024,
  files: 20_000,
  unpackedBytes: 200 * 1024 * 1024,
} as const;

export const SNAPSHOT_SOURCE_KINDS: Record<string, string> = {
  npm_tarball: "Gói npm",
  github_tarball: "Commit GitHub",
  upload: "Tải lên",
};

export const PROVENANCE_KINDS: Record<string, string> = {
  publisher_verified: "Nhà phát hành đã xác minh",
  tofu: "Tin lần đầu (TOFU)",
  user_upload: "Người dùng tải lên",
};

export const SNAPSHOT_STATUSES: Record<string, string> = {
  validating: "Đang kiểm tra",
  ready: "Sẵn sàng",
  failed: "Thất bại",
};

/** Directory names a folder upload leaves out by default; matched as whole path segments. */
export const DEFAULT_EXCLUSIONS = [
  "node_modules",
  ".git",
  ".venv",
  "venv",
  "__pycache__",
  "dist",
  "build",
  "coverage",
  ".next",
  ".tox",
  ".mypy_cache",
  ".pytest_cache",
] as const;

export function sourceKindLabel(kind: string | null): string {
  return (kind && SNAPSHOT_SOURCE_KINDS[kind]) || kind || "Không rõ";
}

export function provenanceLabel(kind: string | null): string {
  return (kind && PROVENANCE_KINDS[kind]) || kind || "—";
}

export function snapshotStatusLabel(status: string): string {
  return SNAPSHOT_STATUSES[status] ?? status;
}

/** What identifies a snapshot to a person: its package/commit, or the name of the upload. */
export function snapshotName(snapshot: Snapshot): string {
  return snapshot.source_coordinate ?? snapshot.upload_name ?? "Không có tên";
}

export function shortHash(sha256: string | null): string {
  return sha256 ? sha256.slice(0, 12) : "—";
}
