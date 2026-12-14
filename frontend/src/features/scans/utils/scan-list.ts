import { SCAN_PROFILES } from "@/features/scans/api/create-scan";
import type { ScanListItem } from "@/features/scans/types";

const COMMIT_SHA = /@([0-9a-f]{40})$/;
const SHORT_SHA_LENGTH = 7;

/** A profile's short human name (the part of its form label before the first " · "), if known. */
export function profileLabel(
  profile: string,
): { short: string; full: string } | null {
  if (!Object.hasOwn(SCAN_PROFILES, profile)) return null;
  const full = SCAN_PROFILES[profile as keyof typeof SCAN_PROFILES].label;
  return { short: full.split(" · ")[0] ?? full, full };
}

/** What was scanned, for a list cell: the coordinate with a 40-hex commit cut to 7, or the upload. */
export function describeSource(snapshot: ScanListItem["snapshot"]): {
  text: string;
  title: string;
  upload: boolean;
} {
  if (snapshot.source_kind === "upload" || snapshot.upload_name) {
    const name = snapshot.upload_name ?? "Bản tải lên";
    return { text: name, title: name, upload: true };
  }
  const coordinate = snapshot.source_coordinate;
  if (!coordinate) {
    return { text: "—", title: "Chưa có tọa độ nguồn", upload: false };
  }
  return {
    text: coordinate.replace(
      COMMIT_SHA,
      (_, sha: string) => `@${sha.slice(0, SHORT_SHA_LENGTH)}`,
    ),
    title: coordinate,
    upload: false,
  };
}
