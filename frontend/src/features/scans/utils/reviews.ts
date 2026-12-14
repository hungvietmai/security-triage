import {
  DISPOSITIONS,
  REVIEW_LISTS,
  REVIEWER_MAX,
  REVIEWER_STORAGE_KEY,
  SCREENING_TOOLS,
  VERDICTS,
  type ReviewSheet,
  type Tool,
  type Unit,
  type UnitBucket,
} from "@/features/scans/types";

// Display names of the analysis tools: the screening step's and CodeQL (adjudication).
export const TOOL_LABELS = {
  ...SCREENING_TOOLS,
  codeql: "CodeQL",
} as const satisfies Record<Tool, string>;

/** Display names of the tools that reported a unit; a tool run such as "codeql-x" keeps its name. */
export function toolNames(tools: string[]): string {
  return tools.map((tool) => TOOL_LABELS[tool as Tool] ?? tool).join(", ");
}

/** The reviewer name saved on this browser, or "" (storage may be unavailable or blocked). */
export function readStoredReviewer(): string {
  try {
    return (localStorage.getItem(REVIEWER_STORAGE_KEY) ?? "").slice(
      0,
      REVIEWER_MAX,
    );
  } catch {
    return "";
  }
}

export function storeReviewer(reviewer: string): void {
  try {
    if (reviewer) localStorage.setItem(REVIEWER_STORAGE_KEY, reviewer);
    else localStorage.removeItem(REVIEWER_STORAGE_KEY);
  } catch {
    // The name is still sent with this verdict; it is only not remembered.
  }
}

// The lists of the scan page; "review" is the main review list without its reference units.
export const UNIT_BUCKETS = {
  review: DISPOSITIONS.review,
  reference: REVIEW_LISTS.reference,
  filtered: DISPOSITIONS.filtered,
  out_of_scope: DISPOSITIONS.out_of_scope,
} as const satisfies Record<UnitBucket, string>;

export function bucketLabel(bucket: string): string {
  return UNIT_BUCKETS[bucket as UnitBucket] ?? bucket;
}

/** The list a unit sits on, read from its analysis record exactly as the scan page counts it. */
export function bucketOf(
  unit: Pick<Unit, "disposition" | "review_list">,
): UnitBucket {
  if (unit.disposition !== "review") return unit.disposition;
  return unit.review_list?.list === "reference" ? "reference" : "review";
}

export const REVIEW_SHEET_COLUMNS = [
  "unit_key",
  "path",
  "start_line",
  "family",
  "cwe",
  "priority",
  "list",
  "tools",
  "verdict",
  "note",
  "reviewer",
  "reviewed_at",
] as const;

/**
 * One CSV cell. Text that a spreadsheet would run as a formula (a path or note starting with
 * =, +, -, @, tab or CR; paths come from the scanned code) is prefixed with an apostrophe, and a
 * cell with a separator, quote or line break is quoted with its quotes doubled.
 */
export function csvCell(value: string | number | null | undefined): string {
  if (value === null || value === undefined) return "";
  if (typeof value === "number") return String(value);
  const text = /^[=+\-@\t\r]/.test(value) ? `'${value}` : value;
  return /[",\r\n]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
}

/** The review sheet as CSV rows (header first), lines joined with CRLF as RFC 4180 asks. */
export function reviewSheetCsv(sheet: ReviewSheet): string {
  const rows = sheet.items.map((item) =>
    [
      item.unit_key,
      item.path,
      item.start_line,
      item.analysis_family,
      item.cwe,
      item.priority,
      bucketLabel(item.bucket),
      item.tools.join(" "),
      VERDICTS[item.verdict],
      item.note,
      item.reviewer,
      item.reviewed_at,
    ]
      .map(csvCell)
      .join(","),
  );
  return [REVIEW_SHEET_COLUMNS.join(","), ...rows].join("\r\n") + "\r\n";
}

// A UTF-8 byte order mark makes Excel read the file as UTF-8, so Vietnamese text shows correctly.
const UTF8_BOM = new Uint8Array([0xef, 0xbb, 0xbf]);

export function reviewSheetCsvBlob(sheet: ReviewSheet): Blob {
  return new Blob([UTF8_BOM, reviewSheetCsv(sheet)], {
    type: "text/csv;charset=utf-8",
  });
}

export function reviewSheetJsonBlob(sheet: ReviewSheet): Blob {
  return new Blob([JSON.stringify(sheet, null, 2)], {
    type: "application/json;charset=utf-8",
  });
}

/** Save a blob under `filename` through a temporary object URL (no size limit of a data: URL). */
export function saveBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.rel = "noopener";
  document.body.append(link);
  link.click();
  link.remove();
  // Revoke after the click has been handled, or some browsers cancel the download.
  setTimeout(() => URL.revokeObjectURL(url), 0);
}
