import { Zip, ZipDeflate, ZipPassThrough } from "fflate";
import { UPLOAD_LIMITS } from "@/features/scans/types/sources";

/** A file picked with `<input webkitdirectory>`; `path` is its `webkitRelativePath`. */
export interface FolderEntry {
  file: File;
  path: string;
}

export interface FolderSummary {
  folderName: string;
  kept: FolderEntry[];
  keptBytes: number;
  totalFiles: number;
  totalBytes: number;
}

export class PackError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PackError";
  }
}

export function folderEntries(files: Iterable<File>): FolderEntry[] {
  return Array.from(files, (file) => ({
    file,
    path: file.webkitRelativePath || file.name,
  }));
}

/** The folder the user picked: the first segment of every relative path. */
export function folderNameOf(entries: FolderEntry[]): string {
  return entries[0]?.path.split("/")[0] ?? "";
}

/** Directory segments inside the picked folder: neither the folder itself nor the file name. */
function innerSegments(path: string): string[] {
  return path.split("/").slice(1, -1);
}

/**
 * Whether a path lies under an excluded name, matched as a whole directory segment (so
 * `my-build/` is not `build/`). The first segment is the picked folder itself and the last is the
 * file, so a folder that is itself called `dist` still uploads.
 */
export function isExcluded(
  path: string,
  exclusions: ReadonlySet<string>,
): boolean {
  return innerSegments(path).some((segment) => exclusions.has(segment));
}

/** How many files lie under each name, whether or not the name is currently excluded. */
export function segmentCounts(
  entries: FolderEntry[],
  names: readonly string[],
): Record<string, number> {
  const counts: Record<string, number> = {};
  for (const entry of entries) {
    const present = new Set(innerSegments(entry.path));
    for (const name of names)
      if (present.has(name)) counts[name] = (counts[name] ?? 0) + 1;
  }
  return counts;
}

export function summarizeFolder(
  entries: FolderEntry[],
  exclusions: ReadonlySet<string>,
): FolderSummary {
  const kept = entries.filter((entry) => !isExcluded(entry.path, exclusions));
  return {
    folderName: folderNameOf(entries),
    kept,
    keptBytes: kept.reduce((sum, entry) => sum + entry.file.size, 0),
    totalFiles: entries.length,
    totalBytes: entries.reduce((sum, entry) => sum + entry.file.size, 0),
  };
}

/** Counts that exceed the server's limits, in Vietnamese; empty when the folder fits. */
export function limitProblems(summary: FolderSummary): string[] {
  const problems: string[] = [];
  if (summary.kept.length === 0) problems.push("Không còn tệp nào để tải lên.");
  if (summary.kept.length > UPLOAD_LIMITS.files)
    problems.push(
      `Có ${summary.kept.length.toLocaleString("vi-VN")} tệp, vượt giới hạn ${UPLOAD_LIMITS.files.toLocaleString("vi-VN")} tệp.`,
    );
  if (summary.keptBytes > UPLOAD_LIMITS.unpackedBytes)
    problems.push("Tổng dung lượng vượt giới hạn 200 MB sau khi giải nén.");
  return problems;
}

// Formats that are already compressed: deflating them again costs time and gains nothing.
const PRECOMPRESSED = new Set([
  "png",
  "jpg",
  "jpeg",
  "gif",
  "webp",
  "ico",
  "zip",
  "gz",
  "tgz",
  "bz2",
  "xz",
  "7z",
  "jar",
  "war",
  "woff",
  "woff2",
  "mp3",
  "mp4",
  "pdf",
]);

/** Whether a file is stored as is in the ZIP rather than deflated, judged by its extension. */
export function isPrecompressed(path: string): boolean {
  const name = path.split("/").at(-1) ?? "";
  const dot = name.lastIndexOf(".");
  return dot > 0 && PRECOMPRESSED.has(name.slice(dot + 1).toLowerCase());
}

// Input is fed to the compressor in slices of this size, so a single large file neither blocks the
// page for long nor runs far past the archive limit before it is seen.
const SLICE_BYTES = 4 * 1024 * 1024;

// A DOMException (what a failed file read rejects with) is not an Error in every environment.
function messageOf(cause: unknown): string {
  return typeof cause === "object" &&
    cause !== null &&
    "message" in cause &&
    typeof cause.message === "string"
    ? cause.message
    : String(cause);
}

// About one frame of compression between pauses. A pause is a macrotask (setTimeout), so the
// browser paints and handles input such as "Hủy" in between. Each file read already ends in a task
// of its own, which gives the browser a turn; a timer after every file on top of that would add a
// round trip per file, thousands of them for a large tree, without making the page more responsive.
const WORK_BUDGET_MS = 16;
const yieldToBrowser = () =>
  new Promise<void>((resolve) => setTimeout(resolve, 0));

export interface PackOptions {
  /** Stops packing at the next file or pause; the promise then rejects with the signal's reason. */
  signal?: AbortSignal;
  /** Called after each file with the number of files packed so far and the total. */
  onProgress?: (packed: number, total: number) => void;
}

/**
 * Build a ZIP of the kept files, keeping their relative paths; throws `PackError` over a limit.
 *
 * Sequential and bounded: one file is read at a time and fed through fflate's streaming `Zip` on
 * this thread, so memory holds the archive written so far plus one file, never every file at once
 * (fflate's one-shot `zip` reads them all and starts a worker per large file). Each read is itself
 * asynchronous, and long compression pauses for the browser. Packing stops as soon as the output
 * passes the archive limit, without reading the remaining files.
 */
export async function packFolder(
  entries: FolderEntry[],
  exclusions: ReadonlySet<string>,
  { signal, onProgress }: PackOptions = {},
): Promise<{ archive: Blob; folderName: string; fileCount: number }> {
  const summary = summarizeFolder(entries, exclusions);
  const problems = limitProblems(summary);
  if (problems.length) throw new PackError(problems.join(" "));
  signal?.throwIfAborted();

  const chunks: Uint8Array[] = [];
  let written = 0;
  let failure: Error | null = null;
  // Synchronous: with ZipDeflate and ZipPassThrough every push emits its output before it returns.
  const zip = new Zip((error, chunk) => {
    if (error) failure ??= error;
    else {
      chunks.push(chunk);
      written += chunk.byteLength;
    }
  });
  const check = () => {
    if (failure) throw failure;
    if (written > UPLOAD_LIMITS.archiveBytes)
      throw new PackError(
        `Tệp ZIP sau khi nén vượt giới hạn ${UPLOAD_LIMITS.archiveBytes / (1024 * 1024)} MB; hãy bỏ bớt thư mục lớn.`,
      );
  };
  let resumed = performance.now();
  const pause = async () => {
    if (performance.now() - resumed < WORK_BUDGET_MS) return;
    await yieldToBrowser();
    resumed = performance.now();
    signal?.throwIfAborted();
  };

  try {
    for (const [index, { file, path }] of summary.kept.entries()) {
      let bytes: Uint8Array;
      try {
        bytes = new Uint8Array(await file.arrayBuffer());
      } catch (cause) {
        // E.g. the file was moved or deleted after it was picked.
        throw new PackError(`Không đọc được tệp ${path}: ${messageOf(cause)}`);
      }
      signal?.throwIfAborted();
      const entry = isPrecompressed(path)
        ? new ZipPassThrough(path)
        : new ZipDeflate(path, { level: 6 });
      zip.add(entry);
      let offset = 0;
      do {
        const end = Math.min(offset + SLICE_BYTES, bytes.byteLength);
        entry.push(bytes.subarray(offset, end), end === bytes.byteLength);
        offset = end;
        check();
        await pause();
      } while (offset < bytes.byteLength);
      onProgress?.(index + 1, summary.kept.length);
    }
    zip.end();
    check();
  } catch (error) {
    zip.terminate();
    throw error;
  }
  return {
    archive: new Blob(chunks as BlobPart[], { type: "application/zip" }),
    folderName: summary.folderName,
    fileCount: summary.kept.length,
  };
}
