// A dossier is typed as an open record by the API: read every field defensively and never
// assume a key exists; what is unknown is shown as it is, never invented.
export type Rec = Record<string, unknown>;

export function asRecord(value: unknown): Rec | null {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Rec)
    : null;
}

export function asRecords(value: unknown): Rec[] {
  return Array.isArray(value)
    ? value.filter((item): item is Rec => asRecord(item) !== null)
    : [];
}

export function asString(value: unknown): string | null {
  return typeof value === "string" && value !== "" ? value : null;
}

export function asStrings(value: unknown): string[] {
  return Array.isArray(value)
    ? value.filter((item): item is string => typeof item === "string")
    : [];
}

/** A scalar as text; an object or array as compact JSON; null and undefined as an em dash. */
export function showValue(value: unknown): string {
  if (value === null || value === undefined || value === "") return "—";
  if (typeof value === "string") return value;
  if (typeof value === "boolean") return value ? "có" : "không";
  if (typeof value === "number") return String(value);
  return JSON.stringify(value);
}

/** `path:line` or `path:start-end`; null when the record names no path. */
export function placeOf(
  path: unknown,
  start: unknown,
  end?: unknown,
): string | null {
  const file = asString(path);
  if (file === null) return null;
  if (typeof start !== "number") return file;
  return typeof end === "number" && end !== start
    ? `${file}:${start}-${end}`
    : `${file}:${start}`;
}

/** The entries of a record that its renderer does not know, so no field is dropped silently. */
export function extraEntries(
  record: Rec,
  known: readonly string[],
): [string, unknown][] {
  return Object.entries(record).filter(([key]) => !known.includes(key));
}

/** Whether an assumption was declared: only an explicit false is "not declared"; absent is "—". */
export function declaredLabel(value: unknown): string {
  if (value === true) return "đã khai báo";
  return value === false ? "chưa khai báo" : "—";
}
