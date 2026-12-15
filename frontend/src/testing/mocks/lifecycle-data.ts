import type { Schemas } from "@/types/api";

/** The state of a record nobody archived or trashed, in an unprotected project. */
export const ACTIVE_LIFECYCLE: Schemas["LifecycleRead"] = {
  state: "active",
  archived_at: null,
  trashed_at: null,
  held_by: null,
  protection: null,
  protection_reason: null,
};
