import { z } from "zod";
import { profileSearch } from "@/app/routes/profile-search";

export const PROJECT_TABS = [
  "overview",
  "sources",
  "scans",
  "findings",
] as const;

export type ProjectTab = (typeof PROJECT_TABS)[number];

// Invalid values fall back to defaults instead of erroring.
export const projectsSearchSchema = z.object({
  page: z.number().int().min(1).default(1).catch(1),
  // Archived projects or the trash; absent: the projects in use.
  state: z.enum(["archived", "trashed"]).optional().catch(undefined),
});

// The alerts tab's configuration filter lives in the URL like the overview's; its other filters
// are the tab's own state.
export const projectSearchSchema = z.object({
  tab: z.enum(PROJECT_TABS).default("overview").catch("overview"),
  ...profileSearch,
});
