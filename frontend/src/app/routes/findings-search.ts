import { z } from "zod";
import { profileSearch } from "@/app/routes/profile-search";
import {
  FAMILIES,
  PATH_SEARCH_MAX,
  TIERS,
  TOOLS,
  VERDICT_FILTERS,
} from "@/features/scans/types";
import { UNIT_BUCKETS } from "@/features/scans/utils/reviews";

// Invalid values fall back to "no filter" instead of erroring, so an old link still opens.
export const findingsSearchSchema = z.object({
  page: z.number().int().min(1).default(1).catch(1),
  scope: z.enum(["latest", "all"]).default("latest").catch("latest"),
  list: z
    .enum(Object.keys(UNIT_BUCKETS) as [keyof typeof UNIT_BUCKETS])
    .optional()
    .catch(undefined),
  family: z
    .enum(Object.keys(FAMILIES) as [keyof typeof FAMILIES])
    .optional()
    .catch(undefined),
  tier: z.enum(TIERS).optional().catch(undefined),
  tool: z.enum(TOOLS).optional().catch(undefined),
  verdict: z
    .enum(Object.keys(VERDICT_FILTERS) as [keyof typeof VERDICT_FILTERS])
    .optional()
    .catch(undefined),
  project: z.uuid().optional().catch(undefined),
  ...profileSearch,
  q: z.string().trim().min(1).max(PATH_SEARCH_MAX).optional().catch(undefined),
});

export type FindingsSearch = z.infer<typeof findingsSearchSchema>;
