import { z } from "zod";
import { SCAN_SORTS, SCAN_STATUSES } from "@/features/scans/types";

export const SCAN_SEARCH_MAX = 100;
const PROFILE_MAX = 80;

// Invalid values fall back to defaults instead of erroring.
export const scansListSearchSchema = z.object({
  page: z.number().int().min(1).default(1).catch(1),
  status: z
    .enum(Object.keys(SCAN_STATUSES) as [keyof typeof SCAN_STATUSES])
    .optional()
    .catch(undefined),
  // Longer values come only from a hand-edited link; they are dropped, since the API would answer
  // them with a 422 (backend SEARCH_MAX_LENGTH and listing_router.ProfileFilter).
  profile: z.string().min(1).max(PROFILE_MAX).optional().catch(undefined),
  // Shows the research and experimental profiles among the choices (as on the overview).
  research: z.boolean().optional().catch(undefined),
  q: z.string().max(SCAN_SEARCH_MAX).optional().catch(undefined),
  // Archived scans are listed only on request; scans in the trash never are.
  include_archived: z.boolean().optional().catch(undefined),
  sort: z
    .enum(Object.keys(SCAN_SORTS) as [keyof typeof SCAN_SORTS])
    .optional()
    .catch(undefined),
});
