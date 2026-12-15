import { z } from "zod";

// Mirrors backend listing_router.CountedProfile (max_length 80).
const PROFILE_MAX = 80;

/**
 * The statistics filter in the URL, shared by the overview, the alerts page and a project's alerts:
 * `profile` absent means the form's default configuration, "all" every configuration (each counted
 * on its own); `research` shows the research and experimental profiles among the choices. Invalid
 * values fall back to the defaults, so an old link still opens.
 */
export const profileSearch = {
  profile: z.string().min(1).max(PROFILE_MAX).optional().catch(undefined),
  research: z.boolean().optional().catch(undefined),
};

export const dashboardSearchSchema = z.object(profileSearch);
