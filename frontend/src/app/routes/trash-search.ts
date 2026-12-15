import { z } from "zod";

// Invalid values fall back to defaults instead of erroring.
export const trashSearchSchema = z.object({
  page: z.number().int().min(1).default(1).catch(1),
});
