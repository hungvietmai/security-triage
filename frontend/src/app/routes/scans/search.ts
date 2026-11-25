import { z } from "zod";
import {
  DISPOSITIONS,
  FAMILIES,
  REVIEW_ORDERS,
  TIERS,
  TOOLS,
} from "@/features/scans/types";

export const scanSearchSchema = z.object({
  page: z.number().int().min(1).default(1).catch(1),
  tier: z.enum(TIERS).optional().catch(undefined),
  tool: z.enum(TOOLS).optional().catch(undefined),
  list: z
    .enum(Object.keys(DISPOSITIONS) as [keyof typeof DISPOSITIONS])
    .optional()
    .catch(undefined),
  family: z
    .enum(Object.keys(FAMILIES) as [keyof typeof FAMILIES])
    .optional()
    .catch(undefined),
  order: z
    .enum(Object.keys(REVIEW_ORDERS) as [keyof typeof REVIEW_ORDERS])
    .optional()
    .catch(undefined),
});
