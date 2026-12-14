import { useMutation, useQueryClient } from "@tanstack/react-query";
import { z } from "zod";
import { getReviewSheetQueryOptions } from "@/features/scans/api/get-review-sheet";
import { getUnitReviewsQueryOptions } from "@/features/scans/api/get-unit-reviews";
import {
  REVIEW_NOTE_MAX,
  REVIEWER_MAX,
  VERDICTS,
  type UnitReviewInput,
  type UnitReviewRecord,
  type Verdict,
} from "@/features/scans/types";
import { api } from "@/lib/api-client";
import type { MutationConfig } from "@/lib/react-query";

// Mirrors backend UnitReviewCreate: blank note and reviewer are sent as null.
export const createUnitReviewInputSchema = z.object({
  verdict: z.enum(Object.keys(VERDICTS) as [Verdict, ...Verdict[]], {
    error: "Chọn một kết luận.",
  }),
  note: z
    .string()
    .trim()
    .max(REVIEW_NOTE_MAX, {
      error: `Ghi chú tối đa ${REVIEW_NOTE_MAX} ký tự.`,
    }),
  reviewer: z
    .string()
    .trim()
    .max(REVIEWER_MAX, { error: `Tên người rà tối đa ${REVIEWER_MAX} ký tự.` }),
});

export type CreateUnitReviewInput = z.infer<typeof createUnitReviewInputSchema>;

export function createUnitReview({
  scanId,
  unitId,
  data,
}: {
  scanId: string;
  unitId: string;
  data: CreateUnitReviewInput;
}): Promise<UnitReviewRecord> {
  const body: UnitReviewInput = {
    verdict: data.verdict,
    note: data.note || null,
    reviewer: data.reviewer || null,
  };
  return api.post<UnitReviewRecord>(
    `/scans/${encodeURIComponent(scanId)}/units/${encodeURIComponent(unitId)}/reviews`,
    body,
  );
}

export function useCreateUnitReview({
  mutationConfig,
}: { mutationConfig?: MutationConfig<typeof createUnitReview> } = {}) {
  const queryClient = useQueryClient();
  const { onSuccess, ...restConfig } = mutationConfig ?? {};
  return useMutation({
    ...restConfig,
    mutationFn: createUnitReview,
    onSuccess: async (review, variables, ...args) => {
      // Exact keys only: a prefix of the scan's own key would also refetch the scan, its units
      // and its policy, none of which a verdict changes.
      await Promise.all([
        queryClient.invalidateQueries({
          queryKey: getUnitReviewsQueryOptions(
            variables.scanId,
            variables.unitId,
          ).queryKey,
        }),
        queryClient.invalidateQueries({
          queryKey: getReviewSheetQueryOptions(variables.scanId).queryKey,
        }),
        queryClient.invalidateQueries({ queryKey: ["units", "list"] }),
        queryClient.invalidateQueries({ queryKey: ["scans", "list"] }),
        queryClient.invalidateQueries({ queryKey: ["overview"] }),
      ]);
      await onSuccess?.(review, variables, ...args);
    },
  });
}
