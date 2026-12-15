import { zodResolver } from "@hookform/resolvers/zod";
import { Loader2Icon, UserCheckIcon } from "lucide-react";
import { useId, useState } from "react";
import { Controller, useForm, useWatch } from "react-hook-form";
import { toast } from "sonner";
import { QueryError } from "@/components/common/query-error";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import {
  Field,
  FieldDescription,
  FieldError,
  FieldGroup,
  FieldLabel,
  FieldLegend,
  FieldSet,
} from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { Textarea } from "@/components/ui/textarea";
import {
  createUnitReviewInputSchema,
  useCreateUnitReview,
  type CreateUnitReviewInput,
} from "@/features/scans/api/create-unit-review";
import { useScan } from "@/features/scans/api/get-scan";
import { useUnitReviews } from "@/features/scans/api/get-unit-reviews";
import { VerdictBadge } from "@/features/scans/components/verdict-badge";
import {
  REVIEW_NOTE_MAX,
  REVIEWER_MAX,
  SCAN_STATUSES,
  VERDICT_DISCLAIMER,
  VERDICTS,
  type UnitReviewRecord,
  type Verdict,
} from "@/features/scans/types";
import {
  readStoredReviewer,
  storeReviewer,
} from "@/features/scans/utils/reviews";
import { isApiError } from "@/lib/api-client";
import { formatDateTime } from "@/utils/format";

function ReviewEntry({ review }: { review: UnitReviewRecord }) {
  return (
    <div className="space-y-1.5">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <VerdictBadge verdict={review.verdict} />
        <span className="text-muted-foreground">
          {review.reviewer ?? "Không ghi tên người rà"} ·{" "}
          <time dateTime={review.created_at}>
            {formatDateTime(review.created_at)}
          </time>
        </span>
      </div>
      {review.note && (
        <p className="rounded-md bg-muted/50 px-2.5 py-1.5 text-sm break-words whitespace-pre-wrap">
          {review.note}
        </p>
      )}
    </div>
  );
}

function ReviewHistory({ history }: { history: UnitReviewRecord[] }) {
  const [open, setOpen] = useState(false);
  const listId = useId();
  return (
    <div className="space-y-2">
      <Button
        type="button"
        variant="ghost"
        size="sm"
        aria-expanded={open}
        aria-controls={listId}
        onClick={() => setOpen((value) => !value)}
      >
        {open ? "Ẩn lịch sử thẩm định" : "Xem lịch sử thẩm định"} (
        {history.length} lần)
      </Button>
      {open && (
        <ol
          id={listId}
          aria-label="Lịch sử thẩm định, mới nhất trước"
          className="space-y-3 border-l-2 border-dashed pl-3"
        >
          {history.map((review) => (
            <li key={review.id}>
              <ReviewEntry review={review} />
            </li>
          ))}
        </ol>
      )}
    </div>
  );
}

function reviewErrorMessage(error: Error): string {
  if (isApiError(error, 409))
    return "Lượt quét này không có kết quả nên không ghi được kết luận: chỉ mục của lượt quét hoàn tất hoặc hoàn tất một phần mới thẩm định được.";
  if (isApiError(error, 404))
    return "Không tìm thấy mục này trong lượt quét nên không ghi được kết luận.";
  if (isApiError(error, 422)) return `Dữ liệu chưa hợp lệ: ${error.message}`;
  return error.message;
}

function ReviewForm({ scanId, unitId }: { scanId: string; unitId: string }) {
  const id = useId();
  const form = useForm<CreateUnitReviewInput>({
    resolver: zodResolver(createUnitReviewInputSchema),
    defaultValues: { note: "", reviewer: readStoredReviewer() },
  });
  const note = useWatch({ control: form.control, name: "note" });
  const createReview = useCreateUnitReview({
    mutationConfig: {
      // 409 and 422 are explained inside the form, not as a global toast.
      meta: { handlesError: true },
      onSuccess: (review) => {
        storeReviewer(review.reviewer ?? "");
        toast.success(`Đã lưu kết luận “${VERDICTS[review.verdict]}”.`);
        form.reset({ note: "", reviewer: review.reviewer ?? "" });
      },
    },
  });
  const onSubmit = form.handleSubmit((data) =>
    createReview.mutate({ scanId, unitId, data }),
  );
  return (
    <form onSubmit={onSubmit} noValidate aria-label="Ghi kết luận">
      <FieldGroup className="gap-4">
        <Controller
          name="verdict"
          control={form.control}
          render={({ field, fieldState }) => (
            <FieldSet data-invalid={fieldState.invalid}>
              <FieldLegend variant="label">Kết luận của người rà</FieldLegend>
              <RadioGroup
                name={field.name}
                value={field.value ?? ""}
                onValueChange={(value) => field.onChange(value as Verdict)}
                aria-invalid={fieldState.invalid}
                className="flex flex-wrap gap-2"
              >
                {(Object.keys(VERDICTS) as Verdict[]).map((verdict) => (
                  <Field
                    key={verdict}
                    orientation="horizontal"
                    className="w-auto gap-2 rounded-lg bg-card px-3 py-2 ring-1 ring-border transition-colors has-data-[state=checked]:bg-primary/5 has-data-[state=checked]:ring-primary/60"
                  >
                    <RadioGroupItem
                      value={verdict}
                      id={`${id}-${verdict}`}
                      aria-invalid={fieldState.invalid}
                    />
                    <FieldLabel
                      htmlFor={`${id}-${verdict}`}
                      className="font-normal"
                    >
                      {VERDICTS[verdict]}
                    </FieldLabel>
                  </Field>
                ))}
              </RadioGroup>
              {fieldState.invalid && <FieldError errors={[fieldState.error]} />}
            </FieldSet>
          )}
        />
        <Controller
          name="note"
          control={form.control}
          render={({ field, fieldState }) => (
            <Field data-invalid={fieldState.invalid}>
              <FieldLabel htmlFor={`${id}-note`}>
                Ghi chú{" "}
                <span className="font-normal text-muted-foreground">
                  (tùy chọn)
                </span>
              </FieldLabel>
              <Textarea
                {...field}
                id={`${id}-note`}
                rows={3}
                maxLength={REVIEW_NOTE_MAX}
                placeholder="Vì sao kết luận như vậy: đường đi của dữ liệu, điều kiện chặn…"
                aria-invalid={fieldState.invalid}
              />
              <FieldDescription className="text-right tabular-nums">
                {note.length}/{REVIEW_NOTE_MAX}
              </FieldDescription>
              {fieldState.invalid && <FieldError errors={[fieldState.error]} />}
            </Field>
          )}
        />
        <Controller
          name="reviewer"
          control={form.control}
          render={({ field, fieldState }) => (
            <Field data-invalid={fieldState.invalid}>
              <FieldLabel htmlFor={`${id}-reviewer`}>
                Người rà{" "}
                <span className="font-normal text-muted-foreground">
                  (tùy chọn)
                </span>
              </FieldLabel>
              <Input
                {...field}
                id={`${id}-reviewer`}
                maxLength={REVIEWER_MAX}
                autoComplete="name"
                aria-invalid={fieldState.invalid}
              />
              <FieldDescription>
                Tên được nhớ trên trình duyệt này cho lần ghi sau.
              </FieldDescription>
              {fieldState.invalid && <FieldError errors={[fieldState.error]} />}
            </Field>
          )}
        />
        {createReview.error && (
          <Alert variant="destructive">
            <AlertDescription>
              {reviewErrorMessage(createReview.error)}
            </AlertDescription>
          </Alert>
        )}
        <Button
          type="submit"
          className="self-start"
          disabled={createReview.isPending}
        >
          {createReview.isPending && (
            <Loader2Icon data-icon="inline-start" className="animate-spin" />
          )}
          Lưu kết luận
        </Button>
      </FieldGroup>
    </form>
  );
}

function UnitReviewBody({
  scanId,
  unitId,
}: {
  scanId: string;
  unitId: string;
}) {
  const reviews = useUnitReviews({ scanId, unitId });
  return (
    <>
      {reviews.isPending ? (
        <p role="status" className="text-sm text-muted-foreground">
          Đang tải kết luận…
        </p>
      ) : reviews.isError ? (
        <QueryError
          error={reviews.error}
          title="Không tải được kết luận của người rà"
          onRetry={() => void reviews.refetch()}
          retrying={reviews.isFetching}
        />
      ) : reviews.data.current ? (
        <div className="space-y-2 rounded-lg bg-card p-3 ring-1 ring-border">
          <h4 className="text-xs font-medium text-muted-foreground">
            Kết luận hiện tại
          </h4>
          <ReviewEntry review={reviews.data.current} />
          {reviews.data.history.length > 1 && (
            <ReviewHistory history={reviews.data.history} />
          )}
        </div>
      ) : (
        <p className="rounded-lg bg-card px-3 py-2 text-sm ring-1 ring-border">
          <VerdictBadge verdict={null} />: chưa người rà nào ghi kết luận cho
          mục này.
        </p>
      )}
      <ReviewForm scanId={scanId} unitId={unitId} />
    </>
  );
}

/**
 * The review sheet of one unit: the reviewer's current verdict, its history and a form for a new
 * one. Kept apart from the analysis blocks; nothing the analysis computes reads a verdict.
 */
export function UnitReview({
  scanId,
  unitId,
}: {
  scanId: string;
  unitId: string;
}) {
  const scan = useScan({ scanId });
  const status = scan.data?.status;
  return (
    <section
      aria-label="Phiếu thẩm định của người rà"
      className="space-y-4 rounded-xl border-2 border-dashed border-primary/30 bg-primary/[0.03] p-4"
    >
      <div className="flex items-start gap-3">
        <span
          aria-hidden
          className="flex size-8 shrink-0 items-center justify-center rounded-full bg-primary/10 text-primary"
        >
          <UserCheckIcon className="size-4" />
        </span>
        <div className="min-w-0 space-y-0.5">
          <h3 className="text-sm leading-6 font-semibold">Phiếu thẩm định</h3>
          <p className="text-xs leading-relaxed text-muted-foreground">
            {VERDICT_DISCLAIMER}
          </p>
        </div>
      </div>
      {status === undefined ? (
        scan.isError ? (
          <QueryError
            error={scan.error}
            onRetry={() => void scan.refetch()}
            retrying={scan.isFetching}
          />
        ) : (
          <p role="status" className="text-sm text-muted-foreground">
            Đang tải lượt quét…
          </p>
        )
      ) : status === "completed" || status === "partial" ? (
        <UnitReviewBody scanId={scanId} unitId={unitId} />
      ) : (
        <p className="text-sm">
          Lượt quét “{SCAN_STATUSES[status]}” không có kết quả nên không thẩm
          định được; chỉ lượt quét hoàn tất hoặc hoàn tất một phần mới có mục để
          ghi kết luận.
        </p>
      )}
    </section>
  );
}
