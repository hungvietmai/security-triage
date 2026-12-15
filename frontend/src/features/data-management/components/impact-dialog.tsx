import {
  CircleAlertIcon,
  CircleCheckIcon,
  CircleXIcon,
  TriangleAlertIcon,
} from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { QueryError } from "@/components/common/query-error";
import { StatusDot, type Tone } from "@/components/common/tone-badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Field, FieldDescription, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { useImpact } from "@/features/data-management/api/preview-impact";
import { useRunAction } from "@/features/data-management/api/run-action";
import { CancelScansButton } from "@/features/data-management/components/cancel-scans-button";
import { ImpactCountsList } from "@/features/data-management/components/impact-counts";
import {
  ProtectionBadge,
  StateBadge,
} from "@/features/data-management/components/lifecycle-badges";
import { PurgeButton } from "@/features/data-management/components/purge-button";
import {
  ACTION_DESCRIPTIONS,
  ACTION_LABELS,
  KIND_LABELS,
  OUTCOME_LABELS,
  type ActionResult,
  type DataAction,
  type DataItem,
  type Impact,
} from "@/features/data-management/types";
import { isApiError } from "@/lib/api-client";
import { cn } from "@/lib/utils";

const OUTCOME_TONES: Record<ActionResult["results"][number]["outcome"], Tone> =
  {
    done: "success",
    unchanged: "neutral",
    refused: "critical",
    not_found: "warning",
  };

// The dialog scrolls when the preview is long: its buttons stay in view at the bottom.
const STICKY_FOOTER = "sticky -bottom-4 z-10 bg-muted";

function summary(items: DataItem[]): string {
  if (items.length === 1)
    return `${KIND_LABELS[items[0].kind]} «${items[0].label}»`;
  return `${items.length} mục đã chọn`;
}

/**
 * Cancelling scans can only unblock data that is not protected: protected data is never offered
 * it (the API does not name its scans as a blocker either).
 */
function mayCancelScans(item: Impact["items"][number]): boolean {
  return (
    !item.lifecycle?.protection &&
    !item.blockers.some((blocker) => blocker.code === "protected")
  );
}

/** The records the action reaches, each with its state and, when it is refused, the reasons. */
function ItemsList({ impact }: { impact: Impact }) {
  return (
    <ul aria-label="Các mục" className="space-y-2">
      {impact.items.map((item) => {
        const refused = !item.found || !item.allowed;
        return (
          <li
            key={`${item.kind}:${item.id}`}
            className={cn(
              "rounded-lg p-3 text-sm ring-1 ring-inset",
              refused ? "bg-critical/5 ring-critical/25" : "ring-border",
            )}
            data-allowed={item.allowed}
          >
            <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
              {refused ? (
                <CircleXIcon
                  aria-hidden
                  className="size-4 shrink-0 text-critical"
                />
              ) : (
                <CircleCheckIcon
                  aria-hidden
                  className="size-4 shrink-0 text-success"
                />
              )}
              <span className="text-xs text-muted-foreground">
                {KIND_LABELS[item.kind]}
              </span>
              <span className="font-medium break-all">
                {item.label ?? item.id}
              </span>
              {item.lifecycle && <StateBadge lifecycle={item.lifecycle} />}
              {item.lifecycle && <ProtectionBadge lifecycle={item.lifecycle} />}
            </div>
            {!item.found ? (
              <p className="mt-1.5 pl-6">Không tìm thấy (có thể đã bị xóa).</p>
            ) : !item.allowed ? (
              <div className="mt-1.5 space-y-1 pl-6">
                <p className="font-medium">{OUTCOME_LABELS.refused}</p>
                <ul className="list-disc space-y-1 pl-4 text-muted-foreground marker:text-critical/70">
                  {item.blockers.map((blocker) => (
                    <li key={blocker.code}>
                      {blocker.message}
                      {blocker.code === "active_scans" &&
                        mayCancelScans(item) && (
                          <CancelScansButton scanIds={blocker.scan_ids} />
                        )}
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
          </li>
        );
      })}
    </ul>
  );
}

function Results({ result }: { result: ActionResult }) {
  return (
    <div className="space-y-3" role="status">
      <p className="flex items-center gap-2 text-sm font-medium">
        {result.refused > 0 ? (
          <CircleAlertIcon aria-hidden className="size-4 text-warning" />
        ) : (
          <CircleCheckIcon aria-hidden className="size-4 text-success" />
        )}
        Đã thực hiện {result.done} mục
        {result.refused > 0 && `, ${result.refused} mục không thực hiện được`}.
      </p>
      <ul
        aria-label="Kết quả từng mục"
        className="divide-y rounded-lg text-sm ring-1 ring-border"
      >
        {result.results.map((item) => (
          <li
            key={`${item.kind}:${item.id}`}
            data-outcome={item.outcome}
            className="px-3 py-2 leading-relaxed"
          >
            <StatusDot
              tone={OUTCOME_TONES[item.outcome]}
              className="mr-2 -translate-y-px align-middle"
            />
            <span className="font-medium break-all">
              {item.label ?? item.id}
            </span>
            : <span>{OUTCOME_LABELS[item.outcome]}</span>
            {/* A done record has a detail only when it went, or came back, with its holder. */}
            {item.detail && (
              <span className="text-muted-foreground"> — {item.detail}</span>
            )}
          </li>
        ))}
      </ul>
      {result.pending_storage_deletions > 0 && (
        <p className="text-sm text-muted-foreground">
          Dữ liệu đã bị xóa; {result.pending_storage_deletions} mục lưu trữ (tệp
          hoặc thư mục lượt quét) chưa xóa xong và sẽ được hệ thống tiếp tục xóa
          trong nền.
        </p>
      )}
      {result.scheduled_storage_deletions > 0 && (
        <p className="text-sm text-muted-foreground">
          Thư mục của {result.scheduled_storage_deletions} lượt quét vừa có
          worker xử lý sẽ được quét dọn thêm một lần sau ít phút.
        </p>
      )}
    </div>
  );
}

function ImpactBody({
  action,
  items,
  onDone,
}: {
  action: DataAction;
  items: DataItem[];
  onDone?: (result: ActionResult) => void;
}) {
  const impact = useImpact({ action, items });
  const [typed, setTyped] = useState("");
  const [result, setResult] = useState<ActionResult | null>(null);
  const run = useRunAction({
    mutationConfig: {
      meta: { handlesError: true },
      onError: (error) => {
        // The selection a deletion would reach changed since the preview: show the new one,
        // whose confirmation text is new too.
        if (action === "purge" && isApiError(error, 409)) {
          setTyped("");
          void impact.refetch();
        }
      },
      onSuccess: (done) => {
        setResult(done);
        if (done.done > 0)
          toast.success(`${ACTION_LABELS[action]}: ${done.done} mục.`);
        if (done.refused > 0)
          toast.warning(`${done.refused} mục không thực hiện được.`);
        onDone?.(done);
      },
    },
  });

  if (result) {
    return (
      <>
        <Results result={result} />
        <DialogFooter className={STICKY_FOOTER}>
          <DialogClose asChild>
            <Button>Đóng</Button>
          </DialogClose>
        </DialogFooter>
      </>
    );
  }
  if (impact.isPending)
    return (
      <div className="space-y-3">
        <p role="status" className="text-sm text-muted-foreground">
          Đang tính phạm vi ảnh hưởng…
        </p>
        <Skeleton className="h-12 w-full" />
        <div className="grid grid-cols-3 gap-2">
          {Array.from({ length: 6 }, (_, index) => (
            <Skeleton key={index} className="h-12" />
          ))}
        </div>
      </div>
    );
  if (impact.isError)
    return (
      <QueryError
        error={impact.error}
        title="Không tính được phạm vi ảnh hưởng"
        onRetry={() => void impact.refetch()}
        retrying={impact.isFetching}
      />
    );

  const preview = impact.data;
  const expected = preview.confirmation_text;
  const purge = action === "purge";
  const confirmed = !purge || (expected !== null && typed.trim() === expected);
  const blocked = preview.allowed === 0;
  const label =
    preview.refused > 0 && preview.allowed > 0
      ? `${ACTION_LABELS[action]} ${preview.allowed} mục`
      : ACTION_LABELS[action];
  const confirm = {
    disabled: blocked || !confirmed || run.isPending,
    onClick: () =>
      run.mutate({
        action,
        items,
        confirmation: purge ? typed : undefined,
      }),
    children: run.isPending ? "Đang thực hiện…" : label,
  };

  return (
    <>
      <p className="text-sm leading-relaxed text-muted-foreground">
        {ACTION_DESCRIPTIONS[action]}
      </p>
      <ItemsList impact={preview} />
      {!blocked && (
        <section aria-label="Phạm vi" className="space-y-2">
          <h3 className="text-sm font-medium">
            Phạm vi ảnh hưởng
            {preview.refused > 0 && " (chỉ các mục thực hiện được)"}
          </h3>
          <ImpactCountsList counts={preview.totals} purge={purge} />
        </section>
      )}
      {purge && !blocked && expected !== null && (
        <div className="space-y-3 rounded-lg bg-critical/5 p-3 ring-1 ring-critical/25 ring-inset">
          <div role="alert" className="flex gap-2.5">
            <TriangleAlertIcon
              aria-hidden
              className="mt-0.5 size-4 shrink-0 text-critical"
            />
            <div className="space-y-0.5 text-sm">
              <div className="font-medium">Không thể hoàn tác</div>
              <p className="text-muted-foreground">
                Mọi dữ liệu ở trên bị xóa khỏi cơ sở dữ liệu và kho lưu trữ.
              </p>
            </div>
          </div>
          <Field>
            <FieldLabel htmlFor="purge-confirmation">
              Gõ «{expected}» để xác nhận
            </FieldLabel>
            <Input
              id="purge-confirmation"
              autoComplete="off"
              spellCheck={false}
              className="bg-card font-mono text-[13px]"
              value={typed}
              onChange={(event) => setTyped(event.target.value)}
            />
            <FieldDescription>Phải khớp chính xác.</FieldDescription>
          </Field>
        </div>
      )}
      {blocked && (
        <p role="alert" className="flex items-center gap-2 text-sm font-medium">
          <CircleXIcon aria-hidden className="size-4 text-critical" />
          Không mục nào thực hiện được.
        </p>
      )}
      {run.isError && (
        <p role="alert" className="flex gap-2 text-sm">
          <CircleAlertIcon
            aria-hidden
            className="mt-0.5 size-4 shrink-0 text-critical"
          />
          {run.error.message}
        </p>
      )}
      <DialogFooter className={STICKY_FOOTER}>
        <DialogClose asChild>
          <Button variant="outline">Hủy</Button>
        </DialogClose>
        {purge ? (
          <PurgeButton {...confirm} />
        ) : (
          <Button
            variant={action === "trash" ? "destructive" : "default"}
            {...confirm}
          />
        )}
      </DialogFooter>
    </>
  );
}

/**
 * Shows what an action reaches before it is done (the API's preview), the reasons a record is
 * refused, and for a permanent deletion asks for the exact confirmation text.
 */
export function ImpactDialog({
  action,
  items,
  open,
  onOpenChange,
  onDone,
}: {
  action: DataAction;
  items: DataItem[];
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onDone?: (result: ActionResult) => void;
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>{ACTION_LABELS[action]}</DialogTitle>
          <DialogDescription>{summary(items)}</DialogDescription>
        </DialogHeader>
        {open && items.length > 0 && (
          <ImpactBody action={action} items={items} onDone={onDone} />
        )}
      </DialogContent>
    </Dialog>
  );
}
