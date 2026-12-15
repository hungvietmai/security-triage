import { useState } from "react";
import { toast } from "sonner";
import { QueryError } from "@/components/common/query-error";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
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
import { useImpact } from "@/features/data-management/api/preview-impact";
import { useRunAction } from "@/features/data-management/api/run-action";
import { CancelScansButton } from "@/features/data-management/components/cancel-scans-button";
import { ImpactCountsList } from "@/features/data-management/components/impact-counts";
import {
  ProtectionBadge,
  StateBadge,
} from "@/features/data-management/components/lifecycle-badges";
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

function ItemsList({ impact }: { impact: Impact }) {
  return (
    <ul aria-label="Các mục" className="space-y-2">
      {impact.items.map((item) => (
        <li
          key={`${item.kind}:${item.id}`}
          className="rounded-md border p-2 text-sm"
          data-allowed={item.allowed}
        >
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-muted-foreground">
              {KIND_LABELS[item.kind]}
            </span>
            <span className="font-medium break-all">
              {item.label ?? item.id}
            </span>
            {item.lifecycle && <StateBadge lifecycle={item.lifecycle} />}
            {item.lifecycle && <ProtectionBadge lifecycle={item.lifecycle} />}
          </div>
          {!item.found ? (
            <p className="text-destructive">
              Không tìm thấy (có thể đã bị xóa).
            </p>
          ) : !item.allowed ? (
            <div className="text-destructive">
              <p className="font-medium">{OUTCOME_LABELS.refused}</p>
              <ul className="list-disc pl-5">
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
      ))}
    </ul>
  );
}

function Results({ result }: { result: ActionResult }) {
  return (
    <div className="space-y-3" role="status">
      <p className="text-sm">
        Đã thực hiện {result.done} mục
        {result.refused > 0 && `, ${result.refused} mục không thực hiện được`}.
      </p>
      <ul aria-label="Kết quả từng mục" className="space-y-1 text-sm">
        {result.results.map((item) => (
          <li key={`${item.kind}:${item.id}`} data-outcome={item.outcome}>
            <span className="font-medium">{item.label ?? item.id}</span>:{" "}
            <span>{OUTCOME_LABELS[item.outcome]}</span>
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
        <DialogFooter>
          <DialogClose asChild>
            <Button>Đóng</Button>
          </DialogClose>
        </DialogFooter>
      </>
    );
  }
  if (impact.isPending)
    return <p role="status">Đang tính phạm vi ảnh hưởng…</p>;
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

  return (
    <>
      <p className="text-sm text-muted-foreground">
        {ACTION_DESCRIPTIONS[action]}
      </p>
      <ItemsList impact={preview} />
      {!blocked && (
        <section aria-label="Phạm vi" className="space-y-1">
          <h3 className="text-sm font-medium">
            Phạm vi ảnh hưởng
            {preview.refused > 0 && " (chỉ các mục thực hiện được)"}
          </h3>
          <ImpactCountsList counts={preview.totals} purge={purge} />
        </section>
      )}
      {purge && !blocked && expected !== null && (
        <>
          <Alert variant="destructive">
            <AlertTitle>Không thể hoàn tác</AlertTitle>
            <AlertDescription>
              Mọi dữ liệu ở trên bị xóa khỏi cơ sở dữ liệu và kho lưu trữ.
            </AlertDescription>
          </Alert>
          <Field>
            <FieldLabel htmlFor="purge-confirmation">
              Gõ «{expected}» để xác nhận
            </FieldLabel>
            <Input
              id="purge-confirmation"
              autoComplete="off"
              value={typed}
              onChange={(event) => setTyped(event.target.value)}
            />
            <FieldDescription>Phải khớp chính xác.</FieldDescription>
          </Field>
        </>
      )}
      {blocked && (
        <p role="alert" className="text-sm text-destructive">
          Không mục nào thực hiện được.
        </p>
      )}
      {run.isError && (
        <p role="alert" className="text-sm text-destructive">
          {run.error.message}
        </p>
      )}
      <DialogFooter>
        <DialogClose asChild>
          <Button variant="outline">Hủy</Button>
        </DialogClose>
        <Button
          variant={purge || action === "trash" ? "destructive" : "default"}
          disabled={blocked || !confirmed || run.isPending}
          onClick={() =>
            run.mutate({
              action,
              items,
              confirmation: purge ? typed : undefined,
            })
          }
        >
          {run.isPending
            ? "Đang thực hiện…"
            : preview.refused > 0 && preview.allowed > 0
              ? `${ACTION_LABELS[action]} ${preview.allowed} mục`
              : ACTION_LABELS[action]}
        </Button>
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
