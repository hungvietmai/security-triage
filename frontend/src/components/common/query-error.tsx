import { AlertCircleIcon, RotateCwIcon } from "lucide-react";
import { Button } from "@/components/ui/button";

/**
 * A request that failed, shown in place of what it would have loaded: the cause as the API gave it
 * and, when asking again can help, a retry. The tone is in the icon; the text keeps text colours.
 */
export function QueryError({
  error,
  title = "Không tải được dữ liệu",
  onRetry,
  retrying = false,
}: {
  error: Error;
  title?: string;
  onRetry?: () => void;
  retrying?: boolean;
}) {
  return (
    <div
      role="alert"
      data-slot="alert"
      className="flex gap-3 rounded-xl bg-critical/5 p-4 text-sm ring-1 ring-critical/25 ring-inset"
    >
      <span
        aria-hidden
        className="flex size-8 shrink-0 items-center justify-center rounded-lg bg-critical/12 text-critical"
      >
        <AlertCircleIcon className="size-4" />
      </span>
      <div className="min-w-0 flex-1 space-y-1 pt-1">
        <div className="leading-snug font-medium">{title}</div>
        <p className="leading-relaxed break-words text-muted-foreground">
          {error.message}
        </p>
        {onRetry && (
          <Button
            variant="outline"
            size="sm"
            className="mt-2"
            onClick={onRetry}
            disabled={retrying}
          >
            <RotateCwIcon
              data-icon="inline-start"
              className={retrying ? "animate-spin" : undefined}
            />
            Thử lại
          </Button>
        )}
      </div>
    </div>
  );
}
